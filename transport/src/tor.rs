//! Connecteur Tor (Arti, client de services onion).
//!
//! - N'accepte que des relais `hôte.onion:port` : aucune résolution DNS, aucune sortie par un nœud de sortie.
//! - Chaque connexion utilise un `IsolationToken` neuf : circuits distincts, donc deux files ne partagent
//!   jamais un circuit.
//! - Démarrage lancé en arrière-plan par le facteur, et attendu avant chaque connexion avec son propre
//!   délai (`STARTUP_TIMEOUT`) ; aucun abonné `tracing` n'est installé : Arti ne journalise
//!   rien.
//! - État d'Arti (gardes, cache d'annuaire public) dans les dossiers fournis, à placer dans le stockage
//!   privé de l'application.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, IsolationToken, StreamPrefs, TorClient};
use pm_proto::RelayAddress;
use tor_rtcompat::PreferredRuntime;

use crate::{Connector, IsolationKey, Link, NetError, NetResult};

/// Dossiers d'état et de cache d'Arti.
#[derive(Clone, Debug)]
pub struct TorDirs {
    /// État persistant (gardes, clés).
    pub state: PathBuf,
    /// Cache d'annuaire (consensus public).
    pub cache: PathBuf,
}

impl TorDirs {
    /// `base/tor-state` et `base/tor-cache`.
    pub fn under(base: &Path) -> Self {
        Self {
            state: base.join("tor-state"),
            cache: base.join("tor-cache"),
        }
    }
}

/// Connecteur Tor.
pub struct TorConnector {
    client: Arc<TorClient<PreferredRuntime>>,
}

impl std::fmt::Debug for TorConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TorConnector(<masqué>)")
    }
}

impl TorConnector {
    /// Crée le client Tor dans le contexte du runtime, **sans** se connecter au réseau.
    pub fn new(runtime: &tokio::runtime::Runtime, dirs: &TorDirs) -> NetResult<Self> {
        // rustls 0.23 exige un fournisseur cryptographique explicite : `ring` (règle 1). Il est déprécié
        // faute d'échange post-quantique ; dérogation limitée à cette seule ligne, décidée par le
        // propriétaire : DECISIONS.md, « Tâche 11 », option (b), à réexaminer en Phase 5 (aws-lc-rs).
        // L'erreur « déjà installé » (second client dans le même processus) est sans conséquence.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let _guard = runtime.enter();
        let config = TorClientConfigBuilder::from_directories(&dirs.state, &dirs.cache)
            .build()
            .map_err(|_| NetError)?;
        let client = TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::OnDemand)
            .create_unbootstrapped()
            .map_err(|_| NetError)?;
        Ok(Self { client })
    }

    /// Démarre Tor en arrière-plan sur `link` : `ready` passe à vrai quand le client peut transporter
    /// du trafic ; `starting` repasse à faux quand la tentative se termine (réussie ou non), pour
    /// qu'une nouvelle puisse être lancée.
    pub fn start_in_background(
        link: &Link<Self>,
        ready: Arc<std::sync::atomic::AtomicBool>,
        starting: Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::sync::atomic::Ordering;
        let client = Arc::clone(&link.connector().client);
        link.spawn(async move {
            if client.bootstrap().await.is_ok() {
                ready.store(true, Ordering::SeqCst);
            }
            starting.store(false, Ordering::SeqCst);
        });
    }

    /// Vrai une fois le client prêt à transporter du trafic.
    pub fn is_bootstrapped(&self) -> bool {
        self.client.bootstrap_status().ready_for_traffic()
    }
}

/// Sépare `hôte.onion:port` ; `None` pour toute autre forme.
fn onion_target(relay: &RelayAddress) -> Option<(&str, u16)> {
    let (host, port) = relay.as_str().rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|&p| p != 0)?;
    let label = host.strip_suffix(".onion")?;
    if label.is_empty() || label.contains('.') || label.contains(':') {
        return None;
    }
    Some((host, port))
}

impl Connector for TorConnector {
    type Stream = DataStream;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        onion_target(relay).is_some()
    }

    async fn ready(&self) -> io::Result<()> {
        // Sans effet si Tor est déjà prêt ; plusieurs attentes partagent le même démarrage.
        self.client
            .bootstrap()
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
    }

    async fn connect(
        &self,
        relay: &RelayAddress,
        _isolation: &IsolationKey,
    ) -> io::Result<DataStream> {
        let (host, port) =
            onion_target(relay).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut prefs = StreamPrefs::new();
        prefs
            .connect_to_onion_services(BoolOrAuto::Explicit(true))
            .set_isolation(IsolationToken::new());
        self.client
            .connect_with_prefs((host, port), &prefs)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))
    }
}

/// Lien de production : client Tor et runtime dédiés.
pub fn tor_link(dirs: &TorDirs) -> NetResult<Link<TorConnector>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| NetError)?;
    let connector = TorConnector::new(&runtime, dirs)?;
    Ok(Link::with_runtime(runtime, connector))
}
