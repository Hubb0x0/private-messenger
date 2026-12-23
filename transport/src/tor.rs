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

use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, IsolationToken, StreamPrefs, TorClient};
use futures::StreamExt;
use pm_proto::RelayAddress;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::{HsIdKey, HsIdKeypair};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::ed25519;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::host::{BoxSpec, DIRECT_PORT, MAX_STREAMS, Mailroom, serve};

use crate::{Connector, IsolationKey, Link, NetError, NetResult};

/// Nombre maximal de ponts configurés.
pub const MAX_BRIDGES: usize = 8;
/// Longueur maximale d'une ligne de pont (octets).
pub const MAX_BRIDGE_LINE: usize = 512;
/// Longueur maximale du texte des ponts (toutes lignes comprises).
pub const MAX_BRIDGES_TEXT: usize = 4096;

/// Ponts Tor **simples** (étape 1 de `docs/studies/P4_6_PONTS_TOR.md`) : des entrées de Tor absentes
/// de la liste publique, jointes directement, sans transport enfichable (ni obfs4, ni Snowflake :
/// aucun programme auxiliaire, aucune bibliothèque WebRTC). Liste vide : pas de pont.
///
/// L'analyse des lignes est celle d'Arti (`BridgeConfigBuilder`) ; ce type n'ajoute que des bornes.
/// `Debug` ne montre que le nombre de ponts (une adresse de pont ne va jamais dans un journal).
#[derive(Clone, Default)]
pub struct Bridges(Vec<BridgeConfigBuilder>);

impl std::fmt::Debug for Bridges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bridges({})", self.0.len())
    }
}

impl Bridges {
    /// Lit des lignes de pont (`adresse:port empreinte`, une par ligne ; lignes vides ignorées ; le mot
    /// `Bridge` en tête est toléré). Refuse : texte ou ligne trop longs, plus de [`MAX_BRIDGES`] ponts,
    /// ligne qu'Arti n'accepte pas, **tout transport enfichable** (`obfs4 …`, `snowflake …`).
    pub fn parse(text: &str) -> NetResult<Self> {
        if text.len() > MAX_BRIDGES_TEXT {
            return Err(NetError);
        }
        let mut out = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line.len() > MAX_BRIDGE_LINE || out.len() >= MAX_BRIDGES {
                return Err(NetError);
            }
            let line = line
                .strip_prefix("Bridge ")
                .or_else(|| line.strip_prefix("bridge "))
                .unwrap_or(line)
                .trim_start();
            // Étape 1 : la ligne commence par une adresse (un chiffre, ou `[` pour IPv6), jamais par
            // un nom de transport. Sans l'option `pt-client`, Arti les refuserait aussi.
            if !line.starts_with(|c: char| c.is_ascii_digit() || c == '[') {
                return Err(NetError);
            }
            out.push(line.parse::<BridgeConfigBuilder>().map_err(|_| NetError)?);
        }
        Ok(Self(out))
    }

    /// Nombre de ponts.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Vrai s'il n'y a aucun pont (connexion ordinaire à Tor).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Dossiers d'état et de cache d'Arti, et ponts éventuels.
#[derive(Clone, Debug)]
pub struct TorDirs {
    /// État persistant (gardes, clés).
    pub state: PathBuf,
    /// Cache d'annuaire (consensus public).
    pub cache: PathBuf,
    /// Ponts ; vide par défaut.
    pub bridges: Bridges,
}

impl TorDirs {
    /// `base/tor-state` et `base/tor-cache`.
    pub fn under(base: &Path) -> Self {
        Self {
            state: base.join("tor-state"),
            cache: base.join("tor-cache"),
            bridges: Bridges::default(),
        }
    }

    /// Les mêmes dossiers, avec ces ponts.
    #[must_use]
    pub fn with_bridges(mut self, bridges: Bridges) -> Self {
        self.bridges = bridges;
        self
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
        let mut builder = TorClientConfigBuilder::from_directories(&dirs.state, &dirs.cache);
        if !dirs.bridges.is_empty() {
            // Ponts exigés : jamais de repli silencieux vers une connexion directe à Tor (c'est
            // justement ce que l'utilisateur veut cacher ou ce qui est bloqué).
            builder.bridges().enabled(BoolOrAuto::Explicit(true));
            for bridge in &dirs.bridges.0 {
                builder.bridges().bridges().push(bridge.clone());
            }
        }
        // Clés des services onion (mode direct) : en mémoire seulement. Elles viennent de la table chiffrée
        // du facteur ; Arti n'en écrit aucune.
        builder
            .storage()
            .keystore()
            .primary()
            .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
        // Restes d'un lancement précédent (points d'introduction) : noms tirés au hasard à chaque fois,
        // donc inutilisables. Effacés pour ne garder aucune trace du mode direct.
        let _ = std::fs::remove_dir_all(dirs.state.join("hss"));
        let config = builder.build().map_err(|_| NetError)?;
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

/// Service onion d'une boîte ; s'arrête (plus aucune connexion acceptée) à sa destruction.
pub struct Hosted {
    _service: Arc<tor_hsservice::RunningOnionService>,
    _task: CutOnDrop,
}

/// Tâche arrêtée dès que cette valeur est détruite, avec tout ce qu'elle contient.
struct CutOnDrop(tokio::task::JoinHandle<()>);

impl Drop for CutOnDrop {
    fn drop(&mut self) {
        // Coupe aussi les connexions déjà ouvertes : elles vivent dans cette tâche.
        self.0.abort();
    }
}

impl std::fmt::Debug for Hosted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hosted(<masqué>)")
    }
}

/// Vrai si une connexion entrante peut être acceptée : le bon port, et pas trop de connexions déjà ouvertes.
/// `port` est absent pour toute demande qui n'est pas une ouverture de connexion.
fn admits(port: Option<u16>, open: usize) -> bool {
    port == Some(DIRECT_PORT) && open < MAX_STREAMS
}

fn onion_keypair(seed: &[u8; 32]) -> HsIdKeypair {
    let pair = ed25519::Keypair::from_bytes(seed);
    HsIdKeypair::from(ed25519::ExpandedKeypair::from(&pair))
}

/// Adresse du service onion dont `seed` est la graine (calculée par Arti, sans réseau).
pub fn onion_address(seed: &[u8; 32]) -> NetResult<RelayAddress> {
    use safelog::DisplayRedacted;
    let id = HsIdKey::from(&onion_keypair(seed)).id();
    RelayAddress::new(&format!("{}:{DIRECT_PORT}", id.display_unredacted())).map_err(|_| NetError)
}

/// Publie le service onion d'une boîte (mode direct). Le démarrage de Tor est lancé au besoin ; la
/// publication se fait en arrière-plan.
pub fn host(
    link: &Link<TorConnector>,
    seed: &[u8; 32],
    spec: BoxSpec,
    room: Mailroom,
) -> NetResult<Hosted> {
    // Nom interne aléatoire : Arti s'en sert pour nommer un dossier d'état.
    let mut raw = [0u8; 16];
    rand::TryRngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut raw).map_err(|_| NetError)?;
    let nickname: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let config = tor_hsservice::config::OnionServiceConfigBuilder::default()
        .nickname(nickname.parse().map_err(|_| NetError)?)
        .build()
        .map_err(|_| NetError)?;
    let _guard = link.enter();
    let (service, requests) = link
        .connector()
        .client
        .launch_onion_service_with_hsid(config, onion_keypair(seed))
        .map_err(|_| NetError)?
        .ok_or(NetError)?;
    let places = Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS));
    let task = link.spawn_task(async move {
        let mut streams = std::pin::pin!(tor_hsservice::handle_rend_requests(requests));
        let mut open = tokio::task::JoinSet::new();
        while let Some(request) = streams.next().await {
            while open.try_join_next().is_some() {}
            // Un contact ne peut pas accumuler les connexions : au-delà, le circuit est fermé.
            let port = match request.request() {
                IncomingStreamRequest::Begin(b) => Some(b.port().get()),
                _ => None,
            };
            if !admits(port, open.len()) {
                let _ = request.shutdown_circuit();
                continue;
            }
            let (spec, room, places) = (spec.clone(), room.clone(), Arc::clone(&places));
            open.spawn(async move {
                if let Ok(stream) = request.accept(Connected::new_empty()).await {
                    serve(stream, spec, room, places).await;
                }
            });
        }
    });
    Ok(Hosted {
        _service: service,
        _task: CutOnDrop(task),
    })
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const A: &str = "192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8";
    const B: &str = "[2001:db8::42]:9001 7DD62766BF2052432051D7B7E08A22F7E34A4543";

    /// Un contact ne peut ni ouvrir un autre port, ni accumuler les connexions.
    #[test]
    fn only_our_port_and_a_few_connections_are_admitted() {
        assert!(admits(Some(DIRECT_PORT), 0));
        assert!(admits(Some(DIRECT_PORT), MAX_STREAMS.saturating_sub(1)));
        assert!(!admits(Some(DIRECT_PORT), MAX_STREAMS));
        assert!(!admits(Some(DIRECT_PORT), usize::MAX));
        assert!(!admits(Some(80), 0));
        assert!(!admits(None, 0));
    }

    /// Fermer une boîte coupe la tâche qui tient ses connexions, même si elle attend.
    #[test]
    fn closing_a_box_cuts_what_was_open() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (alive, cut) = tokio::sync::oneshot::channel::<()>();
            let task = CutOnDrop(tokio::spawn(async move {
                let _alive = alive;
                std::future::pending::<()>().await;
            }));
            tokio::task::yield_now().await;
            drop(task);
            let limit = std::time::Duration::from_secs(5);
            assert!(tokio::time::timeout(limit, cut).await.unwrap().is_err());
        });
    }

    #[test]
    fn plain_bridge_lines_are_accepted_within_bounds() {
        assert!(Bridges::parse("").unwrap().is_empty());
        assert!(Bridges::parse("\n  \n").unwrap().is_empty());
        assert_eq!(Bridges::parse(A).unwrap().len(), 1);
        let text = format!("Bridge {A}\n\n  {B}  \n");
        assert_eq!(Bridges::parse(&text).unwrap().len(), 2);
        let eight = [A; MAX_BRIDGES].join("\n");
        assert_eq!(Bridges::parse(&eight).unwrap().len(), MAX_BRIDGES);
    }

    #[test]
    fn pluggable_transports_garbage_and_excess_are_refused() {
        for bad in [
            // Transports enfichables : hors périmètre (étape 1 seulement ; Snowflake = WebRTC, règle 11).
            "obfs4 192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8 cert=abc iat-mode=0",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72",
            "Bridge obfs4 192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8",
            "webtunnel [2001:db8::1]:443 8C00000DFE0046ABCDFAD191144399CB520C29E8 url=https://x.example/",
            // Pas une ligne de pont.
            "192.0.2.66",
            "192.0.2.66:443 pas-une-empreinte",
            "exemple.onion:443",
            "192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8\nn'importe quoi",
        ] {
            assert!(Bridges::parse(bad).is_err(), "{bad}");
        }
        let nine = [A; MAX_BRIDGES + 1].join("\n");
        assert!(Bridges::parse(&nine).is_err());
        let long = format!("{A}{}", " ".repeat(MAX_BRIDGE_LINE));
        assert!(Bridges::parse(&format!("x{long}")).is_err());
        assert!(Bridges::parse(&"\n".repeat(MAX_BRIDGES_TEXT + 1)).is_err());
    }

    #[test]
    fn debug_never_shows_a_bridge_address() {
        let b = Bridges::parse(A).unwrap();
        assert_eq!(format!("{b:?}"), "Bridges(1)");
        let dirs = TorDirs::under(Path::new("/x")).with_bridges(b);
        assert!(!format!("{dirs:?}").contains("192.0.2.66"));
    }

    /// Les bornes exactes passent, un octet de plus est refusé.
    #[test]
    fn bridge_text_and_lines_are_bounded_exactly() {
        // Une ligne peut être allongée par des espaces entre le mot « Bridge » et l'adresse.
        let line = |len: usize| {
            let pad = " ".repeat(len.saturating_sub("Bridge ".len() + A.len()));
            format!("Bridge {pad}{A}")
        };
        let longest = line(MAX_BRIDGE_LINE);
        assert_eq!(longest.len(), MAX_BRIDGE_LINE);
        let one = Bridges::parse(&longest).unwrap();
        assert!(one.len() == 1 && !one.is_empty());
        assert!(Bridges::parse(&line(MAX_BRIDGE_LINE + 1)).is_err());

        let text = |len: usize| format!("{A}{}", "\n".repeat(len.saturating_sub(A.len())));
        assert_eq!(Bridges::parse(&text(MAX_BRIDGES_TEXT)).unwrap().len(), 1);
        assert!(Bridges::parse(&text(MAX_BRIDGES_TEXT + 1)).is_err());
        assert!(Bridges::parse("").unwrap().is_empty());
    }
}
