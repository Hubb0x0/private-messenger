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
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, IsolationToken, StreamPrefs, TorClient};
use pm_proto::RelayAddress;
use tor_rtcompat::PreferredRuntime;

use crate::{Connector, IsolationKey, Link, NetError, NetResult};

/// Nombre maximal de ponts configurés.
pub const MAX_BRIDGES: usize = 8;
/// Longueur maximale d'une ligne de pont (octets).
pub const MAX_BRIDGE_LINE: usize = 512;
/// Longueur du certificat d'un pont obfs4 : 52 octets en base64 sans remplissage.
const OBFS4_CERT_LEN: usize = 70;
/// Longueur maximale du texte des ponts (toutes lignes comprises).
pub const MAX_BRIDGES_TEXT: usize = 4096;

/// Ponts Tor (`docs/studies/P4_6_PONTS_TOR.md`) : des entrées de Tor absentes de la liste publique.
/// Liste vide : pas de pont. Deux sortes, **jamais mélangées** (qui a besoin du déguisement ne doit pas
/// se retrouver sur un pont qui ne déguise rien) :
///
/// - **simples**, joints directement ;
/// - **obfs4**, joints à travers le programme `pm-obfs4` (`bridge-helper/`), dans son propre processus,
///   qui déguise le trafic. Aucun autre transport : Snowflake repose sur WebRTC (règle 11).
///
/// L'analyse des lignes est celle d'Arti (`BridgeConfigBuilder`) ; ce type ajoute des bornes et la forme
/// exacte des arguments d'obfs4. `Debug` ne montre que le nombre de ponts (une adresse de pont ne va
/// jamais dans un journal).
#[derive(Clone, Default)]
pub struct Bridges {
    lines: Vec<BridgeConfigBuilder>,
    /// Empreintes des ponts obfs4 (une par ligne), vide pour des ponts simples.
    tokens: Vec<String>,
}

/// Empreinte d'un pont obfs4, seule donnée passée en argument au programme auxiliaire : il ne joint que
/// les ponts dont il a l'empreinte. Même calcul dans `bridge-helper/main.go`, `bridgeToken`.
fn bridge_token(addr: SocketAddr, cert: &str, iat: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut h = Sha256::new();
    h.update(b"pm-obfs4/1\n");
    h.update(ip.octets());
    h.update(addr.port().to_be_bytes());
    h.update(cert);
    h.update(b"\n");
    h.update(iat);
    h.finalize().iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Lit `adresse:port empreinte cert=… iat-mode=…` (ce qui suit le mot `obfs4`) : exactement ces quatre
/// éléments, dans cet ordre.
fn obfs4_token(rest: &str) -> NetResult<String> {
    let mut words = rest.split_ascii_whitespace();
    let mut next = || words.next().ok_or(NetError);
    let addr: SocketAddr = next()?.parse().map_err(|_| NetError)?;
    let _fingerprint = next()?;
    let cert = next()?.strip_prefix("cert=").ok_or(NetError)?;
    let iat = next()?.strip_prefix("iat-mode=").ok_or(NetError)?;
    if words.next().is_some()
        || cert.len() != OBFS4_CERT_LEN
        || !cert
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        || !matches!(iat, "0" | "1" | "2")
    {
        return Err(NetError);
    }
    Ok(bridge_token(addr, cert, iat))
}

impl std::fmt::Debug for Bridges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bridges({})", self.lines.len())
    }
}

impl Bridges {
    /// Lit des lignes de pont (`adresse:port empreinte`, ou `obfs4 adresse:port empreinte cert=…
    /// iat-mode=…` ; une par ligne ; lignes vides ignorées ; le mot `Bridge` en tête est toléré).
    /// Refuse : texte ou ligne trop longs, plus de [`MAX_BRIDGES`] ponts, ligne qu'Arti n'accepte pas,
    /// **tout autre transport** (`snowflake …`, `webtunnel …`), mélange de ponts simples et obfs4.
    pub fn parse(text: &str) -> NetResult<Self> {
        if text.len() > MAX_BRIDGES_TEXT {
            return Err(NetError);
        }
        let mut out = Self::default();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line.len() > MAX_BRIDGE_LINE || out.lines.len() >= MAX_BRIDGES {
                return Err(NetError);
            }
            let line = line
                .strip_prefix("Bridge ")
                .or_else(|| line.strip_prefix("bridge "))
                .unwrap_or(line)
                .trim_start();
            if let Some(rest) = line.strip_prefix("obfs4 ") {
                out.tokens.push(obfs4_token(rest)?);
            } else if !line.starts_with(|c: char| c.is_ascii_digit() || c == '[') {
                // Un pont simple commence par une adresse (un chiffre, ou `[` pour IPv6), jamais par
                // un nom de transport.
                return Err(NetError);
            }
            out.lines
                .push(line.parse::<BridgeConfigBuilder>().map_err(|_| NetError)?);
        }
        if !out.tokens.is_empty() && out.tokens.len() != out.lines.len() {
            return Err(NetError);
        }
        Ok(out)
    }

    /// Vrai si ces ponts ont besoin du programme `pm-obfs4`.
    pub fn need_helper(&self) -> bool {
        !self.tokens.is_empty()
    }

    /// Nombre de ponts.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Vrai s'il n'y a aucun pont (connexion ordinaire à Tor).
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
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
    /// Programme `pm-obfs4` ; absent par défaut (les ponts obfs4 sont alors refusés).
    pub obfs4_helper: Option<PathBuf>,
}

impl TorDirs {
    /// `base/tor-state` et `base/tor-cache`.
    pub fn under(base: &Path) -> Self {
        Self {
            state: base.join("tor-state"),
            cache: base.join("tor-cache"),
            bridges: Bridges::default(),
            obfs4_helper: None,
        }
    }

    /// Les mêmes dossiers, avec ces ponts.
    #[must_use]
    pub fn with_bridges(mut self, bridges: Bridges) -> Self {
        self.bridges = bridges;
        self
    }

    /// Les mêmes dossiers, avec ce programme pour les ponts obfs4.
    #[must_use]
    pub fn with_obfs4_helper(mut self, helper: Option<PathBuf>) -> Self {
        self.obfs4_helper = helper;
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
            for bridge in &dirs.bridges.lines {
                builder.bridges().bridges().push(bridge.clone());
            }
        }
        if dirs.bridges.need_helper() {
            // Lancé par Arti à la première connexion, dans son propre processus. S'il manque ou échoue,
            // aucune connexion n'est faite.
            let path = dirs.obfs4_helper.as_ref().ok_or(NetError)?;
            let mut transport = TransportConfigBuilder::default();
            transport
                .protocols(vec!["obfs4".parse().map_err(|_| NetError)?])
                .path(CfgPath::new_literal(path))
                .arguments(dirs.bridges.tokens.clone());
            builder.bridges().transports().push(transport);
        }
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
            // Autres transports (Snowflake = WebRTC, règle 11), et obfs4 mal formé.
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

    const CERT: &str = "ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw";

    fn obfs4(args: &str) -> String {
        format!("obfs4 192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8 {args}")
    }

    /// Trouvé par le fuzzing : les lettres « obfs4 » dans l'identité Ed25519 d'un pont simple n'en font pas
    /// un pont obfs4. C'est le premier mot de la ligne qui décide.
    #[test]
    fn a_plain_bridge_whose_identity_spells_obfs4_stays_a_plain_bridge() {
        let line = "192.0.2.66:440 8C00000DFE4046ABobfs4196674008CB52092CE4408 \
                    8C00000DFE0046ABCDFAD282388756CB520C29E8";
        let b = Bridges::parse(line).unwrap();
        assert!(b.len() == 1 && !b.need_helper());
    }

    #[test]
    fn obfs4_lines_are_accepted_in_their_exact_form_only() {
        let good = obfs4(&format!("cert={CERT} iat-mode=0"));
        let b = Bridges::parse(&format!("Bridge {good}\n{good}")).unwrap();
        assert!(b.len() == 2 && b.need_helper());
        assert!(!Bridges::parse(A).unwrap().need_helper());
        for iat in ["1", "2"] {
            assert!(Bridges::parse(&obfs4(&format!("cert={CERT} iat-mode={iat}"))).is_ok());
        }
        for bad in [
            format!("cert={CERT}"),
            "iat-mode=0".to_owned(),
            format!("iat-mode=0 cert={CERT}"),
            format!("cert={CERT} iat-mode=3"),
            format!("cert={CERT} iat-mode=0 x=y"),
            format!("cert={CERT}A iat-mode=0"),
            format!("cert={} iat-mode=0", CERT.replace('+', ";")),
        ] {
            assert!(Bridges::parse(&obfs4(&bad)).is_err(), "{bad}");
        }
        let host = good.replace("192.0.2.66", "pont.example");
        assert!(Bridges::parse(&host).is_err());
        // Mélange : qui a besoin du déguisement ne doit pas tomber sur un pont qui ne déguise rien.
        assert!(Bridges::parse(&format!("{good}\n{A}")).is_err());
        assert!(Bridges::parse(&format!("{A}\n{good}")).is_err());
    }

    /// Valeurs communes avec `bridge-helper/main_test.go` (`TestTokenMatchesTheCourier`).
    #[test]
    fn the_token_matches_the_helper() {
        let v4 = bridge_token("192.0.2.66:443".parse().unwrap(), CERT, "0");
        let v6 = bridge_token("[2001:db8::42]:9001".parse().unwrap(), CERT, "1");
        assert_eq!(
            v4,
            "781065879b1284e3b71793256013b1614946eff36284cdb945db605098aa62ed"
        );
        assert_eq!(
            v6,
            "5936f648570e668be634a4e50681394abcb520858a557fba7eb556d3e045bf50"
        );
    }

    #[test]
    fn obfs4_without_its_helper_never_becomes_a_direct_connection() {
        let dir = tempfile::tempdir().unwrap();
        let good = obfs4(&format!("cert={CERT} iat-mode=0"));
        let dirs = TorDirs::under(dir.path()).with_bridges(Bridges::parse(&good).unwrap());
        assert!(tor_link(&dirs).is_err());
        assert!(tor_link(&dirs.with_obfs4_helper(Some("/absent".into()))).is_ok());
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
