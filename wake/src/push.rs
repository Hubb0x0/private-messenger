//! Envoi des pushs vides vers le distributeur UnifiedPush de l'appareil (Android).
//!
//! Un push ne contient **rien** : la spécification UnifiedPush (AND_3) impose un corps chiffré RFC 8291
//! (`aes128gcm`) d'au moins un octet ; le relais chiffre donc un octet **constant** ([`WAKE_PLAINTEXT`],
//! le même pour tous les réveils, sans information ; bibliothèque `ece` de Mozilla, jamais de
//! chiffrement maison) pour la clé du destinataire, dont l'appareil a jeté la partie privée.
//!
//! Les requêtes sont construites par des fonctions pures (testées) puis envoyées en HTTPS (rustls,
//! fournisseur `ring`, racines de confiance du système).
//!
//! Le relais de réveil contacte le service de push directement (pas via Tor) : il est un serveur public,
//! son adresse n'est pas une donnée d'utilisateur. Ce que le service de push apprend est décrit dans
//! THREAT_MODEL (« Réveils »).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::Connect;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use pm_proto::PushTarget;

/// Délai maximal d'un envoi.
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(15);

/// Erreur de configuration ou de construction (sans détail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushError;

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("push impossible")
    }
}

impl std::error::Error for PushError {}

/// Résultat d'un envoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// Accepté par le service de push.
    Delivered,
    /// Cible caduque (désinscrite chez le service de push) : l'inscription peut être oubliée.
    Gone,
    /// Échec temporaire ou refus (ignoré : le réveil est « au mieux »).
    Failed,
}

/// Clair de **tout** réveil UnifiedPush : un octet constant, identique pour tous les réveils, de tous
/// les appareils. Il ne porte aucune information (ni contenu, ni conversation, ni compteur) et
/// l'appareil ne le lit jamais. Il existe seulement parce que RFC 8291 (exigé par UnifiedPush) et la
/// bibliothèque `ece` refusent un clair vide (voir DECISIONS.md, « Réveils : clair constant »).
pub const WAKE_PLAINTEXT: [u8; 1] = [0];

/// Corps WebPush (RFC 8291, `aes128gcm`) d'un réveil sans information pour cette clé de destinataire
/// (clair = [`WAKE_PLAINTEXT`]).
pub fn empty_webpush_body(p256dh: &[u8], auth: &[u8]) -> Result<Vec<u8>, PushError> {
    ece::encrypt(p256dh, auth, &WAKE_PLAINTEXT).map_err(|_| PushError)
}

/// Vrai si `p256dh` est un point valide de la courbe P-256 (vérifié à l'inscription).
pub fn valid_p256dh(p256dh: &[u8]) -> bool {
    p256::PublicKey::from_sec1_bytes(p256dh).is_ok()
}

/// Requête UnifiedPush : `POST` vers le point de terminaison d'un corps WebPush dont le clair est
/// la constante [`WAKE_PLAINTEXT`] ; en-têtes WebPush minimaux (`Content-Encoding`, `TTL`), aucun autre.
pub fn unified_push_request(
    endpoint: &str,
    p256dh: &[u8],
    auth: &[u8],
) -> Result<Request<Full<Bytes>>, PushError> {
    let body = empty_webpush_body(p256dh, auth)?;
    Request::builder()
        .method(Method::POST)
        .uri(endpoint)
        .header(http::header::CONTENT_ENCODING, "aes128gcm")
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header("ttl", "86400")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| PushError)
}

/// Requête pour une cible.
pub fn request_for(target: &PushTarget) -> Result<Request<Full<Bytes>>, PushError> {
    match target {
        PushTarget::UnifiedPush {
            endpoint,
            p256dh,
            auth,
        } => unified_push_request(endpoint, p256dh, auth),
    }
}

/// Interprète le statut HTTP renvoyé par le service de push.
pub fn classify(status: StatusCode) -> PushOutcome {
    if status.is_success() {
        PushOutcome::Delivered
    } else if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
        // UnifiedPush : 404/410 = point de terminaison supprimé.
        PushOutcome::Gone
    } else {
        PushOutcome::Failed
    }
}

/// Envoie une requête avec un client quelconque (tests : HTTP local ; production : HTTPS seul).
pub async fn send<C>(client: &Client<C, Full<Bytes>>, request: Request<Full<Bytes>>) -> PushOutcome
where
    C: Connect + Clone + Send + Sync + 'static,
{
    match tokio::time::timeout(PUSH_TIMEOUT, client.request(request)).await {
        Ok(Ok(response)) => classify(response.status()),
        _ => PushOutcome::Failed,
    }
}

/// Vrai si l'adresse est publiquement routable : ni bouclage, ni plage privée, partagée (CGNAT), de lien
/// local, de documentation, de test, de multidiffusion ou non spécifiée, en IPv4 comme en IPv6 (adresses
/// IPv4 encapsulées comprises). Le relais de réveil ne contacte que de telles adresses (red team RT-05 :
/// sinon un client anonyme lui ferait viser le réseau interne de l'hébergeur).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let first = seg.first().copied().unwrap_or(0);
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first == 0x2001 && seg.get(1) == Some(&0x0db8))
                || (first == 0x0064 && seg.get(1) == Some(&0xff9b))
                || seg.iter().take(6).all(|&s| s == 0))
        }
    }
}

/// Résout un nom d'hôte et ne garde que les adresses publiques ; erreur s'il n'en reste aucune.
pub async fn resolve_public(host: &str) -> Result<Vec<SocketAddr>, PushError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|_| PushError)?
        .filter(|a| is_public(a.ip()))
        .collect();
    if addrs.is_empty() {
        Err(PushError)
    } else {
        Ok(addrs)
    }
}

/// Résolveur du client HTTPS : seules les adresses publiques sont proposées à la connexion, de sorte que
/// l'adresse vérifiée est celle utilisée (pas de « rebinding » DNS entre vérification et connexion).
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicResolver;

impl tower_service::Service<Name> for PublicResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = PushError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, PushError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), PushError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        Box::pin(async move { resolve_public(name.as_str()).await.map(Vec::into_iter) })
    }
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector<PublicResolver>>, Full<Bytes>>;

/// Émetteur de pushs de production : HTTPS uniquement (HTTP/1.1).
#[derive(Clone)]
pub struct Pusher {
    client: HttpsClient,
}

impl Pusher {
    /// Crée l'émetteur (racines de confiance du système ; aucune connexion ouverte ici).
    pub fn new() -> Result<Self, PushError> {
        // Même fournisseur cryptographique que le reste du projet (`ring`, DECISIONS « Tâche 11 ») ;
        // dérogation limitée à cette ligne.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        // Connexions uniquement vers des adresses publiques (résolveur filtrant ; un hôte IP littéral est
        // déjà refusé par `PushTarget` et le serait aussi ici, faute de résolution).
        let mut http = HttpConnector::new_with_resolver(PublicResolver);
        http.enforce_http(false);
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider)
            .map_err(|_| PushError)?
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// Envoie un push vide à la cible.
    pub async fn push(&self, target: &PushTarget) -> PushOutcome {
        match request_for(target) {
            Ok(request) => send(&self.client, request).await,
            Err(_) => PushOutcome::Failed,
        }
    }
}
