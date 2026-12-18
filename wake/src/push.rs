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

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::Connect;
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

type HttpsClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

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
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider)
            .map_err(|_| PushError)?
            .https_only()
            .enable_http1()
            .build();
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
