//! Envoi des pushs vides vers les services de push (UnifiedPush, APNs).
//!
//! Un push ne contient **rien** :
//! - UnifiedPush : la spécification (AND_3) impose un corps chiffré RFC 8291 (`aes128gcm`) d'au moins
//!   un octet ; le relais chiffre donc un octet **constant** ([`WAKE_PLAINTEXT`], le même pour tous les
//!   réveils, sans information ; bibliothèque `ece` de Mozilla, jamais de chiffrement maison) pour la
//!   clé du destinataire, dont l'appareil a jeté la partie privée ;
//! - APNs : le seul JSON imposé par Apple pour un réveil en arrière-plan,
//!   `{"aps":{"content-available":1}}`, sans texte, son, badge, compteur ni identifiant.
//!
//! Les requêtes sont construites par des fonctions pures (testées) puis envoyées en HTTPS (rustls, fournisseur `ring`, racines de confiance du système).
//!
//! Le relais de réveil contacte le service de push directement (pas via Tor) : il est un serveur public,
//! son adresse n'est pas une donnée d'utilisateur. Ce que le service de push apprend est décrit dans
//! THREAT_MODEL (« Réveils »).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::Connect;
use hyper_util::rt::TokioExecutor;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use pm_proto::PushTarget;

/// Corps exact d'un réveil APNs (imposé par Apple pour un réveil en arrière-plan).
pub const APNS_BODY: &str = r#"{"aps":{"content-available":1}}"#;
/// Délai maximal d'un envoi.
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(15);
/// Durée de réutilisation d'un jeton d'authentification APNs (Apple : entre 20 et 60 minutes).
pub const APNS_JWT_LIFETIME_SECS: u64 = 40 * 60;

const APNS_HOST: &str = "api.push.apple.com";
const APNS_SANDBOX_HOST: &str = "api.sandbox.push.apple.com";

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

/// Clé d'authentification APNs (jeton signé ES256) du titulaire de l'identifiant de l'application.
/// Secret : ni `Debug`, ni `Display`, ni sérialisation (règle A1) ; la clé s'efface à la destruction
/// (`SigningKey` est `ZeroizeOnDrop`).
pub struct ApnsAuth {
    team_id: String,
    key_id: String,
    topic: String,
    key: SigningKey,
    cached: Mutex<Option<(u64, String)>>,
}

fn is_apple_id(s: &str) -> bool {
    s.len() == 10
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

impl ApnsAuth {
    /// Construit l'authentification à partir de la clé `.p8` (PKCS#8 PEM) fournie par Apple.
    pub fn new(team_id: &str, key_id: &str, topic: &str, p8_pem: &str) -> Result<Self, PushError> {
        let topic_ok = !topic.is_empty()
            && topic.len() <= 255
            && topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !is_apple_id(team_id) || !is_apple_id(key_id) || !topic_ok {
            return Err(PushError);
        }
        let key = SigningKey::from_pkcs8_pem(p8_pem).map_err(|_| PushError)?;
        Ok(Self {
            team_id: team_id.to_owned(),
            key_id: key_id.to_owned(),
            topic: topic.to_owned(),
            key,
            cached: Mutex::new(None),
        })
    }

    /// Identifiant de l'application visée (en-tête `apns-topic`).
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Jeton d'authentification (JWT ES256) valable à `now`, réutilisé pendant
    /// [`APNS_JWT_LIFETIME_SECS`].
    pub fn token(&self, now: u64) -> Result<String, PushError> {
        let mut cached = self.cached.lock().map_err(|_| PushError)?;
        if let Some((issued, token)) = cached.as_ref()
            && now.saturating_sub(*issued) < APNS_JWT_LIFETIME_SECS
            && *issued <= now
        {
            return Ok(token.clone());
        }
        let header = format!(r#"{{"alg":"ES256","kid":"{}"}}"#, self.key_id);
        let claims = format!(r#"{{"iss":"{}","iat":{now}}}"#, self.team_id);
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature: Signature = self.key.sign(signing_input.as_bytes());
        let token = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        *cached = Some((now, token.clone()));
        Ok(token)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(&d) = DIGITS.get(usize::from(nibble)) {
                s.push(char::from(d));
            }
        }
    }
    s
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

/// Requête APNs : réveil en arrière-plan (`apns-push-type: background`, priorité 5), corps
/// [`APNS_BODY`] exactement.
pub fn apns_request(
    token: &[u8],
    sandbox: bool,
    auth: &ApnsAuth,
    now: u64,
) -> Result<Request<Full<Bytes>>, PushError> {
    let host = if sandbox {
        APNS_SANDBOX_HOST
    } else {
        APNS_HOST
    };
    Request::builder()
        .method(Method::POST)
        .uri(format!("https://{host}/3/device/{}", hex(token)))
        .header(
            http::header::AUTHORIZATION,
            format!("bearer {}", auth.token(now)?),
        )
        .header("apns-push-type", "background")
        .header("apns-priority", "5")
        .header("apns-topic", auth.topic())
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(APNS_BODY.as_bytes())))
        .map_err(|_| PushError)
}

/// Requête pour une cible (`None` : cible APNs sans clé APNs configurée).
pub fn request_for(
    target: &PushTarget,
    apns: Option<&ApnsAuth>,
    now: u64,
) -> Result<Request<Full<Bytes>>, PushError> {
    match target {
        PushTarget::UnifiedPush {
            endpoint,
            p256dh,
            auth,
        } => unified_push_request(endpoint, p256dh, auth),
        PushTarget::Apns { token, sandbox } => {
            apns_request(token, *sandbox, apns.ok_or(PushError)?, now)
        }
    }
}

/// Interprète le statut HTTP renvoyé par le service de push.
pub fn classify(status: StatusCode) -> PushOutcome {
    if status.is_success() {
        PushOutcome::Delivered
    } else if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
        // UnifiedPush : 404/410 = point de terminaison supprimé ; APNs : 410 = jeton désinscrit.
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

/// Émetteur de pushs de production : HTTPS uniquement (HTTP/1.1 ou HTTP/2 selon le service).
#[derive(Clone)]
pub struct Pusher {
    client: HttpsClient,
    apns: Option<Arc<ApnsAuth>>,
}

impl Pusher {
    /// Crée l'émetteur (racines de confiance du système ; aucune connexion ouverte ici).
    pub fn new(apns: Option<ApnsAuth>) -> Result<Self, PushError> {
        // Même fournisseur cryptographique que le reste du projet (`ring`, DECISIONS « Tâche 11 ») ;
        // dérogation limitée à cette ligne.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider)
            .map_err(|_| PushError)?
            .https_only()
            .enable_http1()
            .enable_http2()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            apns: apns.map(Arc::new),
        })
    }

    /// Vrai si une clé APNs est configurée.
    pub fn has_apns(&self) -> bool {
        self.apns.is_some()
    }

    /// Envoie un push vide à la cible.
    pub async fn push(&self, target: &PushTarget, now: u64) -> PushOutcome {
        match request_for(target, self.apns.as_deref(), now) {
            Ok(request) => send(&self.client, request).await,
            Err(_) => PushOutcome::Failed,
        }
    }
}
