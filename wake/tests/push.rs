//! Tests des pushs : un réveil ne transporte rien (corps UnifiedPush chiffrant un octet constant),
//! vérifié sur les requêtes construites et sur ce que reçoit un vrai serveur HTTP local.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::convert::Infallible;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pm_proto::PushTarget;
use pm_wake::push::{
    PushOutcome, WAKE_PLAINTEXT, classify, request_for, send, unified_push_request, valid_p256dh,
};

/// Clé de destinataire WebPush de test : (privée, publique non compressée).
fn recipient() -> (Vec<u8>, Vec<u8>) {
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    let secret = p256::SecretKey::from_slice(&[5u8; 32]).unwrap();
    let public = secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    (secret.to_bytes().to_vec(), public)
}
const AUTH: [u8; 16] = [8; 16];

/// Déchiffre un corps WebPush avec la clé privée de test (ce que seul le détenteur pourrait faire).
fn open_webpush(body: &[u8]) -> Vec<u8> {
    let (private, public) = recipient();
    let components = ece::EcKeyComponents::new(private, public);
    ece::decrypt(&components, &AUTH, body).unwrap()
}

#[tokio::test]
async fn unified_push_request_carries_an_encrypted_empty_payload() {
    let (_, public) = recipient();
    let req = unified_push_request("https://push.example/up/abc", &public, &AUTH).unwrap();
    assert_eq!(req.method(), http::Method::POST);
    assert_eq!(req.uri(), "https://push.example/up/abc");
    let mut names: Vec<_> = req.headers().keys().map(|k| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["content-encoding", "content-type", "ttl"]);
    assert_eq!(req.headers()["content-encoding"], "aes128gcm");
    let body = req.into_body().collect().await.unwrap().to_bytes();
    // RFC 8291 : en-tête (86 o), un enregistrement chiffré ; clair = constante sans information.
    assert!(!body.is_empty() && body.len() <= 4096);
    assert_eq!(
        open_webpush(&body),
        WAKE_PLAINTEXT,
        "le réveil ne transporte rien d'autre que la constante commune"
    );
    // Deux pushs ne se ressemblent pas (clé éphémère et sel neufs) : rien ne les relie.
    let again = unified_push_request("https://push.example/up/abc", &public, &AUTH).unwrap();
    let again = again.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(again.len(), body.len());
    assert_ne!(again, body);
}

#[test]
fn invalid_recipient_keys_are_detected() {
    let (_, public) = recipient();
    assert!(valid_p256dh(&public));
    let mut bad = public.clone();
    bad[64] ^= 1;
    assert!(!valid_p256dh(&bad));
    assert!(!valid_p256dh(&[4; 65]));
    assert!(unified_push_request("https://push.example/x", &[4; 65], &AUTH).is_err());
}

#[tokio::test]
async fn every_target_is_sent_as_an_encrypted_constant_unified_push() {
    let (_, public) = recipient();
    let t = PushTarget::unified_push(
        "https://push.example/up/abc",
        public.clone().try_into().unwrap(),
        AUTH,
    )
    .unwrap();
    let req = request_for(&t).unwrap();
    assert_eq!(req.uri(), "https://push.example/up/abc");
    let body = req.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(open_webpush(&body), WAKE_PLAINTEXT);
}

#[test]
fn status_codes_are_classified() {
    assert_eq!(classify(StatusCode::OK), PushOutcome::Delivered);
    assert_eq!(classify(StatusCode::CREATED), PushOutcome::Delivered);
    assert_eq!(classify(StatusCode::NOT_FOUND), PushOutcome::Gone);
    assert_eq!(classify(StatusCode::GONE), PushOutcome::Gone);
    assert_eq!(classify(StatusCode::TOO_MANY_REQUESTS), PushOutcome::Failed);
    assert_eq!(
        classify(StatusCode::INTERNAL_SERVER_ERROR),
        PushOutcome::Failed
    );
}

/// Ce que le serveur local a reçu : méthode, chemin, en-têtes, corps.
type Seen = (String, String, Vec<String>, Vec<u8>);

async fn local_server(status: StatusCode) -> (String, tokio::sync::mpsc::Receiver<Seen>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    async move {
                        let method = req.method().to_string();
                        let path = req.uri().path().to_owned();
                        let mut headers: Vec<String> =
                            req.headers().keys().map(|k| k.to_string()).collect();
                        headers.sort();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        tx.send((method, path, headers, body.to_vec()))
                            .await
                            .unwrap();
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = status;
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (format!("http://{addr}"), rx)
}

#[tokio::test]
async fn a_real_http_server_receives_an_encrypted_empty_post() {
    let (_, public) = recipient();
    let (base, mut rx) = local_server(StatusCode::CREATED).await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let req = unified_push_request(&format!("{base}/up/abc"), &public, &AUTH).unwrap();
    assert_eq!(send(&client, req).await, PushOutcome::Delivered);
    let (method, path, headers, body) = rx.recv().await.unwrap();
    assert_eq!(method, "POST");
    assert_eq!(path, "/up/abc");
    assert_eq!(
        open_webpush(&body),
        WAKE_PLAINTEXT,
        "le réveil ne doit rien transporter"
    );
    // Seuls les en-têtes HTTP et WebPush indispensables (aucun identifiant, aucun contenu).
    assert_eq!(
        headers,
        [
            "content-encoding",
            "content-length",
            "content-type",
            "host",
            "ttl"
        ]
    );

    let (base, _rx) = local_server(StatusCode::GONE).await;
    let req = unified_push_request(&format!("{base}/up/gone"), &public, &AUTH).unwrap();
    assert_eq!(send(&client, req).await, PushOutcome::Gone);
}
