//! Test du serveur de réveil complet : inscription et demande de réveil par TCP, push reçu par un puits
//! local, sans aucun contenu.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::time::Duration;

use pm_proto::{
    AuthKey, BLOCK_LEN, Command, CoverRate, PushTarget, Response, SessionNonce, SignedCommand,
    WakeId,
};
use pm_wake::config::Config;
use pm_wake::push::PushOutcome;
use pm_wake::server::{PushSink, bind};
use pm_wake::state::DuePush;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[derive(Clone)]
struct Sink(mpsc::Sender<PushTarget>);

impl PushSink for Sink {
    async fn push(&self, due: &DuePush, _now: u64) -> PushOutcome {
        let _ = self.0.send(due.target.clone()).await;
        PushOutcome::Delivered
    }
}

async fn request(addr: &str, cmd: Command, key: Option<&AuthKey>) -> Response {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut buf = vec![0u8; BLOCK_LEN];
    s.read_exact(&mut buf).await.unwrap();
    let Response::Hello { nonce, pow_bits } = Response::decode(&buf).unwrap() else {
        panic!()
    };
    let signed = match key {
        Some(k) => SignedCommand::sign(cmd, k, &nonce),
        None => SignedCommand::unsigned(cmd),
    };
    let signed = signed.solve_pow(&nonce, pow_bits).unwrap();
    s.write_all(&signed.encode()[..]).await.unwrap();
    s.read_exact(&mut buf).await.unwrap();
    let _: SessionNonce = nonce;
    Response::decode(&buf).unwrap()
}

#[tokio::test]
async fn a_wake_request_becomes_one_empty_push() {
    let config = Config::parse(
        "listen = \"127.0.0.1:0\"\npow_bits = 4\nmin_delay_secs = 1\nmax_delay_secs = 2\n",
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let (addr, server) = bind(config, Sink(tx)).await.unwrap();
    tokio::spawn(server);
    let addr = addr.to_string();

    let owner = AuthKey::from_seed(&mut [3; 32]);
    let target = real_target("https://push.example/up/me");
    let Response::WakeId { wake_id } = request(
        &addr,
        Command::WakeRegister {
            owner_pub: owner.public(),
            target: target.clone(),
            cover: CoverRate::Off,
        },
        Some(&owner),
    )
    .await
    else {
        panic!()
    };

    // Trois contacts réveillent presque en même temps : un seul push, après le délai.
    for _ in 0..3 {
        assert_eq!(
            request(&addr, Command::Wake { wake_id }, None).await,
            Response::Ok
        );
    }
    let got = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, target);
    assert!(
        tokio::time::timeout(Duration::from_secs(4), rx.recv())
            .await
            .is_err(),
        "réveils proches regroupés"
    );

    // Identifiant inconnu : même réponse, aucun push.
    let unknown = WakeId::from_bytes([0x42; 32]);
    assert_eq!(
        request(&addr, Command::Wake { wake_id: unknown }, None).await,
        Response::Ok
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(4), rx.recv())
            .await
            .is_err()
    );
}

/// Cible UnifiedPush avec une vraie clé P-256 (le relais vérifie le point à l'inscription).
fn real_target(url: &str) -> PushTarget {
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh: [u8; 65] = secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    PushTarget::unified_push(url, p256dh, [9; 16]).unwrap()
}
