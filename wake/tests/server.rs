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
    AuthKey, Command, CoverRate, PushTarget, Response, SMALL_BLOCK_LEN, SessionNonce,
    SignedCommand, WakeId,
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
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    s.read_exact(&mut buf).await.unwrap();
    let Response::Hello { nonce, pow_bits } = Response::decode(&buf).unwrap() else {
        panic!()
    };
    let signed = match key {
        Some(k) => SignedCommand::sign(cmd, k, &nonce),
        None => SignedCommand::unsigned(cmd),
    };
    let signed = signed.solve_pow(&nonce, pow_bits).unwrap();
    s.write_all(&signed.encode()).await.unwrap();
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

/// Red team (relecteur indépendant) : chaque push dû partait dans sa propre tâche, sans plafond. Un
/// attaquant qui inscrit des milliers d'adresses et les réveille ensemble faisait ouvrir autant de
/// connexions HTTPS simultanées (mémoire du relais, rafale vers le service de push). Le nombre de pushs
/// en cours est plafonné ; les autres attendent leur tour et partent quand même.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pushes_are_capped() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Default)]
    struct Slow {
        in_flight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        done: Arc<AtomicUsize>,
    }
    impl PushSink for Slow {
        async fn push(&self, _due: &DuePush, _now: u64) -> PushOutcome {
            let n = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(n, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(4)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.done.fetch_add(1, Ordering::SeqCst);
            PushOutcome::Delivered
        }
    }

    let cap = pm_wake::server::MAX_CONCURRENT_PUSHES;
    let count = cap + 40;
    let config = Config::parse(
        "listen = \"127.0.0.1:0\"\npow_bits = 1\nmin_delay_secs = 1\nmax_delay_secs = 1\nmax_connections = 1024\n",
    )
    .unwrap();
    let sink = Slow::default();
    let (addr, server) = bind(config, sink.clone()).await.unwrap();
    tokio::spawn(server);
    let addr = addr.to_string();
    let owner = AuthKey::from_seed(&mut [3; 32]);
    let mut ids = Vec::new();
    for i in 0..count {
        let target = real_target(&format!("https://push.example/up/{i}"));
        let cmd = Command::WakeRegister {
            owner_pub: owner.public(),
            target,
            cover: CoverRate::Off,
        };
        let Response::WakeId { wake_id } = request(&addr, cmd, Some(&owner)).await else {
            panic!()
        };
        ids.push(wake_id);
    }
    // Demandes de réveil par paquets de 32 : des centaines de connexions ouvertes d'un coup débordent
    // la file d'écoute du noyau et les SYN perdus sont réémis après des délais croissants (test lent
    // et instable, sans rapport avec le serveur). Les pushs restent dus dans la même seconde.
    for chunk in ids.chunks(32) {
        let wakes: Vec<_> = chunk
            .iter()
            .map(|&wake_id| {
                let addr = addr.clone();
                tokio::spawn(async move { request(&addr, Command::Wake { wake_id }, None).await })
            })
            .collect();
        for w in wakes {
            assert_eq!(w.await.unwrap(), Response::Ok);
        }
    }
    for _ in 0..200 {
        if sink.done.load(Ordering::SeqCst) == count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        sink.done.load(Ordering::SeqCst),
        count,
        "tous les pushs partent"
    );
    let peak = sink.peak.load(Ordering::SeqCst);
    assert!(
        peak <= cap,
        "{peak} pushs simultanés pour un plafond de {cap}"
    );
}
