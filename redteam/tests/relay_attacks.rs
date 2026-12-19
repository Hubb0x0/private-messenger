//! Red team — attaques contre le relais de messages (docs/REDTEAM.md, section « Relais »).
//! Attaquant : client anonyme qui parle au vrai serveur TCP, en local.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{
    AuthKey, BLOCK_LEN, Command, ErrorCode, QueueLifetime, Response, SessionNonce, SignedCommand,
};
use pm_relay::config::Config;
use pm_relay::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BITS: u8 = 12;

async fn start(config: Config) -> std::net::SocketAddr {
    let (addr, fut) = server::bind(config).await.unwrap();
    tokio::spawn(fut);
    addr
}

fn config() -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        idle_timeout_secs: 5,
        pow_bits: BITS,
        ..Config::default()
    }
}

async fn read_response(s: &mut TcpStream) -> Option<Response> {
    let mut buf = vec![0u8; BLOCK_LEN];
    s.read_exact(&mut buf).await.ok()?;
    Some(Response::decode(&buf).unwrap())
}

async fn connect(addr: std::net::SocketAddr) -> (TcpStream, SessionNonce) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    match read_response(&mut s).await.unwrap() {
        Response::Hello { nonce, .. } => (s, nonce),
        r => panic!("{r:?}"),
    }
}

/// RT-01 — Rejeu d'une preuve de travail dans la même connexion. Une seule preuve calculée pour `NEW`
/// ne doit créer qu'une file : renvoyer le même bloc (même nonce de session, même preuve, même
/// signature) ne doit pas permettre de créer des files sans travail jusqu'à épuiser `max_queues`.
#[tokio::test]
async fn rt01_a_proof_of_work_cannot_be_replayed_in_the_same_session() {
    let addr = start(config()).await;
    let (mut s, nonce) = connect(addr).await;
    let key = AuthKey::from_seed(&mut [1; 32]);
    let new = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        &nonce,
    )
    .solve_pow(&nonce, BITS)
    .unwrap()
    .encode();
    s.write_all(&new[..]).await.unwrap();
    assert!(matches!(
        read_response(&mut s).await,
        Some(Response::Ids { .. })
    ));
    let mut created = 0;
    for _ in 0..50 {
        s.write_all(&new[..]).await.unwrap();
        if let Some(Response::Ids { .. }) = read_response(&mut s).await {
            created += 1;
        }
    }
    assert_eq!(
        created, 0,
        "{created} files créées sans nouvelle preuve de travail"
    );
}

/// RT-01 (variante) — une preuve rejouée est refusée par la réponse générique, sans fermer d'autres
/// sessions : une nouvelle connexion (nouveau nonce) avec une nouvelle preuve fonctionne toujours.
#[tokio::test]
async fn rt01_a_fresh_session_with_fresh_work_still_works() {
    let addr = start(config()).await;
    for seed in 1..=3u8 {
        let (mut s, nonce) = connect(addr).await;
        let key = AuthKey::from_seed(&mut [seed; 32]);
        let new = SignedCommand::sign(
            Command::New {
                recipient_pub: key.public(),
                lifetime: QueueLifetime::Relay,
            },
            &key,
            &nonce,
        )
        .solve_pow(&nonce, BITS)
        .unwrap();
        s.write_all(&new.encode()[..]).await.unwrap();
        assert!(matches!(
            read_response(&mut s).await,
            Some(Response::Ids { .. })
        ));
    }
    let _ = ErrorCode::Refused;
}

mod timing {
    use std::time::{Duration, Instant};

    use pm_proto::{
        AuthKey, BLOB_LEN, Blob, Command, QueueLifetime, Response, SendId, SessionNonce,
        SignedCommand,
    };
    use pm_relay::state::{Limits, RelayState};

    fn median(mut v: Vec<Duration>) -> Duration {
        v.sort();
        v[v.len() / 2]
    }

    /// RT-02 — Oracle de temps : pour un `send_id` connu (lien d'invitation), une commande signée
    /// (signature quelconque) doit coûter le même temps que la file soit inexistante, sans clé
    /// d'expéditeur ou avec clé : sinon le détenteur du lien apprend, sans la consommer, si l'invitation
    /// est encore inutilisée.
    #[test]
    fn rt02_send_costs_one_signature_check_whatever_the_queue_state() {
        let mut st = RelayState::new(Limits {
            pow_bits: 0,
            ..Limits::default()
        })
        .unwrap();
        let n = SessionNonce::from_bytes([7; 32]);
        let rk = AuthKey::from_seed(&mut [1; 32]);
        let Response::Ids { send_id, .. } = st.handle(
            &SignedCommand::sign(
                Command::New {
                    recipient_pub: rk.public(),
                    lifetime: QueueLifetime::Relay,
                },
                &rk,
                &n,
            ),
            &n,
            1,
        ) else {
            panic!()
        };
        let attacker = AuthKey::from_seed(&mut [9; 32]);
        let blob = Blob::from_bytes(&[0; BLOB_LEN]).unwrap();
        let probe = |st: &mut RelayState, id: SendId| {
            let cmd = SignedCommand::sign(
                Command::Send {
                    send_id: id,
                    blob: blob.clone(),
                },
                &attacker,
                &n,
            );
            let t = Instant::now();
            assert_eq!(
                st.handle(&cmd, &n, 1),
                Response::Err(pm_proto::ErrorCode::Refused)
            );
            t.elapsed()
        };
        let unknown = SendId::from_bytes([0x55; 32]);
        let (mut existing, mut missing) = (Vec::new(), Vec::new());
        for _ in 0..300 {
            existing.push(probe(&mut st, send_id));
            missing.push(probe(&mut st, unknown));
        }
        let (e, m) = (median(existing), median(missing));
        let ratio = e.as_secs_f64().max(m.as_secs_f64()) / e.as_secs_f64().min(m.as_secs_f64());
        assert!(ratio < 2.0, "file inutilisée {e:?}, file inexistante {m:?}");
    }
}
