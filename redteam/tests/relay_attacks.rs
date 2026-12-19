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

/// RT-06 — CONSTAT OUVERT (docs/REDTEAM.md) : quota global de blobs épuisable à coût faible. Ce test
/// mesure l'attaque telle qu'elle existe aujourd'hui (il affirme qu'elle réussit) ; il devra être
/// inversé quand le propriétaire aura choisi la correction. Petites limites, même mécanique qu'en
/// production : une preuve par file, puis des `SEND` signés sans preuve sur sa propre file.
#[test]
fn rt06_open_finding_one_attacker_fills_the_global_blob_quota() {
    use pm_proto::{BLOB_LEN, Blob};
    use pm_relay::state::{Limits, RelayState};
    let limits = Limits {
        max_queues: 100,
        max_blobs_per_queue: 16,
        max_total_blobs: 64,
        blob_ttl_hours: 336,
        queue_inactivity_hours: Some(2160),
        pow_bits: 8,
    };
    let mut st = RelayState::new(limits).unwrap();
    let attacker = AuthKey::from_seed(&mut [7; 32]);
    let blob = Blob::from_bytes(&[0x5a; BLOB_LEN]).unwrap();
    let mut proofs = 0;
    for _ in 0..4 {
        let nonce = st.session_nonce();
        let new = SignedCommand::sign(
            Command::New {
                recipient_pub: attacker.public(),
                lifetime: QueueLifetime::Relay,
            },
            &attacker,
            &nonce,
        )
        .solve_pow(&nonce, 8)
        .unwrap();
        proofs += 1;
        let Response::Ids { recv_id, send_id } = st.handle(&new, &nonce, 1) else {
            panic!("NEW refusé")
        };
        let key = Command::Key {
            recv_id,
            sender_pub: attacker.public(),
        };
        assert_eq!(
            st.handle(&SignedCommand::sign(key, &attacker, &nonce), &nonce, 1),
            Response::Ok
        );
        for _ in 0..16 {
            let send = Command::Send {
                send_id,
                blob: blob.clone(),
            };
            st.handle(&SignedCommand::sign(send, &attacker, &nonce), &nonce, 1);
        }
    }
    // Quatre preuves suffisent à remplir le relais : un utilisateur légitime reçoit `Quota`.
    assert_eq!(proofs, 4);
    assert_eq!(st.total_blobs(), 64);
    let victim = AuthKey::from_seed(&mut [8; 32]);
    let nonce = st.session_nonce();
    let new = SignedCommand::sign(
        Command::New {
            recipient_pub: victim.public(),
            lifetime: QueueLifetime::Relay,
        },
        &victim,
        &nonce,
    )
    .solve_pow(&nonce, 8)
    .unwrap();
    let Response::Ids { send_id, .. } = st.handle(&new, &nonce, 1) else {
        panic!("NEW refusé")
    };
    let send = SignedCommand::unsigned(Command::Send { send_id, blob })
        .solve_pow(&nonce, 8)
        .unwrap();
    assert_eq!(st.handle(&send, &nonce, 1), Response::Err(ErrorCode::Quota));
}
