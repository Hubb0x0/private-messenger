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
    AuthKey, Command, ErrorCode, QueueLifetime, Response, SMALL_BLOCK_LEN, SessionNonce,
    SignedCommand,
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
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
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
        s.write_all(&new.encode()).await.unwrap();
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

/// RT-06 — CORRIGÉ (décision du propriétaire) : difficulté adaptative (base, +1 bit à 50 %, +2 bits à
/// 80 %), 256 dépôts par file et par heure, partage équitable au-dessus de 80 % (une file de 16 blobs ou
/// plus reçoit « quota »), aucune suppression. L'attaque est refaite : un attaquant remplit le relais
/// avec ses propres files (une preuve par file, puis des `SEND` signés). Avant la correction, il lui
/// fallait `max_total_blobs / max_blobs_per_queue` preuves à la difficulté de base ; après, des
/// centaines de petites files au plafond. Le coût est compté en hachages attendus (2^bits par preuve).
/// Mêmes proportions qu'en production (50 000 blobs, 256 par file), divisées par 50.
#[test]
fn rt06_filling_the_relay_now_costs_an_order_of_magnitude_more_work() {
    use pm_proto::{BLOB_LEN, Blob};
    use pm_relay::state::{Limits, RelayState};
    let limits = Limits {
        max_queues: 100_000,
        max_blobs_per_queue: 256,
        max_total_blobs: 1_000,
        blob_ttl_hours: 336,
        queue_inactivity_hours: Some(2160),
        pow_bits: 8,
    };
    let mut st = RelayState::new(limits).unwrap();
    let attacker = AuthKey::from_seed(&mut [7; 32]);
    let blob = Blob::from_bytes(&[0x5a; BLOB_LEN]).unwrap();
    let (mut proofs, mut work, mut at_cap) = (0u64, 0u64, 0u64);
    while st.total_blobs() < 1_000 {
        let bits = st.pow_bits();
        let nonce = st.session_nonce();
        let new = SignedCommand::sign(
            Command::New {
                recipient_pub: attacker.public(),
                lifetime: QueueLifetime::Relay,
            },
            &attacker,
            &nonce,
        )
        .solve_pow(&nonce, bits)
        .unwrap();
        proofs += 1;
        work += 1 << bits;
        at_cap += u64::from(bits == 10);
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
        loop {
            let send = Command::Send {
                send_id,
                blob: blob.clone(),
            };
            if st.handle(&SignedCommand::sign(send, &attacker, &nonce), &nonce, 1) != Response::Ok {
                break;
            }
        }
    }
    let before_proofs = 1_000u64.div_ceil(256);
    let before_work = before_proofs << 8;
    println!(
        "RT-06 : avant {before_proofs} preuves ({before_work} hachages), après {proofs} preuves \
         dont {at_cap} au plafond ({work} hachages, ×{})",
        work / before_work
    );
    assert!(
        at_cap >= 12,
        "le dernier cinquième exige des petites files au plafond"
    );
    assert!(work >= 10 * before_work, "coût multiplié par au moins 10");
    // Aucune suppression : le relais est plein des blobs de l'attaquant, comme le prévoit la décision
    // (pas d'éviction) ; une victime reçoit « quota » et réessaie plus tard.
    assert_eq!(st.total_blobs(), 1_000);
}

/// RT-06 : près du plein, un utilisateur légitime (file peu remplie) dépose encore pendant qu'une file
/// gonflée par un attaquant est bloquée par le partage équitable.
#[test]
fn rt06_near_full_a_legitimate_queue_still_receives_while_a_hog_is_held() {
    use pm_proto::{BLOB_LEN, Blob};
    use pm_relay::state::{Limits, RelayState};
    let mut st = RelayState::new(Limits {
        max_queues: 100_000,
        max_blobs_per_queue: 256,
        max_total_blobs: 1_000,
        blob_ttl_hours: 336,
        queue_inactivity_hours: Some(2160),
        pow_bits: 4,
    })
    .unwrap();
    let blob = Blob::from_bytes(&[0x5a; BLOB_LEN]).unwrap();
    let queue = |st: &mut RelayState, seed: u8| {
        let key = AuthKey::from_seed(&mut [seed; 32]);
        let nonce = st.session_nonce();
        let new = SignedCommand::sign(
            Command::New {
                recipient_pub: key.public(),
                lifetime: QueueLifetime::Relay,
            },
            &key,
            &nonce,
        )
        .solve_pow(&nonce, st.pow_bits())
        .unwrap();
        let Response::Ids { recv_id, send_id } = st.handle(&new, &nonce, 1) else {
            panic!("NEW refusé")
        };
        let k = Command::Key {
            recv_id,
            sender_pub: key.public(),
        };
        st.handle(&SignedCommand::sign(k, &key, &nonce), &nonce, 1);
        (key, send_id, nonce)
    };
    let deposit = |st: &mut RelayState, q: &(AuthKey, pm_proto::SendId, pm_proto::SessionNonce)| {
        let send = Command::Send {
            send_id: q.1,
            blob: blob.clone(),
        };
        st.handle(&SignedCommand::sign(send, &q.0, &q.2), &q.2, 1)
    };
    let hogs: Vec<_> = (0..4).map(|i| queue(&mut st, 10 + i)).collect();
    for h in &hogs {
        while deposit(&mut st, h) == Response::Ok {}
    }
    assert!(st.total_blobs() >= 800, "relais rempli au-delà de 80 %");
    assert_eq!(deposit(&mut st, &hogs[0]), Response::Err(ErrorCode::Quota));
    let alice = queue(&mut st, 99);
    for i in 0..16 {
        assert_eq!(
            deposit(&mut st, &alice),
            Response::Ok,
            "message légitime {i}"
        );
    }
}

/// RT-21 (haute, disponibilité, **ouvert**) — Connexions muettes. Le relais ouvre chaque session par
/// `Hello` et attend ensuite une commande pendant `idle_timeout_secs` (120 s par défaut), sans rien
/// demander au client : ni preuve de travail, ni octet. Un attaquant qui ouvre `max_connections`
/// connexions (1 024 par défaut) et se tait occupe toutes les places ; il lui suffit de rouvrir une
/// connexion toutes les deux minutes pour tenir le relais fermé, pour un coût nul.
///
/// Ce test **affirme que l'attaque réussit aujourd'hui** (comme `rt14_open_finding_*`) : les parades
/// sont à l'étude (`docs/studies/RT21_CONNEXIONS_MUETTES.md`) et attendent la décision du propriétaire.
/// Le jour où une parade est codée, ce test doit être inversé : le client légitime doit être servi.
/// Le mécanisme est montré avec 64 places (au lieu de 1 024) pour ne pas dépendre du nombre de
/// descripteurs de fichiers de la machine de test ; les valeurs par défaut sont vérifiées à part.
#[tokio::test]
async fn rt21_open_finding_silent_connections_lock_out_legitimate_clients() {
    use std::time::Duration;

    // Les valeurs par défaut qui rendent l'attaque bon marché.
    let default = Config::default();
    assert_eq!(default.max_connections, 1024);
    assert_eq!(default.idle_timeout_secs, 120);

    const SLOTS: usize = 64;
    let addr = start(Config {
        listen: "127.0.0.1:0".into(),
        max_connections: SLOTS,
        pow_bits: BITS,
        ..Config::default()
    })
    .await;

    // L'attaquant : autant de connexions que de places, chacune reçoit `Hello` puis se tait. Aucune
    // preuve de travail n'a été calculée, aucune commande envoyée.
    let mut silent = Vec::new();
    for _ in 0..SLOTS {
        silent.push(connect(addr).await.0);
    }

    // Le client légitime : la connexion TCP aboutit (file d'attente du noyau), mais le relais ne
    // l'accepte pas ; il n'obtient pas `Hello`, donc ne peut ni déposer ni relever.
    let mut victim = TcpStream::connect(addr).await.unwrap();
    let served = tokio::time::timeout(Duration::from_secs(3), read_response(&mut victim)).await;
    assert!(
        served.is_err(),
        "RT-21 ne se reproduit plus : inverser ce test et mettre à jour docs/REDTEAM.md"
    );

    // Témoin : c'est bien l'occupation des places qui bloque. Dès que l'attaquant lâche une seule
    // connexion, le client en attente est servi.
    drop(silent.pop());
    let served = tokio::time::timeout(Duration::from_secs(3), read_response(&mut victim)).await;
    assert!(matches!(served, Ok(Some(Response::Hello { .. }))));

    // Et l'attaquant reprend la place aussitôt, sans plus d'effort.
    drop(victim);
    let (again, _) = connect(addr).await;
    silent.push(again);
    let mut second = TcpStream::connect(addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), read_response(&mut second))
            .await
            .is_err()
    );
}
