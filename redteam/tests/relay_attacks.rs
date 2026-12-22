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

/// RT-21 (haute, disponibilité, **corrigé**) — Connexions muettes. Le relais ouvre chaque session par
/// `Hello` et attendait ensuite une commande pendant `idle_timeout_secs` (120 s), sans rien demander.
/// 1 024 connexions muettes occupaient toutes les places, pour un coût nul.
///
/// Parades codées (`docs/studies/RT21_CONNEXIONS_MUETTES.md`, B et C) : quand le relais est plein, la
/// plus ancienne connexion qui n'a encore fait accepter aucune commande cède sa place au nouveau venu ;
/// 16 384 places par défaut, tampon de 16 Kio alloué seulement au premier dépôt. Ce test a d'abord
/// affirmé que l'attaque réussissait ; il affirme maintenant qu'elle échoue. Le mécanisme est montré
/// avec 64 places pour ne pas dépendre du nombre de descripteurs de fichiers de la machine de test.
#[tokio::test]
async fn rt21_silent_connections_no_longer_lock_out_legitimate_clients() {
    use std::time::Duration;

    let default = Config::default();
    assert_eq!(default.max_connections, 16_384);

    const SLOTS: usize = 64;
    let addr = start(Config {
        listen: "127.0.0.1:0".into(),
        max_connections: SLOTS,
        pow_bits: BITS,
        ..Config::default()
    })
    .await;

    // L'attaquant : autant de connexions que de places, chacune reçoit `Hello` puis se tait.
    let mut silent = Vec::new();
    for _ in 0..SLOTS {
        silent.push(connect(addr).await.0);
    }

    // Le client légitime est servi tout de suite, et peut créer une file.
    let (mut victim, nonce) = tokio::time::timeout(Duration::from_secs(3), connect(addr))
        .await
        .expect("client servi");
    let key = AuthKey::from_seed(&mut [7; 32]);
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
    victim.write_all(&new.encode()).await.unwrap();
    assert!(matches!(
        read_response(&mut victim).await,
        Some(Response::Ids { .. })
    ));

    // C'est la plus ancienne connexion muette qui a cédé : le relais l'a fermée.
    let mut one = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(3), silent[0].read(&mut one)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
        "la plus ancienne muette est fermée"
    );

    // L'attaquant insiste : chaque nouvelle connexion muette n'évince qu'une autre muette, jamais le
    // client qui a fait accepter une commande.
    for _ in 0..(2 * SLOTS) {
        silent.push(connect(addr).await.0);
    }
    let get = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        &nonce,
    )
    .solve_pow(&nonce, BITS)
    .unwrap();
    victim.write_all(&get.encode()).await.unwrap();
    assert!(
        matches!(
            read_response(&mut victim).await,
            Some(Response::Err(ErrorCode::Refused))
        ),
        "le client est toujours connecté (preuve rejouée refusée, mais réponse reçue)"
    );
}

/// RT-21, **rouvert** (signalé par le propriétaire) — une seule preuve de travail suffit à fermer le
/// relais à tous. Une connexion devient non évinçable dès qu'une de ses commandes réussit, or `RECV`
/// ne demande aucune preuve de travail : l'attaquant crée **une** file (un `NEW`, une preuve), puis
/// ouvre autant de connexions que de places et fait sur chacune un `RECV` signé de cette même file.
/// Toutes sont « prouvées » ; plus aucune muette à évincer ; tout nouveau venu est refusé.
///
/// **Constat ouvert.** Écrit d'abord sous la forme « les 20 clients légitimes sont servis », ce test a
/// échoué (0 servi sur 20, 500 places). En attendant le choix de la parade par le propriétaire, il
/// affirme l'état actuel (l'attaque réussit), comme les autres constats ouverts de la campagne ; il
/// sera retourné avec la correction (`assert_eq!(served, VICTIMS)`).
#[tokio::test]
async fn rt21_open_finding_one_proof_of_work_locks_the_relay_through_free_recv() {
    use std::time::Duration;
    const SLOTS: usize = 500;
    const VICTIMS: usize = 20;
    let addr = start(Config {
        listen: "127.0.0.1:0".into(),
        max_connections: SLOTS,
        pow_bits: BITS,
        ..Config::default()
    })
    .await;

    // Une seule preuve de travail, pour toute l'attaque.
    let key = AuthKey::from_seed(&mut [9; 32]);
    let (mut first, nonce) = connect(addr).await;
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
    first.write_all(&new.encode()).await.unwrap();
    let Some(Response::Ids { recv_id, .. }) = read_response(&mut first).await else {
        panic!("file non créée")
    };

    // Autant de connexions que de places, chacune « prouvée » par un RECV gratuit sur cette file.
    let mut held = vec![first];
    let mut big = vec![0u8; pm_proto::BLOCK_LEN];
    while held.len() < SLOTS {
        let (mut s, nonce) = connect(addr).await;
        let recv = SignedCommand::sign(Command::Recv { recv_id, ack: None }, &key, &nonce);
        assert!(!recv.needs_pow(), "RECV ne coûte aucune preuve de travail");
        s.write_all(&recv.encode()).await.unwrap();
        s.read_exact(&mut big).await.unwrap();
        assert!(matches!(Response::decode(&big), Ok(Response::Empty)));
        held.push(s);
    }

    // Les clients légitimes qui arrivent ensuite.
    let mut served = 0;
    for _ in 0..VICTIMS {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let hello = tokio::time::timeout(Duration::from_secs(3), read_response(&mut s)).await;
        if matches!(hello, Ok(Some(Response::Hello { .. }))) {
            served += 1;
        }
    }
    assert_eq!(
        served, 0,
        "constat ouvert : une seule preuve de travail ferme le relais ({served} servis sur {VICTIMS})"
    );
    drop(held);
}

/// RT-21 : des connexions qui ont chacune fait accepter une commande ne sont pas évincées ; quand elles
/// occupent tout, le nouveau venu est refusé tout de suite au lieu d'attendre. Ici chaque connexion paie
/// un `NEW` ; le test précédent montre qu'un `RECV` gratuit suffit, ce qui rend l'attaque presque gratuite.
#[tokio::test]
async fn rt21_proven_connections_are_never_evicted() {
    use std::time::Duration;
    const SLOTS: usize = 4;
    let addr = start(Config {
        listen: "127.0.0.1:0".into(),
        max_connections: SLOTS,
        pow_bits: BITS,
        ..Config::default()
    })
    .await;
    let mut proven = Vec::new();
    for i in 0..SLOTS {
        let (mut s, nonce) = connect(addr).await;
        let key = AuthKey::from_seed(&mut [u8::try_from(i).unwrap(); 32]);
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
        proven.push(s);
    }
    // Plein de connexions prouvées : le nouveau venu est fermé sans `Hello`.
    let mut late = TcpStream::connect(addr).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(3), read_response(&mut late)).await;
    assert!(matches!(r, Ok(None)), "refus immédiat, pas d'attente");
    // Les connexions prouvées sont intactes ; une place rendue sert le suivant.
    drop(proven.pop());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), connect(addr))
        .await
        .expect("servi");
}
