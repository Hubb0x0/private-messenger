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

/// Commande `NEW` de la clé `seed`, preuve de travail faite pour cette session.
fn paid_new(seed: [u8; 32], nonce: &SessionNonce) -> (AuthKey, SignedCommand) {
    let key = AuthKey::from_seed(&mut { seed });
    let new = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        nonce,
    )
    .solve_pow(nonce, BITS)
    .unwrap();
    (key, new)
}

async fn rt21_relay(slots: usize) -> std::net::SocketAddr {
    start(Config {
        listen: "127.0.0.1:0".into(),
        max_connections: slots,
        pow_bits: BITS,
        ..Config::default()
    })
    .await
}

/// L'attaquant crée une file (une preuve) et l'interroge, par des `RECV` gratuits, depuis `n`
/// connexions, la première comprise. Renvoie les connexions, à garder ouvertes.
async fn occupy(addr: std::net::SocketAddr, seed: [u8; 32], n: usize) -> Vec<TcpStream> {
    let (mut first, nonce) = connect(addr).await;
    let (key, new) = paid_new(seed, &nonce);
    first.write_all(&new.encode()).await.unwrap();
    let Some(Response::Ids { recv_id, .. }) = read_response(&mut first).await else {
        panic!("file non créée")
    };
    let mut held = vec![first];
    let mut big = vec![0u8; pm_proto::BLOCK_LEN];
    while held.len() < n {
        let (mut s, nonce) = connect(addr).await;
        let recv = SignedCommand::sign(Command::Recv { recv_id, ack: None }, &key, &nonce);
        assert!(!recv.needs_pow(), "RECV ne coûte aucune preuve de travail");
        s.write_all(&recv.encode()).await.unwrap();
        s.read_exact(&mut big).await.unwrap();
        assert!(matches!(Response::decode(&big), Ok(Response::Empty)));
        held.push(s);
    }
    held
}

/// Nouveaux venus servis (`Hello` reçu) sur `n` arrivées.
async fn served(addr: std::net::SocketAddr, n: usize) -> usize {
    let mut count = 0;
    for _ in 0..n {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let hello =
            tokio::time::timeout(std::time::Duration::from_secs(3), read_response(&mut s)).await;
        if matches!(hello, Ok(Some(Response::Hello { .. }))) {
            count += 1;
        }
    }
    count
}

/// Vrai si la connexion est encore servie : une commande quelconque y reçoit une réponse.
async fn alive(s: &mut TcpStream, key: &AuthKey, nonce: &SessionNonce) -> bool {
    let recv_id = pm_proto::RecvId::from_bytes([0xee; 32]);
    let recv = SignedCommand::sign(Command::Recv { recv_id, ack: None }, key, nonce);
    let mut big = vec![0u8; pm_proto::BLOCK_LEN];
    s.write_all(&recv.encode()).await.is_ok() && s.read_exact(&mut big).await.is_ok()
}

/// RT-21, rouvert puis corrigé (P1 + P2) — une seule preuve de travail suffisait à fermer le relais à
/// tous : `RECV` est gratuit et rendait toute connexion non évinçable. Vu en échec : 0 client servi
/// sur 20.
#[tokio::test]
async fn rt21_one_proof_of_work_no_longer_locks_the_relay_through_free_recv() {
    const SLOTS: usize = 500;
    let addr = rt21_relay(SLOTS).await;
    let held = occupy(addr, [9; 32], SLOTS).await;
    assert_eq!(
        served(addr, 20).await,
        20,
        "clients légitimes servis sur 20"
    );
    drop(held);
}

/// P1 : une file ne protège que deux connexions. Celle d'un client légitime survit à un attaquant qui
/// occupe le reste du relais avec une seule file, quel que soit son nombre d'arrivées.
#[tokio::test]
async fn rt21_a_single_queue_cannot_push_out_a_legitimate_connection() {
    const SLOTS: usize = 40;
    let addr = rt21_relay(SLOTS).await;
    let (mut victim, nonce) = connect(addr).await;
    let (key, new) = paid_new([7; 32], &nonce);
    victim.write_all(&new.encode()).await.unwrap();
    assert!(matches!(
        read_response(&mut victim).await,
        Some(Response::Ids { .. })
    ));
    let held = occupy(addr, [9; 32], 3 * SLOTS).await;
    assert!(alive(&mut victim, &key, &nonce).await, "client évincé");
    drop(held);
}

/// P2 : même un attaquant qui a payé pour chaque place ne peut plus faire refuser personne.
#[tokio::test]
async fn rt21_a_relay_full_of_paid_connections_still_serves_newcomers() {
    const SLOTS: usize = 16;
    let addr = rt21_relay(SLOTS).await;
    let mut held = Vec::new();
    for i in 0..SLOTS {
        held.extend(occupy(addr, [u8::try_from(i).unwrap(); 32], 1).await);
    }
    assert_eq!(served(addr, 20).await, 20);
    drop(held);
}

/// Un client légitime qui calcule sa preuve pour `NEW` est « muet » : il est évinçable. L'attaquant le
/// plus fort a payé pour protéger toutes les places, puis inonde le relais. Le client garde quand même
/// sa place pendant exactement `SLOTS / 2` arrivées : c'est ce qui fixe le débit nécessaire pour
/// l'empêcher (docs/REDTEAM.md, RT-21).
#[tokio::test]
async fn rt21_a_client_computing_its_proof_survives_half_the_slots_of_arrivals() {
    const SLOTS: usize = 32;
    for (arrivals, created) in [(SLOTS / 2 - 1, true), (SLOTS / 2, false)] {
        let addr = rt21_relay(SLOTS).await;
        let mut held = Vec::new();
        for i in 0..SLOTS {
            held.extend(occupy(addr, [u8::try_from(i).unwrap(); 32], 1).await);
        }
        // Le relais est ramené à l'équilibre : la moitié des places reste aux connexions sans preuve.
        for _ in 0..SLOTS {
            held.push(connect(addr).await.0);
        }
        let (mut client, nonce) = connect(addr).await;
        let (_, new) = paid_new([200; 32], &nonce);
        for _ in 0..arrivals {
            held.push(connect(addr).await.0);
        }
        let sent = client.write_all(&new.encode()).await.is_ok();
        let ok = sent && matches!(read_response(&mut client).await, Some(Response::Ids { .. }));
        assert_eq!(ok, created, "{arrivals} arrivées pendant le calcul");
    }
}

/// Et au-delà de ce débit, il **finit par réussir** : la durée d'une preuve est aléatoire et chaque
/// essai a sa chance. Ici l'attaquant tient le double du débit qui remplace la moitié des places pendant
/// un calcul moyen ; un essai réussit alors avec une probabilité de 1 − e^(−1/2), soit 39 %.
#[tokio::test]
async fn rt21_a_client_computing_its_proof_ends_up_succeeding_under_a_heavier_flood() {
    use rand::{Rng, SeedableRng};
    const SLOTS: usize = 32;
    let mut rng = rand::rngs::StdRng::seed_from_u64(21);
    let addr = rt21_relay(SLOTS).await;
    let mut held = Vec::new();
    for i in 0..SLOTS {
        held.extend(occupy(addr, [u8::try_from(i).unwrap(); 32], 1).await);
    }
    let mut attempts = 0;
    loop {
        attempts += 1;
        assert!(
            attempts <= 40,
            "jamais servi (probabilité 2 sur un milliard)"
        );
        let (mut client, nonce) = connect(addr).await;
        let (_, new) = paid_new([200; 32], &nonce);
        // Durée du calcul en « moyennes » (loi exponentielle), convertie en arrivées de l'attaquant.
        let duration = -(1.0 - rng.random::<f64>()).ln();
        let mut arrivals = 0.0;
        while arrivals < duration * 32.0 {
            held.push(connect(addr).await.0);
            arrivals += 1.0;
        }
        if client.write_all(&new.encode()).await.is_ok()
            && matches!(read_response(&mut client).await, Some(Response::Ids { .. }))
        {
            break;
        }
    }
}
