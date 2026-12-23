//! Mode direct : la boîte d'un contact n'accepte qu'un dépôt signé par lui, et ne répond « reçu »
//! qu'après l'enregistrement par le facteur.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pm_proto::{AuthKey, Blob, Command, ErrorCode, QueueLifetime, RecvId, Response, SendId};
use pm_transport::host::{BoxSpec, MAX_DEPOSITS, MAX_STREAMS, Mailroom, serve};
use pm_transport::session::{BlockSession, Failure};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Semaphore;

fn key(b: u8) -> AuthKey {
    AuthKey::from_seed(&mut [b; 32])
}

fn spec() -> BoxSpec {
    BoxSpec {
        recv_id: RecvId::from_bytes([1; 32]),
        send_id: SendId::from_bytes([2; 32]),
        sender_pub: key(3).public(),
    }
}

fn blob(b: u8) -> Blob {
    Blob::from_bytes(&vec![b; pm_proto::BLOB_LEN]).unwrap()
}

fn send(b: u8) -> Command {
    Command::Send {
        send_id: spec().send_id,
        blob: blob(b),
    }
}

fn connect(room: &Mailroom, places: &Arc<Semaphore>) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    tokio::spawn(serve(theirs, spec(), room.clone(), Arc::clone(places)));
    ours
}

fn places() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_STREAMS))
}

#[tokio::test(start_paused = true)]
async fn a_deposit_is_acknowledged_only_once_it_is_saved() {
    let room = Mailroom::default();
    let rung = Arc::new(AtomicUsize::new(0));
    let r = Arc::clone(&rung);
    room.set_bell(Arc::new(move || {
        r.fetch_add(1, Ordering::SeqCst);
    }));
    let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
    assert_eq!(s.pow_bits(), 0);
    let k = key(3);
    let mut pending = Box::pin(s.request(send(7), Some(&k)));
    tokio::select! {
        _ = &mut pending => panic!("« reçu » avant l'enregistrement"),
        () = tokio::time::sleep(std::time::Duration::from_secs(20)) => {}
    }
    assert_eq!(rung.load(Ordering::SeqCst), 1);
    assert!(room.has_mail());
    let got = room.take().unwrap();
    assert!(!room.has_mail());
    assert_eq!(got.recv_id, spec().recv_id);
    assert!(got.blob == blob(7));
    room.answer(got.ticket, true);
    assert_eq!(pending.await, Ok(Response::Ok));
}

#[tokio::test(start_paused = true)]
async fn a_blob_that_was_not_saved_is_never_acknowledged() {
    // Refusé par le facteur (entrée pleine), ou facteur muet : le contact garde le message.
    for silent in [false, true] {
        let room = Mailroom::default();
        let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
        let k = key(3);
        let request = s.request(send(1), Some(&k));
        let clerk = async {
            while !room.has_mail() {
                tokio::task::yield_now().await;
            }
            if !silent {
                room.answer(room.take().unwrap().ticket, false);
            }
        };
        let (r, ()) = tokio::join!(request, clerk);
        assert_eq!(r, Err(Failure::Closed));
        assert!(!room.has_mail(), "dépôt abandonné retiré");
    }
}

/// Attaque : le contact (ou un voleur de sa clé) essaie tout ce qu'un relais sait faire.
#[tokio::test(start_paused = true)]
async fn only_a_deposit_signed_by_this_contact_goes_in() {
    let recv_id = spec().recv_id;
    let foreign = Command::Send {
        send_id: SendId::from_bytes([9; 32]),
        blob: blob(1),
    };
    for (command, k) in [(send(1), key(4)), (foreign, key(3))] {
        let room = Mailroom::default();
        let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
        let r = s.request(command, Some(&k)).await;
        assert_eq!(r, Ok(Response::Err(ErrorCode::Refused)));
        assert!(!room.has_mail());
        assert_eq!(
            s.request(send(1), Some(&key(3))).await,
            Err(Failure::Closed)
        );
    }
    for command in [
        Command::New {
            recipient_pub: key(3).public(),
            lifetime: QueueLifetime::Relay,
        },
        Command::Key {
            recv_id,
            sender_pub: key(3).public(),
        },
        Command::Recv { recv_id, ack: None },
        Command::Del { recv_id },
    ] {
        let room = Mailroom::default();
        let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
        assert!(s.request(command, Some(&key(3))).await.is_err());
        assert!(!room.has_mail());
    }
}

#[tokio::test(start_paused = true)]
async fn silent_garbage_and_excess_connections_are_dropped() {
    let (room, places) = (Mailroom::default(), places());
    let mut held: Vec<_> = (0..MAX_STREAMS).map(|_| connect(&room, &places)).collect();
    tokio::task::yield_now().await;
    let mut extra = connect(&room, &places);
    let mut out = Vec::new();
    extra.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty(), "connexion en trop : fermée sans un octet");
    // Les muettes sont coupées, leur place est rendue.
    for s in &mut held {
        out.clear();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out.len(), pm_proto::SMALL_BLOCK_LEN);
    }
    let mut s = connect(&room, &places);
    s.write_all(&vec![0xff; pm_proto::BLOCK_LEN]).await.unwrap();
    out.clear();
    s.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), pm_proto::SMALL_BLOCK_LEN, "rien après l'accueil");
    assert!(!room.has_mail());
}

#[tokio::test(start_paused = true)]
async fn a_busy_phone_refuses_at_once_and_deposits_per_connection_are_bounded() {
    let room = Mailroom::default();
    room.set_busy(true);
    let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
    let start = tokio::time::Instant::now();
    assert!(s.request(send(1), Some(&key(3))).await.is_err());
    assert!(start.elapsed().as_secs() < 1);
    room.set_busy(false);

    let r = room.clone();
    tokio::spawn(async move {
        loop {
            while let Some(a) = r.take() {
                r.answer(a.ticket, true);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });
    let mut s = BlockSession::open(connect(&room, &places())).await.unwrap();
    for _ in 0..MAX_DEPOSITS {
        assert_eq!(s.request(send(1), Some(&key(3))).await, Ok(Response::Ok));
    }
    assert!(s.request(send(1), Some(&key(3))).await.is_err());
}

/// L'adresse vient de la seule graine ; un service se lance sans réseau, sans écrire de clé.
#[test]
fn an_address_depends_only_on_its_seed_and_no_key_is_written() {
    use pm_transport::tor::{TorDirs, host, onion_address, tor_link};
    let a = onion_address(&[5; 32]).unwrap();
    assert_eq!(a.as_str(), onion_address(&[5; 32]).unwrap().as_str());
    assert_ne!(a.as_str(), onion_address(&[6; 32]).unwrap().as_str());
    let (name, port) = a.as_str().split_once(".onion:").unwrap();
    assert_eq!((name.len(), port), (56, "5223"));

    let dir = tempfile::tempdir().unwrap();
    let link = tor_link(&TorDirs::under(dir.path())).unwrap();
    let hosted = host(&link, &[5; 32], spec(), Mailroom::default()).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    drop(hosted);
    let mut files = Vec::new();
    let mut dirs = vec![dir.path().to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p)
            } else {
                files.push(p)
            }
        }
    }
    for f in &files {
        let text = f.to_string_lossy().into_owned();
        assert!(!text.contains("keystore") && !text.contains(name), "{text}");
        let bytes = std::fs::read(f).unwrap();
        assert!(!bytes.windows(56).any(|w| w == name.as_bytes()), "{text}");
    }
    // Lancement suivant : l'état du service précédent est effacé.
    let _again = tor_link(&TorDirs::under(dir.path())).unwrap();
    assert!(!dir.path().join("tor-state/hss").exists());
}
