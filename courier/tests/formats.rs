//! Formats du facteur : aller-retour exact et rejet strict (troncature à chaque octet, octet en trop,
//! version, type inconnu, doublons, taille), et aucun secret dans les sorties de débogage.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_courier::ipc::{IPC_VERSION, MAX_FRAME, MAX_TAKEN};
use pm_courier::table::{MAX_HOSTS, MAX_PREVIOUS_SEEDS, MAX_QUEUES};
use pm_courier::{
    HostEntry, Mode, Pace, RecvEntry, Reply, Request, Seed, SendEntry, SpareEntry, SpareIds, Table,
};
use pm_proto::secrets::AuthKey;
use pm_proto::{
    BLOB_LEN, Blob, BlobId, Command, ErrorCode, QueueLifetime, RecvId, RelayAddress, Response,
    SendId, SessionNonce, SignedCommand,
};

const SEED: [u8; 32] = [0xA7; 32];

fn relay(n: u8) -> RelayAddress {
    RelayAddress::new(&format!("r{n}.onion:5223")).unwrap()
}

fn table(n: usize) -> Table {
    let id = |i: usize| {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
        b
    };
    Table {
        mode: Mode::Balanced,
        recv: (0..n)
            .map(|i| RecvEntry {
                relay: relay(1),
                recv_id: RecvId::from_bytes(id(i)),
                seed: Seed::from_bytes(&SEED),
                fast: i % 2 == 1,
            })
            .collect(),
        send: (0..n)
            .map(|i| SendEntry {
                relay: relay(2),
                send_id: SendId::from_bytes(id(i)),
                seed: Seed::from_bytes(&SEED),
                pace: match i % 3 {
                    0 if i % 2 == 1 => Pace::Direct,
                    0 if i % 4 == 2 => Pace::DirectFast,
                    0 => Pace::General,
                    1 => Pace::Fast,
                    _ => Pace::Spread,
                },
                previous: if i % 3 == 2 {
                    vec![Seed::from_bytes(&SEED); (i / 3) % (MAX_PREVIOUS_SEEDS + 1)]
                } else {
                    Vec::new()
                },
            })
            .collect(),
        spares: (0..n.min(4))
            .map(|i| SpareEntry {
                relay: relay(3),
                seed: Seed::from_bytes(&[u8::try_from(i).unwrap().wrapping_add(40); 32]),
                sender_pub: [9; 32],
                lifetime: QueueLifetime::Week,
                urgent: i % 2 == 0,
            })
            .collect(),
        renew_mean_ms: 3_600_000,
        decoy_pauses: 2,
        hosts: (0..n.min(MAX_HOSTS))
            .map(|i| HostEntry {
                onion: Seed::from_bytes(&[u8::try_from(i).unwrap().wrapping_add(80); 32]),
                recv_id: RecvId::from_bytes([u8::try_from(i).unwrap().wrapping_add(120); 32]),
                send_id: SendId::from_bytes([8; 32]),
                sender_pub: [9; 32],
                fast: i % 2 == 0,
            })
            .collect(),
        closed: (0..n.min(3))
            .map(|i| RecvId::from_bytes([u8::try_from(i).unwrap().wrapping_add(200); 32]))
            .collect(),
    }
}

fn blob(b: u8) -> Blob {
    Blob::from_bytes(&[b; BLOB_LEN]).unwrap()
}

fn requests() -> Vec<Request> {
    let key = AuthKey::from_seed(&mut [3; 32]);
    let nonce = SessionNonce::from_bytes([4; 32]);
    let new = Command::New {
        recipient_pub: key.public(),
        lifetime: QueueLifetime::Relay,
    };
    vec![
        Request::SetTable(table(2)),
        Request::SetTable(Table::default()),
        Request::Enqueue {
            send_id: SendId::from_bytes([1; 32]),
            blob: blob(2),
        },
        Request::Recv {
            recv_id: RecvId::from_bytes([3; 32]),
        },
        Request::Ack {
            recv_id: RecvId::from_bytes([3; 32]),
            blob_id: BlobId::from_bytes([5; 16]),
        },
        Request::Prepare {
            relay: relay(9),
            command: new.clone(),
        },
        Request::Submit {
            ticket: u64::MAX,
            signed: SignedCommand::sign(new, &key, &nonce).with_pow(77),
        },
        Request::TakePending {
            send_id: SendId::from_bytes([6; 32]),
        },
        Request::Spares,
        Request::Pending {
            send_id: SendId::from_bytes([6; 32]),
        },
        Request::Address {
            onion: Seed::from_bytes(&SEED),
        },
        Request::Room {
            send_id: SendId::from_bytes([6; 32]),
        },
        Request::Retire {
            recv_id: RecvId::from_bytes([7; 32]),
        },
    ]
}

fn replies() -> Vec<Reply> {
    vec![
        Reply::Ok,
        Reply::Full,
        Reply::Msg {
            blob_id: BlobId::from_bytes([1; 16]),
            blob: blob(8),
        },
        Reply::Empty,
        Reply::Lost,
        Reply::Prepared {
            ticket: 9,
            nonce: SessionNonce::from_bytes([2; 32]),
            pow_bits: 21,
        },
        Reply::Response(Response::Err(ErrorCode::Refused)),
        Reply::Response(Response::Msg {
            blob_id: BlobId::from_bytes([3; 16]),
            blob: blob(1),
        }),
        Reply::Blobs(vec![]),
        Reply::Blobs(vec![blob(1), blob(2)]),
        Reply::Unreachable,
        Reply::Refused,
        Reply::Address(relay(4)),
        Reply::Spares(vec![]),
        Reply::Room {
            queue: 3,
            total: 700,
        },
        Reply::Spares(vec![SpareIds {
            recipient_pub: [1; 32],
            recv_id: RecvId::from_bytes([2; 32]),
            send_id: SendId::from_bytes([3; 32]),
        }]),
    ]
}

/// Tout préfixe strict, tout ajout d'un octet et toute autre version sont rejetés.
fn strict(bytes: &[u8], decode: impl Fn(&[u8]) -> bool) {
    assert!(decode(bytes));
    // Toutes les troncatures pour les messages courts ; un échantillon régulier pour les longs.
    let step = (bytes.len() / 4000).max(1);
    for cut in (0..bytes.len()).step_by(step) {
        assert!(!decode(&bytes[..cut]), "préfixe de {cut} octets accepté");
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(!decode(&longer), "octet en trop accepté");
    let mut other = bytes.to_vec();
    other[0] = IPC_VERSION + 1;
    assert!(!decode(&other), "autre version acceptée");
}

#[test]
fn every_request_round_trips_and_is_strict() {
    for r in requests() {
        let bytes = r.encode().unwrap();
        assert_eq!(Request::decode(&bytes).unwrap(), r);
        strict(&bytes, |b| Request::decode(b).is_ok());
    }
}

#[test]
fn every_reply_round_trips_and_is_strict() {
    for r in replies() {
        let bytes = r.encode().unwrap();
        assert_eq!(Reply::decode(&bytes).unwrap(), r);
        strict(&bytes, |b| Reply::decode(b).is_ok());
    }
}

#[test]
fn unknown_kinds_are_rejected() {
    for kind in 0..=255u8 {
        let known_req = (1..=9).contains(&kind);
        if !known_req {
            assert!(Request::decode(&[IPC_VERSION, kind]).is_err());
        }
        if !(0x81..=0x8b).contains(&kind) {
            assert!(Reply::decode(&[IPC_VERSION, kind]).is_err());
        }
    }
}

#[test]
fn tables_are_bounded_and_without_duplicates() {
    let full = Request::SetTable(table(MAX_QUEUES)).encode().unwrap();
    assert!(full.len() <= MAX_FRAME);
    assert!(Request::decode(&full).is_ok());
    assert!(Request::SetTable(table(MAX_QUEUES + 1)).encode().is_err());

    let mut dup = table(2);
    dup.recv[1].recv_id = dup.recv[0].recv_id;
    let bytes = Request::SetTable(dup).encode().unwrap();
    assert!(Request::decode(&bytes).is_err(), "file de relève en double");
    let mut dup = table(2);
    dup.send[1].send_id = dup.send[0].send_id;
    let bytes = Request::SetTable(dup).encode().unwrap();
    assert!(Request::decode(&bytes).is_err(), "file de dépôt en double");

    let mut bad_mode = Request::SetTable(table(0)).encode().unwrap();
    bad_mode[2] = 4;
    assert!(Request::decode(&bad_mode).is_err());

    let mut dup = table(2);
    dup.spares[1].seed = dup.spares[0].seed.clone();
    let bytes = Request::SetTable(dup).encode().unwrap();
    assert!(Request::decode(&bytes).is_err(), "réserve en double");
    // Pauses leurres et période de renouvellement bornées, à l'encodage comme au décodage.
    let mut t = table(1);
    t.decoy_pauses = 4;
    assert!(Request::SetTable(t).encode().is_err());
    let mut t = table(1);
    t.renew_mean_ms = 1_000;
    assert!(Request::SetTable(t).encode().is_err());
    let mut bytes = Request::SetTable(table(1)).encode().unwrap();
    *bytes.last_mut().unwrap() = 9;
    assert!(
        Request::decode(&bytes).is_err(),
        "pauses leurres hors bornes"
    );
    // Pauses leurres désactivées par défaut.
    assert_eq!(Table::default().decoy_pauses, 0);
}

#[test]
fn spare_lists_are_bounded_and_without_duplicates() {
    let one = |p: u8| SpareIds {
        recipient_pub: [p; 32],
        recv_id: RecvId::from_bytes([p; 32]),
        send_id: SendId::from_bytes([p; 32]),
    };
    let dup = Reply::Spares(vec![one(1), one(1)]).encode().unwrap();
    assert!(Reply::decode(&dup).is_err());
    let many: Vec<SpareIds> = (0..=MAX_QUEUES)
        .map(|i| {
            let mut s = one(0);
            s.recipient_pub[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            s
        })
        .collect();
    assert!(Reply::Spares(many).encode().is_err());
}

#[test]
fn taken_blobs_are_bounded() {
    let many = Reply::Blobs((0..=MAX_TAKEN).map(|_| blob(0)).collect());
    assert!(many.encode().is_err());
    let max = Reply::Blobs((0..MAX_TAKEN).map(|_| blob(0)).collect());
    assert!(max.encode().unwrap().len() <= MAX_FRAME);
}

/// Une préparation ne transporte qu'une commande nue : une signature y est refusée.
#[test]
fn prepare_carries_no_signature() {
    let key = AuthKey::from_seed(&mut [3; 32]);
    let cmd = Command::Del {
        recv_id: RecvId::from_bytes([1; 32]),
    };
    let mut bytes = Request::Prepare {
        relay: relay(1),
        command: cmd.clone(),
    }
    .encode()
    .unwrap();
    let signed = SignedCommand::sign(cmd, &key, &SessionNonce::from_bytes([0; 32])).encode();
    let start = bytes.len() - signed.len();
    bytes[start..].copy_from_slice(&signed[..]);
    assert!(Request::decode(&bytes).is_err());
}

#[test]
fn debug_output_never_shows_seeds_ids_or_blobs() {
    assert_eq!(
        format!("{:?}", Request::SetTable(table(3))),
        "SetTable(Table(<masqué>))"
    );
    let address = Request::Address {
        onion: Seed::from_bytes(&SEED),
    };
    assert_eq!(format!("{address:?}"), "Address { onion: Seed(<masqué>) }");
    let shown = format!("{:?}", requests()[2]);
    assert_eq!(
        shown,
        "Enqueue { send_id: SendId(<masqué>), blob: Blob(<masqué>) }"
    );
    let shown = format!("{:?}", replies()[2]);
    assert_eq!(
        shown,
        "Msg { blob_id: BlobId(<masqué>), blob: Blob(<masqué>) }"
    );
    // Réserves : ni clé publique de file ni identifiant.
    let shown = format!("{:?}", replies().last().unwrap());
    assert_eq!(shown, "Spares([SpareIds(<masqué>)])");
}

/// Rythme par conversation : la marque « Rapide » d'une file tient sur un octet strict (0 ou 1).
#[test]
fn the_fast_mark_of_a_queue_is_one_strict_byte() {
    let mut t = table(1);
    t.recv[0].fast = false;
    t.send[0].pace = Pace::General;
    let plain = Request::SetTable(t.clone()).encode().unwrap();
    t.recv[0].fast = true;
    let marked = Request::SetTable(t).encode().unwrap();
    let diff: Vec<usize> = (0..plain.len())
        .filter(|&i| plain[i] != marked[i])
        .collect();
    assert_eq!(diff.len(), 1);
    assert_eq!((plain[diff[0]], marked[diff[0]]), (0, 1));
    assert!(matches!(
        Request::decode(&marked),
        Ok(Request::SetTable(t)) if t.recv[0].fast && t.send[0].pace == Pace::General
    ));
    let mut bad = marked.clone();
    bad[diff[0]] = 2;
    assert!(Request::decode(&bad).is_err());
}

/// Réseau coupé : sert seulement à fabriquer un état enregistré pour les graines.
struct Down;

impl pm_courier::Network for Down {
    fn request(
        &mut self,
        _: &RelayAddress,
        _: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
    fn prepare(
        &mut self,
        _: &RelayAddress,
        _: &Command,
    ) -> Result<pm_courier::Prepared, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
}

/// Graines de fuzzing (`courier/fuzz/seeds`) : le fuzzer doit partir d'entrées **acceptées** par les
/// analyseurs. Un changement de format qui les rend caduques fait échouer ce test (elles l'étaient
/// restées de la version 1 à la version 3, sans que rien ne le signale). Pour les réécrire après un
/// changement de format voulu : `PM_WRITE_FUZZ_SEEDS=1 cargo test -p pm-courier --test formats seeds`.
#[test]
fn fuzz_seeds_are_accepted_by_the_current_formats() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
    if std::env::var_os("PM_WRITE_FUZZ_SEEDS").is_some() {
        let set_table = Request::SetTable(table(2)).encode().unwrap();
        let enqueue = Request::Enqueue {
            send_id: SendId::from_bytes([0; 32]),
            blob: blob(2),
        }
        .encode()
        .unwrap();
        let mut sequence = Vec::new();
        for message in [&set_table, &enqueue] {
            sequence.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
            sequence.extend_from_slice(message);
        }
        let mut courier = pm_courier::Courier::new();
        assert_eq!(
            courier.handle(&mut Down, &set_table, 0),
            [IPC_VERSION, 0x81]
        );
        assert_eq!(courier.handle(&mut Down, &enqueue, 0), [IPC_VERSION, 0x81]);
        let state = courier.save().unwrap();
        let reply = Reply::Blobs(vec![blob(1)]).encode().unwrap();
        std::fs::write(dir.join("courier_ipc/set_table"), &set_table).unwrap();
        std::fs::write(dir.join("courier_ipc/sequence"), &sequence).unwrap();
        std::fs::write(dir.join("courier_ipc/reply_blobs"), &reply).unwrap();
        std::fs::write(dir.join("courier_state/with_pending"), &*state).unwrap();
    }
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let table_seed = read("courier_ipc/set_table");
    let Ok(Request::SetTable(seeded)) = Request::decode(&table_seed) else {
        panic!("graine set_table refusée");
    };
    // La graine exerce la marque Rapide par file (B3).
    assert!(
        seeded.recv.iter().any(|e| e.fast) && seeded.send.iter().any(|e| e.pace == Pace::General)
    );
    // … et la marque « urgente » des réserves (M7).
    assert!(seeded.spares.iter().any(|e| e.urgent) && seeded.spares.iter().any(|e| !e.urgent));
    assert!(Reply::decode(&read("courier_ipc/reply_blobs")).is_ok());
    // Suite de messages préfixés par leur longueur : chacun est accepté.
    let sequence = read("courier_ipc/sequence");
    let (mut rest, mut seen) = (&sequence[..], 0);
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let (message, tail) = tail.split_at(usize::from(u16::from_be_bytes(*len)));
        assert!(Request::decode(message).is_ok(), "message {seen} refusé");
        rest = tail;
        seen += 1;
    }
    assert!(seen >= 2 && rest.is_empty());
    let mut loaded = pm_courier::Courier::load(&read("courier_state/with_pending"), 0).unwrap();
    assert_eq!(loaded.pending_len(), 1);
    assert!(loaded.save().is_ok());
}

/// Graines de rechange : seulement pour une file étalée, et en nombre borné.
#[test]
fn spare_seeds_are_bounded_and_reserved_to_spread_queues() {
    let with = |pace: Pace, n: usize| {
        let mut t = table(1);
        t.send[0].pace = pace;
        t.send[0].previous = vec![Seed::from_bytes(&SEED); n];
        Request::SetTable(t).encode()
    };
    assert!(with(Pace::Spread, MAX_PREVIOUS_SEEDS).is_ok());
    assert!(with(Pace::Spread, MAX_PREVIOUS_SEEDS + 1).is_err());
    assert!(with(Pace::General, 1).is_err());
    assert!(with(Pace::Fast, 1).is_err());
    // Le même nombre excessif, écrit à la main dans un message par ailleurs valide.
    let mut bytes = with(Pace::Spread, MAX_PREVIOUS_SEEDS).unwrap();
    let seeds: Vec<u8> = SEED.repeat(MAX_PREVIOUS_SEEDS);
    let at = bytes.windows(seeds.len()).position(|w| w == seeds).unwrap();
    // Première occurrence : graine de la file ou graines de rechange ; l'octet du nombre les précède.
    let count = (0..=at).rev().find(|i| bytes[*i] == 4).unwrap();
    bytes[count] = 5;
    bytes.splice(count + 1..count + 1, SEED);
    assert!(Request::decode(&bytes).is_err());
}
