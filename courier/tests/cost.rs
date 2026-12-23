//! A2 — mesures du facteur avec le protocole v2 : coût en données par conversation et par jour, et
//! latence de bout en bout. Le vrai facteur (`Courier`) tourne ici contre un relais simulé minimal qui
//! compte les octets de chaque échange avec les tailles réelles des blocs (`pm_proto`).
//!
//! Non compté : le surcoût de Tor (circuits, cellules de contrôle), à mesurer sur téléphone.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::print_stdout
)]

use std::collections::{HashMap, VecDeque};

use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_courier::{Courier, Mode, Pace, RecvEntry, Reply, Request, Seed, SendEntry, Table};
use pm_proto::secrets::AuthKey;
use pm_proto::{
    BLOB_LEN, Blob, BlobId, Command, RecvId, RelayAddress, Response, SMALL_BLOCK_LEN, SendId,
    SignedCommand,
};

const DAY: u64 = 86_400_000;
/// Durée pendant laquelle le transport réutilise la session d'une file (`pm-transport`).
const SESSION_MS: u64 = 90_000;
const MIB: f64 = 1024.0 * 1024.0;

/// Conversion sans perte pour les grandeurs de ces mesures (toutes sous 2^32 une fois en Kio, en
/// millisecondes ou en nombre d'échanges).
fn f(x: u64) -> f64 {
    f64::from(u32::try_from(x).unwrap())
}

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

/// Relais simulé : une seule file (dépôt `SEND_ID`, relève `RECV_ID`), octets comptés par échange.
#[derive(Default)]
struct Meter {
    now: u64,
    queue: VecDeque<(BlobId, Blob, u64)>,
    next_id: u64,
    bytes: u64,
    hellos: u64,
    recvs: u64,
    sends: u64,
    last_use: HashMap<[u8; 32], u64>,
}

const RECV_ID: [u8; 32] = [1; 32];
const SEND_ID: [u8; 32] = [2; 32];

impl Network for Meter {
    fn request(
        &mut self,
        _: &RelayAddress,
        c: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        let id = match &c {
            Command::Recv { recv_id, .. } => *recv_id.as_bytes(),
            Command::Send { send_id, .. } => *send_id.as_bytes(),
            _ => panic!("commande inattendue"),
        };
        // Nouvelle session (ouverture : un petit bloc) si la file n'a pas servi depuis 90 s.
        let fresh = self
            .last_use
            .insert(id, self.now)
            .is_none_or(|t| self.now - t > SESSION_MS);
        if fresh {
            self.hellos += 1;
            self.bytes += len(SMALL_BLOCK_LEN);
        }
        self.bytes += len(c.block_len() + c.response_len());
        Ok(match c {
            Command::Send { blob, .. } => {
                self.sends += 1;
                self.next_id += 1;
                let mut id = [0xEE; 16];
                id[..8].copy_from_slice(&self.next_id.to_be_bytes());
                self.queue
                    .push_back((BlobId::from_bytes(id), blob, self.now));
                Response::Ok
            }
            Command::Recv { ack, .. } => {
                self.recvs += 1;
                if ack.is_some() && self.queue.front().map(|(b, _, _)| *b) == ack {
                    self.queue.pop_front();
                }
                match self.queue.front() {
                    Some((blob_id, blob, _)) => Response::Msg {
                        blob_id: *blob_id,
                        blob: blob.clone(),
                    },
                    None => Response::Empty,
                }
            }
            _ => unreachable!(),
        })
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new("relais.onion:5223").unwrap()
}

fn sender(mode: Mode) -> Courier {
    let mut c = Courier::new();
    let table = Table {
        mode,
        send: vec![SendEntry {
            relay: relay(),
            send_id: SendId::from_bytes(SEND_ID),
            seed: Seed::from_bytes(&[3; 32]),
            pace: Pace::General,
            previous: Vec::new(),
        }],
        ..Table::default()
    };
    c.apply(&mut Meter::default(), Request::SetTable(table), 0);
    c
}

fn receiver(mode: Mode) -> Courier {
    let mut c = Courier::new();
    let table = Table {
        mode,
        recv: vec![RecvEntry {
            relay: relay(),
            recv_id: RecvId::from_bytes(RECV_ID),
            seed: Seed::from_bytes(&[4; 32]),
            fast: false,
        }],
        ..Table::default()
    };
    c.apply(&mut Meter::default(), Request::SetTable(table), 0);
    c
}

/// Blob « réel » numéro `n` (reconnaissable ; un factice est aléatoire).
fn real(n: u64) -> Blob {
    let mut b = [0xAB; BLOB_LEN];
    b[..8].copy_from_slice(&n.to_be_bytes());
    Blob::from_bytes(&b).unwrap()
}

fn real_index(b: &Blob) -> Option<u64> {
    let bytes = b.as_bytes();
    bytes[8..]
        .iter()
        .all(|x| *x == 0xAB)
        .then(|| u64::from_be_bytes(bytes[..8].try_into().unwrap()))
}

struct Run {
    /// Octets échangés par jour pour une conversation vue d'un appareil (son dépôt + sa relève).
    mib_per_day: f64,
    /// Latences de bout en bout des vrais messages (mise en attente → entrée du destinataire), en s.
    latencies: Vec<f64>,
    recvs_per_slot: f64,
}

/// Fait tourner les deux facteurs d'une file pendant `days` jours, avec un vrai message toutes les
/// `every_ms`. Comme le service, l'état est enregistré après chaque échange.
fn run(mode: Mode, days: u64, every_ms: u64) -> Run {
    let (mut tx, mut rx) = (sender(mode), receiver(mode));
    let mut net = Meter::default();
    let mut sent_at: HashMap<u64, u64> = HashMap::new();
    let mut latencies = Vec::new();
    let (mut next_real, mut n, mut slots) = (every_ms, 0u64, 0u64);
    let end = days * DAY;
    loop {
        let wait = |c: &Courier, now| c.next_in_ms(now).map_or(u64::MAX, |w| now + w);
        let at = wait(&tx, net.now).min(wait(&rx, net.now)).min(next_real);
        if at >= end {
            break;
        }
        net.now = at;
        if at == next_real {
            n += 1;
            sent_at.insert(n, at);
            let enqueue = Request::Enqueue {
                send_id: SendId::from_bytes(SEND_ID),
                blob: real(n),
            };
            assert_eq!(tx.apply(&mut net, enqueue, at), Reply::Ok);
            next_real += every_ms;
            continue;
        }
        if tx.next_in_ms(at) == Some(0) {
            tx.tick(&mut net, at);
            tx.save().unwrap();
            tx.saved(true);
        }
        if rx.next_in_ms(at) == Some(0) {
            slots += u64::from(rx.tick(&mut net, at).fired);
            rx.save().unwrap();
            rx.saved(true);
            // Le principal vide l'entrée (téléphone déverrouillé).
            let recv = || Request::Recv {
                recv_id: RecvId::from_bytes(RECV_ID),
            };
            while let Reply::Msg { blob_id, blob } = rx.apply(&mut net, recv(), at) {
                if let Some(t) = real_index(&blob).and_then(|i| sent_at.remove(&i)) {
                    latencies.push(f(at - t) / 1000.0);
                }
                let ack = Request::Ack {
                    recv_id: RecvId::from_bytes(RECV_ID),
                    blob_id,
                };
                rx.apply(&mut net, ack, at);
            }
        }
    }
    Run {
        mib_per_day: f(net.bytes / 1024) * 1024.0 / f(days) / MIB,
        latencies,
        recvs_per_slot: f(net.recvs) / f(slots),
    }
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    s[s.len() / 2]
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / f(len(v.len()))
}

/// Coût en données mesuré par conversation et par jour (chiffres repris dans l'application, PROTOCOL,
/// REDTEAM et THREAT_MODEL ; si ce test change, ces textes changent). Avant A2 : Discret 53 Mio,
/// Équilibré 230 Mio, Rapide 97 Mio (docs/studies/A2_COUT_DONNEES.md).
#[test]
fn a2_data_cost_per_conversation_and_day() {
    // Vrais messages : un toutes les 20 minutes (ils ne changent le coût qu'en Rapide).
    let every = 20 * 60_000;
    for (mode, name, low, high) in [
        (Mode::Discreet, "Discret", 21.0, 26.0),
        (Mode::Balanced, "Équilibré", 105.0, 125.0),
        (Mode::Fast, "Rapide", 85.0, 100.0),
    ] {
        let r = run(mode, 10, every);
        println!(
            "A2 coût {name} : {:.1} Mio/jour/conversation ; {:.2} échanges par relève",
            r.mib_per_day, r.recvs_per_slot
        );
        assert!(
            (low..=high).contains(&r.mib_per_day),
            "{name} : {:.1} Mio",
            r.mib_per_day
        );
        // Forme fixe : exactement deux échanges par créneau de relève.
        assert!((r.recvs_per_slot - 2.0).abs() < 1e-9, "{name}");
    }
}

/// Décision du propriétaire (A2) : deux échanges par relève, pour que la latence ne change pas. La
/// latence de bout en bout reste celle du rythme seul — attente du créneau de dépôt puis du créneau de
/// relève (moyennes 300 s + 150 s en Discret, 60 s + 30 s en Équilibré) — sans attente supplémentaire
/// derrière les factices de la file (avec un seul échange par relève, la médiane montait de 21 %).
#[test]
fn a2_latency_is_that_of_the_rhythm_alone() {
    for (mode, name, expected, days) in [
        (Mode::Discreet, "Discret", 450.0, 30),
        // 24 jours : environ 1 700 messages. Avec 8 jours (575 messages), l'écart-type de la moyenne
        // (≈ 3,8 s) laissait le seuil de 10 % à 2,4 écarts-types : le test échouait au hasard une
        // fois sur soixante (CI du 2026-12-20, moyenne 100 s). Voir DECISIONS.md, « Suite du plan ».
        (Mode::Balanced, "Équilibré", 90.0, 24),
    ] {
        let r = run(mode, days, 20 * 60_000);
        let (avg, med) = (mean(&r.latencies), median(&r.latencies));
        println!(
            "A2 latence {name} : moyenne {avg:.0} s, médiane {med:.0} s ({} messages)",
            r.latencies.len()
        );
        assert!(r.latencies.len() > 500);
        assert!(
            (avg - expected).abs() < expected * 0.10,
            "{name} : moyenne {avg:.0} s"
        );
    }
}
