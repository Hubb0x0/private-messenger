//! Tests du facteur contre la machine à états réelle du relais (`pm_relay::state`), sans réseau.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashMap;

use pm_courier::courier::{
    DRAIN_PER_SLOT, MAX_INBOX_PER_QUEUE, MAX_PENDING_PER_QUEUE, Network, Prepared, Unreachable,
};
use pm_courier::ipc::MAX_TAKEN;
use pm_courier::{Courier, Mode, RecvEntry, Reply, Request, Seed, SendEntry, Table};
use pm_proto::secrets::AuthKey;
use pm_proto::{
    BLOB_LEN, Blob, BlobId, Command, QueueLifetime, RecvId, RelayAddress, Response, SendId,
    SignedCommand,
};
use pm_relay::state::{Limits, RelayState};

const HOUR: u64 = 500_000;

/// Réseau simulé : un relais réel en mémoire, coupable à volonté, qui compte les commandes reçues.
struct FakeNet {
    relay: RelayState,
    down: bool,
    tickets: HashMap<u64, (Command, pm_proto::SessionNonce)>,
    next_ticket: u64,
    seen: Vec<&'static str>,
}

impl FakeNet {
    fn new() -> Self {
        let limits = Limits {
            pow_bits: 4,
            ..Limits::default()
        };
        Self {
            relay: RelayState::new(limits).unwrap(),
            down: false,
            tickets: HashMap::new(),
            next_ticket: 1,
            seen: Vec::new(),
        }
    }

    fn name(c: &Command) -> &'static str {
        match c {
            Command::New { .. } => "NEW",
            Command::Key { .. } => "KEY",
            Command::Send { .. } => "SEND",
            Command::Recv { .. } => "RECV",
            Command::Ack { .. } => "ACK",
            Command::Del { .. } => "DEL",
            _ => "AUTRE",
        }
    }

    /// Commande directe (côté « contact » des tests).
    fn run(&mut self, command: Command, key: &AuthKey) -> Response {
        let nonce = self.relay.session_nonce();
        let mut s = SignedCommand::sign(command, key, &nonce);
        if s.needs_pow() {
            s = s.solve_pow(&nonce, self.relay.pow_bits()).unwrap();
        }
        self.relay.handle(&s, &nonce, HOUR)
    }
}

impl Network for FakeNet {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        if self.down {
            return Err(Unreachable);
        }
        self.seen.push(Self::name(&command));
        let nonce = self.relay.session_nonce();
        let mut s = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if s.needs_pow() {
            s = s.solve_pow(&nonce, self.relay.pow_bits()).unwrap();
        }
        Ok(self.relay.handle(&s, &nonce, HOUR))
    }

    fn prepare(
        &mut self,
        _relay: &RelayAddress,
        command: &Command,
    ) -> Result<Prepared, Unreachable> {
        if self.down {
            return Err(Unreachable);
        }
        let nonce = self.relay.session_nonce();
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.tickets.insert(ticket, (command.clone(), nonce));
        Ok(Prepared {
            ticket,
            nonce,
            pow_bits: self.relay.pow_bits(),
        })
    }

    fn submit(&mut self, ticket: u64, signed: &SignedCommand) -> Result<Response, Unreachable> {
        let (command, nonce) = self.tickets.remove(&ticket).ok_or(Unreachable)?;
        if self.down || signed.command() != &command {
            return Err(Unreachable);
        }
        self.seen.push(Self::name(&command));
        Ok(self.relay.handle(signed, &nonce, HOUR))
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new("relais.onion:5223").unwrap()
}

/// Une file réelle sur le relais simulé : graines du destinataire et de l'expéditeur.
struct Queue {
    recv_id: RecvId,
    send_id: SendId,
    recipient: [u8; 32],
    sender: [u8; 32],
}

fn queue(net: &mut FakeNet, n: u8) -> Queue {
    let (recipient, sender) = ([n; 32], [n.wrapping_add(100); 32]);
    let rk = AuthKey::from_seed(&mut recipient.clone());
    let Response::Ids { recv_id, send_id } = net.run(
        Command::New {
            recipient_pub: rk.public(),
            lifetime: QueueLifetime::Relay,
        },
        &rk,
    ) else {
        panic!()
    };
    let sk = AuthKey::from_seed(&mut sender.clone());
    let key = Command::Key {
        recv_id,
        sender_pub: sk.public(),
    };
    assert_eq!(net.run(key, &rk), Response::Ok);
    Queue {
        recv_id,
        send_id,
        recipient,
        sender,
    }
}

fn table(mode: Mode, recv: &[&Queue], send: &[&Queue]) -> Table {
    Table {
        mode,
        recv: recv
            .iter()
            .map(|q| RecvEntry {
                relay: relay(),
                recv_id: q.recv_id,
                seed: Seed::from_bytes(&q.recipient),
            })
            .collect(),
        send: send
            .iter()
            .map(|q| SendEntry {
                relay: relay(),
                send_id: q.send_id,
                seed: Seed::from_bytes(&q.sender),
            })
            .collect(),
    }
}

fn blob(b: u8) -> Blob {
    Blob::from_bytes(&[b; BLOB_LEN]).unwrap()
}

fn set(c: &mut Courier, net: &mut FakeNet, t: Table, now: u64) {
    assert_eq!(c.apply(net, Request::SetTable(t), now), Reply::Ok);
}

/// Avance l'horloge jusqu'au prochain créneau et l'exécute.
fn step(c: &mut Courier, net: &mut FakeNet, now: &mut u64) -> usize {
    *now += c.next_in_ms(*now).unwrap();
    c.tick(net, *now).received
}

/// Relève côté destinataire (hors facteur) : tous les blobs présents sur le relais.
fn drain(net: &mut FakeNet, q: &Queue) -> Vec<Blob> {
    let rk = AuthKey::from_seed(&mut q.recipient.clone());
    let mut out = Vec::new();
    while let Response::Msg { blob_id, blob } = net.run(Command::Recv { recv_id: q.recv_id }, &rk) {
        out.push(blob);
        let ack = Command::Ack {
            recv_id: q.recv_id,
            blob_id,
        };
        assert_eq!(net.run(ack, &rk), Response::Ok);
    }
    out
}

#[test]
fn an_empty_slot_sends_a_random_dummy_of_the_same_size() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[&q]), now);
    step(&mut c, &mut net, &mut now);
    let got = drain(&mut net, &q);
    assert_eq!(got.len(), 1, "un dépôt factice par créneau");
    assert_ne!(got[0], blob(0));
    assert_eq!(got[0].as_bytes().len(), BLOB_LEN);
}

#[test]
fn a_real_blob_leaves_exactly_once_at_the_next_slot_and_dummies_resume() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Balanced, &[], &[&q]), now);
    let enqueue = Request::Enqueue {
        send_id: q.send_id,
        blob: blob(7),
    };
    assert_eq!(c.apply(&mut net, enqueue, now), Reply::Ok);
    assert_eq!(
        net.seen,
        Vec::<&str>::new(),
        "rien ne part avant le créneau"
    );
    step(&mut c, &mut net, &mut now);
    step(&mut c, &mut net, &mut now);
    let got = drain(&mut net, &q);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0], blob(7));
    assert_ne!(got[1], blob(7), "le second créneau est factice");
    assert_eq!(c.pending_len(), 0);
}

/// Le rythme ne dépend pas de l'activité : mettre un message en attente ne déplace aucun créneau.
#[test]
fn enqueueing_never_moves_a_slot_in_discreet_or_balanced_mode() {
    for mode in [Mode::Discreet, Mode::Balanced] {
        let mut net = FakeNet::new();
        let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
        let mut c = Courier::new();
        set(&mut c, &mut net, table(mode, &[&b], &[&a]), 0);
        let before = c.next_in_ms(10).unwrap();
        for i in 0..5 {
            let r = c.apply(
                &mut net,
                Request::Enqueue {
                    send_id: a.send_id,
                    blob: blob(i),
                },
                10,
            );
            assert_eq!(r, Reply::Ok);
        }
        assert_eq!(c.next_in_ms(10).unwrap(), before);
    }
}

/// Réseau qui accepte tout sans rien faire (mesure du rythme seul).
struct Null;

impl Network for Null {
    fn request(
        &mut self,
        _: &RelayAddress,
        _: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        Ok(Response::Ok)
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
}

#[test]
fn slot_gaps_follow_the_mode_average() {
    for (mode, mean) in [(Mode::Discreet, 300_000.0), (Mode::Balanced, 60_000.0)] {
        let mut net = FakeNet::new();
        let q = queue(&mut net, 1);
        let mut c = Courier::new();
        let mut now = 0u64;
        set(&mut c, &mut net, table(mode, &[], &[&q]), now);
        let n = 10_000;
        for _ in 0..n {
            now += c.next_in_ms(now).unwrap();
            c.tick(&mut Null, now);
        }
        let avg = f64::from(u32::try_from(now / 1000).unwrap()) * 1000.0 / f64::from(n);
        assert!((avg - mean).abs() < mean * 0.05, "{mode:?} : moyenne {avg}");
    }
}

#[test]
fn fast_mode_sends_immediately_and_never_sends_dummies() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Fast, &[], &[&q]), 0);
    assert_eq!(c.next_in_ms(0), None, "aucun créneau de dépôt à vide");
    let enqueue = Request::Enqueue {
        send_id: q.send_id,
        blob: blob(3),
    };
    assert_eq!(c.apply(&mut net, enqueue, 5), Reply::Ok);
    assert_eq!(c.next_in_ms(5), Some(0));
    c.tick(&mut net, 5);
    assert_eq!(drain(&mut net, &q), vec![blob(3)]);
    assert_eq!(c.next_in_ms(5), None);
}

#[test]
fn collected_blobs_are_acknowledged_at_the_relay_and_kept_encrypted_until_unlock() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let sk = AuthKey::from_seed(&mut q.sender.clone());
    for i in 0..3 {
        let send = Command::Send {
            send_id: q.send_id,
            blob: blob(i),
        };
        assert_eq!(net.run(send, &sk), Response::Ok);
    }
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
    assert_eq!(step(&mut c, &mut net, &mut now), 3);
    assert_eq!(net.relay.total_blobs(), 0, "acquittés auprès du relais");
    assert_eq!(c.inbox_len(), 3);
    for i in 0..3 {
        let Reply::Msg { blob_id, blob: got } =
            c.apply(&mut net, Request::Recv { recv_id: q.recv_id }, now)
        else {
            panic!()
        };
        assert_eq!(got, blob(i), "ordre conservé, blob intact");
        let ack = Request::Ack {
            recv_id: q.recv_id,
            blob_id,
        };
        assert_eq!(c.apply(&mut net, ack, now), Reply::Ok);
    }
    assert_eq!(
        c.apply(&mut net, Request::Recv { recv_id: q.recv_id }, now),
        Reply::Empty
    );
}

#[test]
fn at_most_a_few_blobs_are_collected_per_slot() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let sk = AuthKey::from_seed(&mut q.sender.clone());
    for i in 0..10 {
        let send = Command::Send {
            send_id: q.send_id,
            blob: blob(i),
        };
        net.run(send, &sk);
    }
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
    assert_eq!(step(&mut c, &mut net, &mut now), DRAIN_PER_SLOT);
}

/// Réseau qui rend sans fin des blobs neufs (relais qui inonde une file).
struct Flood {
    recvs: usize,
    n: u64,
}

impl Network for Flood {
    fn request(
        &mut self,
        _: &RelayAddress,
        c: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        Ok(match c {
            Command::Recv { .. } => {
                self.recvs += 1;
                self.n += 1;
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&self.n.to_be_bytes());
                Response::Msg {
                    blob_id: BlobId::from_bytes(id),
                    blob: blob(1),
                }
            }
            _ => Response::Ok,
        })
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
}

/// Plafond B : au-delà de 512 blobs gardés pour une conversation, la file n'est plus relevée (et rien
/// n'est effacé).
#[test]
fn a_full_inbox_stops_polling_that_queue_without_deleting_anything() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Balanced, &[&q], &[]), now);
    let mut flood = Flood { recvs: 0, n: 0 };
    for _ in 0..(MAX_INBOX_PER_QUEUE / DRAIN_PER_SLOT + 10) {
        now += c.next_in_ms(now).unwrap();
        c.tick(&mut flood, now);
    }
    assert_eq!(c.inbox_len(), MAX_INBOX_PER_QUEUE);
    assert_eq!(
        flood.recvs, MAX_INBOX_PER_QUEUE,
        "plus aucune relève une fois plein"
    );
}

#[test]
fn a_refused_poll_is_reported_as_a_lost_queue() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let rk = AuthKey::from_seed(&mut q.recipient.clone());
    assert_eq!(
        net.run(Command::Del { recv_id: q.recv_id }, &rk),
        Response::Ok
    );
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
    step(&mut c, &mut net, &mut now);
    assert_eq!(
        c.apply(&mut net, Request::Recv { recv_id: q.recv_id }, now),
        Reply::Lost
    );
}

#[test]
fn an_unreachable_relay_keeps_the_blob_for_the_next_slot() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[&q]), now);
    let enqueue = Request::Enqueue {
        send_id: q.send_id,
        blob: blob(9),
    };
    c.apply(&mut net, enqueue, now);
    net.down = true;
    step(&mut c, &mut net, &mut now);
    assert_eq!(c.pending_len(), 1);
    net.down = false;
    step(&mut c, &mut net, &mut now);
    assert_eq!(drain(&mut net, &q), vec![blob(9)]);
}

#[test]
fn queues_outside_the_table_are_refused() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[]), 0);
    let enqueue = Request::Enqueue {
        send_id: q.send_id,
        blob: blob(1),
    };
    assert_eq!(c.apply(&mut net, enqueue, 0), Reply::Refused);
    assert_eq!(
        c.apply(&mut net, Request::Recv { recv_id: q.recv_id }, 0),
        Reply::Refused
    );
}

#[test]
fn outbox_is_bounded_per_queue() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[&q]), 0);
    for _ in 0..MAX_PENDING_PER_QUEUE {
        let r = c.apply(
            &mut net,
            Request::Enqueue {
                send_id: q.send_id,
                blob: blob(1),
            },
            0,
        );
        assert_eq!(r, Reply::Ok);
    }
    let r = c.apply(
        &mut net,
        Request::Enqueue {
            send_id: q.send_id,
            blob: blob(1),
        },
        0,
    );
    assert_eq!(r, Reply::Full);
}

/// Suppression d'un contact : retirer ses files de la table détruit ses blobs en attente et relevés.
#[test]
fn removing_a_queue_from_the_table_destroys_its_blobs() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let sk = AuthKey::from_seed(&mut b.sender.clone());
    net.run(
        Command::Send {
            send_id: b.send_id,
            blob: blob(5),
        },
        &sk,
    );
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[&b], &[&a]), now);
    c.apply(
        &mut net,
        Request::Enqueue {
            send_id: a.send_id,
            blob: blob(4),
        },
        now,
    );
    while c.inbox_len() == 0 {
        step(&mut c, &mut net, &mut now);
    }
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[]), now);
    assert_eq!((c.inbox_len(), c.pending_len()), (0, 0));
    assert_eq!(c.next_in_ms(now), None);
}

#[test]
fn take_pending_returns_waiting_blobs_in_order_in_bounded_batches() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[&q]), 0);
    let n = MAX_TAKEN + 3;
    for i in 0..n {
        c.apply(
            &mut net,
            Request::Enqueue {
                send_id: q.send_id,
                blob: blob(u8::try_from(i).unwrap()),
            },
            0,
        );
    }
    let take = || Request::TakePending { send_id: q.send_id };
    let Reply::Blobs(first) = c.apply(&mut net, take(), 0) else {
        panic!()
    };
    let Reply::Blobs(second) = c.apply(&mut net, take(), 0) else {
        panic!()
    };
    assert_eq!(first.len(), MAX_TAKEN);
    assert_eq!(second.len(), 3);
    assert_eq!(first[0], blob(0));
    assert_eq!(second[2], blob(u8::try_from(n - 1).unwrap()));
    assert_eq!(c.apply(&mut net, take(), 0), Reply::Blobs(vec![]));
}

/// Commande signée par le processus principal : le facteur prépare la session, le principal signe avec
/// le nonce reçu, le facteur soumet.
#[test]
fn commands_signed_by_the_main_process_go_through_prepare_and_submit() {
    let mut net = FakeNet::new();
    let mut c = Courier::new();
    let key = AuthKey::from_seed(&mut [42; 32]);
    let command = Command::New {
        recipient_pub: key.public(),
        lifetime: QueueLifetime::Relay,
    };
    let prepare = Request::Prepare {
        relay: relay(),
        command: command.clone(),
    };
    let Reply::Prepared {
        ticket,
        nonce,
        pow_bits,
    } = c.apply(&mut net, prepare, 0)
    else {
        panic!()
    };
    let signed = SignedCommand::sign(command, &key, &nonce)
        .solve_pow(&nonce, pow_bits)
        .unwrap();
    let r = c.apply(&mut net, Request::Submit { ticket, signed }, 0);
    assert!(matches!(r, Reply::Response(Response::Ids { .. })), "{r:?}");
    net.down = true;
    let again = Request::Prepare {
        relay: relay(),
        command: Command::Del {
            recv_id: RecvId::from_bytes([0; 32]),
        },
    };
    assert_eq!(c.apply(&mut net, again, 0), Reply::Unreachable);
}

#[test]
fn invalid_messages_are_refused_without_any_effect() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[&q]), 0);
    let saved = c.save().unwrap();
    for garbage in [&b""[..], &[1u8], &[1, 99], &[2, 1], &[1, 1, 0, 0]] {
        assert_eq!(
            Reply::decode(&c.handle(&mut net, garbage, 0)).unwrap(),
            Reply::Refused
        );
    }
    assert_eq!(*c.save().unwrap(), *saved);
    assert!(net.seen.is_empty());
}

/// Ajout 4 : l'état enregistré ne contient aucun horodatage (ni des créneaux, ni des dépôts) : il est
/// identique quel que soit le moment de l'enregistrement et après des créneaux qui ne changent rien.
#[test]
fn saved_state_contains_no_time_and_round_trips() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let sk = AuthKey::from_seed(&mut b.sender.clone());
    net.run(
        Command::Send {
            send_id: b.send_id,
            blob: blob(5),
        },
        &sk,
    );
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, table(Mode::Balanced, &[&b], &[&a]), now);
    c.apply(
        &mut net,
        Request::Enqueue {
            send_id: a.send_id,
            blob: blob(4),
        },
        now,
    );
    let first = c.save().unwrap();
    // Créneaux de relève à vide et de dépôt factice : aucun changement d'état enregistré.
    net.down = true;
    for _ in 0..20 {
        step(&mut c, &mut net, &mut now);
    }
    assert_eq!(*c.save().unwrap(), *first, "rien ne dépend du temps");

    let loaded = Courier::load(&first, 77).unwrap();
    assert_eq!(*loaded.save().unwrap(), *first);
    assert_eq!(loaded.mode(), Mode::Balanced);
    assert!(
        loaded.next_in_ms(77).is_some(),
        "créneaux retirés au chargement"
    );

    // Décodage strict.
    assert!(Courier::load(&first[..first.len() - 1], 0).is_err());
    let mut longer = first.to_vec();
    longer.push(0);
    assert!(Courier::load(&longer, 0).is_err());
    let mut version = first.to_vec();
    version[0] = 9;
    assert!(Courier::load(&version, 0).is_err());
}

/// L'enregistrement de l'état ne révèle pas quels créneaux portaient un vrai blob : chaque créneau
/// (dépôt réel ou factice, relève pleine ou vide, réseau joignable ou non) demande un enregistrement, et
/// rien d'autre que les requêtes du principal n'en demande. Ainsi les dates d'écriture du fichier (que
/// le système de fichiers note) suivent le rythme des créneaux, jamais celui des vrais messages.
#[test]
fn every_slot_and_only_slots_or_requests_ask_for_a_save() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, table(Mode::Balanced, &[&b], &[&a]), now);
    assert!(
        c.take_dirty(),
        "une requête du principal demande un enregistrement"
    );
    assert!(!c.take_dirty());
    c.apply(
        &mut net,
        Request::Enqueue {
            send_id: a.send_id,
            blob: blob(4),
        },
        now,
    );
    assert!(c.take_dirty());
    for i in 0..40 {
        net.down = i % 3 == 0;
        assert!(!c.take_dirty(), "aucun enregistrement hors créneau");
        step(&mut c, &mut net, &mut now);
        assert!(c.take_dirty(), "chaque créneau demande un enregistrement");
    }
    // Pas de créneau échu : rien.
    c.tick(&mut net, now);
    assert!(!c.take_dirty());
}

/// Réveil UnifiedPush (option, désactivée par défaut) : le facteur relève une fois chaque file de
/// réception, avec les mêmes bornes qu'un créneau, sans déplacer les créneaux prévus ni rien déposer.
#[test]
fn a_wake_collects_every_queue_once_without_moving_slots() {
    let mut net = FakeNet::new();
    let (a, b, out) = (queue(&mut net, 1), queue(&mut net, 2), queue(&mut net, 3));
    for q in [&a, &b] {
        let sk = AuthKey::from_seed(&mut q.sender.clone());
        for i in 0..10 {
            net.run(
                Command::Send {
                    send_id: q.send_id,
                    blob: blob(i),
                },
                &sk,
            );
        }
    }
    let mut c = Courier::new();
    let now = 1_000;
    set(
        &mut c,
        &mut net,
        table(Mode::Discreet, &[&a, &b], &[&out]),
        now,
    );
    c.take_dirty();
    let before = c.next_in_ms(now);
    let sends = net.seen.iter().filter(|c| **c == "SEND").count();
    assert_eq!(c.collect_now(&mut net), 2 * DRAIN_PER_SLOT);
    assert_eq!(c.inbox_len(), 2 * DRAIN_PER_SLOT);
    assert_eq!(c.next_in_ms(now), before, "créneaux inchangés");
    let after = net.seen.iter().filter(|c| **c == "SEND").count();
    assert_eq!(after, sends, "aucun dépôt");
    assert!(c.take_dirty());
}

/// Mesures de l'écran de debug (test de 24 h, docs/DEVICE_TESTING.md) : chaque appel à `tick` dit s'il a
/// exécuté un créneau, et le facteur donne le nombre de créneaux attendus par heure pour le rythme.
#[test]
fn ticks_report_fired_slots_and_the_expected_hourly_rate() {
    let mut net = FakeNet::new();
    let (a, b, out) = (queue(&mut net, 1), queue(&mut net, 2), queue(&mut net, 3));
    let mut c = Courier::new();
    let now = 1_000;
    set(
        &mut c,
        &mut net,
        table(Mode::Discreet, &[&a, &b], &[&out]),
        now,
    );
    // Discret : 2 files de réception (150 s) + 1 de dépôt (300 s) = 24 + 24 + 12 par heure.
    assert_eq!(c.expected_slots_per_hour(), 60);
    let wait = c.next_in_ms(now).unwrap();
    assert!(
        !c.tick(&mut net, now + wait - 1).fired || wait == 0,
        "rien d'échu"
    );
    assert!(c.tick(&mut net, now + wait).fired);
    set(
        &mut c,
        &mut net,
        table(Mode::Balanced, &[&a, &b], &[&out]),
        now,
    );
    assert_eq!(c.expected_slots_per_hour(), 120 + 120 + 60);
    // Rapide : dépôts à la demande, seules les relèves sont attendues.
    set(&mut c, &mut net, table(Mode::Fast, &[&a, &b], &[&out]), now);
    assert_eq!(c.expected_slots_per_hour(), 240);
}
