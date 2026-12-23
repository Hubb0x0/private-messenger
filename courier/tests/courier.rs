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
    CATCH_UP_EXCHANGES, EXCHANGES_PER_SLOT, LATE_MS, MAX_INBOX_PER_QUEUE, MAX_PENDING_PER_QUEUE,
    Network, Prepared, Unreachable,
};
use pm_courier::ipc::MAX_TAKEN;
use pm_courier::{
    Courier, Mode, Pace, RecvEntry, Reply, Request, Seed, SendEntry, SpareEntry, SpareIds, Table,
};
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
    /// Files relevées, dans l'ordre (pour mesurer le rythme de chaque file).
    recvs: Vec<RecvId>,
    /// Acquittement porté par chaque relève, dans l'ordre.
    acks: Vec<Option<BlobId>>,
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
            recvs: Vec::new(),
            acks: Vec::new(),
        }
    }

    fn name(c: &Command) -> &'static str {
        match c {
            Command::New { .. } => "NEW",
            Command::Key { .. } => "KEY",
            Command::Send { .. } => "SEND",
            Command::Recv { .. } => "RECV",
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
        // Relèves notées même réseau coupé : seul le rythme du facteur compte pour ces mesures.
        if let Command::Recv { recv_id, ack } = &command {
            self.recvs.push(*recv_id);
            self.acks.push(*ack);
        }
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
                fast: false,
            })
            .collect(),
        send: send
            .iter()
            .map(|q| SendEntry {
                relay: relay(),
                send_id: q.send_id,
                seed: Seed::from_bytes(&q.sender),
                pace: Pace::General,
                previous: Vec::new(),
            })
            .collect(),
        ..Table::default()
    }
}

fn blob(b: u8) -> Blob {
    Blob::from_bytes(&[b; BLOB_LEN]).unwrap()
}

fn set(c: &mut Courier, net: &mut FakeNet, t: Table, now: u64) {
    assert_eq!(c.apply(net, Request::SetTable(t), now), Reply::Ok);
}

/// Avance l'horloge jusqu'au prochain créneau et l'exécute en entier, comme le service : un échange
/// par appel à `tick`, l'état étant enregistré après chacun.
fn step(c: &mut Courier, net: &mut dyn Network, now: &mut u64) -> usize {
    *now += c.next_in_ms(*now).unwrap();
    let mut received = c.tick(net, *now).received;
    c.save().unwrap();
    while c.mid_slot() {
        let t = c.tick(net, *now);
        assert!(!t.fired, "la suite d'un créneau n'est pas un créneau");
        received += t.received;
        c.save().unwrap();
    }
    received
}

/// Relève côté destinataire (hors facteur) : tous les blobs présents sur le relais.
fn drain(net: &mut FakeNet, q: &Queue) -> Vec<Blob> {
    let rk = AuthKey::from_seed(&mut q.recipient.clone());
    let mut out = Vec::new();
    while let Response::Msg { blob_id, blob } = net.run(
        Command::Recv {
            recv_id: q.recv_id,
            ack: None,
        },
        &rk,
    ) {
        out.push(blob);
        let ack = Command::Recv {
            recv_id: q.recv_id,
            ack: Some(blob_id),
        };
        net.run(ack, &rk);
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

/// Rythme par conversation : dans une table en Discret, une file marquée Rapide dépose tout de suite
/// et n'envoie jamais de factice ; la file Discrète voisine garde ses créneaux et ses factices.
#[test]
fn a_fast_conversation_sends_at_once_without_dummies_among_discreet_ones() {
    let mut net = FakeNet::new();
    let (fast, slow) = (queue(&mut net, 1), queue(&mut net, 2));
    let mut t = table(Mode::Discreet, &[], &[&fast, &slow]);
    t.send[0].pace = Pace::Fast;
    let mut c = Courier::new();
    set(&mut c, &mut net, t, 0);
    let enqueue = Request::Enqueue {
        send_id: fast.send_id,
        blob: blob(7),
    };
    assert_eq!(c.apply(&mut net, enqueue, 5), Reply::Ok);
    assert_eq!(
        c.next_in_ms(5),
        Some(0),
        "dépôt immédiat pour la file Rapide"
    );
    c.tick(&mut net, 5);
    assert_eq!(drain(&mut net, &fast), vec![blob(7)]);
    // Six heures : la file Discrète reçoit ses factices (72 créneaux attendus), la file Rapide rien.
    let mut now = 5u64;
    while now < 6 * 3_600_000 {
        step(&mut c, &mut net, &mut now);
    }
    let dummies = drain(&mut net, &slow).len();
    assert!(
        (40..=110).contains(&dummies),
        "factices de la file Discrète : {dummies}"
    );
    assert_eq!(
        drain(&mut net, &fast),
        vec![],
        "aucun factice sur la file Rapide"
    );
    assert_eq!(
        c.expected_slots_per_hour(),
        12,
        "seule la file Discrète a des créneaux de dépôt"
    );
}

/// Passer une conversation en Rapide (ou l'en sortir) ne déplace pas les créneaux des autres files.
#[test]
fn switching_one_conversation_never_moves_the_slots_of_the_others() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let with = |fast: bool| {
        let mut t = table(Mode::Discreet, &[], &[&a, &b]);
        t.send[0].pace = if fast { Pace::Fast } else { Pace::General };
        t
    };
    let mut c = Courier::new();
    // `a` en Rapide et vide : aucun créneau pour elle, le prochain créneau est celui de `b`.
    set(&mut c, &mut net, with(true), 0);
    let slot_of_b = c.next_in_ms(0).unwrap();
    for _ in 0..20 {
        set(&mut c, &mut net, with(false), 0);
        assert!(c.next_in_ms(0).unwrap() <= slot_of_b);
        set(&mut c, &mut net, with(true), 0);
        assert_eq!(c.next_in_ms(0), Some(slot_of_b), "le créneau de b a bougé");
    }
}

/// Une file à relever marquée Rapide est relevée toutes les 30 s en moyenne, les autres toutes les
/// 2 min 30.
#[test]
fn a_fast_conversation_is_collected_every_thirty_seconds_on_average() {
    let mut net = FakeNet::new();
    let (fast, slow) = (queue(&mut net, 1), queue(&mut net, 2));
    let mut t = table(Mode::Discreet, &[&fast, &slow], &[]);
    t.recv[0].fast = true;
    let mut c = Courier::new();
    set(&mut c, &mut net, t, 0);
    assert_eq!(c.expected_slots_per_hour(), 120 + 24);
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
    // Deux échanges par créneau, un blob au plus par échange ; chaque blob est acquitté par la relève
    // suivante : le dernier reçu d'un créneau reste au relais jusqu'au créneau d'après.
    assert_eq!(step(&mut c, &mut net, &mut now), 2);
    assert_eq!(net.relay.total_blobs(), 2);
    assert_eq!(step(&mut c, &mut net, &mut now), 1);
    assert_eq!(net.relay.total_blobs(), 0, "acquittés auprès du relais");
    assert_eq!(c.inbox_len(), 3);
    assert_eq!(net.acks.len(), 4);
    assert_eq!(net.acks[0], None);
    assert!(net.acks[1..].iter().all(Option::is_some));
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

/// RT-18 (attaque) : un observateur réseau compte les échanges de chaque créneau de relève. Avant la
/// correction, une relève qui trouvait un blob en faisait trois (RECV, ACK, RECV) et une relève vide un
/// seul : chez le destinataire, les créneaux « longs » suivaient les dépôts de l'expéditeur et reliaient
/// les deux appareils. Désormais tout créneau fait exactement [`EXCHANGES_PER_SLOT`] relèves, que la file
/// soit vide, contienne un blob ou en déborde, et rien d'autre.
#[test]
fn rt18_a_collection_slot_has_the_same_shape_whatever_the_queue_holds() {
    for waiting in [0u8, 1, 2, 3, 10] {
        let mut net = FakeNet::new();
        let q = queue(&mut net, 1);
        let sk = AuthKey::from_seed(&mut q.sender.clone());
        for i in 0..waiting {
            let send = Command::Send {
                send_id: q.send_id,
                blob: blob(i),
            };
            net.run(send, &sk);
        }
        let mut c = Courier::new();
        let mut now = 0;
        set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
        let mut collected = 0;
        for slot in 0..8 {
            net.seen.clear();
            collected += step(&mut c, &mut net, &mut now);
            assert_eq!(
                net.seen,
                vec!["RECV"; usize::from(EXCHANGES_PER_SLOT)],
                "{waiting} blobs en attente, créneau {slot}"
            );
        }
        assert_eq!(
            collected,
            usize::from(waiting),
            "tout finit par être relevé"
        );
    }
    assert_eq!(EXCHANGES_PER_SLOT, 2, "décision du propriétaire (A2)");
}

/// Un blob n'est acquitté auprès du relais qu'une fois l'état qui le contient rendu pour enregistrement :
/// sans enregistrement entre deux échanges, le relais rend le même blob (non rangé deux fois) au lieu
/// d'en perdre un sur un arrêt brutal. La forme du créneau ne change pas pour autant.
#[test]
fn a_blob_is_acknowledged_only_after_the_state_was_saved() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let sk = AuthKey::from_seed(&mut q.sender.clone());
    for i in 0..3 {
        let send = Command::Send {
            send_id: q.send_id,
            blob: blob(i),
        };
        net.run(send, &sk);
    }
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
    // Créneau entier sans aucun enregistrement.
    now += c.next_in_ms(now).unwrap();
    assert_eq!(c.tick(&mut net, now).received, 1);
    assert!(c.mid_slot());
    assert_eq!(
        c.next_in_ms(now),
        Some(0),
        "la suite du créneau est immédiate"
    );
    assert_eq!(c.tick(&mut net, now).received, 0, "même blob rendu");
    assert!(!c.mid_slot());
    assert_eq!(net.acks, vec![None, None]);
    assert_eq!(net.relay.total_blobs(), 3, "rien d'acquitté");
    assert_eq!(c.inbox_len(), 1);
    // Arrêt brutal ici : l'état jamais enregistré est perdu, le blob est toujours au relais.
    // Avec enregistrement : l'acquittement part à la relève suivante, et survit à un redémarrage.
    let saved = c.save().unwrap();
    let mut c = Courier::load(&saved, now).unwrap();
    assert_eq!(*c.save().unwrap(), *saved);
    now += c.next_in_ms(now).unwrap();
    assert_eq!(c.tick(&mut net, now).received, 1);
    assert!(net.acks[2].is_some(), "acquittement relu de l'état");
    assert_eq!(net.relay.total_blobs(), 2);
    // Le principal a déjà lu et retiré le blob : s'il est rendu à nouveau, il n'est pas rangé.
    let Reply::Msg { blob_id, .. } = c.apply(&mut net, Request::Recv { recv_id: q.recv_id }, now)
    else {
        panic!()
    };
    let ack = Request::Ack {
        recv_id: q.recv_id,
        blob_id,
    };
    c.apply(&mut net, ack, now);
    let held = c.inbox_len();
    while c.mid_slot() {
        assert_eq!(c.tick(&mut net, now).received, 0);
    }
    assert_eq!(c.inbox_len(), held);
}

/// Rattrapage : après un redémarrage du facteur, ou un créneau exécuté avec plus d'une heure de retard
/// (processus suspendu), le premier créneau de chaque file fait un nombre d'échanges plus grand mais
/// fixe, indépendant du contenu de la file ; l'arrêt du facteur est de toute façon visible du réseau.
#[test]
fn catch_up_after_an_interruption_has_a_fixed_shape_too() {
    for waiting in [0u8, 3, 20] {
        let mut net = FakeNet::new();
        let q = queue(&mut net, 1);
        let sk = AuthKey::from_seed(&mut q.sender.clone());
        let mut c = Courier::new();
        let mut now = 0;
        set(&mut c, &mut net, table(Mode::Discreet, &[&q], &[]), now);
        step(&mut c, &mut net, &mut now);
        for i in 0..waiting {
            let send = Command::Send {
                send_id: q.send_id,
                blob: blob(i),
            };
            net.run(send, &sk);
        }
        // Redémarrage.
        let mut c = Courier::load(&c.save().unwrap(), now).unwrap();
        net.seen.clear();
        let got = step(&mut c, &mut net, &mut now);
        assert_eq!(net.seen, vec!["RECV"; usize::from(CATCH_UP_EXCHANGES)]);
        assert_eq!(got, usize::from(waiting.min(CATCH_UP_EXCHANGES)));
        // Créneau suivant : forme normale.
        net.seen.clear();
        step(&mut c, &mut net, &mut now);
        assert_eq!(net.seen, vec!["RECV"; usize::from(EXCHANGES_PER_SLOT)]);
        // Créneau très en retard : rattrapage, une fois.
        now += c.next_in_ms(now).unwrap() + LATE_MS;
        net.seen.clear();
        c.tick(&mut net, now);
        c.save().unwrap();
        while c.mid_slot() {
            c.tick(&mut net, now);
            c.save().unwrap();
        }
        assert_eq!(net.seen, vec!["RECV"; usize::from(CATCH_UP_EXCHANGES)]);
        net.seen.clear();
        step(&mut c, &mut net, &mut now);
        assert_eq!(net.seen, vec!["RECV"; usize::from(EXCHANGES_PER_SLOT)]);
    }
}

/// Réseau qui rend sans fin des blobs neufs (relais qui inonde une file).
struct Flood {
    recvs: usize,
    acks: usize,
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
            Command::Recv { ack, .. } => {
                self.recvs += 1;
                self.acks += usize::from(ack.is_some());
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

/// Plafond B : au-delà de 512 blobs gardés pour une conversation, plus rien n'est pris de la file (et
/// rien n'est effacé ni acquitté). Depuis A2 les échanges continuent, pour que le créneau garde sa forme
/// (RT-18) : le blob rendu par le relais est écarté sans acquittement, le relais le rendra plus tard.
#[test]
fn a_full_inbox_takes_nothing_more_from_that_queue_and_deletes_nothing() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, table(Mode::Balanced, &[&q], &[]), now);
    let mut flood = Flood {
        recvs: 0,
        acks: 0,
        n: 0,
    };
    let slots = MAX_INBOX_PER_QUEUE / usize::from(EXCHANGES_PER_SLOT) + 10;
    for _ in 0..slots {
        step(&mut c, &mut flood, &mut now);
    }
    assert_eq!(c.inbox_len(), MAX_INBOX_PER_QUEUE);
    assert_eq!(
        flood.recvs,
        slots * usize::from(EXCHANGES_PER_SLOT),
        "la forme des créneaux ne change pas une fois plein"
    );
    assert_eq!(
        flood.acks, MAX_INBOX_PER_QUEUE,
        "seuls les blobs gardés sont acquittés"
    );
    // Le principal vide l'entrée : la relève reprend.
    while let Reply::Msg { blob_id, .. } =
        c.apply(&mut flood, Request::Recv { recv_id: q.recv_id }, now)
    {
        let ack = Request::Ack {
            recv_id: q.recv_id,
            blob_id,
        };
        c.apply(&mut flood, ack, now);
    }
    assert_eq!(
        step(&mut c, &mut flood, &mut now),
        usize::from(EXCHANGES_PER_SLOT)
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

    let mut loaded = Courier::load(&first, 77).unwrap();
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
/// réception, avec la même forme qu'un créneau, sans déplacer les créneaux prévus ni rien déposer.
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
    net.seen.clear();
    // Premier échange de chaque file tout de suite ; la suite après enregistrement, par `tick`.
    assert_eq!(c.collect_now(&mut net).received, 2);
    c.save().unwrap();
    while c.mid_slot() {
        assert_eq!(c.next_in_ms(now), Some(0));
        let t = c.tick(&mut net, now);
        assert!(!t.fired);
        c.save().unwrap();
    }
    let per_queue = usize::from(EXCHANGES_PER_SLOT);
    assert_eq!(net.seen, vec!["RECV"; 2 * per_queue]);
    assert_eq!(c.inbox_len(), 2 * per_queue);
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

const H: u64 = 3_600_000;

fn spare(n: u8) -> (SpareEntry, AuthKey) {
    let sender = AuthKey::from_seed(&mut [n.wrapping_add(100); 32]);
    let e = SpareEntry {
        relay: relay(),
        seed: Seed::from_bytes(&[n; 32]),
        sender_pub: sender.public(),
        lifetime: QueueLifetime::Relay,
        urgent: false,
    };
    (e, sender)
}

fn spares(c: &mut Courier, net: &mut FakeNet, now: u64) -> Vec<SpareIds> {
    match c.apply(net, Request::Spares, now) {
        Reply::Spares(s) => s,
        other => panic!("{other:?}"),
    }
}

/// RT-17 : chaque file de réserve est créée par le facteur (NEW puis KEY, signés par sa graine) à un
/// instant aléatoire qui lui est propre, loin du déverrouillage ; seuls ses identifiants reviennent au
/// principal ; elle est ensuite relevée comme les autres.
#[test]
fn spares_are_created_at_random_times_of_their_own_and_only_ids_go_back() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    // 60 tirages : la moyenne de 20 tirages exponentiels sortait de [H/2, 2H] par hasard environ
    // une fois sur 300 (DECISIONS.md) ; avec 60, moins d'une fois sur un million.
    let n: u8 = 60;
    let entries: Vec<(SpareEntry, AuthKey)> = (0..n).map(|i| spare(i + 10)).collect();
    let mut t = table(Mode::Discreet, &[&a], &[]);
    t.spares = entries.iter().map(|(e, _)| e.clone()).collect();
    t.renew_mean_ms = H;
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, t, now);
    assert!(spares(&mut c, &mut net, now).is_empty());
    assert!(
        !net.seen.contains(&"NEW"),
        "rien n'est créé à la remise de la table"
    );

    let mut created_at: Vec<u64> = Vec::new();
    while created_at.len() < usize::from(n) {
        step(&mut c, &mut net, &mut now);
        let k = spares(&mut c, &mut net, now).len();
        while created_at.len() < k {
            created_at.push(now - 1_000);
        }
        assert!(
            now < 1_000 + 40 * H,
            "toutes les réserves finissent par être créées"
        );
    }
    // Instants propres à chaque réserve : jamais deux dans le même créneau, moyenne proche de 1 h.
    let mut sorted = created_at.clone();
    sorted.dedup();
    assert_eq!(sorted.len(), created_at.len(), "un instant par réserve");
    let mean = created_at.iter().sum::<u64>() / u64::from(n);
    assert!((H / 2..2 * H).contains(&mean), "moyenne {mean} ms");
    assert_eq!(
        net.seen.iter().filter(|s| **s == "NEW").count(),
        usize::from(n)
    );
    assert_eq!(
        net.seen.iter().filter(|s| **s == "KEY").count(),
        usize::from(n)
    );

    // Seuls les identifiants reviennent (aucune graine dans la réponse).
    let ids = spares(&mut c, &mut net, now);
    let bytes = Reply::Spares(ids.clone()).encode().unwrap();
    for (e, _) in &entries {
        assert!(ids.iter().any(|s| s.recipient_pub == e.recipient_pub()));
    }
    for i in 0..n {
        let raw = [i + 10; 32];
        assert!(!bytes.windows(32).any(|w| w == raw), "graine absente");
    }

    // La réserve est prête : le contact (clé d'expéditeur annoncée) y dépose, le facteur la relève.
    let (e, sender) = &entries[0];
    let s = ids
        .iter()
        .find(|s| s.recipient_pub == e.recipient_pub())
        .unwrap();
    let send = Command::Send {
        send_id: s.send_id,
        blob: blob(9),
    };
    assert_eq!(net.run(send, sender), Response::Ok);
    let mut got = None;
    for _ in 0..10_000 {
        step(&mut c, &mut net, &mut now);
        if let Reply::Msg { blob, .. } =
            c.apply(&mut net, Request::Recv { recv_id: s.recv_id }, now)
        {
            got = Some(blob);
            break;
        }
    }
    assert_eq!(got, Some(blob(9)));
}

/// RT-17 : une réserve créée survit au redémarrage du facteur ; une réserve retirée de la table (ou
/// adoptée, donc passée dans les files à relever) n'est plus listée.
#[test]
fn created_spares_survive_a_restart_and_follow_the_table() {
    let mut net = FakeNet::new();
    let (e, _) = spare(50);
    let mut t = table(Mode::Balanced, &[], &[]);
    t.spares = vec![e.clone()];
    t.renew_mean_ms = 60_000;
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, t.clone(), now);
    while spares(&mut c, &mut net, now).is_empty() {
        step(&mut c, &mut net, &mut now);
    }
    let ids = spares(&mut c, &mut net, now);
    let saved = c.save().unwrap();
    let mut loaded = Courier::load(&saved, 5).unwrap();
    assert_eq!(spares(&mut loaded, &mut net, 5), ids);
    assert_eq!(*loaded.save().unwrap(), *saved);

    // Adoptée : la file passe dans les files à relever, la demande de réserve disparaît.
    let mut adopted = table(Mode::Balanced, &[], &[]);
    adopted.recv = vec![RecvEntry {
        relay: relay(),
        recv_id: ids[0].recv_id,
        seed: e.seed.clone(),
        fast: false,
    }];
    set(&mut loaded, &mut net, adopted, 6);
    assert!(spares(&mut loaded, &mut net, 6).is_empty());
    assert_eq!(
        loaded.apply(
            &mut net,
            Request::Recv {
                recv_id: ids[0].recv_id
            },
            6
        ),
        Reply::Empty
    );
    // Abandonnée : plus rien.
    set(&mut loaded, &mut net, Table::default(), 7);
    assert_eq!(
        loaded.apply(
            &mut net,
            Request::Recv {
                recv_id: ids[0].recv_id
            },
            7
        ),
        Reply::Refused
    );
}

/// RT-17 : une file retirée est vidée puis détruite par le facteur à un instant aléatoire (pas au
/// déverrouillage) ; aucun blob n'est perdu ; ensuite sa relève répond « perdue ».
#[test]
fn a_retired_queue_is_drained_then_deleted_at_a_random_time() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    let sk = AuthKey::from_seed(&mut a.sender.clone());
    for i in 0..10 {
        let send = Command::Send {
            send_id: a.send_id,
            blob: blob(i),
        };
        assert_eq!(net.run(send, &sk), Response::Ok);
    }
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, table(Mode::Discreet, &[&a], &[]), now);
    let unknown = RecvId::from_bytes([77; 32]);
    assert_eq!(
        c.apply(&mut net, Request::Retire { recv_id: unknown }, now),
        Reply::Refused
    );
    assert_eq!(
        c.apply(&mut net, Request::Retire { recv_id: a.recv_id }, now),
        Reply::Ok
    );
    assert!(
        !net.seen.contains(&"DEL"),
        "rien n'est détruit à la demande"
    );
    let start = now;
    while !net.seen.contains(&"DEL") {
        step(&mut c, &mut net, &mut now);
        assert!(now < start + 100 * H);
    }
    assert!(now > start, "destruction différée");
    let rk = AuthKey::from_seed(&mut a.recipient.clone());
    assert_eq!(
        net.run(
            Command::Recv {
                recv_id: a.recv_id,
                ack: None
            },
            &rk
        ),
        Response::Err(pm_proto::ErrorCode::Refused),
        "file détruite au relais"
    );
    // Les dix blobs ont été relevés avant la destruction, puis la file est « perdue ».
    let mut got = 0;
    while let Reply::Msg { blob_id, .. } =
        c.apply(&mut net, Request::Recv { recv_id: a.recv_id }, now)
    {
        c.apply(
            &mut net,
            Request::Ack {
                recv_id: a.recv_id,
                blob_id,
            },
            now,
        );
        got += 1;
    }
    assert_eq!(got, 10);
    assert_eq!(
        c.apply(&mut net, Request::Recv { recv_id: a.recv_id }, now),
        Reply::Lost
    );
    // Plus aucune relève de cette file (plus aucun créneau), et l'état « détruite » survit au
    // redémarrage.
    assert_eq!(c.next_in_ms(now), None);
    let mut loaded = Courier::load(&c.save().unwrap(), 0).unwrap();
    assert_eq!(
        loaded.apply(&mut net, Request::Recv { recv_id: a.recv_id }, 0),
        Reply::Lost
    );
    assert_eq!(loaded.next_in_ms(0), None);
}

/// Relais injoignable au moment prévu : la file retirée n'est pas détruite à l'aveugle ; nouvel essai.
#[test]
fn a_retired_queue_is_deleted_only_once_fully_drained() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, table(Mode::Discreet, &[&a], &[]), now);
    c.apply(&mut net, Request::Retire { recv_id: a.recv_id }, now);
    net.down = true;
    while now < 1_000 + 30 * H {
        step(&mut c, &mut net, &mut now);
    }
    net.down = false;
    assert!(!net.seen.contains(&"DEL"));
    let rk = AuthKey::from_seed(&mut a.recipient.clone());
    assert_eq!(
        net.run(
            Command::Recv {
                recv_id: a.recv_id,
                ack: None
            },
            &rk
        ),
        Response::Empty
    );
    while !net.seen.contains(&"DEL") {
        step(&mut c, &mut net, &mut now);
        assert!(now < 1_000 + 100 * H);
    }
}

/// Plus long silence d'une file pendant `span` ms (instants de ses relèves).
fn longest_gaps(net: &FakeNet, times: &[(usize, u64)], id: RecvId) -> Vec<u64> {
    let mut last = None;
    let mut gaps = Vec::new();
    for &(i, t) in times {
        if net.recvs[i] == id {
            if let Some(l) = last {
                gaps.push(t - l);
            }
            last = Some(t);
        }
    }
    gaps
}

/// Changer le rythme seul, ou les pauses leurres seules, refait tous les tirages : sinon une file garderait
/// l'ancien rythme jusqu'à son prochain créneau (mutant survivant du 2026-12-22).
#[test]
fn changing_the_mode_or_the_decoy_pauses_alone_redraws_every_slot() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let mut c = Courier::new();
    let next = |c: &mut Courier, net: &mut FakeNet, mode, pauses| {
        let mut t = table(mode, &[&q], &[]);
        t.decoy_pauses = pauses;
        set(c, net, t, 0);
        c.next_in_ms(0)
    };
    // Un tirage peut retomber sur la même milliseconde : cinq essais, tous identiques = pas de tirage.
    let redrawn = |c: &mut Courier, net: &mut FakeNet, other: (Mode, u8)| {
        (0..5).any(|_| {
            let before = next(c, net, Mode::Discreet, 0);
            next(c, net, other.0, other.1) != before
        })
    };
    assert!(redrawn(&mut c, &mut net, (Mode::Balanced, 0)));
    assert!(redrawn(&mut c, &mut net, (Mode::Discreet, 3)));
    let same = next(&mut c, &mut net, Mode::Discreet, 0);
    assert_eq!(next(&mut c, &mut net, Mode::Discreet, 0), same);
}

/// Option RT-17 : pauses leurres. Désactivées par défaut (aucun silence d'une heure) ; activées, chaque
/// file s'interrompt seule, de 1 h à 8 h, à des instants qui lui sont propres.
#[test]
fn decoy_pauses_are_off_by_default_and_silence_each_queue_alone() {
    let run = |pauses: u8, days: u64| {
        let mut net = FakeNet::new();
        let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
        let mut t = table(Mode::Discreet, &[&a, &b], &[]);
        t.decoy_pauses = pauses;
        let mut c = Courier::new();
        let mut now = 0;
        set(&mut c, &mut net, t, now);
        // Rythme seul (aucune signature à vérifier : test rapide).
        net.down = true;
        let mut times = Vec::new();
        while now < days * 24 * H {
            let before = net.recvs.len();
            step(&mut c, &mut net, &mut now);
            for i in before..net.recvs.len() {
                times.push((i, now));
            }
        }
        let ga = longest_gaps(&net, &times, a.recv_id);
        let gb = longest_gaps(&net, &times, b.recv_id);
        // Silences d'au moins une heure, et leur début, par file.
        let pauses_of = |id: RecvId| {
            let mut last = None;
            let mut starts = Vec::new();
            for &(i, t) in &times {
                if net.recvs[i] == id {
                    if let Some(l) = last
                        && t - l >= H
                    {
                        starts.push(l);
                    }
                    last = Some(t);
                }
            }
            starts
        };
        (ga, gb, pauses_of(a.recv_id), pauses_of(b.recv_id))
    };
    assert_eq!(Table::default().decoy_pauses, 0, "désactivées par défaut");
    let (ga, gb, pa, pb) = run(0, 4);
    assert!(
        ga.iter().chain(&gb).all(|g| *g < H),
        "aucun silence d'une heure"
    );
    assert!(pa.is_empty() && pb.is_empty());
    let (_, _, pa, pb) = run(3, 16);
    // Une pause dure de 1 à 8 h (4,5 h en moyenne) et la suivante commence 8 h plus tard en moyenne :
    // un cycle de 12,5 h, soit environ 31 pauses par file en 16 jours (écart type proche de 3,7). Le
    // seuil est à cinq écarts types sous la moyenne : le test ne dépend plus du hasard.
    assert!(
        pa.len() >= 12 && pb.len() >= 12,
        "{} / {}",
        pa.len(),
        pb.len()
    );
    // Instants propres à chaque file : pas les mêmes débuts.
    let common = pa
        .iter()
        .filter(|s| pb.iter().any(|t| s.abs_diff(*t) < 10 * 60_000))
        .count();
    assert!(
        common * 2 < pa.len(),
        "pauses indépendantes ({common} communes)"
    );
}

/// Notification « nouveau message possible » pour une conversation Rapide (réponse du propriétaire) :
/// le facteur compte à part les blobs relevés sur une file dont le rythme effectif est Rapide. Il ne
/// sait toujours pas si un blob est vrai ou factice, ni rien de son contenu.
#[test]
fn blobs_collected_on_fast_queues_are_counted_apart() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let post = |net: &mut FakeNet, q: &Queue, n: u8| {
        let sk = AuthKey::from_seed(&mut q.sender.clone());
        let send = Command::Send {
            send_id: q.send_id,
            blob: blob(n),
        };
        assert_eq!(net.run(send, &sk), Response::Ok);
    };
    for n in 0..2 {
        post(&mut net, &a, n);
        post(&mut net, &b, n);
    }
    // `a` : conversation Rapide ; `b` suit le rythme général (Discret).
    let mut t = table(Mode::Discreet, &[&a, &b], &[]);
    t.recv[0].fast = true;
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t, now);

    // Réveil : un blob de chaque file, dont un seul sur la file Rapide.
    let woken = c.collect_now(&mut net);
    assert_eq!((woken.received, woken.received_fast), (2, 1));
    c.save().unwrap();

    // Créneaux ordinaires : le second blob de chaque file.
    let (mut all, mut fast) = (0, 0);
    for _ in 0..200 {
        if all == 2 {
            break;
        }
        let t = c.tick(&mut net, now);
        all += t.received;
        fast += t.received_fast;
        c.save().unwrap();
        now += c.next_in_ms(now).unwrap_or(0);
    }
    assert_eq!((all, fast), (2, 1));

    // Rythme général Rapide : toutes les files comptent.
    let mut net = FakeNet::new();
    let q = queue(&mut net, 3);
    post(&mut net, &q, 9);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Fast, &[&q], &[]), 0);
    let woken = c.collect_now(&mut net);
    assert_eq!((woken.received, woken.received_fast), (1, 1));
}

/// Relecture indépendante, M7 : une réserve « urgente » (renouveler toutes mes files, file perdue par
/// un relais) est créée vite, mais toujours à un instant aléatoire qui lui est propre — jamais toutes
/// ensemble, jamais à la remise de la table. Une réserve ordinaire de la même table garde son rythme.
#[test]
fn m7_urgent_spares_are_created_soon_but_each_at_its_own_time() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    let n: u8 = 60;
    let entries: Vec<SpareEntry> = (0..n)
        .map(|i| {
            let mut e = spare(i + 10).0;
            e.urgent = true;
            e
        })
        .collect();
    // Dix réserves ordinaires : le hasard (délai exponentiel) peut en faire tomber une pendant les quelque
    // 45 minutes simulées, pas trois (DECISIONS, « Test instable des réserves »).
    let slows: Vec<SpareEntry> = (200..210).map(|i| spare(i).0).collect();
    let is_slow = |p: &[u8; 32]| slows.iter().any(|e| &e.recipient_pub() == p);
    let mut t = table(Mode::Discreet, &[&a], &[]);
    t.spares = entries.clone();
    t.spares.extend(slows.clone());
    // Renouvellement ordinaire : 30 jours en moyenne.
    t.renew_mean_ms = 30 * 24 * H;
    let mut c = Courier::new();
    let mut now = 1_000;
    set(&mut c, &mut net, t.clone(), now);
    assert!(
        !net.seen.contains(&"NEW"),
        "rien n'est créé à la remise de la table"
    );

    let mut created_at: Vec<u64> = Vec::new();
    while created_at.len() < usize::from(n) {
        step(&mut c, &mut net, &mut now);
        let k = spares(&mut c, &mut net, now)
            .iter()
            .filter(|s| !is_slow(&s.recipient_pub))
            .count();
        while created_at.len() < k {
            created_at.push(now - 1_000);
        }
        assert!(
            now < 1_000 + 4 * H,
            "les réserves urgentes sont créées vite"
        );
    }
    let mut sorted = created_at.clone();
    sorted.dedup();
    assert_eq!(sorted.len(), created_at.len(), "un instant par réserve");
    let mean = created_at.iter().sum::<u64>() / u64::from(n);
    let expected = pm_courier::courier::URGENT_SPARE_MEAN_MS;
    assert_eq!(expected, 600_000, "dix minutes en moyenne");
    assert!(
        (expected / 2..2 * expected).contains(&mean),
        "moyenne {mean} ms"
    );
    let created: Vec<_> = spares(&mut c, &mut net, now)
        .iter()
        .map(|s| s.recipient_pub)
        .filter(is_slow)
        .collect();
    assert!(created.len() < 3, "les ordinaires attendent leur instant");

    // Une réserve ordinaire qui devient urgente est replanifiée.
    let mut slow_now = slows
        .iter()
        .find(|e| !created.contains(&e.recipient_pub()))
        .unwrap()
        .clone();
    slow_now.urgent = true;
    t.spares = vec![slow_now];
    set(&mut c, &mut net, t, now);
    let start = now;
    while spares(&mut c, &mut net, now).is_empty() {
        step(&mut c, &mut net, &mut now);
        assert!(now < start + 4 * H, "devenue urgente : créée vite");
    }
}

/// Remettre la même table au facteur (à chaque déverrouillage) ne déplace aucun créneau : ni la relève,
/// ni la création d'une réserve. Seul un vrai changement de réglage replanifie. Sans cela, l'heure des
/// échanges révélerait celle des déverrouillages.
#[test]
fn handing_over_an_unchanged_table_moves_no_slot() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    let collected = |fast: bool| {
        let mut t = table(Mode::Discreet, &[&a], &[]);
        t.recv[0].fast = fast;
        t
    };
    let reserved = |urgent: bool| {
        let mut t = table(Mode::Discreet, &[], &[]);
        let mut e = spare(5).0;
        e.urgent = urgent;
        t.spares = vec![e];
        t.renew_mean_ms = 24 * H;
        t
    };
    let cases: [&dyn Fn(bool) -> Table; 2] = [&collected, &reserved];
    for make in cases {
        for flag in [false, true] {
            let mut c = Courier::new();
            set(&mut c, &mut net, make(flag), 0);
            let slot = c.next_in_ms(0).unwrap();
            for _ in 0..10 {
                set(&mut c, &mut net, make(flag), 0);
                assert_eq!(c.next_in_ms(0), Some(slot), "créneau déplacé");
            }
            set(&mut c, &mut net, make(!flag), 0);
            assert_ne!(c.next_in_ms(0), Some(slot), "changement ignoré");
        }
    }
}

/// En Rapide, reprendre les blobs en attente vide la sortie : le créneau qui restait prévu n'envoie
/// rien, surtout pas un message factice.
#[test]
fn a_fast_slot_emptied_before_its_time_sends_nothing() {
    let mut net = FakeNet::new();
    let a = queue(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, table(Mode::Fast, &[], &[&a]), 0);
    let put = Request::Enqueue {
        send_id: a.send_id,
        blob: blob(7),
    };
    assert_eq!(c.apply(&mut net, put, 0), Reply::Ok);
    let take = Request::TakePending { send_id: a.send_id };
    assert_eq!(c.apply(&mut net, take, 0), Reply::Blobs(vec![blob(7)]));
    net.seen.clear();
    for hour in 0..5 {
        c.tick(&mut net, hour * H);
        c.save().unwrap();
    }
    assert!(net.seen.is_empty(), "{:?}", net.seen);
}

// --- Files étalées : médias de groupe (RT-24) ---

fn spread(net: &mut FakeNet, n: u8) -> (Queue, Table) {
    let q = queue(net, n);
    let mut t = table(Mode::Discreet, &[], &[&q]);
    t.send[0].pace = Pace::Spread;
    (q, t)
}

fn enqueue(c: &mut Courier, net: &mut FakeNet, q: &Queue, b: u8, now: u64) -> Reply {
    let request = Request::Enqueue {
        send_id: q.send_id,
        blob: blob(b),
    };
    c.apply(net, request, now)
}

#[test]
fn a_spread_queue_sends_one_blob_at_a_time_in_order_and_never_a_dummy() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 5;
    // Pauses leurres actives : elles ne touchent pas une file étalée.
    let t = Table {
        decoy_pauses: 3,
        ..t
    };
    set(&mut c, &mut net, t, now);
    assert_eq!(c.next_in_ms(now), None, "rien n'attend : aucun créneau");
    assert_eq!(c.expected_slots_per_hour(), 0);
    let start = now;
    for b in 0..40 {
        assert_eq!(enqueue(&mut c, &mut net, &q, b, now), Reply::Ok);
    }
    assert!(drain(&mut net, &q).is_empty(), "rien ne part à la remise");
    let mut got = Vec::new();
    for left in (0..40).rev() {
        step(&mut c, &mut net, &mut now);
        let new = drain(&mut net, &q);
        assert_eq!(new.len(), 1, "un seul blob par créneau");
        got.extend(new);
        assert_eq!(c.pending_len(), left);
    }
    assert_eq!(got, (0..40).map(blob).collect::<Vec<_>>());
    assert_eq!(
        c.next_in_ms(now),
        None,
        "plus aucun créneau, jamais de factice"
    );
    // 40 tirages exponentiels de 120 s : 80 min en moyenne, écart-type 12,6 min.
    let minutes = (now - start) / 60_000;
    assert!((30..160).contains(&minutes), "étalement : {minutes} min");
}

#[test]
fn a_new_blob_does_not_move_the_next_slot_of_a_spread_queue() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, t, 0);
    enqueue(&mut c, &mut net, &q, 1, 0);
    let due = c.next_in_ms(0).unwrap();
    for b in 2..20 {
        enqueue(&mut c, &mut net, &q, b, 0);
        assert_eq!(c.next_in_ms(0), Some(due));
    }
}

#[test]
fn two_members_receive_the_same_media_at_unrelated_times() {
    let mut net = FakeNet::new();
    let (a, b) = (queue(&mut net, 1), queue(&mut net, 2));
    let mut t = table(Mode::Discreet, &[], &[&a, &b]);
    for e in &mut t.send {
        e.pace = Pace::Spread;
    }
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t, now);
    for n in 0..30 {
        enqueue(&mut c, &mut net, &a, n, now);
        enqueue(&mut c, &mut net, &b, n, now);
    }
    let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
    while c.pending_len() > 0 {
        step(&mut c, &mut net, &mut now);
        at_a.extend(drain(&mut net, &a).iter().map(|_| now));
        at_b.extend(drain(&mut net, &b).iter().map(|_| now));
    }
    assert_eq!((at_a.len(), at_b.len()), (30, 30));
    let close = at_a
        .iter()
        .filter(|x| at_b.iter().any(|y| x.abs_diff(*y) < 1_000))
        .count();
    assert!(
        close <= 5,
        "dépôts simultanés dans deux boîtes : {close}/30"
    );
}

#[test]
fn a_spread_queue_tries_the_spare_seeds_and_keeps_the_order_when_refused() {
    let mut net = FakeNet::new();
    let (q, mut t) = spread(&mut net, 1);
    // La boîte a encore la clé d'une époque passée : bonne graine en dernier.
    let good = t.send[0].seed.clone();
    t.send[0].seed = Seed::from_bytes(&[7; 32]);
    t.send[0].previous = vec![Seed::from_bytes(&[8; 32]), good];
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t.clone(), now);
    enqueue(&mut c, &mut net, &q, 1, now);
    enqueue(&mut c, &mut net, &q, 2, now);
    step(&mut c, &mut net, &mut now);
    assert_eq!(drain(&mut net, &q), vec![blob(1)]);

    // Aucune graine valable : le blob reste en tête, puis part quand la table est mise à jour.
    let mut wrong = t.clone();
    wrong.send[0].previous = Vec::new();
    set(&mut c, &mut net, wrong, now);
    step(&mut c, &mut net, &mut now);
    assert!(drain(&mut net, &q).is_empty());
    assert_eq!(c.pending_len(), 1);
    // État enregistré et relu entre-temps : rien n'est perdu.
    let mut c = Courier::load(&c.save().unwrap(), now).unwrap();
    set(&mut c, &mut net, t, now);
    step(&mut c, &mut net, &mut now);
    assert_eq!(drain(&mut net, &q), vec![blob(2)]);
}

#[test]
fn a_member_gone_for_good_does_not_keep_blobs_forever() {
    let mut net = FakeNet::new();
    let (q, mut t) = spread(&mut net, 1);
    t.send[0].seed = Seed::from_bytes(&[7; 32]);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t, now);
    enqueue(&mut c, &mut net, &q, 1, now);
    for n in 1..=pm_courier::courier::MAX_SPREAD_REFUSALS {
        assert_eq!(c.pending_len(), 1, "refus {n}");
        step(&mut c, &mut net, &mut now);
    }
    assert_eq!(c.pending_len(), 0);
    assert_eq!(c.next_in_ms(now), None);
    // Les essais refusés sont espacés (30 min en moyenne), pas au rythme des dépôts.
    assert!(now > 8 * 3_600_000, "{now}");
}

#[test]
fn an_unreachable_relay_loses_nothing_and_counts_as_no_refusal() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t, now);
    enqueue(&mut c, &mut net, &q, 1, now);
    net.down = true;
    for _ in 0..100 {
        step(&mut c, &mut net, &mut now);
    }
    net.down = false;
    step(&mut c, &mut net, &mut now);
    assert_eq!(drain(&mut net, &q), vec![blob(1)]);
}

#[test]
fn removing_a_member_destroys_what_was_waiting_for_its_box() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    set(&mut c, &mut net, t, 0);
    enqueue(&mut c, &mut net, &q, 1, 0);
    set(&mut c, &mut net, table(Mode::Discreet, &[], &[]), 0);
    assert_eq!(c.pending_len(), 0);
    assert_eq!(c.next_in_ms(0), None);
}

#[test]
fn the_room_left_is_exact() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    let room = Request::Room { send_id: q.send_id };
    let ask =
        |c: &mut Courier, net: &mut FakeNet| c.apply(net, Request::Room { send_id: q.send_id }, 0);
    assert_eq!(c.apply(&mut net, room, 0), Reply::Refused, "file inconnue");
    set(&mut c, &mut net, t, 0);
    let max = |queue: u16, total: u16| Reply::Room { queue, total };
    assert_eq!(ask(&mut c, &mut net), max(512, 1024));
    enqueue(&mut c, &mut net, &q, 1, 0);
    assert_eq!(ask(&mut c, &mut net), max(511, 1023));
    for _ in 1..512 {
        assert_eq!(enqueue(&mut c, &mut net, &q, 1, 0), Reply::Ok);
    }
    assert_eq!(ask(&mut c, &mut net), max(0, 512));
    assert_eq!(enqueue(&mut c, &mut net, &q, 1, 0), Reply::Full);
}

/// Les dépôts étalés sont enregistrés par paquets de huit, et toujours au dernier.
#[test]
fn spread_deposits_are_saved_in_batches_and_always_at_the_last_one() {
    let mut net = FakeNet::new();
    let (q, t) = spread(&mut net, 1);
    let mut c = Courier::new();
    let mut now = 0;
    set(&mut c, &mut net, t, now);
    for b in 0..20 {
        enqueue(&mut c, &mut net, &q, b, now);
    }
    c.take_dirty();
    let saves: Vec<u32> = (1..=20)
        .filter(|_| {
            step(&mut c, &mut net, &mut now);
            c.take_dirty()
        })
        .collect();
    assert_eq!(saves, [8, 16, 20]);
}

/// Trois jours de dépôts étalés avec le plus de pauses leurres possible : aucune pause ne les touche.
#[test]
fn decoy_pauses_never_hold_back_a_spread_queue() {
    let (mut longest, mut total) = (0, 0);
    // Relais neufs : l'horloge de celui des tests est figée, son quota horaire finirait par refuser.
    for _ in 0..12 {
        let mut net = FakeNet::new();
        let (q, mut t) = spread(&mut net, 1);
        t.decoy_pauses = 3;
        let mut c = Courier::new();
        let mut now = 0;
        set(&mut c, &mut net, t, now);
        for _ in 0..200 {
            enqueue(&mut c, &mut net, &q, 1, now);
            let before = now;
            step(&mut c, &mut net, &mut now);
            assert_eq!(drain(&mut net, &q).len(), 1);
            longest = longest.max(now - before);
        }
        total += now;
    }
    assert!(total > 2 * 24 * 3_600_000);
    // Moyenne de 120 s : 45 minutes d'attente ont une chance sur des centaines de milliers.
    assert!(longest < 45 * 60_000, "{} min", longest / 60_000);
}

/// RT-33 : relais qui ne répond plus, ou qui refuse, pendant qu'un message Rapide attend. Le facteur se
/// reprogrammait tout de suite, sans fin : batterie, données et stockage usés à la demande d'un relais (choisi
/// par le contact). Les essais s'espacent, et rien n'est perdu.
#[test]
fn rt33_a_failing_relay_never_makes_fast_mode_spin() {
    for refused in [false, true] {
        let mut net = FakeNet::new();
        let q = queue(&mut net, 1);
        let mut c = Courier::new();
        let mut t = table(Mode::Fast, &[], &[&q]);
        if refused {
            t.send[0].seed = Seed::from_bytes(&[0x77; 32]);
        }
        set(&mut c, &mut net, t, 0);
        net.down = !refused;
        let enqueue = Request::Enqueue {
            send_id: q.send_id,
            blob: blob(9),
        };
        c.apply(&mut net, enqueue, 0);
        assert_eq!(c.next_in_ms(0), Some(0), "premier essai immédiat");
        let (mut now, mut tries) = (0u64, 0u32);
        while now < 3_600_000 {
            now += c.next_in_ms(now).unwrap();
            c.tick(&mut net, now);
            c.save().unwrap();
            tries += 1;
            assert!(tries < 150, "boucle sans pause : {tries} essais à {now} ms");
        }
        assert!(tries >= 6, "essais trop rares : {tries}");
        assert_eq!(c.pending_len(), 1, "message gardé");
        if !refused {
            // Le relais revient : le message part au prochain essai, puis le suivant part tout de suite.
            net.down = false;
            now += c.next_in_ms(now).unwrap();
            c.tick(&mut net, now);
            assert_eq!(drain(&mut net, &q), vec![blob(9)]);
            let enqueue = Request::Enqueue {
                send_id: q.send_id,
                blob: blob(8),
            };
            c.apply(&mut net, enqueue, now);
            assert_eq!(c.next_in_ms(now), Some(0));
        }
    }
}

type Kept = Vec<(Seed, Vec<u8>)>;

/// Mise de côté en mémoire : l'état de chaque coffre, sous sa marque.
#[derive(Clone, Default)]
struct Shelf {
    kept: std::sync::Arc<std::sync::Mutex<Kept>>,
    full: std::sync::Arc<std::sync::atomic::AtomicBool>,
    no_room: std::sync::Arc<std::sync::atomic::AtomicBool>,
    settled: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl pm_courier::Parking for Shelf {
    fn park(&mut self, owner: &Seed, _next: &Seed, state: &[u8]) -> bool {
        if self.full.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        let mut kept = self.kept.lock().unwrap();
        kept.retain(|(o, _)| o != owner);
        kept.push((owner.clone(), state.to_vec()));
        true
    }
    fn ready(&mut self) -> bool {
        !self.no_room.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn unpark(&mut self, owner: &Seed) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let kept = self.kept.lock().unwrap();
        let (_, s) = kept.iter().find(|(o, _)| o == owner)?;
        Some(zeroize::Zeroizing::new(s.clone()))
    }
    fn forget(&mut self, owner: &Seed) {
        self.kept.lock().unwrap().retain(|(o, _)| o != owner);
    }
    fn settle(&mut self) {
        self.settled
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn owned(b: u8, mut t: Table) -> Table {
    t.owner = Seed::from_bytes(&[b; 32]);
    t
}

fn claim(c: &mut Courier, net: &mut FakeNet, b: u8) -> Reply {
    let owner = Seed::from_bytes(&[b; 32]);
    c.apply(net, Request::Claim { owner }, 0)
}

#[test]
fn another_vault_sees_nothing_of_the_first_and_the_first_loses_nothing() {
    let mut net = FakeNet::new();
    let (mine, out) = (queue(&mut net, 1), queue(&mut net, 2));
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    set(
        &mut c,
        &mut net,
        owned(1, table(Mode::Discreet, &[&mine], &[&out])),
        0,
    );
    // Un blob relevé (pas encore lu), un autre à déposer.
    let sender = AuthKey::from_seed(&mut mine.sender.clone());
    let send = Command::Send {
        send_id: mine.send_id,
        blob: blob(5),
    };
    assert_eq!(net.run(send, &sender), Response::Ok);
    let mut now = 0;
    while c.inbox_len() == 0 {
        step(&mut c, &mut net, &mut now);
    }
    let enqueue = Request::Enqueue {
        send_id: out.send_id,
        blob: blob(6),
    };
    assert_eq!(c.apply(&mut net, enqueue, now), Reply::Ok);

    // L'autre coffre s'ouvre.
    assert_eq!(claim(&mut c, &mut net, 2), Reply::Ok);
    assert_eq!((c.inbox_len(), c.pending_len()), (0, 0));
    assert_eq!(c.next_in_ms(now), None, "les files du premier se taisent");
    let recv = Request::Recv {
        recv_id: mine.recv_id,
    };
    assert_eq!(c.apply(&mut net, recv, now), Reply::Refused);
    let saved = c.save().unwrap();
    for secret in [&mine.recipient[..], mine.recv_id.as_bytes(), &[1; 32]] {
        assert!(!saved.windows(32).any(|w| w == secret));
    }
    // Il ne peut pas écraser l'état du premier par erreur.
    let foreign = Request::SetTable(owned(1, Table::default()));
    assert_eq!(c.apply(&mut net, foreign, now), Reply::Refused);
    set(&mut c, &mut net, owned(2, Table::default()), now);

    // Le premier revient : tout est là.
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert_eq!((c.inbox_len(), c.pending_len()), (1, 1));
    let recv = Request::Recv {
        recv_id: mine.recv_id,
    };
    assert!(matches!(c.apply(&mut net, recv, now), Reply::Msg { blob: b, .. } if b == blob(5)));
}

#[test]
fn a_parked_state_is_erased_only_once_the_reclaimed_one_is_saved() {
    let mut net = FakeNet::new();
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    let kept = |b: u8| {
        let kept = shelf.kept.lock().unwrap();
        kept.iter().any(|(o, _)| *o == Seed::from_bytes(&[b; 32]))
    };
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert_eq!(claim(&mut c, &mut net, 2), Reply::Ok);
    assert!(kept(1) && !kept(2));
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert!(kept(1) && kept(2));
    assert!(c.take_dirty(), "à enregistrer");
    assert!(kept(1), "pas encore écrit");
    // RT-36 : redemander l'état ne prouve pas que le précédent a été écrit ; un échec le fait redemander.
    c.take_dirty();
    assert!(kept(1), "personne n'a dit que c'était écrit");
    c.saved(false);
    assert!(kept(1), "pas écrit");
    assert!(c.take_dirty(), "redemandé");
    c.saved(true);
    assert!(!kept(1) && kept(2));
    // Un autre coffre s'ouvre entre la demande et la réponse : celle-ci ne le concerne pas.
    assert_eq!(claim(&mut c, &mut net, 2), Reply::Ok);
    assert!(c.take_dirty());
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    c.saved(true);
    assert!(kept(1) && kept(2));
    assert!(c.take_dirty());
    c.saved(true);
    assert!(!kept(1) && kept(2));
    // Le même coffre qui se rouvre ne déplace rien.
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert!(!c.take_dirty() && !kept(1));
}

/// RT-36 : la place du second coffre est réservée dès le premier, ou le premier est refusé.
#[test]
fn without_room_to_put_a_vault_aside_even_the_first_is_refused() {
    let mut net = FakeNet::new();
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    shelf
        .no_room
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Refused);
    assert!(c.served().is_none());
    shelf
        .no_room
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
}

#[test]
fn when_nothing_can_be_put_aside_the_courier_keeps_serving_the_first_vault() {
    let mut net = FakeNet::new();
    let q = queue(&mut net, 1);
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    set(
        &mut c,
        &mut net,
        owned(1, table(Mode::Discreet, &[&q], &[])),
        0,
    );
    shelf.full.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(claim(&mut c, &mut net, 2), Reply::Refused);
    assert!(c.next_in_ms(0).is_some());
    let set_again = Request::SetTable(owned(1, table(Mode::Discreet, &[&q], &[])));
    assert_eq!(c.apply(&mut net, set_again, 0), Reply::Ok);

    // Sans mise de côté du tout : le premier venu, et lui seul.
    let mut c = Courier::new();
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    assert_eq!(claim(&mut c, &mut net, 2), Reply::Refused);
}

#[test]
fn the_served_vault_survives_a_restart_of_the_courier() {
    let mut net = FakeNet::new();
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    assert_eq!(claim(&mut c, &mut net, 1), Reply::Ok);
    let saved = c.save().unwrap();
    let mut c = Courier::load(&saved, 0)
        .unwrap()
        .with_parking(Box::new(shelf));
    let other = Request::SetTable(owned(2, Table::default()));
    assert_eq!(c.apply(&mut net, other, 0), Reply::Refused);
    set(&mut c, &mut net, owned(1, Table::default()), 0);
}

/// Les dates des boîtes sont rafraîchies à chaque enregistrement, même si un seul coffre a jamais servi.
#[test]
fn every_save_refreshes_the_dates_of_the_boxes() {
    let mut net = FakeNet::new();
    let shelf = Shelf::default();
    let mut c = Courier::new().with_parking(Box::new(shelf.clone()));
    let owner = Seed::from_bytes(&[1; 32]);
    assert_eq!(c.apply(&mut net, Request::Claim { owner }, 0), Reply::Ok);
    for n in 1..=5 {
        c.save().unwrap();
        assert_eq!(shelf.settled.load(std::sync::atomic::Ordering::SeqCst), n);
    }
}
