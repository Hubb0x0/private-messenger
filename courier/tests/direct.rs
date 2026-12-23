//! Mode direct (partie 2, module 4), côté facteur : boîtes tenues par ce téléphone, sans relais.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::VecDeque;

use pm_courier::courier::{
    DIRECT_RETRY_MEAN_MS, MAX_INBOX_PER_QUEUE, Network, Prepared, Unreachable,
};
use pm_courier::table::{MAX_HOSTS, MAX_QUEUES};
use pm_courier::{Arrival, Courier, HostEntry, Mode, Pace, Reply, Request, Seed, SendEntry, Table};
use pm_proto::secrets::AuthKey;
use pm_proto::{BLOB_LEN, Blob, Command, RecvId, RelayAddress, Response, SendId, SignedCommand};

/// Réseau vu d'un téléphone en mode direct.
#[derive(Default)]
struct Phone {
    hosted: Vec<RecvId>,
    mail: VecDeque<Arrival>,
    answers: Vec<(u64, bool)>,
    /// Commandes sorties (relais ou téléphone du contact).
    sent: Vec<(String, Command)>,
    contact_online: bool,
    /// En visite chez un contact : dépôts entrants refusés.
    visiting: bool,
    visits: usize,
}

impl Network for Phone {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        _key: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        let direct = relay.as_str().starts_with("contact");
        assert_eq!(self.visiting, direct, "seul un dépôt direct est annoncé");
        self.visits += 1;
        self.sent.push((relay.as_str().to_owned(), command));
        if self.contact_online {
            Ok(Response::Ok)
        } else {
            Err(Unreachable)
        }
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
    fn address(&mut self, onion: &Seed) -> Option<RelayAddress> {
        let name = format!("a{}.onion:5223", onion.expose()[0]);
        RelayAddress::new(&name).ok()
    }
    fn host(&mut self, boxes: &[HostEntry]) {
        self.hosted = boxes.iter().map(|b| b.recv_id).collect();
    }
    fn visiting(&mut self, on: bool) {
        self.visiting = on;
    }
    fn arrival(&mut self) -> Option<Arrival> {
        self.mail.pop_front()
    }
    fn answer(&mut self, ticket: u64, kept: bool) {
        self.answers.push((ticket, kept));
    }
}

fn blob(b: u8) -> Blob {
    Blob::from_bytes(&[b; BLOB_LEN]).unwrap()
}

fn id(n: u8) -> RecvId {
    RecvId::from_bytes([n; 32])
}

fn host(n: u8) -> HostEntry {
    HostEntry {
        onion: Seed::from_bytes(&[n; 32]),
        recv_id: id(n),
        send_id: SendId::from_bytes([n; 32]),
        sender_pub: [9; 32],
        fast: n == 2,
    }
}

fn hosting(hosts: &[u8]) -> Table {
    Table {
        hosts: hosts.iter().map(|n| host(*n)).collect(),
        ..Table::default()
    }
}

fn set(c: &mut Courier, net: &mut Phone, t: Table) {
    assert_eq!(c.apply(net, Request::SetTable(t), 0), Reply::Ok);
}

fn mail(net: &mut Phone, n: u8, ticket: u64) {
    net.mail.push_back(Arrival {
        recv_id: id(n),
        blob: blob(n),
        ticket,
    });
}

#[test]
fn without_a_box_the_phone_accepts_nothing() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    set(&mut c, &mut net, Table::default());
    assert!(net.hosted.is_empty());
    mail(&mut net, 1, 7);
    c.tick(&mut net, 0);
    assert_eq!(net.answers, [(7, false)]);
    assert_eq!(c.inbox_len(), 0);
}

/// Le contact n'a son « reçu » qu'après l'enregistrement : un arrêt brutal avant ne perd rien.
#[test]
fn a_direct_blob_is_confirmed_only_after_the_state_is_saved() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    set(&mut c, &mut net, hosting(&[1, 2]));
    assert_eq!(net.hosted, [id(1), id(2)]);
    c.save().unwrap();
    c.take_dirty();
    mail(&mut net, 1, 7);
    mail(&mut net, 2, 8);
    let t = c.tick(&mut net, 0);
    assert_eq!((t.received, t.received_fast, t.fired), (2, 1, false));
    assert!(net.answers.is_empty());
    c.tick(&mut net, 0);
    assert!(net.answers.is_empty(), "pas encore enregistré");
    assert!(c.take_dirty());
    let saved = c.save().unwrap();
    assert_eq!(c.next_in_ms(0), Some(0), "confirmation due tout de suite");
    c.tick(&mut net, 0);
    assert_eq!(net.answers, [(7, true), (8, true)]);
    assert_eq!(c.next_in_ms(0), None);

    let mut back = Courier::load(&saved, 0).unwrap();
    assert_eq!(back.inbox_len(), 2);
    let read =
        |c: &mut Courier, net: &mut Phone, n| c.apply(net, Request::Recv { recv_id: id(n) }, 0);
    let Reply::Msg { blob_id, blob: got } = read(&mut back, &mut net, 1) else {
        panic!()
    };
    assert!(got == blob(1));
    back.apply(
        &mut net,
        Request::Ack {
            recv_id: id(1),
            blob_id,
        },
        0,
    );
    assert_eq!(read(&mut back, &mut net, 1), Reply::Empty);
    assert!(net.sent.is_empty(), "aucun relais contacté");
}

/// Boîte fermée : plus aucun dépôt, mais ce qui était arrivé reste lisible jusqu'au retrait définitif.
#[test]
fn a_closed_box_keeps_what_was_already_confirmed() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    set(&mut c, &mut net, hosting(&[1]));
    mail(&mut net, 1, 1);
    c.tick(&mut net, 0);
    let closed = Table {
        closed: vec![id(1)],
        ..Table::default()
    };
    set(&mut c, &mut net, closed);
    assert!(net.hosted.is_empty());
    mail(&mut net, 1, 2);
    c.tick(&mut net, 0);
    assert_eq!(net.answers, [(2, false)]);
    let mut back = Courier::load(&c.save().unwrap(), 0).unwrap();
    assert_eq!(back.inbox_len(), 1);
    set(&mut back, &mut net, Table::default());
    assert_eq!(back.inbox_len(), 0);
}

#[test]
fn a_full_inbox_leaves_the_message_with_the_contact() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    set(&mut c, &mut net, hosting(&[1]));
    for i in 0..=MAX_INBOX_PER_QUEUE {
        mail(&mut net, 1, u64::try_from(i).unwrap());
    }
    c.tick(&mut net, 0);
    assert_eq!(c.inbox_len(), MAX_INBOX_PER_QUEUE);
    assert_eq!(
        net.answers,
        [(u64::try_from(MAX_INBOX_PER_QUEUE).unwrap(), false)]
    );
}

/// Contact injoignable : le message attend ici, n'est proposé à aucun autre relais, et les essais sont
/// espacés même en Rapide.
#[test]
fn an_unreachable_contact_is_retried_later_and_never_through_a_relay() {
    for (mode, pace) in [
        (Mode::Discreet, Pace::DirectFast),
        (Mode::Fast, Pace::Direct),
    ] {
        let (mut c, mut net) = (Courier::new(), Phone::default());
        let send_id = SendId::from_bytes([4; 32]);
        let phone = RelayAddress::new("contact.onion:5223").unwrap();
        let t = Table {
            mode,
            send: vec![SendEntry {
                relay: phone.clone(),
                send_id,
                seed: Seed::from_bytes(&[4; 32]),
                pace,
                previous: Vec::new(),
            }],
            ..Table::default()
        };
        set(&mut c, &mut net, t);
        c.apply(
            &mut net,
            Request::Enqueue {
                send_id,
                blob: blob(5),
            },
            0,
        );
        let (mut now, tries) = (0, 200);
        for _ in 0..tries {
            now += c.next_in_ms(now).unwrap();
            c.tick(&mut net, now);
        }
        assert_eq!((net.sent.len(), net.visits), (tries, tries));
        assert!(!net.visiting);
        assert!(net.sent.iter().all(|(r, _)| r == phone.as_str()));
        let mean = now / u64::try_from(tries).unwrap();
        assert!(
            (DIRECT_RETRY_MEAN_MS / 2..DIRECT_RETRY_MEAN_MS * 2).contains(&mean),
            "{mean}"
        );
        assert_eq!(c.pending_len(), 1);
        net.contact_online = true;
        now += c.next_in_ms(now).unwrap();
        c.tick(&mut net, now);
        assert_eq!(c.pending_len(), 0);
    }
}

#[test]
fn addresses_are_computed_and_bad_tables_refused() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    let onion = Seed::from_bytes(&[3; 32]);
    let ask = Request::Address { onion };
    let Reply::Address(a) = c.apply(&mut net, ask, 0) else {
        panic!()
    };
    assert_eq!(a.as_str(), "a3.onion:5223");
    let refused = |t: Table| {
        Request::SetTable(t)
            .encode()
            .ok()
            .is_none_or(|b| Request::decode(&b).is_err())
    };
    assert!(!refused(hosting(&[1, 2])));
    assert!(refused(hosting(&[1, 1])));
    let mut twice = hosting(&[1]);
    twice.closed.push(id(1));
    assert!(refused(twice));
    let mut same_onion = hosting(&[1, 2]);
    same_onion.hosts[1].onion = Seed::from_bytes(&[1; 32]);
    assert!(refused(same_onion));
    let full: Vec<u8> = (0..u8::try_from(MAX_HOSTS).unwrap()).collect();
    assert!(!refused(hosting(&full)));
    let over: Vec<u8> = (0..=u8::try_from(MAX_HOSTS).unwrap()).collect();
    assert!(refused(hosting(&over)));
}

/// Un relais n'est jamais pris pour le téléphone d'un contact : ses pannes gardent leur propre rythme et les
/// boîtes de ce téléphone restent ouvertes pendant l'envoi.
#[test]
fn a_relay_is_never_treated_as_a_contact_phone() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    let send_id = SendId::from_bytes([4; 32]);
    let t = Table {
        mode: Mode::Discreet,
        send: vec![SendEntry {
            relay: RelayAddress::new("relais.onion:5223").unwrap(),
            send_id,
            seed: Seed::from_bytes(&[4; 32]),
            pace: Pace::General,
            previous: Vec::new(),
        }],
        ..Table::default()
    };
    set(&mut c, &mut net, t);
    let (mut now, tries) = (0, 200);
    for _ in 0..tries {
        now += c.next_in_ms(now).unwrap();
        c.tick(&mut net, now);
    }
    assert_eq!(net.visits, tries);
    let mean = now / u64::try_from(tries).unwrap();
    let usual = Mode::Discreet.send_mean_ms().unwrap();
    assert!((usual * 7 / 10..usual * 14 / 10).contains(&mean), "{mean}");
}

/// Au démarrage du service, les boîtes s'ouvrent sans attendre le premier créneau.
#[test]
fn boxes_open_as_soon_as_the_service_starts() {
    let (mut c, mut net) = (Courier::new(), Phone::default());
    set(&mut c, &mut net, hosting(&[1, 2]));
    net.hosted.clear();
    c.open_boxes(&mut net);
    assert_eq!(net.hosted, [id(1), id(2)]);
}

/// Une table trop grande est refusée dès l'écriture, pas seulement à la lecture.
#[test]
fn an_oversized_table_is_never_written() {
    let write = |t: Table| Request::SetTable(t).encode().is_ok();
    let boxes = |n: usize| hosting(&(0..u8::try_from(n).unwrap()).collect::<Vec<_>>());
    let closed = |n: usize| Table {
        closed: (0..n)
            .map(|i| {
                let mut raw = [0; 32];
                raw[..8].copy_from_slice(&i.to_be_bytes());
                RecvId::from_bytes(raw)
            })
            .collect(),
        ..Table::default()
    };
    assert!(write(boxes(MAX_HOSTS)));
    assert!(!write(boxes(MAX_HOSTS + 1)));
    assert!(write(closed(MAX_QUEUES)));
    assert!(!write(closed(MAX_QUEUES + 1)));
}
