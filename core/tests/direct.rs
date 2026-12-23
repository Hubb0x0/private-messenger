//! Mode direct entre téléphones (partie 2, module 4) : deux cœurs, leurs deux facteurs et un relais.
//! Chaque téléphone tient sa boîte ; un téléphone peut être éteint.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use pm_core::Error;
use pm_core::courier::{Channel, ChannelClosed, ChannelLink, Mode};
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{DirectState, Event, MAX_DIRECT, Messenger, RelayAddress};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_courier::{Arrival, Courier, HostEntry, Seed};
use pm_proto::secrets::AuthKey;
use pm_proto::{Command, ErrorCode, RecvId, Response, SessionNonce, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const HOUR: u64 = 500_000;
const T0: u64 = 1_800_000_000;

type Couriers = Rc<RefCell<Vec<(Rc<RefCell<Courier>>, Rc<RefCell<bool>>)>>>;

#[derive(Clone)]
struct World {
    relay: Rc<RefCell<RelayState>>,
    /// Heure du relais : la plus avancée des horloges (le quota horaire du relais s'applique).
    hour: Rc<RefCell<u64>>,
    phones: Couriers,
}

fn address(onion: &Seed) -> RelayAddress {
    let hex: String = onion.expose()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    RelayAddress::new(&format!("{hex}.onion:5223")).unwrap()
}

/// Entrée d'un téléphone : ce que son service onion remet à son facteur.
#[derive(Default)]
struct Door {
    hosts: Vec<HostEntry>,
    mail: VecDeque<Arrival>,
    kept: Option<bool>,
}

impl Network for Door {
    fn request(
        &mut self,
        _: &RelayAddress,
        _: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
    fn host(&mut self, boxes: &[HostEntry]) {
        self.hosts = boxes.to_vec();
    }
    fn arrival(&mut self) -> Option<Arrival> {
        self.mail.pop_front()
    }
    fn answer(&mut self, _: u64, kept: bool) {
        self.kept = Some(kept);
    }
}

struct Net {
    world: World,
    tickets: HashMap<u64, (Command, SessionNonce)>,
    next: u64,
    /// Dépôts sortis de ce téléphone : adresse visée.
    sends: Vec<String>,
}

impl Net {
    fn deliver(&self, to: &RelayAddress, c: &Command, key: &AuthKey) -> Option<Response> {
        let Command::Send { send_id, blob } = c else {
            return None;
        };
        for (courier, online) in self.world.phones.borrow().iter() {
            // Le facteur qui envoie est déjà emprunté : ce n'est pas lui.
            let Ok(mut courier) = courier.try_borrow_mut() else {
                continue;
            };
            let mut door = Door::default();
            courier.direct(&mut door);
            let Some(h) = door.hosts.iter().find(|h| address(&h.onion) == *to) else {
                continue;
            };
            if !*online.borrow() {
                return None;
            }
            if h.send_id != *send_id || h.sender_pub != key.public() {
                return Some(Response::Err(ErrorCode::Refused));
            }
            let recv_id: RecvId = h.recv_id;
            door.mail.push_back(Arrival {
                recv_id,
                blob: blob.clone(),
                ticket: 1,
            });
            courier.direct(&mut door);
            assert_eq!(door.kept, None, "« reçu » avant l'enregistrement");
            courier.save().unwrap();
            courier.direct(&mut door);
            return Some(match door.kept {
                Some(true) => Response::Ok,
                _ => Response::Err(ErrorCode::Refused),
            });
        }
        None
    }
}

impl Network for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        c: Command,
        k: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        if matches!(c, Command::Send { .. }) {
            self.sends.push(relay.as_str().to_owned());
        }
        if !relay.as_str().starts_with("relais") {
            return self.deliver(relay, &c, k.unwrap()).ok_or(Unreachable);
        }
        let hour = *self.world.hour.borrow();
        let mut st = self.world.relay.borrow_mut();
        let nonce = st.session_nonce();
        let mut s = match k {
            Some(k) => SignedCommand::sign(c, k, &nonce),
            None => SignedCommand::unsigned(c),
        };
        if s.needs_pow() {
            s = s.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        Ok(st.handle(&s, &nonce, hour))
    }
    fn prepare(&mut self, r: &RelayAddress, c: &Command) -> Result<Prepared, Unreachable> {
        assert!(r.as_str().starts_with("relais"));
        let mut st = self.world.relay.borrow_mut();
        let nonce = st.session_nonce();
        self.next += 1;
        self.tickets.insert(self.next, (c.clone(), nonce));
        Ok(Prepared {
            ticket: self.next,
            nonce,
            pow_bits: st.pow_bits(),
        })
    }
    fn submit(&mut self, t: u64, s: &SignedCommand) -> Result<Response, Unreachable> {
        let hour = *self.world.hour.borrow();
        let (_, nonce) = self.tickets.remove(&t).ok_or(Unreachable)?;
        Ok(self.world.relay.borrow_mut().handle(s, &nonce, hour))
    }
    fn address(&mut self, onion: &Seed) -> Option<RelayAddress> {
        Some(address(onion))
    }
}

#[derive(Clone)]
struct Pipe {
    courier: Rc<RefCell<Courier>>,
    net: Rc<RefCell<Net>>,
    clock: Rc<RefCell<u64>>,
}

impl Channel for Pipe {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ChannelClosed> {
        let now = *self.clock.borrow();
        let mut c = self.courier.borrow_mut();
        Ok(c.handle(&mut *self.net.borrow_mut(), request, now))
    }
}

struct Phone {
    m: Messenger,
    link: ChannelLink<Pipe>,
    pipe: Pipe,
    online: Rc<RefCell<bool>>,
    store: Store,
    _vault: tempfile::TempDir,
}

impl Phone {
    fn new(world: &World) -> Self {
        let courier = Rc::new(RefCell::new(Courier::new()));
        let online = Rc::new(RefCell::new(true));
        world
            .phones
            .borrow_mut()
            .push((courier.clone(), online.clone()));
        let pipe = Pipe {
            courier,
            net: Rc::new(RefCell::new(Net {
                world: world.clone(),
                tickets: HashMap::new(),
                next: 0,
                sends: Vec::new(),
            })),
            clock: Rc::new(RefCell::new(0)),
        };
        let vault = tempfile::tempdir().unwrap();
        let store = Store::create(
            vault.path(),
            &Passphrase::new(b"une phrase de passe tres longue et unique").unwrap(),
            &DeviceSecret::from_bytes(&mut [7u8; 32]),
            KdfParams::new(256, 1, 1).unwrap(),
        )
        .unwrap();
        Self {
            m: Messenger::new(&store.identity().unwrap()).unwrap(),
            link: ChannelLink::new(pipe.clone()),
            pipe,
            online,
            store,
            _vault: vault,
        }
    }

    fn sync(&mut self) {
        let table = self.m.courier_table(Mode::Balanced);
        self.link.set_table(table).unwrap();
    }

    fn slots(&self, n: usize) {
        for _ in 0..n {
            let mut clock = self.pipe.clock.borrow_mut();
            let mut c = self.pipe.courier.borrow_mut();
            let Some(wait) = c.next_in_ms(*clock) else {
                return;
            };
            *clock += wait;
            {
                let net = self.pipe.net.borrow();
                let mut hour = net.world.hour.borrow_mut();
                *hour = (*hour).max(HOUR + *clock / 3_600_000);
            }
            c.tick(&mut *self.pipe.net.borrow_mut(), *clock);
            c.save().unwrap();
            while c.mid_slot() {
                c.tick(&mut *self.pipe.net.borrow_mut(), *clock);
                c.save().unwrap();
            }
        }
    }

    fn poll(&mut self) -> Vec<Event> {
        let events = self.m.poll(&mut self.link, T0).unwrap();
        self.sync();
        events
    }

    fn try_send(&mut self, to: &ContactId, text: &str) -> Result<(), Error> {
        let id = MessageId::random().unwrap();
        let m = AppMessage::new(id, None, 0, Body::Text(text.into())).unwrap();
        self.m.send(&mut self.link, to, &m)
    }

    fn send(&mut self, to: &ContactId, text: &str) {
        self.try_send(to, text).unwrap();
    }

    fn start(&mut self, c: &ContactId) {
        self.m.start_direct(&mut self.link, c).unwrap();
        self.sync();
    }

    fn state(&self, c: &ContactId) -> DirectState {
        self.m.direct_state(c).unwrap()
    }

    /// Dépôts partis vers un téléphone (et non vers un relais) depuis le dernier appel.
    fn direct_sends(&self) -> usize {
        let sends = std::mem::take(&mut self.pipe.net.borrow_mut().sends);
        sends.iter().filter(|r| !r.starts_with("relais")).count()
    }

    /// Verrouillage puis réouverture du coffre.
    fn reopen(&mut self) {
        self.m.save(&self.store).unwrap();
        self.m = Messenger::load(&self.store).unwrap();
    }

    fn online(&self, on: bool) {
        *self.online.borrow_mut() = on;
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new("relais.onion:5223").unwrap()
}

fn world() -> World {
    let limits = Limits {
        pow_bits: 4,
        ..Limits::default()
    };
    World {
        relay: Rc::new(RefCell::new(RelayState::new(limits).unwrap())),
        hour: Rc::new(RefCell::new(HOUR)),
        phones: Rc::default(),
    }
}

/// Les deux facteurs tournent et les deux applications relèvent.
fn turn(a: &mut Phone, b: &mut Phone) -> (Vec<Event>, Vec<Event>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    for _ in 0..12 {
        a.slots(25);
        b.slots(25);
        ea.extend(a.poll());
        eb.extend(b.poll());
    }
    (ea, eb)
}

fn meet(alice: &mut Phone, bob: &mut Phone) -> (ContactId, ContactId) {
    let inv = alice
        .m
        .create_invitation(&mut alice.link, &relay(), T0)
        .unwrap();
    let a = bob
        .m
        .accept_invitation(&mut bob.link, &inv, &relay(), "Alice", T0)
        .unwrap();
    alice.sync();
    bob.sync();
    let (ea, _) = turn(alice, bob);
    let b = ea
        .iter()
        .find_map(|e| match e {
            Event::ContactRequested { contact } => Some(contact.clone()),
            _ => None,
        })
        .unwrap();
    (b, a)
}

fn verify(p: &mut Phone, c: &ContactId, q: &mut Phone, d: &ContactId) {
    let code = q.m.client_mut().safety_number(d).unwrap();
    assert!(
        p.m.client_mut()
            .verify_scanned(c, code.scannable())
            .unwrap()
    );
}

/// Deux téléphones en conversation, vérifiés des deux côtés.
fn pair() -> (Phone, ContactId, Phone, ContactId) {
    let w = world();
    let (mut alice, mut bob) = (Phone::new(&w), Phone::new(&w));
    let (b, a) = meet(&mut alice, &mut bob);
    verify(&mut alice, &b, &mut bob, &a);
    verify(&mut bob, &a, &mut alice, &b);
    (alice, b, bob, a)
}

/// Accord des deux côtés.
fn direct_pair() -> (Phone, ContactId, Phone, ContactId) {
    let (mut alice, b, mut bob, a) = pair();
    alice.start(&b);
    turn(&mut alice, &mut bob);
    bob.start(&a);
    turn(&mut alice, &mut bob);
    assert_eq!(alice.state(&b), DirectState::Active);
    assert_eq!(bob.state(&a), DirectState::Active);
    alice.direct_sends();
    bob.direct_sends();
    (alice, b, bob, a)
}

fn texts(events: &[Event]) -> Vec<String> {
    let text = |e: &Event| match e {
        Event::Message { message, .. } => match message.body() {
            Body::Text(t) => Some(t.clone()),
            _ => None,
        },
        _ => None,
    };
    events.iter().filter_map(text).collect()
}

fn told(events: &[Event]) -> usize {
    let direct = |e: &&Event| matches!(e, Event::Direct { .. });
    events.iter().filter(direct).count()
}

/// Désactivé par défaut ; une proposition seule ne change rien ; il faut l'accord des deux côtés.
#[test]
fn both_sides_must_agree() {
    let (mut alice, b, mut bob, a) = pair();
    assert_eq!(alice.state(&b), DirectState::Off);
    assert!(alice.m.courier_table(Mode::Balanced).hosts.is_empty());
    alice.start(&b);
    assert_eq!(alice.state(&b), DirectState::Offered);
    let (_, eb) = turn(&mut alice, &mut bob);
    assert_eq!(told(&eb), 1);
    assert_eq!(bob.state(&a), DirectState::Proposed);
    let table = bob.m.courier_table(Mode::Balanced);
    assert!(
        table.hosts.is_empty(),
        "rien n'est ouvert sans l'accord de Bob"
    );
    assert!(table.send.iter().all(|e| !e.pace.is_direct()));

    alice.send(&b, "par le relais");
    bob.send(&a, "moi aussi");
    let (ea, eb) = turn(&mut alice, &mut bob);
    assert_eq!(texts(&eb), ["par le relais"]);
    assert_eq!(texts(&ea), ["moi aussi"]);
    assert_eq!(alice.direct_sends() + bob.direct_sends(), 0);

    bob.start(&a);
    assert_eq!(bob.state(&a), DirectState::Active);
    let (ea, _) = turn(&mut alice, &mut bob);
    assert_eq!(told(&ea), 1);
    assert_eq!(alice.state(&b), DirectState::Active);
}

#[test]
fn an_unverified_contact_is_refused() {
    let w = world();
    let (mut alice, mut bob) = (Phone::new(&w), Phone::new(&w));
    let (b, _a) = meet(&mut alice, &mut bob);
    let r = alice.m.start_direct(&mut alice.link, &b);
    assert!(matches!(r, Err(Error::NotReady)));
    assert_eq!(alice.state(&b), DirectState::Off);
}

#[test]
fn refusing_a_proposal_changes_nothing_and_tells_the_contact() {
    let (mut alice, b, mut bob, a) = pair();
    alice.start(&b);
    turn(&mut alice, &mut bob);
    bob.m.stop_direct(&mut bob.link, &a).unwrap();
    bob.sync();
    let (ea, _) = turn(&mut alice, &mut bob);
    assert_eq!(told(&ea), 1);
    assert_eq!(alice.state(&b), DirectState::Off);
    assert!(
        !alice.m.direct_paused(&b).unwrap(),
        "jamais actif : pas de pause"
    );
    alice.send(&b, "suite");
    assert_eq!(texts(&turn(&mut alice, &mut bob).1), ["suite"]);
}

/// Les messages vont de téléphone à téléphone, survivent à une réouverture du coffre, et le relais ne
/// voit pas ses files s'arrêter.
#[test]
fn active_messages_go_from_phone_to_phone_only() {
    let (mut alice, b, mut bob, a) = direct_pair();
    alice.send(&b, "un");
    bob.send(&a, "deux");
    let (ea, eb) = turn(&mut alice, &mut bob);
    assert_eq!(
        (texts(&ea), texts(&eb)),
        (vec!["deux".into()], vec!["un".into()])
    );
    assert!(alice.direct_sends() > 0 && bob.direct_sends() > 0);

    alice.reopen();
    assert_eq!(alice.state(&b), DirectState::Active);
    alice.sync();
    alice.send(&b, "trois");
    assert_eq!(texts(&turn(&mut alice, &mut bob).1), ["trois"]);
    alice.slots(200);
    let sends = &alice.pipe.net.borrow().sends;
    assert!(
        sends.iter().any(|r| r.starts_with("relais")),
        "les factices continuent vers le relais"
    );
}

/// Attaque : un réseau qui empêche les téléphones de se joindre voudrait faire repasser les messages
/// par le relais. Ils attendent, aussi longtemps qu'il le faut.
#[test]
fn an_unreachable_phone_never_brings_messages_back_to_the_relay() {
    let (mut alice, b, mut bob, _a) = direct_pair();
    bob.online(false);
    alice.send(&b, "secret");
    alice.send(&b, "encore");
    for _ in 0..5 {
        assert_eq!(texts(&turn(&mut alice, &mut bob).1), Vec::<String>::new());
    }
    assert_eq!(alice.state(&b), DirectState::Active);
    assert_eq!(alice.m.direct_waiting(&mut alice.link, &b).unwrap(), 2);
    alice.reopen();
    alice.sync();
    assert_eq!(alice.m.direct_waiting(&mut alice.link, &b).unwrap(), 2);
    bob.online(true);
    assert_eq!(texts(&turn(&mut alice, &mut bob).1), ["secret", "encore"]);
    assert_eq!(alice.m.direct_waiting(&mut alice.link, &b).unwrap(), 0);
}

/// Le contact arrête : ce qui attendait reste ici, rien de neuf ne part, jusqu'au choix de
/// l'utilisateur ; ensuite tout arrive, une fois et dans l'ordre.
#[test]
fn when_the_contact_stops_sending_is_paused_until_the_user_chooses() {
    let (mut alice, b, mut bob, a) = direct_pair();
    bob.online(false);
    alice.send(&b, "un");
    alice.send(&b, "deux");
    bob.m.stop_direct(&mut bob.link, &a).unwrap();
    bob.sync();
    assert!(!bob.m.direct_paused(&a).unwrap(), "Bob, lui, a choisi");
    let (ea, eb) = turn(&mut alice, &mut bob);
    assert_eq!(told(&ea), 1);
    assert!(texts(&eb).is_empty());
    assert_eq!(alice.state(&b), DirectState::Off);
    assert!(alice.m.direct_paused(&b).unwrap());
    assert!(matches!(
        alice.try_send(&b, "trois"),
        Err(Error::DirectPaused)
    ));
    assert_eq!(alice.m.direct_waiting(&mut alice.link, &b).unwrap(), 2);

    alice.reopen();
    alice.sync();
    for _ in 0..3 {
        assert!(texts(&turn(&mut alice, &mut bob).1).is_empty());
    }
    assert!(alice.m.direct_paused(&b).unwrap());

    alice.m.resume_relay(&mut alice.link, &b).unwrap();
    alice.sync();
    alice.send(&b, "trois");
    assert_eq!(
        texts(&turn(&mut alice, &mut bob).1),
        ["un", "deux", "trois"]
    );
}

/// En pause, l'utilisateur peut aussi redemander le mode direct : ce qui attendait part en direct.
#[test]
fn a_paused_conversation_can_go_direct_again() {
    let (mut alice, b, mut bob, a) = direct_pair();
    bob.online(false);
    alice.send(&b, "un");
    bob.m.stop_direct(&mut bob.link, &a).unwrap();
    bob.sync();
    turn(&mut alice, &mut bob);
    assert!(alice.m.direct_paused(&b).unwrap());
    bob.online(true);
    turn(&mut alice, &mut bob);
    alice.start(&b);
    assert!(
        alice.m.direct_paused(&b).unwrap(),
        "pas encore d'accord de Bob"
    );
    turn(&mut alice, &mut bob);
    alice.direct_sends();
    bob.start(&a);
    let (_, eb) = turn(&mut alice, &mut bob);
    assert_eq!(texts(&eb), ["un"]);
    assert!(alice.direct_sends() > 0);
    assert!(!alice.m.direct_paused(&b).unwrap());
}

/// Messages déjà confirmés à Bob, pas encore lus par son application, quand Bob arrête.
#[test]
fn messages_already_received_survive_a_stop() {
    let (mut alice, b, mut bob, a) = direct_pair();
    alice.send(&b, "déjà là");
    alice.slots(60);
    assert_eq!(alice.m.direct_waiting(&mut alice.link, &b).unwrap(), 0);
    bob.m.stop_direct(&mut bob.link, &a).unwrap();
    bob.reopen();
    bob.sync();
    assert_eq!(texts(&bob.poll()), ["déjà là"]);
    bob.poll();
    let t = bob.m.courier_table(Mode::Balanced);
    assert!(
        t.hosts.is_empty() && t.closed.is_empty(),
        "plus rien d'ouvert"
    );
}

/// Une adresse et des clés par contact : deux contacts ne peuvent pas comparer leurs annonces.
#[test]
fn each_contact_gets_its_own_address() {
    let w = world();
    let mut alice = Phone::new(&w);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut bob = Phone::new(&w);
        let (b, a) = meet(&mut alice, &mut bob);
        verify(&mut alice, &b, &mut bob, &a);
        alice.start(&b);
        seen.push(bob);
    }
    let hosts = alice.m.courier_table(Mode::Balanced).hosts;
    assert_eq!(hosts.len(), 2);
    assert!(hosts[0].onion != hosts[1].onion);
    assert!(hosts[0].send_id != hosts[1].send_id);
    assert!(hosts[0].sender_pub != hosts[1].sender_pub);
    const { assert!(MAX_DIRECT >= 2) };
}

/// Contact supprimé : sa boîte se ferme avec lui.
#[test]
fn removing_the_contact_closes_the_box() {
    let (mut alice, b, _bob, _a) = direct_pair();
    alice.m.delete_contact(&mut alice.link, &b).unwrap();
    let t = alice.m.courier_table(Mode::Balanced);
    assert!(t.hosts.is_empty() && t.closed.is_empty());
    assert!(t.send.iter().all(|e| !e.pace.is_direct()));
}

/// Chaque annonce est numérotée : « arrêt » puis « nouvelle proposition » gardent leur sens.
#[test]
fn stop_and_start_again_several_times() {
    let (mut alice, b, mut bob, a) = direct_pair();
    for i in 0..3 {
        alice.m.stop_direct(&mut alice.link, &b).unwrap();
        alice.sync();
        turn(&mut alice, &mut bob);
        assert_eq!(bob.state(&a), DirectState::Off);
        assert!(bob.m.direct_paused(&a).unwrap());
        alice.start(&b);
        bob.start(&a);
        turn(&mut alice, &mut bob);
        assert_eq!(alice.state(&b), DirectState::Active);
        assert_eq!(bob.state(&a), DirectState::Active);
        let text = format!("tour {i}");
        bob.send(&a, &text);
        assert_eq!(texts(&turn(&mut alice, &mut bob).0), [text]);
    }
}
