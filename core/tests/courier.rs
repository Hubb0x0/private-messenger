//! Le cœur derrière le facteur : chaque téléphone a son facteur (`pm_courier::Courier`) relié au cœur
//! par un canal (`ChannelLink`), et les deux facteurs parlent au même relais réel en mémoire. Couvre :
//! acheminement aux créneaux, factices jetés, blobs en attente qui suivent une file déplacée,
//! « renouveler toutes mes files », rotation périodique, signe de vie quotidien (entretien explicite,
//! jamais déclenché par une relève).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use pm_core::courier::{Channel, ChannelClosed, ChannelLink, Mode, RETIRE_GRACE_SECS};
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_courier::{Courier, Table};
use pm_proto::secrets::AuthKey;
use pm_proto::{BLOB_LEN, Blob, Command, ErrorCode, Response, SessionNonce, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const HOUR: u64 = 500_000;
const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

type Shared = Rc<RefCell<RelayState>>;

struct Net {
    relay: Shared,
    tickets: HashMap<u64, (Command, SessionNonce)>,
    next: u64,
    /// Réseau coupé (tunnel, mode avion) : le relais est injoignable.
    down: bool,
}

impl Network for Net {
    fn request(
        &mut self,
        _: &RelayAddress,
        c: Command,
        k: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        if self.down {
            return Err(Unreachable);
        }
        let mut st = self.relay.borrow_mut();
        let nonce = st.session_nonce();
        let mut s = match k {
            Some(k) => SignedCommand::sign(c, k, &nonce),
            None => SignedCommand::unsigned(c),
        };
        if s.needs_pow() {
            s = s.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        Ok(st.handle(&s, &nonce, HOUR))
    }
    fn prepare(&mut self, _: &RelayAddress, c: &Command) -> Result<Prepared, Unreachable> {
        if self.down {
            return Err(Unreachable);
        }
        let mut st = self.relay.borrow_mut();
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
        let (c, nonce) = self.tickets.remove(&t).ok_or(Unreachable)?;
        if s.command() != &c {
            return Err(Unreachable);
        }
        Ok(self.relay.borrow_mut().handle(s, &nonce, HOUR))
    }
}

/// Le facteur d'un téléphone, vu du processus principal comme un canal d'octets.
#[derive(Clone)]
struct Pipe {
    courier: Rc<RefCell<Courier>>,
    net: Rc<RefCell<Net>>,
    clock: Rc<RefCell<u64>>,
}

impl Channel for Pipe {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ChannelClosed> {
        let now = *self.clock.borrow();
        Ok(self
            .courier
            .borrow_mut()
            .handle(&mut *self.net.borrow_mut(), request, now))
    }
}

struct Phone {
    m: Messenger,
    link: ChannelLink<Pipe>,
    pipe: Pipe,
    /// Coffre du téléphone (enregistrement et réouverture de l'état).
    store: Store,
    _vault: tempfile::TempDir,
}

impl Phone {
    fn new(relay: &Shared) -> Self {
        let pipe = Pipe {
            courier: Rc::new(RefCell::new(Courier::new())),
            net: Rc::new(RefCell::new(Net {
                relay: relay.clone(),
                tickets: HashMap::new(),
                next: 0,
                down: false,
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
            store,
            _vault: vault,
        }
    }

    /// Déverrouillage (ou fin d'une action) : la table du facteur est mise à jour.
    fn sync(&mut self, mode: Mode) {
        let table = self.m.courier_table(mode);
        self.link.set_table(table).unwrap();
    }

    /// Exécute `n` créneaux du facteur.
    fn slots(&self, n: usize) {
        for _ in 0..n {
            let mut clock = self.pipe.clock.borrow_mut();
            let mut c = self.pipe.courier.borrow_mut();
            let Some(wait) = c.next_in_ms(*clock) else {
                return;
            };
            *clock += wait;
            c.tick(&mut *self.pipe.net.borrow_mut(), *clock);
        }
    }

    fn pending(&self) -> usize {
        self.pipe.courier.borrow().pending_len()
    }

    fn inbox(&self) -> usize {
        self.pipe.courier.borrow().inbox_len()
    }

    fn poll(&mut self, now: u64) -> Vec<Event> {
        self.m.poll(&mut self.link, now).unwrap()
    }

    /// Déverrouillage : relève (entrée du facteur), puis entretien des files.
    fn unlock(&mut self, now: u64) -> Vec<Event> {
        let events = self.poll(now);
        self.m.maintain(&mut self.link, now);
        events
    }

    fn send(&mut self, to: &ContactId, text: &str) -> AppMessage {
        let m = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Text(text.into()),
        )
        .unwrap();
        self.m.send(&mut self.link, to, &m).unwrap();
        m
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new("relais.onion:5223").unwrap()
}

fn shared() -> Shared {
    let limits = Limits {
        pow_bits: 4,
        ..Limits::default()
    };
    Rc::new(RefCell::new(RelayState::new(limits).unwrap()))
}

/// Deux téléphones en conversation établie (poignée de main par le facteur, sans table), puis tables
/// confiées aux facteurs.
fn pair(relay_state: &Shared, mode: Mode) -> (Phone, ContactId, Phone, ContactId) {
    let (mut alice, mut bob) = (Phone::new(relay_state), Phone::new(relay_state));
    let inv = alice
        .m
        .create_invitation(&mut alice.link, &relay(), T0)
        .unwrap();
    let a = bob
        .m
        .accept_invitation(&mut bob.link, &inv, &relay(), "Alice", T0)
        .unwrap();
    let Event::ContactRequested { contact: b } = alice.poll(T0)[0].clone() else {
        panic!()
    };
    assert_eq!(
        bob.poll(T0),
        vec![Event::ContactConnected { contact: a.clone() }]
    );
    assert_eq!(
        alice.poll(T0),
        vec![Event::ContactConnected { contact: b.clone() }]
    );
    alice.sync(mode);
    bob.sync(mode);
    (alice, b, bob, a)
}

/// Fait passer tout ce qu'`from` a en attente, puis relève chez `to` jusqu'à ce que son facteur ait
/// tout ramassé.
fn carry(from: &Phone, to: &Phone) {
    for _ in 0..10_000 {
        if from.pending() == 0 {
            break;
        }
        from.slots(1);
    }
    assert_eq!(from.pending(), 0);
    // Le facteur de `to` relève à son rythme ; quelques dizaines de créneaux suffisent.
    to.slots(200);
}

fn texts(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message { message, .. } => match message.body() {
                Body::Text(t) => Some(t.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

#[test]
fn messages_wait_for_a_slot_and_arrive_through_both_couriers() {
    let st = shared();
    let (mut alice, b, mut bob, _a) = pair(&st, Mode::Balanced);
    let before = st.borrow().total_blobs();
    alice.send(&b, "bonjour");
    assert_eq!(
        st.borrow().total_blobs(),
        before,
        "rien ne part hors créneau"
    );
    assert_eq!(alice.pending(), 1);
    carry(&alice, &bob);
    assert!(bob.inbox() >= 1);
    assert_eq!(texts(&bob.poll(T0)), vec!["bonjour".to_owned()]);
    assert_eq!(bob.inbox(), 0, "tout est traité au déverrouillage");
}

#[test]
fn dummies_from_the_contact_courier_are_discarded_silently() {
    let st = shared();
    let (alice, _b, mut bob, _a) = pair(&st, Mode::Balanced);
    alice.slots(30);
    bob.slots(200);
    assert!(bob.inbox() > 0, "des factices sont arrivés");
    assert_eq!(bob.poll(T0), vec![]);
    assert_eq!(bob.inbox(), 0);
}

/// Des messages encore dans le facteur d'Alice quand Bob change de file le suivent : ils sont repris,
/// rescellés pour la nouvelle file et arrivent une seule fois, même si l'ancienne file est déjà détruite.
#[test]
fn pending_blobs_follow_a_moved_queue() {
    let st = shared();
    let (mut alice, b, mut bob, a) = pair(&st, Mode::Discreet);
    assert_eq!(bob.m.renew_all_queues(&mut bob.link, T0).unwrap(), 1);
    bob.sync(Mode::Discreet);
    carry(&bob, &alice); // l'annonce de Bob attend, chiffrée, dans le facteur d'Alice
    alice.send(&b, "un");
    alice.send(&b, "deux");
    assert_eq!(alice.pending(), 2, "encore adressés à l'ancienne file");
    let later = T0 + RETIRE_GRACE_SECS + 1;
    bob.unlock(later); // fin de grâce : l'ancienne file de Bob est détruite
    // Alice déverrouille : l'annonce est traitée, les deux messages sont rescellés et partent.
    alice.poll(later);
    assert_eq!(alice.pending(), 0);
    bob.slots(200);
    assert_eq!(
        texts(&bob.poll(later)),
        vec!["un".to_owned(), "deux".to_owned()]
    );
    // La conversation continue dans les deux sens.
    alice.sync(Mode::Discreet);
    bob.sync(Mode::Discreet);
    bob.send(&a, "reçu");
    carry(&bob, &alice);
    assert_eq!(texts(&alice.poll(later)), vec!["reçu".to_owned()]);
}

/// Bug signalé (partie A, point 3) : « les messages en attente ne sont pas toujours rechiffrés après un
/// changement de file ». Alice traite l'annonce de Bob pendant une coupure réseau : les messages repris
/// au facteur ne peuvent pas partir tout de suite. Ils ne doivent pas être perdus : gardés (scellés dans
/// le coffre), ils partent dès que le réseau revient, une seule fois chacun, dans l'ordre.
#[test]
fn pending_blobs_survive_a_move_handled_while_offline() {
    let st = shared();
    let (mut alice, b, mut bob, _a) = pair(&st, Mode::Discreet);
    assert_eq!(bob.m.renew_all_queues(&mut bob.link, T0).unwrap(), 1);
    bob.sync(Mode::Discreet);
    carry(&bob, &alice);
    alice.send(&b, "un");
    alice.send(&b, "deux");
    assert_eq!(alice.pending(), 2);
    let later = T0 + RETIRE_GRACE_SECS + 1;
    bob.unlock(later); // l'ancienne file de Bob est détruite
    // Coupure chez Alice au moment où elle déverrouille et traite l'annonce.
    alice.pipe.net.borrow_mut().down = true;
    alice.poll(later);
    // Le vrai coffre est enregistré puis rouvert (l'application a pu être tuée entre-temps).
    alice.m.save(&alice.store).unwrap();
    alice.m = Messenger::load(&alice.store).unwrap();
    // Le réseau revient : déverrouillage suivant, table à jour, créneaux.
    alice.pipe.net.borrow_mut().down = false;
    alice.unlock(later + 60);
    alice.sync(Mode::Discreet);
    carry(&alice, &bob);
    assert_eq!(
        texts(&bob.poll(later + 60)),
        vec!["un".to_owned(), "deux".to_owned()],
        "les messages repris pendant la coupure sont perdus"
    );
    // Rien n'est envoyé deux fois.
    alice.unlock(later + 120);
    carry(&alice, &bob);
    assert_eq!(texts(&bob.poll(later + 120)), Vec::<String>::new());
}

/// Ajout 3 : après « renouveler toutes mes files » des deux côtés et le délai de grâce, la table saisie
/// avant ne sert plus à rien : relève et dépôt avec les anciennes graines sont refusés par le relais.
#[test]
fn after_renewal_a_seized_courier_table_is_useless() {
    let st = shared();
    let (mut alice, _b, mut bob, _a) = pair(&st, Mode::Balanced);
    let seized: Table = alice.m.courier_table(Mode::Balanced);
    alice.m.renew_all_queues(&mut alice.link, T0).unwrap();
    alice.sync(Mode::Balanced);
    carry(&alice, &bob);
    bob.poll(T0); // Move d'Alice + demande de renouvellement : Bob change sa file à son tour
    bob.sync(Mode::Balanced);
    carry(&bob, &alice);
    alice.poll(T0);
    // Délai de grâce écoulé : les anciennes files sont détruites.
    let later = T0 + RETIRE_GRACE_SECS + 1;
    alice.unlock(later);
    bob.unlock(later);

    let mut net = Net {
        relay: st.clone(),
        tickets: HashMap::new(),
        next: 0,
        down: false,
    };
    for e in &seized.recv {
        let r = net.request(
            &e.relay,
            Command::Recv { recv_id: e.recv_id },
            Some(&e.seed.key()),
        );
        assert_eq!(
            r,
            Ok(Response::Err(ErrorCode::Refused)),
            "ancienne file de relève"
        );
    }
    assert!(!seized.send.is_empty());
    for e in &seized.send {
        let blob = Blob::from_bytes(&[1; BLOB_LEN]).unwrap();
        let r = net.request(
            &e.relay,
            Command::Send {
                send_id: e.send_id,
                blob,
            },
            Some(&e.seed.key()),
        );
        assert_eq!(
            r,
            Ok(Response::Err(ErrorCode::Refused)),
            "ancienne file de dépôt"
        );
    }
}

/// Une demande de renouvellement ne fait changer de file qu'une fois par jour au plus.
#[test]
fn renew_requests_are_rate_limited() {
    let st = shared();
    let (mut alice, _b, mut bob, _a) = pair(&st, Mode::Balanced);
    let ids = |p: &Phone| -> Vec<[u8; 32]> {
        p.m.courier_table(Mode::Balanced)
            .recv
            .iter()
            .map(|e| *e.recv_id.as_bytes())
            .collect()
    };
    for round in 0..2 {
        alice
            .m
            .renew_all_queues(&mut alice.link, T0 + round)
            .unwrap();
        alice.sync(Mode::Balanced);
        carry(&alice, &bob);
        let before = ids(&bob);
        bob.poll(T0 + round);
        let after = ids(&bob);
        if round == 0 {
            assert_ne!(before, after, "première demande : Bob change de file");
        } else {
            assert_eq!(before, after, "seconde demande le même jour : ignorée");
        }
        bob.sync(Mode::Balanced);
    }
}

#[test]
fn queues_rotate_periodically_and_the_conversation_survives() {
    let st = shared();
    let (mut alice, b, mut bob, _a) = pair(&st, Mode::Balanced);
    let first = alice.m.courier_table(Mode::Balanced).recv[0].recv_id;
    let later = T0 + 400 * DAY; // bien au-delà de la période moyenne (30 jours)
    alice.unlock(T0); // premier entretien : instant de rotation tiré
    alice.unlock(later);
    alice.sync(Mode::Balanced);
    let table = alice.m.courier_table(Mode::Balanced);
    assert!(
        table.recv.iter().any(|e| e.recv_id != first),
        "nouvelle file"
    );
    carry(&alice, &bob);
    bob.poll(later);
    bob.sync(Mode::Balanced);
    alice.send(&b, "après rotation");
    carry(&alice, &bob);
    assert_eq!(texts(&bob.poll(later)), vec!["après rotation".to_owned()]);
}

/// Signe de vie quotidien : les factices ne prouvent rien (illisibles), un message de bruit chiffré
/// part chaque jour vers chaque contact et entretient le décompte d'inactivité du contact.
#[test]
fn a_daily_sign_of_life_reaches_each_contact() {
    let st = shared();
    let (mut alice, _b, mut bob, a) = pair(&st, Mode::Balanced);
    alice.m.set_rotation(None).unwrap();
    let next_day = T0 + DAY + 1;
    alice.unlock(next_day);
    assert_eq!(alice.pending(), 1, "un signe de vie en attente");
    carry(&alice, &bob);
    assert_eq!(bob.poll(next_day), vec![], "aucun événement visible");
    assert_eq!(bob.m.last_seen(&a).unwrap(), next_day);
    alice.unlock(next_day + 60);
    assert_eq!(alice.pending(), 0, "un seul par jour");
}

/// Règle A4 : une relève (ou un réveil) ne déclenche jamais l'entretien : ni signe de vie, ni rotation,
/// même longtemps après.
#[test]
fn polling_alone_never_triggers_upkeep() {
    let st = shared();
    let (mut alice, _b, _bob, _a) = pair(&st, Mode::Balanced);
    let first = alice.m.courier_table(Mode::Balanced).recv[0].recv_id;
    alice.poll(T0 + 400 * DAY);
    alice
        .m
        .handle_wake(&mut alice.link, T0 + 401 * DAY)
        .unwrap();
    assert_eq!(alice.pending(), 0, "aucun signe de vie");
    assert_eq!(alice.m.courier_table(Mode::Balanced).recv[0].recv_id, first);
}
