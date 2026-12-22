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
    /// Horloge du facteur au moment de la demande en cours.
    stamp: u64,
    /// Instant (horloge du facteur) de chaque création de file (`NEW`) vue par le relais.
    news: Vec<u64>,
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
        if matches!(c, Command::New { .. }) {
            self.news.push(self.stamp);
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
        if matches!(c, Command::New { .. }) {
            self.news.push(self.stamp);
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
        self.net.borrow_mut().stamp = now;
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
                stamp: 0,
                news: Vec::new(),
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
            self.pipe.net.borrow_mut().stamp = *clock;
            // Comme le service : un échange par appel, l'état enregistré après chacun.
            c.tick(&mut *self.pipe.net.borrow_mut(), *clock);
            c.save().unwrap();
            while c.mid_slot() {
                c.tick(&mut *self.pipe.net.borrow_mut(), *clock);
                c.save().unwrap();
            }
        }
    }

    /// Le téléphone reste `days` jours sans être ouvert : l'horloge du facteur avance d'un bloc, puis
    /// chaque créneau échu (relèves, dépôts, création de réserve, destruction) s'exécute une fois.
    fn jump(&self, days: u64) {
        *self.pipe.clock.borrow_mut() += days * 86_400_000;
        let now = *self.pipe.clock.borrow();
        self.pipe.net.borrow_mut().stamp = now;
        let mut c = self.pipe.courier.borrow_mut();
        for _ in 0..10_000 {
            if c.next_in_ms(now) != Some(0) {
                break;
            }
            c.tick(&mut *self.pipe.net.borrow_mut(), now);
            c.save().unwrap();
        }
    }

    /// Instants des créations de file vues par le relais, pour ce téléphone.
    fn news(&self) -> Vec<u64> {
        self.pipe.net.borrow().news.clone()
    }

    /// Fait tourner le facteur jusqu'à ce que `n` files de plus qu'à l'instant `before` soient créées.
    fn until_created(&self, before: usize, n: usize) -> Vec<u64> {
        for _ in 0..200_000 {
            if self.news().len() >= before + n {
                break;
            }
            self.slots(1);
        }
        let news = self.news();
        assert_eq!(news.len(), before + n, "files créées par le facteur");
        news[before..].to_vec()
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

/// Un contact de plus pour `alice` : renvoie (le contact vu par Alice, son téléphone, Alice vue par lui).
fn join(alice: &mut Phone, relay_state: &Shared, mode: Mode) -> (ContactId, Phone, ContactId) {
    let mut bob = Phone::new(relay_state);
    let inv = alice
        .m
        .create_invitation(&mut alice.link, &relay(), T0)
        .unwrap();
    let a = bob
        .m
        .accept_invitation(&mut bob.link, &inv, &relay(), "Alice", T0)
        .unwrap();
    // Les files déjà confiées au facteur sont relevées par lui : quelques créneaux, puis la relève.
    alice.sync(mode);
    let mut b = None;
    for _ in 0..50 {
        alice.slots(20);
        if let Some(Event::ContactRequested { contact }) = alice.poll(T0).into_iter().next() {
            b = Some(contact);
            break;
        }
    }
    assert!(b.is_some(), "demande reçue");
    let b = b.unwrap();
    alice.sync(mode);
    for _ in 0..50 {
        carry(alice, &bob);
        if !bob.poll(T0).is_empty() {
            break;
        }
    }
    bob.sync(mode);
    for _ in 0..50 {
        carry(&bob, alice);
        if !alice.poll(T0).is_empty() {
            break;
        }
    }
    alice.sync(mode);
    (b, bob, a)
}

/// « Renouveler toutes mes files », comme le fait l'application : la demande, puis le facteur crée
/// chaque file à son instant (M7), puis le déverrouillage suivant adopte les nouvelles files.
fn renew_now(p: &mut Phone, mode: Mode, now: u64) -> usize {
    let n = p.m.renew_all_queues(&mut p.link, now).unwrap();
    adopt(p, mode, n, now);
    n
}

/// Le facteur crée les `n` réserves urgentes demandées, puis le déverrouillage suivant les adopte.
fn adopt(p: &mut Phone, mode: Mode, n: usize, now: u64) {
    let before = p.news().len();
    p.sync(mode);
    p.until_created(before, n);
    p.m.maintain(&mut p.link, now);
    p.sync(mode);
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

fn net_queues(st: &Shared) -> usize {
    st.borrow().queue_count()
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
    assert_eq!(renew_now(&mut bob, Mode::Discreet, T0), 1);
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
    assert_eq!(renew_now(&mut bob, Mode::Discreet, T0), 1);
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
    assert_eq!(renew_now(&mut alice, Mode::Balanced, T0), 1);
    carry(&alice, &bob);
    bob.poll(T0); // Move d'Alice + demande de renouvellement : Bob change sa file à son tour
    adopt(&mut bob, Mode::Balanced, 1, T0);
    carry(&bob, &alice);
    alice.poll(T0);
    // Délai de grâce écoulé : la destruction des anciennes files est confiée aux facteurs, qui les
    // vident puis les détruisent à un instant aléatoire (RT-17).
    let later = T0 + RETIRE_GRACE_SECS + 1;
    for p in [&mut alice, &mut bob] {
        p.unlock(later);
        p.sync(Mode::Balanced);
        p.jump(25);
    }

    let mut net = Net {
        relay: st.clone(),
        tickets: HashMap::new(),
        next: 0,
        down: false,
        stamp: 0,
        news: Vec::new(),
    };
    for e in &seized.recv {
        let r = net.request(
            &e.relay,
            Command::Recv {
                recv_id: e.recv_id,
                ack: None,
            },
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
    let (mut alice, _b, mut bob, a) = pair(&st, Mode::Balanced);
    let ids = |p: &Phone| -> Vec<[u8; 32]> {
        p.m.courier_table(Mode::Balanced)
            .recv
            .iter()
            .map(|e| *e.recv_id.as_bytes())
            .collect()
    };
    for round in 0..2 {
        assert_eq!(renew_now(&mut alice, Mode::Balanced, T0 + round), 1);
        carry(&alice, &bob);
        let before = ids(&bob);
        let asked = bob.m.courier_table(Mode::Balanced).spares.len();
        bob.poll(T0 + round);
        let urgent = bob
            .m
            .courier_table(Mode::Balanced)
            .spares
            .iter()
            .filter(|s| s.urgent)
            .count();
        if round == 0 {
            assert_eq!((asked, urgent), (0, 1), "première demande : suivie");
            adopt(&mut bob, Mode::Balanced, 1, T0);
            assert_ne!(before, ids(&bob), "Bob change de file");
        } else {
            assert_eq!(urgent, 0, "seconde demande le même jour : ignorée");
            assert_eq!(before, ids(&bob));
        }
        bob.sync(Mode::Balanced);
        // Bob écrit dans la nouvelle file d'Alice : l'ancienne est retirée, un second renouvellement
        // est possible tout de suite.
        bob.send(&a, "vu");
        carry(&bob, &alice);
        alice.poll(T0 + round);
        alice.sync(Mode::Balanced);
    }
}

/// RT-17 : renouvellement quotidien décalé. Au déverrouillage, le principal ne fait que demander une
/// réserve (aucune commande au relais) ; le facteur la crée à un instant aléatoire qui lui est propre ;
/// au déverrouillage suivant, le principal l'adopte (annonce déposée à un créneau) ; l'ancienne file est
/// retirée au premier blob reçu dans la nouvelle, puis détruite par le facteur. Les deux sens de la
/// conversation sont sur des relais différents quand la liste en offre deux.
#[test]
fn queues_rotate_periodically_and_the_conversation_survives() {
    let st = shared();
    let (mut alice, b, mut bob, _a) = pair(&st, Mode::Balanced);
    let other = RelayAddress::new("autre.onion:5223").unwrap();
    alice.m.set_relays(vec![relay(), other.clone()]).unwrap();
    assert_eq!(
        alice.m.rotation(),
        Some(1),
        "renouvellement quotidien par défaut"
    );
    let first_entry = alice.m.courier_table(Mode::Balanced).recv[0].clone();
    let first = first_entry.recv_id;
    let seen = st.borrow().queue_count();
    alice.unlock(T0);
    alice.sync(Mode::Balanced);
    assert_eq!(
        st.borrow().queue_count(),
        seen,
        "rien n'est créé au déverrouillage"
    );
    let table = alice.m.courier_table(Mode::Balanced);
    assert_eq!(table.spares.len(), 1, "une réserve demandée au facteur");
    assert_eq!(
        table.spares[0].relay, other,
        "l'autre relais que celui du contact"
    );
    assert_eq!(table.renew_mean_ms, 86_400_000);

    // Le facteur crée la réserve pendant que l'application est fermée.
    let before = net_queues(&st);
    alice.jump(25);
    assert_eq!(net_queues(&st), before + 1, "réserve créée par le facteur");
    let _ = seen;
    let later = T0 + 25 * DAY;
    alice.unlock(later);
    alice.sync(Mode::Balanced);
    let table = alice.m.courier_table(Mode::Balanced);
    let new = table.recv.iter().find(|e| e.recv_id != first).unwrap();
    assert_eq!(new.relay, other);
    assert!(
        table.recv.iter().any(|e| e.recv_id == first),
        "ancienne encore relevée"
    );
    assert!(
        alice.pending() >= 1,
        "annonce (et signe de vie) déposés aux prochains créneaux"
    );

    carry(&alice, &bob);
    bob.poll(later);
    bob.sync(Mode::Balanced);
    alice.send(&b, "après rotation");
    carry(&alice, &bob);
    assert_eq!(texts(&bob.poll(later)), vec!["après rotation".to_owned()]);

    // Le facteur de Bob dépose désormais (factices compris) dans la nouvelle file : au déverrouillage,
    // Alice confie la destruction de l'ancienne à son facteur, qui la vide puis la détruit plus tard.
    bob.slots(100);
    alice.slots(200);
    alice.unlock(later + 60);
    alice.sync(Mode::Balanced);
    alice.jump(25);
    alice.unlock(later + 120);
    alice.sync(Mode::Balanced);
    let table = alice.m.courier_table(Mode::Balanced);
    assert!(
        table.recv.iter().all(|e| e.recv_id != first),
        "ancienne file oubliée"
    );
    let mut net = Net {
        relay: st.clone(),
        tickets: HashMap::new(),
        next: 0,
        down: false,
        stamp: 0,
        news: Vec::new(),
    };
    let old = Command::Recv {
        recv_id: first,
        ack: None,
    };
    let r = net.request(&relay(), old, Some(&first_entry.seed.key()));
    assert_eq!(
        r,
        Ok(Response::Err(ErrorCode::Refused)),
        "ancienne file détruite au relais"
    );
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

/// RT-17 : les deux sens d'une conversation sur des relais différents (la file de réponse de l'invité
/// évite le relais de l'invitation), avertissement « un seul relais », choix de rotation et pauses
/// leurres (désactivées par défaut), tous conservés dans le coffre.
#[test]
fn directions_use_different_relays_and_settings_are_kept() {
    let st = shared();
    let (r1, r2) = (relay(), RelayAddress::new("autre.onion:5223").unwrap());
    let (mut alice, mut bob) = (Phone::new(&st), Phone::new(&st));
    assert!(bob.m.relay_warning(), "aucun relais : avertissement");
    bob.m.set_relays(vec![r1.clone()]).unwrap();
    assert!(bob.m.relay_warning(), "un seul relais : avertissement");
    bob.m.set_relays(vec![r1.clone(), r2.clone()]).unwrap();
    assert!(
        bob.m.set_relays(vec![r1.clone(), r1.clone()]).is_err(),
        "doublon"
    );
    let inv = alice.m.create_invitation(&mut alice.link, &r1, T0).unwrap();
    let a = bob
        .m
        .accept_invitation(&mut bob.link, &inv, &r1, "Alice", T0)
        .unwrap();
    let Event::ContactRequested { .. } = alice.poll(T0)[0].clone() else {
        panic!()
    };
    bob.poll(T0);
    alice.poll(T0);
    let table = bob.m.courier_table(Mode::Discreet);
    assert_eq!(table.recv[0].relay, r2, "réponse sur l'autre relais");
    assert_eq!(table.send[0].relay, r1);
    assert!(!bob.m.relay_warning(), "sens séparés, deux relais");
    let _ = a;

    // Rotation : 1 j (défaut), 7, 30, 90, 365 j ou désactivée.
    for d in [1, 7, 30, 90, 365] {
        bob.m.set_rotation(Some(d)).unwrap();
    }
    for d in [0, 2, 14, 366] {
        assert!(bob.m.set_rotation(Some(d)).is_err(), "{d} jours");
    }
    bob.m.set_rotation(Some(7)).unwrap();
    // Pauses leurres : désactivées par défaut, 0 à 3 par jour.
    assert_eq!(bob.m.decoy_pauses(), 0);
    assert_eq!(bob.m.courier_table(Mode::Discreet).decoy_pauses, 0);
    assert!(bob.m.set_decoy_pauses(4).is_err());
    bob.m.set_decoy_pauses(2).unwrap();
    bob.unlock(T0); // réserve demandée
    bob.m.save(&bob.store).unwrap();
    let loaded = Messenger::load(&bob.store).unwrap();
    assert_eq!(loaded.relays(), &[r1, r2][..]);
    assert_eq!(loaded.rotation(), Some(7));
    assert_eq!(loaded.decoy_pauses(), 2);
    let t = loaded.courier_table(Mode::Discreet);
    assert_eq!(t.decoy_pauses, 2);
    assert_eq!(t.renew_mean_ms, 7 * 86_400_000);
    assert_eq!(t.spares.len(), 1, "réserve conservée dans le coffre");

    // Rotation désactivée : plus aucune réserve demandée.
    let mut loaded = loaded;
    loaded.set_rotation(None).unwrap();
    assert!(loaded.courier_table(Mode::Discreet).spares.is_empty());
}

/// Relecture indépendante, M7 : « renouveler toutes mes files » ne crée plus rien sur-le-champ. Chaque
/// nouvelle file (conversations et boîte de groupe) est créée par le facteur à un instant aléatoire qui
/// lui est propre ; le relais ne peut plus regrouper les files d'un utilisateur par leur heure de
/// création. Les conversations continuent ensuite dans les deux sens.
#[test]
fn m7_renew_all_creates_each_queue_later_at_its_own_time() {
    let st = shared();
    let mode = Mode::Balanced;
    let (mut alice, b1, mut bob1, a1) = pair(&st, mode);
    let (b2, mut bob2, a2) = join(&mut alice, &st, mode);
    let (b3, mut bob3, a3) = join(&mut alice, &st, mode);
    alice
        .m
        .create_group(&mut alice.link, &relay(), "Alice")
        .unwrap();
    // Rotation automatique coupée : seules les créations demandées ici sont comptées.
    alice.m.set_rotation(None).unwrap();
    alice.sync(mode);

    let before = alice.news().len();
    let start = *alice.pipe.clock.borrow();
    assert_eq!(alice.m.renew_all_queues(&mut alice.link, T0).unwrap(), 4);
    alice.m.maintain(&mut alice.link, T0);
    assert_eq!(alice.news().len(), before, "aucune file créée sur-le-champ");
    alice.sync(mode);
    assert_eq!(alice.news().len(), before);

    let times = alice.until_created(before, 4);
    let mut distinct = times.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 4, "un instant par file : {times:?}");
    assert!(times.iter().all(|t| *t > start), "après la demande");

    // Déverrouillage suivant : les nouvelles files sont adoptées et annoncées.
    alice.m.maintain(&mut alice.link, T0 + 3600);
    alice.sync(mode);
    for (bob, a, b) in [
        (&mut bob1, &a1, &b1),
        (&mut bob2, &a2, &b2),
        (&mut bob3, &a3, &b3),
    ] {
        carry(&alice, bob);
        bob.unlock(T0 + 3600);
        bob.sync(mode);
        bob.send(a, "par la nouvelle file");
        carry(bob, &alice);
        let got = texts(&alice.poll(T0 + 3600));
        assert_eq!(got, vec!["par la nouvelle file".to_owned()]);
        alice.send(b, "et retour");
        carry(&alice, bob);
        assert_eq!(texts(&bob.poll(T0 + 3600)), vec!["et retour".to_owned()]);
    }
}

/// Relecture indépendante, M7 : un relais qui « perd » toutes les files d'un utilisateur ne lui fait
/// plus tout recréer d'un coup à la relève suivante (RT-13). Chaque file perdue est remplacée plus
/// tard, par une réserve que le facteur crée à son propre instant.
#[test]
fn m7_lost_queues_are_replaced_later_each_at_its_own_time() {
    let st = shared();
    let mode = Mode::Balanced;
    let (mut alice, b1, mut bob1, a1) = pair(&st, mode);
    let (b2, mut bob2, a2) = join(&mut alice, &st, mode);
    alice.m.set_rotation(None).unwrap();
    alice.sync(mode);

    // Le relais détruit les files de réception d'Alice.
    let table = alice.m.courier_table(mode);
    assert_eq!(table.recv.len(), 2);
    for e in &table.recv {
        let del = Command::Del { recv_id: e.recv_id };
        let r = alice
            .pipe
            .net
            .borrow_mut()
            .request(&e.relay, del, Some(&e.seed.key()));
        assert_eq!(r, Ok(Response::Ok));
    }
    alice.slots(200);

    let before = alice.news().len();
    let events = alice.poll(T0 + 60);
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::QueueRestored { .. }))
            .count(),
        2,
        "{events:?}"
    );
    assert_eq!(
        alice.news().len(),
        before,
        "rien n'est recréé pendant la relève"
    );
    // Une seconde relève n'annonce rien de plus et ne crée toujours rien.
    assert!(alice.poll(T0 + 61).is_empty());
    alice.sync(mode);
    let times = alice.until_created(before, 2);
    assert_ne!(times[0], times[1], "un instant par file");

    alice.m.maintain(&mut alice.link, T0 + 3600);
    alice.sync(mode);
    for (bob, a, b) in [(&mut bob1, &a1, &b1), (&mut bob2, &a2, &b2)] {
        carry(&alice, bob);
        bob.unlock(T0 + 3600);
        bob.sync(mode);
        bob.send(a, "retrouvée");
        carry(bob, &alice);
        assert_eq!(texts(&alice.poll(T0 + 3600)), vec!["retrouvée".to_owned()]);
        alice.send(b, "oui");
        carry(&alice, bob);
        assert_eq!(texts(&bob.poll(T0 + 3600)), vec!["oui".to_owned()]);
    }
}

/// Relecture indépendante, M7 : les files de remplacement vont sur un **autre relais** que l'actuel (et
/// que celui où nous écrivons au contact) quand la liste le permet ; la demande survit à l'arrêt de
/// l'application ; une boîte de groupe remplacée ainsi continue de recevoir les messages du groupe.
#[test]
fn m7_replacements_go_to_another_relay_and_survive_a_restart() {
    let st = shared();
    let mode = Mode::Balanced;
    let (mut alice, b, mut bob, a) = pair(&st, mode);
    alice.m.set_rotation(None).unwrap();
    bob.m.set_rotation(None).unwrap();

    // Un groupe : Alice administratrice, Bob membre.
    bob.m
        .share_key_package(&mut bob.link, &a, &relay(), "Bob")
        .unwrap();
    bob.sync(mode);
    carry(&bob, &alice);
    alice.poll(T0);
    let group = alice
        .m
        .create_group(&mut alice.link, &relay(), "Alice")
        .unwrap();
    alice.m.add_member(&mut alice.link, &group, &b).unwrap();
    alice.sync(mode);
    carry(&alice, &bob);
    let joined = bob.poll(T0);
    assert!(
        joined
            .iter()
            .any(|e| matches!(e, Event::GroupJoined { .. })),
        "{joined:?}"
    );
    bob.sync(mode);

    let other = RelayAddress::new("autre.onion:5223").unwrap();
    let third = RelayAddress::new("tiers.onion:5223").unwrap();
    alice
        .m
        .set_relays(vec![relay(), other.clone(), third.clone()])
        .unwrap();
    assert_eq!(alice.m.renew_all_queues(&mut alice.link, T0).unwrap(), 2);
    let spares = alice.m.courier_table(mode).spares;
    assert_eq!(spares.len(), 2);
    for s in &spares {
        assert!(s.urgent);
        assert!([&other, &third].contains(&&s.relay), "autre relais");
    }
    // L'application est arrêtée : la même demande est retrouvée, pas une nouvelle.
    alice.m.save(&alice.store).unwrap();
    alice.m = Messenger::load(&alice.store).unwrap();
    let mut before: Vec<_> = spares.iter().map(|s| s.recipient_pub()).collect();
    let reloaded = alice.m.courier_table(mode).spares;
    let mut after: Vec<_> = reloaded.iter().map(|s| s.recipient_pub()).collect();
    before.sort_unstable();
    after.sort_unstable();
    assert_eq!(before, after);
    assert!(reloaded.iter().all(|s| s.urgent));
    // Une seconde demande ne double pas la première.
    assert_eq!(alice.m.renew_all_queues(&mut alice.link, T0).unwrap(), 2);
    assert_eq!(alice.m.courier_table(mode).spares.len(), 2);

    adopt(&mut alice, mode, 2, T0 + 60);
    let table = alice.m.courier_table(mode);
    assert!(table.spares.is_empty(), "réserves adoptées");
    assert_eq!(
        table.recv.iter().filter(|e| e.relay != relay()).count(),
        2,
        "conversation et boîte de groupe déplacées"
    );
    carry(&alice, &bob);
    bob.poll(T0 + 60);
    bob.sync(mode);

    // Les anciennes files disparaissent du relais : seules les nouvelles peuvent livrer.
    for e in table.recv.iter().filter(|e| e.relay == relay()) {
        let del = Command::Del { recv_id: e.recv_id };
        let r = alice
            .pipe
            .net
            .borrow_mut()
            .request(&e.relay, del, Some(&e.seed.key()));
        assert_eq!(r, Ok(Response::Ok));
    }
    let hello = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("au groupe".into()),
    )
    .unwrap();
    bob.m.send_group(&mut bob.link, &group, &hello).unwrap();
    carry(&bob, &alice);
    let events = alice.poll(T0 + 60);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::GroupMessage { .. })),
        "{events:?}"
    );
}

/// Relecture indépendante, M7 : une file de remplacement perdue à son tour dans la même session n'est
/// pas remplacée sans fin : la perte est signalée (comme avant, RT-13).
#[test]
fn m7_a_replacement_lost_again_is_reported() {
    let st = shared();
    let mode = Mode::Balanced;
    let (mut alice, b, _bob, _a) = pair(&st, mode);
    alice.m.set_rotation(None).unwrap();
    for (round, expected) in [
        Event::QueueRestored { contact: b.clone() },
        Event::QueueLost { contact: b.clone() },
    ]
    .into_iter()
    .enumerate()
    {
        let e = alice.m.courier_table(mode).recv[0].clone();
        let del = Command::Del { recv_id: e.recv_id };
        let r = alice
            .pipe
            .net
            .borrow_mut()
            .request(&e.relay, del, Some(&e.seed.key()));
        assert_eq!(r, Ok(Response::Ok));
        alice.slots(100);
        assert_eq!(alice.poll(T0 + 60), vec![expected]);
        if round == 0 {
            adopt(&mut alice, mode, 1, T0 + 60);
        }
    }
}

/// Canal qui répond toujours la même chose et compte les demandes.
struct Fixed(pm_courier::Reply, Rc<RefCell<usize>>);

impl Channel for Fixed {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ChannelClosed> {
        let table = pm_courier::Request::decode(request).unwrap();
        let reply = if matches!(table, pm_courier::Request::SetTable(_)) {
            pm_courier::Reply::Ok
        } else {
            *self.1.borrow_mut() += 1;
            return self
                .0
                .encode()
                .map(|b| b.to_vec())
                .map_err(|_| ChannelClosed);
        };
        reply
            .encode()
            .map(|b| b.to_vec())
            .map_err(|_| ChannelClosed)
    }
}

/// RT-24 : le lien ne confie un envoi étalé qu'à une boîte de sa table, dit la place réelle, et distingue
/// une sortie pleine d'une panne.
#[test]
fn a_spread_deposit_needs_a_known_box_and_reports_what_the_courier_says() {
    use pm_core::error::Error;
    use pm_core::messenger::RelayLink as _;
    use pm_courier::{Pace, Reply, Seed, SendEntry};
    let known = pm_proto::SendId::from_bytes([1; 32]);
    let other = pm_proto::SendId::from_bytes([2; 32]);
    let linked = |reply: Reply| {
        let calls = Rc::new(RefCell::new(0));
        let mut link = ChannelLink::new(Fixed(reply, Rc::clone(&calls)));
        let entry = |send_id, pace| SendEntry {
            relay: relay(),
            send_id,
            seed: Seed::from_bytes(&[3; 32]),
            pace,
            previous: Vec::new(),
        };
        link.set_table(Table {
            send: vec![entry(known, Pace::Spread), entry(other, Pace::General)],
            ..Table::default()
        })
        .unwrap();
        (link, calls)
    };
    let blob = || Blob::from_bytes(&[0; BLOB_LEN]).unwrap();
    let room = Reply::Room {
        queue: 40,
        total: 60,
    };
    let (mut link, calls) = linked(room);
    assert_eq!(link.spread_room(&[known]).unwrap(), Some(40));
    // La place totale se partage entre les boîtes.
    assert_eq!(link.spread_room(&[known, known]).unwrap(), Some(30));
    let before = *calls.borrow();
    assert!(link.spread_room(&[other]).is_err());
    assert!(link.spread(&other, blob()).is_err());
    assert_eq!(*calls.borrow(), before, "rien n'est demandé au facteur");

    assert!(linked(Reply::Ok).0.spread(&known, blob()).is_ok());
    assert!(linked(Reply::Ok).0.spread_room(&[known]).is_err());
    assert!(matches!(
        linked(Reply::Full).0.spread(&known, blob()),
        Err(Error::TooManyPending)
    ));
    assert!(matches!(
        linked(Reply::Refused).0.spread(&known, blob()),
        Err(Error::Network)
    ));
}

/// Facteur qui sert un coffre à la fois : note les demandes, refuse la table tant qu'il n'est pas réclamé.
struct OneVault {
    log: Rc<RefCell<Vec<String>>>,
    served: Rc<RefCell<Option<pm_courier::Seed>>>,
    refuse: bool,
}

impl Channel for OneVault {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ChannelClosed> {
        use pm_courier::{Reply, Request};
        let mut log = self.log.borrow_mut();
        let reply = match Request::decode(request).unwrap() {
            Request::Claim { owner } => {
                log.push("coffre".into());
                if !self.refuse {
                    *self.served.borrow_mut() = Some(owner);
                }
                if self.refuse {
                    Reply::Refused
                } else {
                    Reply::Ok
                }
            }
            Request::SetTable(t) => {
                log.push("table".into());
                if self.served.borrow().as_ref() == Some(&t.owner) {
                    Reply::Ok
                } else {
                    Reply::Refused
                }
            }
            _ => Reply::Refused,
        };
        reply
            .encode()
            .map(|b| b.to_vec())
            .map_err(|_| ChannelClosed)
    }
}

/// Le coffre se fait servir une seule fois, avant toute demande, et de nouveau si le facteur l'a oublié.
#[test]
fn a_vault_claims_the_courier_once_and_again_after_a_restart() {
    use pm_courier::Seed;
    let log = Rc::new(RefCell::new(Vec::new()));
    let served = Rc::new(RefCell::new(None));
    let channel = |refuse| OneVault {
        log: Rc::clone(&log),
        served: Rc::clone(&served),
        refuse,
    };
    let mut link = ChannelLink::with_owner(channel(false), Seed::from_bytes(&[5; 32]));
    link.set_table(Table::default()).unwrap();
    link.set_table(Table::default()).unwrap();
    assert_eq!(*log.borrow(), ["coffre", "table", "table"]);
    // Le facteur redémarre sur l'autre coffre.
    log.borrow_mut().clear();
    *served.borrow_mut() = Some(Seed::from_bytes(&[6; 32]));
    link.set_table(Table::default()).unwrap();
    assert_eq!(*log.borrow(), ["table", "coffre", "table"]);

    // Facteur qui refuse de servir ce coffre : rien d'autre ne lui est demandé.
    log.borrow_mut().clear();
    let mut link = ChannelLink::with_owner(channel(true), Seed::from_bytes(&[5; 32]));
    assert!(link.set_table(Table::default()).is_err());
    assert_eq!(*log.borrow(), ["coffre"]);
    // Sans marque de coffre, une table refusée n'est pas renvoyée.
    log.borrow_mut().clear();
    assert!(
        ChannelLink::new(channel(false))
            .set_table(Table::default())
            .is_err()
    );
    assert_eq!(*log.borrow(), ["table"]);
}
