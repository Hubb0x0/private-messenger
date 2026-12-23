//! Échange par Bluetooth sans Internet (partie 2, module 5), vu du cœur : accord, copies, réception.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::rc::Rc;

use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RadioState, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_proto::{AuthKey, Blob, Command, Response, SendId, SessionNonce, SignedCommand};
use pm_radio::{Action, Exchange, Plan};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

/// Accès d'un téléphone au relais, avec la sortie de son facteur : hors ligne, les dépôts attendent.
struct Net {
    relay: Rc<RefCell<RelayState>>,
    online: bool,
    outbox: Vec<(SendId, Blob, SignedCommand, SessionNonce)>,
}

impl RelayLink for Net {
    fn request(
        &mut self,
        _: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let mut relay = self.relay.borrow_mut();
        let nonce = relay.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command.clone(), k, &nonce),
            None => SignedCommand::unsigned(command.clone()),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, relay.pow_bits()).unwrap();
        }
        if self.online {
            return Ok(relay.handle(&signed, &nonce, NOW / 3600));
        }
        let Command::Send { send_id, blob } = command else {
            return Err(Error::Network);
        };
        self.outbox.push((send_id, blob, signed, nonce));
        Ok(Response::Ok)
    }

    fn take_pending(&mut self, send_id: &SendId) -> pm_core::Result<Vec<Blob>> {
        let all = std::mem::take(&mut self.outbox);
        let (taken, kept): (Vec<_>, Vec<_>) = all.into_iter().partition(|o| o.0 == *send_id);
        self.outbox = kept;
        Ok(taken.into_iter().map(|o| o.1).collect())
    }
}

struct Phone {
    m: Messenger,
    net: Net,
    store: Store,
    _vault: tempfile::TempDir,
}

impl Phone {
    fn new(relay: &Rc<RefCell<RelayState>>) -> Self {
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
            net: Net {
                relay: relay.clone(),
                online: true,
                outbox: Vec::new(),
            },
            store,
            _vault: vault,
        }
    }

    fn poll(&mut self, now: u64) -> Vec<Event> {
        self.m.poll(&mut self.net, now).unwrap()
    }

    fn send(&mut self, to: &ContactId, text: &str) {
        let id = MessageId::random().unwrap();
        let m = AppMessage::new(id, None, 0, Body::Text(text.into())).unwrap();
        self.m.send(&mut self.net, to, &m).unwrap();
    }

    fn state(&self, c: &ContactId) -> RadioState {
        self.m.radio_state(c).unwrap()
    }

    fn allow(&mut self, c: &ContactId) {
        self.m.allow_radio(&mut self.net, c, NOW).unwrap();
    }

    fn plan(&mut self, c: &ContactId, now: u64) -> pm_core::Result<Plan> {
        self.m.radio_plan(&mut self.net, c, now)
    }

    /// Internet revient : ce qui attendait part au relais.
    fn reconnect(&mut self) {
        self.net.online = true;
        for (_, _, signed, nonce) in std::mem::take(&mut self.net.outbox) {
            let r = self
                .net
                .relay
                .borrow_mut()
                .handle(&signed, &nonce, NOW / 3600);
            assert_eq!(r, Response::Ok);
        }
    }

    fn reopen(&mut self) {
        self.m.save(&self.store).unwrap();
        self.m = Messenger::load(&self.store).unwrap();
    }
}

fn not_ready<T: std::fmt::Debug>(result: pm_core::Result<T>) {
    assert!(matches!(result, Err(Error::NotReady)), "{result:?}");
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

fn verify(p: &mut Phone, c: &ContactId, q: &mut Phone, d: &ContactId) {
    let code = q.m.client_mut().safety_number(d).unwrap();
    let client = p.m.client_mut();
    assert!(client.verify_scanned(c, code.scannable()).unwrap());
}

/// Deux téléphones en conversation, pas encore vérifiés.
fn meet() -> (Phone, ContactId, Phone, ContactId) {
    let limits = Limits {
        pow_bits: 4,
        ..Limits::default()
    };
    let state = Rc::new(RefCell::new(RelayState::new(limits).unwrap()));
    let (mut alice, mut bob) = (Phone::new(&state), Phone::new(&state));
    let relay = RelayAddress::new("relais.test:5223").unwrap();
    let inv = alice
        .m
        .create_invitation(&mut alice.net, &relay, NOW)
        .unwrap();
    let a = bob
        .m
        .accept_invitation(&mut bob.net, &inv, &relay, "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) = alice.poll(NOW).first().cloned() else {
        panic!()
    };
    bob.poll(NOW);
    alice.poll(NOW);
    (alice, b, bob, a)
}

fn agreed() -> (Phone, ContactId, Phone, ContactId) {
    let (mut alice, b, mut bob, a) = meet();
    verify(&mut alice, &b, &mut bob, &a);
    verify(&mut bob, &a, &mut alice, &b);
    alice.allow(&b);
    bob.poll(NOW);
    bob.allow(&a);
    alice.poll(NOW);
    assert_eq!(alice.state(&b), RadioState::Agreed);
    assert_eq!(bob.state(&a), RadioState::Agreed);
    (alice, b, bob, a)
}

/// Les processus `:radio` des deux téléphones : l'annonce est trouvée, puis l'échange se fait. Rend les
/// blobs reçus par chacun, ou `None` s'ils ne se reconnaissent pas.
fn by_radio(x: &Plan, y: &Plan, window: usize) -> Option<(Vec<Blob>, Vec<Blob>)> {
    assert_ne!(x.advertiser, y.advertiser, "un seul des deux émet");
    let (sender, seeker) = if x.advertiser { (x, y) } else { (y, x) };
    let advert = sender.slots.get(window)?.advert(0x85);
    let found = seeker
        .slots
        .iter()
        .find(|s| s.port(&advert) == Some(0x85))?;
    let mut a = Exchange::new(found, true, seeker.blobs.clone()).unwrap();
    let mut b = Exchange::new(&sender.slots[window], false, sender.blobs.clone()).unwrap();
    let mut wires = [Vec::new(), Vec::new()];
    let mut wants: [Option<usize>; 2] = [None, None];
    let mut done = [false, false];
    while done != [true, true] {
        for i in 0..2 {
            let input: Vec<u8> = match wants[i].take() {
                Some(n) if wires[i].len() < n => {
                    wants[i] = Some(n);
                    continue;
                }
                Some(n) => wires[i].drain(..n).collect(),
                None => Vec::new(),
            };
            match (if i == 0 { &mut a } else { &mut b }).step(&input).unwrap() {
                Action::Write(w) => wires[1 - i].extend(w),
                Action::Read(n) => wants[i] = Some(n),
                Action::Done => done[i] = true,
            }
        }
    }
    let (at_seeker, at_sender) = (a.take_received(), b.take_received());
    Some(if x.advertiser {
        (at_sender, at_seeker)
    } else {
        (at_seeker, at_sender)
    })
}

#[test]
fn both_sides_must_agree_and_a_proposal_changes_nothing() {
    let (mut alice, b, mut bob, a) = meet();
    // Pas vérifié en personne : refusé.
    assert_eq!(alice.state(&b), RadioState::Off);
    let refused = alice.m.allow_radio(&mut alice.net, &b, NOW);
    not_ready(refused);
    verify(&mut alice, &b, &mut bob, &a);
    verify(&mut bob, &a, &mut alice, &b);

    alice.allow(&b);
    alice.allow(&b); // sans effet
    assert_eq!(alice.state(&b), RadioState::Offered);
    not_ready(alice.plan(&b, NOW));
    let events = bob.poll(NOW);
    assert_eq!(events, [Event::Radio { contact: a.clone() }]);
    // Règle A4 : rien ne part en réponse, rien n'est possible sans Bob.
    assert_eq!(bob.state(&a), RadioState::Proposed);
    not_ready(bob.plan(&a, NOW));
    assert_eq!(alice.poll(NOW), []);

    // Refus, puis nouvelle proposition croisée : accord.
    bob.m.forbid_radio(&mut bob.net, &a).unwrap();
    assert_eq!(bob.state(&a), RadioState::Off);
    assert_eq!(alice.poll(NOW), [Event::Radio { contact: b.clone() }]);
    assert_eq!(alice.state(&b), RadioState::Off);
    alice.allow(&b);
    bob.allow(&a);
    alice.poll(NOW);
    bob.poll(NOW);
    let (x, y) = (alice.plan(&b, NOW).unwrap(), bob.plan(&a, NOW).unwrap());
    assert!(by_radio(&x, &y, 1).is_some());

    // Retrait : plus d'activation possible, d'aucun côté.
    alice.m.forbid_radio(&mut alice.net, &b).unwrap();
    not_ready(alice.plan(&b, NOW));
    bob.poll(NOW);
    assert_eq!(bob.state(&a), RadioState::Off);
    not_ready(bob.plan(&a, NOW));
    let late = bob.m.radio_receive(&mut bob.net, &a, &x.blobs, NOW);
    not_ready(late);
}

/// Internet coupé : les messages passent de téléphone à téléphone. Internet revient : ils arrivent aussi
/// par le relais, sans doublon affiché ni perte.
#[test]
fn messages_cross_without_internet_and_are_never_shown_twice() {
    let (mut alice, b, mut bob, a) = agreed();
    alice.net.online = false;
    bob.net.online = false;
    for i in 0..3 {
        alice.send(&b, &format!("a{i}"));
    }
    bob.send(&a, "b0");
    let (x, y) = (alice.plan(&b, NOW).unwrap(), bob.plan(&a, NOW).unwrap());
    assert_eq!((x.blobs.len(), y.blobs.len()), (3, 1));
    // Les originaux attendent toujours le relais.
    assert_eq!(alice.net.outbox.len(), 3);
    let (for_alice, for_bob) = by_radio(&x, &y, 1).unwrap();
    let got = bob
        .m
        .radio_receive(&mut bob.net, &a, &for_bob, NOW)
        .unwrap();
    assert_eq!(texts(&got), ["a0", "a1", "a2"]);
    let got = alice
        .m
        .radio_receive(&mut alice.net, &b, &for_alice, NOW)
        .unwrap();
    assert_eq!(texts(&got), ["b0"]);
    // Rejouer les mêmes blobs ne donne rien.
    let again = bob
        .m
        .radio_receive(&mut bob.net, &a, &for_bob, NOW)
        .unwrap();
    assert!(again.is_empty());

    alice.reopen();
    bob.reopen();
    alice.reconnect();
    bob.reconnect();
    assert!(texts(&bob.poll(NOW)).is_empty());
    assert!(texts(&alice.poll(NOW)).is_empty());
    alice.send(&b, "suite");
    bob.send(&a, "aussi");
    assert_eq!(texts(&bob.poll(NOW)), ["suite"]);
    assert_eq!(texts(&alice.poll(NOW)), ["aussi"]);
}

/// Copie perdue (téléphones éloignés trop tôt) : le relais livre tout, dans l'ordre.
#[test]
fn a_lost_copy_loses_nothing() {
    let (mut alice, b, mut bob, a) = agreed();
    alice.net.online = false;
    for i in 0..30 {
        alice.send(&b, &format!("{i:02}"));
    }
    let plan = alice.plan(&b, NOW).unwrap();
    assert_eq!(plan.blobs.len(), 24);
    let some = &plan.blobs[..5];
    let got = bob.m.radio_receive(&mut bob.net, &a, some, NOW).unwrap();
    assert_eq!(texts(&got).len(), 5);
    alice.reconnect();
    let rest = texts(&bob.poll(NOW));
    let expected: Vec<String> = (5..30).map(|i| format!("{i:02}")).collect();
    assert_eq!(rest, expected);
}

/// Un blob d'une autre file, modifié ou forgé est ignoré ; il ne passe pas dans une autre conversation.
#[test]
fn foreign_blobs_are_ignored() {
    let (mut alice, b, mut bob, a) = agreed();
    let (mut carol, d, _dave, _) = agreed();
    carol.net.online = false;
    carol.send(&d, "pas pour Bob");
    alice.net.online = false;
    alice.send(&b, "intact");
    let mut blobs = carol.plan(&d, NOW).unwrap().blobs;
    blobs.push(Blob::from_bytes(&[0; pm_proto::BLOB_LEN]).unwrap());
    let good = alice.plan(&b, NOW).unwrap().blobs;
    let mut bad = good[0].as_bytes().to_vec();
    bad[4000] ^= 1;
    blobs.push(Blob::from_bytes(&bad).unwrap());
    let got = bob.m.radio_receive(&mut bob.net, &a, &blobs, NOW).unwrap();
    assert!(got.is_empty());
    let got = bob.m.radio_receive(&mut bob.net, &a, &good, NOW).unwrap();
    assert_eq!(texts(&got), ["intact"]);
}

/// La clé change chaque jour, des deux côtés, même sans usage ; les horloges peuvent différer de deux
/// minutes, y compris autour de minuit.
#[test]
fn keys_change_every_day_and_clocks_may_differ_a_little() {
    let (mut alice, b, mut bob, a) = agreed();
    let mut meet_at = |x: u64, y: u64, window| {
        let (p, q) = (alice.plan(&b, x).unwrap(), bob.plan(&a, y).unwrap());
        by_radio(&p, &q, window).is_some()
    };
    assert!(meet_at(NOW, NOW, 1));
    assert!(meet_at(NOW, NOW + 119, 1));
    assert!(!meet_at(NOW, NOW + 1_200, 1), "vingt minutes d'écart");
    let midnight = (NOW / DAY + 1) * DAY;
    for (x, y) in [
        (midnight - 60, midnight + 30),
        (midnight + 200, midnight + 230),
        (midnight + 9 * DAY - 1, midnight + 9 * DAY),
    ] {
        assert!(meet_at(x, y, 1) && meet_at(x, y, 2), "{x} et {y}");
    }
    // Horloge ramenée en arrière : la clé d'alors n'existe plus.
    not_ready(alice.plan(&b, NOW));
    assert_eq!(alice.state(&b), RadioState::Agreed);
    // Après plus d'un an sans usage, l'accord est à refaire.
    not_ready(alice.plan(&b, NOW + 500 * DAY));
    assert_eq!(alice.state(&b), RadioState::Off);
    // Une simple relève fait avancer la clé.
    bob.poll(midnight + 20 * DAY);
    not_ready(bob.plan(&a, midnight + 10 * DAY));
}

#[test]
fn the_agreement_survives_a_restart() {
    let (mut alice, b, mut bob, a) = agreed();
    alice.reopen();
    bob.reopen();
    alice.plan(&b, NOW + 2 * DAY).unwrap();
    alice.reopen();
    let p = alice.plan(&b, NOW + 2 * DAY).unwrap();
    let q = bob.plan(&a, NOW + 2 * DAY).unwrap();
    assert!(by_radio(&p, &q, 1).is_some());
    // Proposition en cours : gardée elle aussi.
    let (mut alice, b, mut bob, a) = meet();
    verify(&mut alice, &b, &mut bob, &a);
    alice.allow(&b);
    bob.poll(NOW);
    alice.reopen();
    bob.reopen();
    assert_eq!(alice.state(&b), RadioState::Offered);
    assert_eq!(bob.state(&a), RadioState::Proposed);
}

/// Le jour annoncé par le contact est borné : un jour d'avance ou 400 de retard passent, pas plus. Un
/// contact malveillant ne peut ni faire calculer sans fin, ni installer une clé inutilisable.
#[test]
fn an_impossible_day_is_ignored() {
    for (their_now, expected) in [
        (NOW + DAY, RadioState::Proposed),
        (NOW + 2 * DAY, RadioState::Off),
        (NOW + 9_000 * DAY, RadioState::Off),
        (NOW - 400 * DAY, RadioState::Proposed),
        (NOW - 401 * DAY, RadioState::Off),
        (NOW - 9_000 * DAY, RadioState::Off),
    ] {
        let (mut alice, b, mut bob, a) = meet();
        verify(&mut alice, &b, &mut bob, &a);
        alice.m.allow_radio(&mut alice.net, &b, their_now).unwrap();
        bob.poll(NOW);
        assert_eq!(bob.state(&a), expected, "{their_now}");
    }
}

/// Un accord sans usage tient 400 jours, pas un de plus.
#[test]
fn an_unused_agreement_ends_after_four_hundred_days() {
    let (mut alice, b, mut bob, a) = agreed();
    assert!(alice.plan(&b, NOW + 400 * DAY).is_ok());
    not_ready(bob.plan(&a, NOW + 401 * DAY));
    assert_eq!(bob.state(&a), RadioState::Off);
}

/// Un contact dont le téléphone est revenu à un état ancien renvoie un numéro d'annonce déjà vu : ni sa
/// proposition, ni son retrait n'ont d'effet.
#[test]
fn a_repeated_announcement_number_has_no_effect() {
    let (mut alice, b, mut bob, a) = meet();
    verify(&mut alice, &b, &mut bob, &a);
    verify(&mut bob, &a, &mut alice, &b);
    let rewind = |p: &mut Phone, c: &ContactId| {
        p.m = Messenger::load(&p.store).unwrap();
        // Prend la place du message déjà envoyé dans la chaîne de la session.
        p.send(c, "deja vu");
    };
    alice.m.save(&alice.store).unwrap();
    alice.allow(&b);
    bob.poll(NOW);
    assert_eq!(bob.state(&a), RadioState::Proposed);
    bob.m.forbid_radio(&mut bob.net, &a).unwrap();
    rewind(&mut alice, &b);
    alice.allow(&b);
    alice.send(&b, "temoin");
    assert_eq!(texts(&bob.poll(NOW)), ["temoin"]);
    assert_eq!(bob.state(&a), RadioState::Off);

    alice.m.save(&alice.store).unwrap();
    alice.m.forbid_radio(&mut alice.net, &b).unwrap();
    bob.poll(NOW);
    bob.allow(&a);
    assert_eq!(bob.state(&a), RadioState::Offered);
    rewind(&mut alice, &b);
    alice.m.forbid_radio(&mut alice.net, &b).unwrap();
    alice.send(&b, "temoin");
    assert_eq!(texts(&bob.poll(NOW)), ["temoin"]);
    assert_eq!(bob.state(&a), RadioState::Offered);
}
