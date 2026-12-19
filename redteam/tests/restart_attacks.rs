//! Red team — relais redémarré ou qui a perdu ses files (docs/REDTEAM.md, constat RT-13).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::Error;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::Identity;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";
const OTHER: &str = "autre-relais.test:5223";

struct Net(RelayState);

fn fresh() -> RelayState {
    RelayState::new(Limits {
        pow_bits: 4,
        ..Limits::default()
    })
    .unwrap()
}

impl RelayLink for Net {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        Net::request_on(&mut self.0, command, key)
    }
}

/// RT-13 — Le relais (sans état durable, par conception) redémarre : toutes les files disparaissent.
/// Le client recevait « refusé » à chaque relève de sa propre file et le traitait comme une file vide :
/// la conversation était morte sans que personne ne le sache (le contact ne pouvait plus écrire, et
/// l'utilisateur attendait des messages qui n'arriveraient jamais). La perte doit être signalée, une
/// seule fois par contact.
#[test]
fn rt13_a_lost_queue_is_reported_instead_of_looking_empty() {
    let relay = RelayAddress::new(RELAY).unwrap();
    let mut net = Net(fresh());
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let inv = alice.create_invitation(&mut net, &relay, NOW).unwrap();
    let a = bob
        .accept_invitation(&mut net, &inv, &relay, "", NOW)
        .unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    assert!(alice.is_connected(&b).unwrap() && bob.is_connected(&a).unwrap());

    net.0 = fresh(); // redémarrage du relais
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueLost { contact: b.clone() }]
    );
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![],
        "signalé une fois"
    );
    assert_eq!(
        bob.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueLost { contact: a }]
    );
}

/// Deux relais d'opérateurs différents, un par sens.
struct TwoRelays {
    a: RelayState,
    b: RelayState,
}

impl RelayLink for TwoRelays {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let state = if relay.as_str() == RELAY {
            &mut self.a
        } else {
            &mut self.b
        };
        Net::request_on(state, command, key)
    }
}

impl Net {
    fn request_on(
        state: &mut RelayState,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let nonce = state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed
                .solve_pow(&nonce, state.pow_bits())
                .ok_or(Error::Crypto)?;
        }
        Ok(state.handle(&signed, &nonce, NOW / 3600))
    }
}

fn text(s: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(s.into())).unwrap()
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

/// RT-13 (rétablissement) — Le relais d'Alice redémarre ; celui de Bob (autre opérateur) tient. Alice
/// crée une nouvelle file sur son relais et l'annonce à Bob par la file de Bob, chiffrée par la session
/// libsignal : la conversation reprend sans nouvelle invitation. Avant correction : `QueueLost`, et Bob
/// ne pouvait plus jamais écrire à Alice.
#[test]
fn rt13_a_lost_queue_is_restored_through_the_other_direction() {
    let relay_a = RelayAddress::new(RELAY).unwrap();
    let relay_b = RelayAddress::new(OTHER).unwrap();
    let mut net = TwoRelays {
        a: fresh(),
        b: fresh(),
    };
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let inv = alice.create_invitation(&mut net, &relay_a, NOW).unwrap();
    let a = bob
        .accept_invitation(&mut net, &inv, &relay_b, "", NOW)
        .unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    assert!(alice.is_connected(&b).unwrap() && bob.is_connected(&a).unwrap());

    net.a = fresh(); // redémarrage du relais d'Alice
    assert!(
        bob.send(&mut net, &a, &text("perdu")).is_err(),
        "la file d'Alice n'existe plus"
    );
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueRestored { contact: b.clone() }]
    );
    assert_eq!(
        bob.poll(&mut net, NOW).unwrap(),
        vec![],
        "annonce silencieuse"
    );
    bob.send(&mut net, &a, &text("de retour")).unwrap();
    assert_eq!(
        texts(&alice.poll(&mut net, NOW).unwrap()),
        vec!["de retour"]
    );
    alice.send(&mut net, &b, &text("bien reçu")).unwrap();
    assert_eq!(texts(&bob.poll(&mut net, NOW).unwrap()), vec!["bien reçu"]);
    assert_eq!(alice.poll(&mut net, NOW).unwrap(), vec![], "plus de perte");
}

/// RT-13 — Les deux sens sur le même relais redémarré : rien ne peut porter l'annonce. La file neuve
/// est détruite (aucune file orpheline) et la perte est signalée, une fois.
#[test]
fn rt13_without_a_surviving_direction_the_loss_is_reported_and_nothing_leaks() {
    let relay = RelayAddress::new(RELAY).unwrap();
    let mut net = Net(fresh());
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let inv = alice.create_invitation(&mut net, &relay, NOW).unwrap();
    bob.accept_invitation(&mut net, &inv, &relay, "", NOW)
        .unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();

    net.0 = fresh();
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueLost { contact: b }]
    );
    assert_eq!(net.0.queue_count(), 0, "file neuve détruite");
}
