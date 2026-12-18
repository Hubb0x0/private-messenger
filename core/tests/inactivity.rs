//! Expiration des contacts inactifs et de l'identité (tâche 17) : avertissement local puis destruction
//! d'un contact silencieux ; files de l'utilisateur effacées par le relais s'il n'ouvre plus l'application.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::message::Body;
use pm_core::messenger::{
    Event, INACTIVITY_WARNING_SECS, MAX_INACTIVITY_DAYS, MIN_INACTIVITY_DAYS, Messenger,
    RelayAddress, RelayLink,
};
use pm_core::session::ContactId;
use pm_proto::{AuthKey, Command, QueueLifetime, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 3600;
const RELAY: &str = "relais.test:5223";

/// Relais local. Le relais ne voit que l'heure arrondie de la requête ; `hour` est fixée par le test.
struct Local {
    state: RelayState,
    hour: u64,
    lifetimes: Vec<QueueLifetime>,
    offline: bool,
}

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if self.offline || relay.as_str() != RELAY {
            return Err(Error::Network);
        }
        if let Command::New { lifetime, .. } = &command {
            self.lifetimes.push(*lifetime);
        }
        let nonce = self.state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.state.pow_bits()).unwrap();
        }
        Ok(self.state.handle(&signed, &nonce, self.hour))
    }
}

fn net() -> Local {
    Local {
        state: RelayState::new(Limits {
            pow_bits: 8,
            ..Limits::default()
        })
        .unwrap(),
        hour: NOW / 3600,
        lifetimes: Vec::new(),
        offline: false,
    }
}

fn messenger() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

/// Alice invite, Bob accepte ; renvoie (alice, bob, Bob vu par Alice, Alice vue par Bob).
fn connect(net: &mut Local, mut alice: Messenger) -> (Messenger, Messenger, ContactId, ContactId) {
    let mut bob = messenger();
    let relay = RelayAddress::new(RELAY).unwrap();
    let inv = alice.create_invitation(net, &relay, NOW).unwrap();
    let a = bob
        .accept_invitation(net, &inv, &relay, "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.poll(net, NOW).unwrap();
    alice.poll(net, NOW).unwrap();
    (alice, bob, b, a)
}

#[test]
fn inactivity_expiry_is_off_by_default_and_bounded() {
    let mut net = net();
    let (mut alice, _bob, b, _a) = connect(&mut net, messenger());
    assert_eq!(alice.inactivity_limit(), None);
    assert_eq!(alice.poll(&mut net, NOW + 400 * DAY).unwrap(), vec![]);
    assert_eq!(alice.contacts(), vec![b]);

    for bad in [
        0,
        MIN_INACTIVITY_DAYS - 1,
        MAX_INACTIVITY_DAYS + 1,
        u32::MAX,
    ] {
        assert!(matches!(
            alice.set_inactivity_limit(Some(bad)),
            Err(Error::InvalidParams)
        ));
    }
    assert_eq!(alice.inactivity_limit(), None);
    alice
        .set_inactivity_limit(Some(MIN_INACTIVITY_DAYS))
        .unwrap();
    alice
        .set_inactivity_limit(Some(MAX_INACTIVITY_DAYS))
        .unwrap();
    assert_eq!(alice.inactivity_limit(), Some(MAX_INACTIVITY_DAYS));
    alice.set_inactivity_limit(None).unwrap();
    assert_eq!(alice.inactivity_limit(), None);
}

#[test]
fn silent_contact_is_warned_once_then_destroyed_with_its_queues() {
    let mut net = net();
    let (mut alice, _bob, b, _a) = connect(&mut net, messenger());
    alice.set_inactivity_limit(Some(30)).unwrap();
    let deadline = NOW + 30 * DAY;
    let warn = deadline - INACTIVITY_WARNING_SECS;
    assert_eq!(alice.last_seen(&b).unwrap(), NOW);

    assert_eq!(alice.poll(&mut net, warn - 1).unwrap(), vec![]);
    assert_eq!(
        alice.poll(&mut net, warn).unwrap(),
        vec![Event::InactivityWarning {
            contact: b.clone(),
            deletes_at: deadline
        }]
    );
    assert_eq!(
        alice.poll(&mut net, warn + DAY).unwrap(),
        vec![],
        "une seule fois"
    );

    let queues = net.state.queue_count();
    assert_eq!(
        alice.poll(&mut net, deadline).unwrap(),
        vec![Event::ContactExpired { contact: b.clone() }]
    );
    assert!(alice.contacts().is_empty());
    assert!(matches!(alice.last_seen(&b), Err(Error::NotFound)));
    assert_eq!(
        net.state.queue_count(),
        queues - 1,
        "file de réception détruite"
    );
    assert_eq!(alice.poll(&mut net, deadline + DAY).unwrap(), vec![]);
}

#[test]
fn any_sign_of_life_or_an_explicit_choice_restarts_the_countdown() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = connect(&mut net, messenger());
    alice.set_inactivity_limit(Some(30)).unwrap();
    let warned = NOW + 25 * DAY;
    assert_eq!(alice.poll(&mut net, warned).unwrap().len(), 1);

    // Un message du contact (ou du bruit de trafic, preuve que son appareil vit) relance le décompte.
    let m = bob
        .compose(&a, Body::Text("toujours là".into()), None)
        .unwrap();
    bob.send(&mut net, &a, &m).unwrap();
    let seen = NOW + 26 * DAY;
    assert_eq!(alice.poll(&mut net, seen).unwrap().len(), 1);
    assert_eq!(alice.last_seen(&b).unwrap(), seen);
    assert_eq!(alice.poll(&mut net, seen + 22 * DAY).unwrap(), vec![]);
    assert!(bob.send_noise(&mut net).unwrap());
    let noise = seen + 22 * DAY + 1;
    assert_eq!(alice.poll(&mut net, noise).unwrap(), vec![]);
    assert_eq!(alice.last_seen(&b).unwrap(), noise);

    // Après l'avertissement, l'utilisateur peut garder le contact (choix local explicite).
    let warn = noise + 30 * DAY - INACTIVITY_WARNING_SECS;
    assert_eq!(alice.poll(&mut net, warn).unwrap().len(), 1);
    alice.postpone_expiry(&b, warn).unwrap();
    assert_eq!(alice.poll(&mut net, noise + 30 * DAY).unwrap(), vec![]);
    assert_eq!(alice.contacts(), vec![b.clone()]);
    // Nouvel avertissement au prochain cycle, puis destruction.
    let next = warn + 30 * DAY;
    assert_eq!(
        alice
            .poll(&mut net, next - INACTIVITY_WARNING_SECS)
            .unwrap(),
        vec![Event::InactivityWarning {
            contact: b.clone(),
            deletes_at: next
        }]
    );
    assert_eq!(
        alice.poll(&mut net, next).unwrap(),
        vec![Event::ContactExpired { contact: b.clone() }]
    );
    assert!(matches!(
        alice.postpone_expiry(&ContactId::random().unwrap(), warn),
        Err(Error::NotFound)
    ));
}

#[test]
fn keys_of_an_expired_contact_are_destroyed_even_offline() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = connect(&mut net, messenger());
    alice.set_inactivity_limit(Some(14)).unwrap();
    net.offline = true;
    assert!(
        alice.poll(&mut net, NOW + 14 * DAY).is_err(),
        "relève impossible"
    );
    // Sans réseau, l'expiration locale a quand même lieu ; le relais effacera la file de lui-même.
    assert_eq!(
        alice.expire_inactive(&mut net, NOW + 14 * DAY),
        vec![Event::ContactExpired { contact: b.clone() }]
    );
    assert!(alice.contacts().is_empty());
    assert!(
        alice.client_mut().safety_number(&b).is_err(),
        "clés du contact détruites"
    );
    // Les messages de Bob ne peuvent plus être lus par Alice.
    net.offline = false;
    let m = bob.compose(&a, Body::Text("perdu".into()), None).unwrap();
    let _ = bob.send(&mut net, &a, &m);
    assert_eq!(alice.poll(&mut net, NOW + 15 * DAY).unwrap(), vec![]);
}

#[test]
fn queues_are_created_with_the_chosen_lifetime_class() {
    let mut net = net();
    let mut alice = messenger();
    assert_eq!(alice.queue_lifetime(), QueueLifetime::Relay);
    alice.set_queue_lifetime(QueueLifetime::Week);
    let (_alice, _bob, _b, _a) = connect(&mut net, alice);
    // File d'Alice (invitation) en classe « semaine » ; celle de Bob avec la classe par défaut.
    assert_eq!(net.lifetimes, [QueueLifetime::Week, QueueLifetime::Relay]);
}

#[test]
fn identity_expires_on_the_relay_when_the_app_is_not_opened() {
    let mut net = net();
    let mut alice = messenger();
    alice.set_queue_lifetime(QueueLifetime::Week);
    let (mut alice, mut bob, b, a) = connect(&mut net, alice);
    let start = net.hour;

    // Alice n'ouvre plus l'application pendant 7 jours : le relais efface sa file ; celle de Bob
    // (classe par défaut, 90 jours) reste.
    net.hour = start + 7 * 24;
    net.state.sweep(net.hour);
    let m = bob
        .compose(&a, Body::Text("tu es là ?".into()), None)
        .unwrap();
    assert!(bob.send(&mut net, &a, &m).is_err(), "file d'Alice effacée");
    let m = alice.compose(&b, Body::Text("oui".into()), None).unwrap();
    alice.send(&mut net, &b, &m).unwrap();
    assert_eq!(bob.poll(&mut net, NOW + 7 * DAY).unwrap().len(), 1);
}
