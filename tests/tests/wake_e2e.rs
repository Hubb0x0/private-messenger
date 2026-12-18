//! Bout en bout des réveils groupés (tâches 21/22 bis) : deux clients (coffres SQLCipher réels), deux
//! relais de messages et un vrai relais de réveil `pm-wake` sur TCP local ; le service de push est
//! remplacé par un puits qui enregistre les pushs demandés.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_e2e::TcpLink;
use pm_proto::{CoverRate, PushTarget};
use pm_wake::push::PushOutcome;
use pm_wake::server::PushSink;
use pm_wake::state::DuePush;

const POW_BITS: u8 = 12;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn start_relay() -> RelayAddress {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = pm_relay::config::Config {
        listen: "127.0.0.1:0".into(),
        pow_bits: POW_BITS,
        ..pm_relay::config::Config::default()
    };
    let (addr, server) = rt.block_on(pm_relay::server::bind(config)).unwrap();
    std::thread::spawn(move || rt.block_on(server));
    RelayAddress::new(&addr.to_string()).unwrap()
}

/// Puits de push : enregistre les cibles que le relais de réveil pousserait.
#[derive(Clone)]
struct Sink(mpsc::Sender<PushTarget>);

impl PushSink for Sink {
    async fn push(&self, due: &DuePush, _now: u64) -> PushOutcome {
        let _ = self.0.send(due.target.clone());
        PushOutcome::Delivered
    }
}

/// Vrai relais de réveil (délai aléatoire réduit à 0–1 s pour le test).
fn start_wake_relay() -> (RelayAddress, mpsc::Receiver<PushTarget>) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = pm_wake::config::Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\npow_bits = {POW_BITS}\nmin_delay_secs = 0\nmax_delay_secs = 1\n"
    ))
    .unwrap();
    let (tx, rx) = mpsc::channel();
    let (addr, server) = rt
        .block_on(pm_wake::server::bind(config, Sink(tx)))
        .unwrap();
    std::thread::spawn(move || rt.block_on(server));
    (RelayAddress::new(&addr.to_string()).unwrap(), rx)
}

struct Client {
    _dir: tempfile::TempDir,
    messenger: Messenger,
    link: TcpLink,
}

fn client(device: u8) -> Client {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(
        dir.path(),
        &Passphrase::new(b"phrase de passe").unwrap(),
        &DeviceSecret::from_bytes(&mut [device; 32]),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let messenger = Messenger::new(&store.identity().unwrap()).unwrap();
    Client {
        _dir: dir,
        messenger,
        link: TcpLink::new(),
    }
}

fn connect(alice: &mut Client, bob: &mut Client, a: &RelayAddress, b: &RelayAddress) -> ContactId {
    let link = alice
        .messenger
        .create_invitation(&mut alice.link, a, now())
        .unwrap()
        .to_link();
    let invitation = Invitation::from_link(&link).unwrap();
    bob.messenger
        .accept_invitation(&mut bob.link, &invitation, b, "Alice", now())
        .unwrap();
    let ev = alice.messenger.poll(&mut alice.link, now()).unwrap();
    let [Event::ContactRequested { contact }] = &ev[..] else {
        panic!("{ev:?}")
    };
    let contact = contact.clone();
    bob.messenger.poll(&mut bob.link, now()).unwrap();
    alice.messenger.poll(&mut alice.link, now()).unwrap();
    contact
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

#[test]
fn a_message_wakes_the_recipient_through_a_real_wake_relay() {
    let (relay_a, relay_b) = (start_relay(), start_relay());
    let (wake_relay, pushes) = start_wake_relay();
    let (mut alice, mut bob) = (client(1), client(2));
    let bob_at_alice = connect(&mut alice, &mut bob, &relay_a, &relay_b);

    // Le relais de messages de Bob ne peut pas servir de relais de réveil.
    let target = pm_core::wake::unified_push_target("https://push.example/up/bob").unwrap();
    assert!(
        bob.messenger
            .enable_wake(
                &mut bob.link,
                &relay_b,
                target.clone(),
                CoverRate::Off,
                &[],
                now()
            )
            .is_err()
    );
    // Un relais de messages que Bob n'utilise pas (celui d'Alice) refuse lui-même les commandes de réveil.
    assert!(
        bob.messenger
            .enable_wake(
                &mut bob.link,
                &relay_a,
                target.clone(),
                CoverRate::Off,
                &[],
                now()
            )
            .is_err()
    );
    assert!(bob.messenger.wake_address().is_none());
    bob.messenger
        .enable_wake(
            &mut bob.link,
            &wake_relay,
            target.clone(),
            CoverRate::Off,
            &[],
            now(),
        )
        .unwrap();
    assert!(bob.messenger.wake_address().is_some());

    // Alice apprend l'adresse de réveil (aucun événement pour l'utilisateur), puis écrit.
    assert!(
        alice
            .messenger
            .poll(&mut alice.link, now())
            .unwrap()
            .is_empty()
    );
    let hello = text("tu dors ?");
    alice
        .messenger
        .send(&mut alice.link, &bob_at_alice, &hello)
        .unwrap();

    // Un push, vers la cible de Bob et elle seule, après le délai aléatoire.
    let pushed = pushes.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(pushed, target);
    assert!(pushes.recv_timeout(Duration::from_secs(2)).is_err());

    // Le réveil de Bob = une relève ordinaire : il reçoit le message.
    let events = bob.messenger.handle_wake(&mut bob.link, now()).unwrap();
    assert!(events.iter().any(|e| matches!(
        e,
        Event::Message { message, .. } if message == &hello
    )));

    // Désactivation : Alice oublie l'adresse, ses messages ne réveillent plus personne.
    bob.messenger.disable_wake(&mut bob.link);
    assert!(
        alice
            .messenger
            .poll(&mut alice.link, now())
            .unwrap()
            .is_empty()
    );
    alice
        .messenger
        .send(&mut alice.link, &bob_at_alice, &text("plus de réveil"))
        .unwrap();
    assert!(pushes.recv_timeout(Duration::from_secs(3)).is_err());
    assert_eq!(
        bob.messenger
            .handle_wake(&mut bob.link, now())
            .unwrap()
            .len(),
        1
    );
}
