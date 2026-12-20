//! Bout en bout : deux clients (coffres SQLCipher réels) et de vrais serveurs relais sur TCP local.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::time::{SystemTime, UNIX_EPOCH};

use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::{ContactId, Trust};
use pm_core::store::Store;
use pm_e2e::TcpLink;
use pm_proto::{BLOCK_LEN, SMALL_BLOCK_LEN};
use pm_relay::config::Config;

/// Difficulté réduite (rapidité en mode debug) ; la valeur par défaut, 20 bits, est testée par la démo.
const POW_BITS: u8 = 12;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Démarre un vrai serveur relais sur un port local libre.
fn start_relay() -> RelayAddress {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".into(),
        pow_bits: POW_BITS,
        ..Config::default()
    };
    let (addr, server) = rt.block_on(pm_relay::server::bind(config)).unwrap();
    std::thread::spawn(move || rt.block_on(server));
    RelayAddress::new(&addr.to_string()).unwrap()
}

/// Client dont l'identité vient d'un vrai coffre chiffré.
struct Client {
    _dir: tempfile::TempDir,
    messenger: Messenger,
    link: TcpLink,
}

fn client(device: u8) -> Client {
    let dir = tempfile::tempdir().unwrap();
    let kdf = KdfParams::new(256, 1, 1).unwrap();
    let store = Store::create(
        dir.path(),
        &Passphrase::new(b"phrase de passe").unwrap(),
        &DeviceSecret::from_bytes(&mut [device; 32]),
        kdf,
    )
    .unwrap();
    let messenger = Messenger::new(&store.identity().unwrap()).unwrap();
    Client {
        _dir: dir,
        messenger,
        link: TcpLink::new(),
    }
}

impl Client {
    fn poll(&mut self) -> Vec<Event> {
        self.messenger.poll(&mut self.link, now()).unwrap()
    }
    fn send(&mut self, to: &ContactId, body: Body, reply_to: Option<MessageId>) -> AppMessage {
        let m = AppMessage::new(MessageId::random().unwrap(), reply_to, 0, body).unwrap();
        self.messenger.send(&mut self.link, to, &m).unwrap();
        m
    }
}

/// Alice (relais A) invite Bob (relais B) par lien texte. Renvoie les contacts croisés.
fn connect(
    alice: &mut Client,
    bob: &mut Client,
    a_relay: &RelayAddress,
    b_relay: &RelayAddress,
) -> (ContactId, ContactId) {
    let link_text = alice
        .messenger
        .create_invitation(&mut alice.link, a_relay, now())
        .unwrap()
        .to_link();
    let invitation = Invitation::from_link(&link_text).unwrap();
    let alice_at_bob = bob
        .messenger
        .accept_invitation(&mut bob.link, &invitation, b_relay, "Alice", now())
        .unwrap();
    let ev = alice.poll();
    let [
        Event::ContactRequested {
            contact: bob_at_alice,
        },
    ] = &ev[..]
    else {
        panic!("{ev:?}")
    };
    let bob_at_alice = bob_at_alice.clone();
    assert_eq!(
        bob.poll(),
        vec![Event::ContactConnected {
            contact: alice_at_bob.clone()
        }]
    );
    assert_eq!(
        alice.poll(),
        vec![Event::ContactConnected {
            contact: bob_at_alice.clone()
        }]
    );
    (bob_at_alice, alice_at_bob)
}

fn received(events: Vec<Event>) -> Vec<AppMessage> {
    events
        .into_iter()
        .map(|e| match e {
            Event::Message { message, .. } => message,
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn two_clients_one_relay_full_conversation() {
    let relay = start_relay();
    let (mut alice, mut bob) = (client(1), client(2));
    let (b, a) = connect(&mut alice, &mut bob, &relay, &relay);

    // Texte, réponse, modification, suppression pour tous, accusé de réception.
    let hello = alice.send(&b, Body::Text("Salut Bob !".into()), None);
    assert_eq!(received(bob.poll()), vec![hello.clone()]);
    let reply = bob.send(&a, Body::Text("Salut Alice.".into()), Some(hello.id()));
    let edit = bob.send(
        &a,
        Body::Edit {
            target: reply.id(),
            text: "Bonjour Alice.".into(),
        },
        None,
    );
    let receipt = bob.send(&a, Body::Receipt { target: hello.id() }, None);
    assert_eq!(received(alice.poll()), vec![reply, edit, receipt]);
    let delete = alice.send(&b, Body::Delete { target: hello.id() }, None);
    assert_eq!(received(bob.poll()), vec![delete]);

    // Rien d'autre en attente.
    assert!(alice.poll().is_empty());
    assert!(bob.poll().is_empty());
}

#[test]
fn safety_numbers_match_and_qr_verification_works() {
    let relay = start_relay();
    let (mut alice, mut bob) = (client(1), client(2));
    let (b, a) = connect(&mut alice, &mut bob, &relay, &relay);
    let sa = alice.messenger.client_mut().safety_number(&b).unwrap();
    let sb = bob.messenger.client_mut().safety_number(&a).unwrap();
    assert_eq!(sa.displayable(), sb.displayable());
    assert_eq!(
        alice.messenger.client_mut().trust(&b).unwrap(),
        Trust::Unverified
    );
    assert!(
        alice
            .messenger
            .client_mut()
            .verify_scanned(&b, sb.scannable())
            .unwrap()
    );
    assert_eq!(
        alice.messenger.client_mut().trust(&b).unwrap(),
        Trust::Verified
    );
}

#[test]
fn contacts_on_two_relays_and_many_messages() {
    let (relay_a, relay_b) = (start_relay(), start_relay());
    let (mut alice, mut bob) = (client(1), client(2));
    let (b, a) = connect(&mut alice, &mut bob, &relay_a, &relay_b);
    let mut sent = Vec::new();
    for i in 0..30 {
        sent.push(alice.send(&b, Body::Text(format!("message {i}")), None));
        alice.send(&b, Body::Noise, None);
    }
    assert_eq!(received(bob.poll()), sent);
    let back = bob.send(&a, Body::Text("bien reçu".into()), None);
    assert_eq!(received(alice.poll()), vec![back]);
}

#[test]
fn only_fixed_size_blocks_cross_the_network() {
    let relay = start_relay();
    let (mut alice, mut bob) = (client(1), client(2));
    let (b, a) = connect(&mut alice, &mut bob, &relay, &relay);
    alice.send(&b, Body::Text("x".into()), None);
    bob.send(&a, Body::Text("y".repeat(5000)), None);
    bob.poll();
    alice.poll();
    for c in [&alice, &bob] {
        assert!(!c.link.transfers.is_empty());
        // Deux tailles seulement, fixées par la commande : petite (contrôle) ou grande (dépôt, relève).
        assert!(
            c.link
                .transfers
                .iter()
                .all(|&n| n == BLOCK_LEN || n == SMALL_BLOCK_LEN)
        );
        assert!(c.link.transfers.contains(&BLOCK_LEN));
        assert!(c.link.transfers.contains(&SMALL_BLOCK_LEN));
    }
}

#[test]
fn deleted_contact_can_no_longer_write() {
    let relay = start_relay();
    let (mut alice, mut bob) = (client(1), client(2));
    let (b, a) = connect(&mut alice, &mut bob, &relay, &relay);
    alice.messenger.delete_contact(&mut alice.link, &b).unwrap();
    let m = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("?".into()),
    )
    .unwrap();
    assert!(bob.messenger.send(&mut bob.link, &a, &m).is_err());
    assert!(alice.poll().is_empty());
}

#[test]
fn invitation_cannot_be_used_twice_over_the_network() {
    let relay = start_relay();
    let (mut alice, mut bob, mut carol) = (client(1), client(2), client(3));
    let inv = alice
        .messenger
        .create_invitation(&mut alice.link, &relay, now())
        .unwrap();
    bob.messenger
        .accept_invitation(&mut bob.link, &inv, &relay, "Alice", now())
        .unwrap();
    assert!(
        carol
            .messenger
            .accept_invitation(&mut carol.link, &inv, &relay, "Alice", now())
            .is_err()
    );
    assert_eq!(alice.poll().len(), 1);
}
