//! Tests des contacts : invitations, poignée de main par files, échanges, suppression.
//! Le réseau est remplacé par des relais en mémoire (`pm_relay::state::RelayState`).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashMap;

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::invitation::Invitation;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_proto::{AuthKey, BLOB_LEN, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000; // secondes Unix

/// Relais en mémoire ; enregistre chaque blob déposé pour vérifier ce que voit un opérateur de relais.
struct Local {
    relays: HashMap<String, RelayState>,
    seen_blobs: Vec<Vec<u8>>,
    /// Simule un relais malveillant qui altère le prochain blob livré.
    corrupt_next_recv: bool,
}

impl Local {
    fn new() -> Self {
        let mut relays = HashMap::new();
        for name in ["relais-a.test:5223", "relais-b.test:5223"] {
            relays.insert(
                name.to_owned(),
                RelayState::new(Limits {
                    pow_bits: 8,
                    ..Limits::default()
                })
                .unwrap(),
            );
        }
        Self {
            relays,
            seen_blobs: Vec::new(),
            corrupt_next_recv: false,
        }
    }
}

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let st = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        if let Command::Send { blob, .. } = &command {
            self.seen_blobs.push(blob.as_bytes().to_vec());
        }
        let nonce = st.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        // Preuve de travail calculée seulement quand le relais l'exige (comme le fera le transport).
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        let response = st.handle(&signed, &nonce, NOW / 3600);
        if let pm_proto::Response::Msg { blob_id, blob } = &response
            && self.corrupt_next_recv
        {
            self.corrupt_next_recv = false;
            let mut raw = blob.as_bytes().to_vec();
            raw[100] ^= 0x01;
            return Ok(Response::Msg {
                blob_id: *blob_id,
                blob: pm_proto::Blob::from_bytes(&raw).unwrap(),
            });
        }
        Ok(response)
    }
}

fn messenger() -> Messenger {
    Messenger::new(IdentityKeyPair::generate(&mut rand::rng())).unwrap()
}
fn relay(s: &str) -> RelayAddress {
    RelayAddress::new(s).unwrap()
}
fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

/// Alice invite Bob ; renvoie (alice, bob, contact Bob chez Alice, contact Alice chez Bob).
fn connected(
    net: &mut Local,
) -> (
    Messenger,
    Messenger,
    pm_core::session::ContactId,
    pm_core::session::ContactId,
) {
    let (mut alice, mut bob) = (messenger(), messenger());
    let inv = alice
        .create_invitation(net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    let link = inv.to_link();
    assert!(link.starts_with("pm://invite/"));
    let inv = Invitation::from_link(&link).unwrap();
    let alice_at_bob = bob
        .accept_invitation(net, &inv, &relay("relais-b.test:5223"), "Alice", NOW)
        .unwrap();

    let ev = alice.poll(net, NOW).unwrap();
    let Some(Event::ContactRequested {
        contact: bob_at_alice,
    }) = ev.first().cloned()
    else {
        panic!("{ev:?}")
    };
    alice.set_name(&bob_at_alice, "Bob").unwrap();

    let ev = bob.poll(net, NOW).unwrap();
    assert_eq!(
        ev,
        vec![Event::ContactConnected {
            contact: alice_at_bob.clone()
        }]
    );
    let ev = alice.poll(net, NOW).unwrap();
    assert_eq!(
        ev,
        vec![Event::ContactConnected {
            contact: bob_at_alice.clone()
        }]
    );
    (alice, bob, bob_at_alice, alice_at_bob)
}

#[test]
fn full_handshake_then_messages_both_ways() {
    let mut net = Local::new();
    let (mut alice, mut bob, b, a) = connected(&mut net);
    assert_eq!(alice.name(&b).unwrap(), "Bob");
    assert_eq!(bob.name(&a).unwrap(), "Alice");

    let m1 = text("bonjour Bob");
    alice.send(&mut net, &b, &m1).unwrap();
    assert_eq!(
        bob.poll(&mut net, NOW).unwrap(),
        vec![Event::Message {
            contact: a.clone(),
            message: m1
        }]
    );
    let m2 = text("bonjour Alice");
    bob.send(&mut net, &a, &m2).unwrap();
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![Event::Message {
            contact: b.clone(),
            message: m2
        }]
    );
    // Les blobs ont été acquittés : plus rien à relever.
    assert!(alice.poll(&mut net, NOW).unwrap().is_empty());
    assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
}

#[test]
fn many_messages_and_noise_is_dropped() {
    let mut net = Local::new();
    let (mut alice, mut bob, b, a) = connected(&mut net);
    for i in 0..20 {
        alice.send(&mut net, &b, &text(&format!("{i}"))).unwrap();
        alice
            .send(
                &mut net,
                &b,
                &AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Noise).unwrap(),
            )
            .unwrap();
    }
    let ev = bob.poll(&mut net, NOW).unwrap();
    assert_eq!(ev.len(), 20);
    for (i, e) in ev.iter().enumerate() {
        let Event::Message { contact, message } = e else {
            panic!()
        };
        assert_eq!(contact, &a);
        assert_eq!(message.body(), &Body::Text(format!("{i}")));
    }
}

#[test]
fn relay_only_sees_fixed_size_opaque_blobs() {
    let mut net = Local::new();
    let (alice_id, bob_id) = (
        IdentityKeyPair::generate(&mut rand::rng()),
        IdentityKeyPair::generate(&mut rand::rng()),
    );
    let (alice_pub, bob_pub) = (
        alice_id.public_key().serialize(),
        bob_id.public_key().serialize(),
    );
    let mut alice = Messenger::new(alice_id).unwrap();
    let mut bob = Messenger::new(bob_id).unwrap();
    let inv = alice
        .create_invitation(&mut net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    let a = bob
        .accept_invitation(&mut net, &inv, &relay("relais-b.test:5223"), "Alice", NOW)
        .unwrap();
    alice.poll(&mut net, NOW).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Event::ContactConnected { contact: b } = ev[0].clone() else {
        panic!()
    };
    alice
        .send(&mut net, &b, &text("secret très confidentiel"))
        .unwrap();
    bob.send(&mut net, &a, &text("autre secret")).unwrap();

    assert!(net.seen_blobs.len() >= 5);
    for blob in &net.seen_blobs {
        assert_eq!(blob.len(), BLOB_LEN);
        for needle in [
            &alice_pub[..],
            &bob_pub[..],
            b"secret".as_slice(),
            b"relais-b".as_slice(),
        ] {
            assert!(
                !blob.windows(needle.len()).any(|w| w == needle),
                "fuite visible du relais"
            );
        }
    }
}

#[test]
fn invitation_is_single_use() {
    let mut net = Local::new();
    let (mut alice, mut bob, mut carol) = (messenger(), messenger(), messenger());
    let inv = alice
        .create_invitation(&mut net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    bob.accept_invitation(&mut net, &inv, &relay("relais-b.test:5223"), "Alice", NOW)
        .unwrap();
    assert!(
        carol
            .accept_invitation(&mut net, &inv, &relay("relais-b.test:5223"), "Alice", NOW)
            .is_err()
    );
    let ev = alice.poll(&mut net, NOW).unwrap();
    assert_eq!(ev.len(), 1);
}

#[test]
fn expired_invitation_is_refused_and_cleaned_up() {
    let mut net = Local::new();
    let (mut alice, mut bob) = (messenger(), messenger());
    let inv = alice
        .create_invitation(&mut net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    let later = inv.expires_at() + 1;
    assert!(matches!(
        bob.accept_invitation(&mut net, &inv, &relay("relais-b.test:5223"), "Alice", later),
        Err(Error::Expired)
    ));
    assert_eq!(alice.pending_invitations(), 1);
    alice.poll(&mut net, later).unwrap();
    assert_eq!(alice.pending_invitations(), 0);
    assert_eq!(
        net.relays["relais-a.test:5223"].queue_count(),
        0,
        "file d'invitation détruite"
    );
}

#[test]
fn cannot_send_before_handshake_completes() {
    let mut net = Local::new();
    let (mut alice, mut bob) = (messenger(), messenger());
    let inv = alice
        .create_invitation(&mut net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    let a = bob
        .accept_invitation(&mut net, &inv, &relay("relais-b.test:5223"), "Alice", NOW)
        .unwrap();
    assert!(matches!(
        bob.send(&mut net, &a, &text("trop tôt")),
        Err(Error::NotReady)
    ));
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Event::ContactRequested { contact: b } = ev[0].clone() else {
        panic!()
    };
    assert!(matches!(
        alice.send(&mut net, &b, &text("trop tôt")),
        Err(Error::NotReady)
    ));
}

#[test]
fn deleting_a_contact_destroys_its_queue() {
    let mut net = Local::new();
    let (mut alice, mut bob, b, a) = connected(&mut net);
    let before = net.relays["relais-a.test:5223"].queue_count();
    alice.delete_contact(&mut net, &b).unwrap();
    assert_eq!(net.relays["relais-a.test:5223"].queue_count(), before - 1);
    assert!(alice.name(&b).is_err());
    // Les messages de Bob sont désormais refusés par le relais.
    assert!(bob.send(&mut net, &a, &text("tu es là ?")).is_err());
}

#[test]
fn tampered_blob_is_dropped() {
    let mut net = Local::new();
    let (mut alice, mut bob, b, a) = connected(&mut net);
    alice.send(&mut net, &b, &text("un")).unwrap();
    alice.send(&mut net, &b, &text("deux")).unwrap();
    // Un relais malveillant altère le premier blob : il est ignoré (et acquitté), le suivant passe.
    net.corrupt_next_recv = true;
    let ev = bob.poll(&mut net, NOW).unwrap();
    assert_eq!(
        ev,
        vec![Event::Message {
            contact: a,
            message: match &ev[0] {
                Event::Message { message, .. } => message.clone(),
                _ => panic!(),
            }
        }]
    );
    let Event::Message { message, .. } = &ev[0] else {
        panic!()
    };
    assert_eq!(message.body(), &Body::Text("deux".into()));
    assert_eq!(
        net.relays["relais-a.test:5223"].total_blobs()
            + net.relays["relais-b.test:5223"].total_blobs(),
        0
    );
}

#[test]
fn invitation_link_parsing_is_strict() {
    let mut net = Local::new();
    let mut alice = messenger();
    let inv = alice
        .create_invitation(&mut net, &relay("relais-a.test:5223"), NOW)
        .unwrap();
    let link = inv.to_link();
    assert_eq!(Invitation::from_link(&link).unwrap(), inv);
    assert_eq!(Invitation::decode(&inv.encode()).unwrap(), inv);
    assert!(Invitation::from_link("https://exemple.test/invite").is_err());
    assert!(Invitation::from_link("pm://invite/").is_err());
    assert!(Invitation::from_link("pm://invite/!!!").is_err());
    assert!(Invitation::from_link(&link[..link.len() - 10]).is_err());
    assert!(Invitation::from_link(&format!("{link}AAAA")).is_err());
    let mut raw = inv.encode();
    raw[0] = 9; // version
    assert!(Invitation::decode(&raw).is_err());
    assert!(Invitation::decode(&[]).is_err());
    assert!(Invitation::from_link(&"A".repeat(100_000)).is_err());
}

#[test]
fn relay_addresses_are_validated() {
    assert!(RelayAddress::new("abcdefghijklmnop.onion:5223").is_ok());
    assert!(RelayAddress::new("").is_err());
    assert!(RelayAddress::new("relais avec espace:1").is_err());
    assert!(RelayAddress::new("relais\n:1").is_err());
    assert!(RelayAddress::new(&"a".repeat(300)).is_err());
}

#[test]
fn local_names_are_never_sent() {
    let mut net = Local::new();
    let (mut alice, _bob, b, _a) = connected(&mut net);
    alice.set_name(&b, "Nom très privé de Bob").unwrap();
    alice.send(&mut net, &b, &text("x")).unwrap();
    // Le nom ne figure dans aucun blob (et les blobs sont de toute façon chiffrés).
    for blob in &net.seen_blobs {
        assert!(!blob.windows(4).any(|w| w == b"priv"));
    }
}
