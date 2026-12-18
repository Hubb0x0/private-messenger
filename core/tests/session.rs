//! Tests des sessions libsignal entre clients en mémoire (PQXDH + Double Ratchet).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::session::{Client, ContactId, MAX_WIRE_LEN, WireKind, parse_wire};

fn client() -> Client {
    let mut rng = rand::rng();
    Client::new(&IdentityKeyPair::generate(&mut rng).into()).unwrap()
}

/// Alice ouvre une session avec Bob ; renvoie (alice, bob, contact de Bob chez Alice, d'Alice chez Bob).
fn pair() -> (Client, Client, ContactId, ContactId) {
    let mut alice = client();
    let mut bob = client();
    let bob_at_alice = ContactId::random().unwrap();
    let alice_at_bob = ContactId::random().unwrap();
    let bundle = bob.prekey_bundle().unwrap();
    alice.start_session(&bob_at_alice, &bundle).unwrap();
    (alice, bob, bob_at_alice, alice_at_bob)
}

#[test]
fn roundtrip_both_directions() {
    let (mut alice, mut bob, b, a) = pair();
    let c1 = alice.encrypt(&b, b"bonjour Bob").unwrap();
    assert_eq!(parse_wire(&c1).unwrap(), WireKind::PreKey);
    assert_eq!(bob.decrypt(&a, &c1).unwrap(), b"bonjour Bob");

    let c2 = bob.encrypt(&a, b"salut Alice").unwrap();
    assert_eq!(parse_wire(&c2).unwrap(), WireKind::Signal);
    assert_eq!(alice.decrypt(&b, &c2).unwrap(), b"salut Alice");

    // Après la réponse, Alice n'envoie plus de message PreKey.
    let c3 = alice.encrypt(&b, b"encore").unwrap();
    assert_eq!(parse_wire(&c3).unwrap(), WireKind::Signal);
    assert_eq!(bob.decrypt(&a, &c3).unwrap(), b"encore");
}

#[test]
fn many_messages_ping_pong_ratchet() {
    let (mut alice, mut bob, b, a) = pair();
    for i in 0..50u32 {
        let m = format!("message {i}");
        let c = alice.encrypt(&b, m.as_bytes()).unwrap();
        assert_eq!(bob.decrypt(&a, &c).unwrap(), m.as_bytes());
        let r = format!("réponse {i}");
        let c = bob.encrypt(&a, r.as_bytes()).unwrap();
        assert_eq!(alice.decrypt(&b, &c).unwrap(), r.as_bytes());
    }
}

#[test]
fn out_of_order_delivery_is_supported() {
    let (mut alice, mut bob, b, a) = pair();
    let first = alice.encrypt(&b, b"0").unwrap();
    assert_eq!(bob.decrypt(&a, &first).unwrap(), b"0");
    let msgs: Vec<Vec<u8>> = (1..=5)
        .map(|i| alice.encrypt(&b, format!("{i}").as_bytes()).unwrap())
        .collect();
    for i in [4usize, 1, 3, 0, 2] {
        assert_eq!(
            bob.decrypt(&a, &msgs[i]).unwrap(),
            format!("{}", i + 1).as_bytes()
        );
    }
}

#[test]
fn replay_is_rejected() {
    let (mut alice, mut bob, b, a) = pair();
    let c = alice.encrypt(&b, b"une fois").unwrap();
    assert!(bob.decrypt(&a, &c).is_ok());
    assert!(matches!(bob.decrypt(&a, &c), Err(Error::Decryption)));
    let c2 = alice.encrypt(&b, b"deux").unwrap();
    assert!(bob.decrypt(&a, &c2).is_ok());
    assert!(matches!(bob.decrypt(&a, &c2), Err(Error::Decryption)));
}

#[test]
fn tampering_any_byte_of_a_signal_message_is_detected() {
    let (mut alice, mut bob, b, a) = pair();
    let c = alice.encrypt(&b, b"init").unwrap();
    bob.decrypt(&a, &c).unwrap();
    let r = bob.encrypt(&a, b"ok").unwrap();
    alice.decrypt(&b, &r).unwrap();

    let c = alice.encrypt(&b, b"contenu authentique").unwrap();
    assert_eq!(parse_wire(&c).unwrap(), WireKind::Signal);
    // Un échec de déchiffrement ne modifie pas l'état : on teste toutes les positions.
    for i in 0..c.len() {
        for bit in [0x01u8, 0x80] {
            let mut t = c.clone();
            t[i] ^= bit;
            assert!(
                bob.decrypt(&a, &t).is_err(),
                "octet {i} bit {bit:#x} non détecté"
            );
        }
    }
    assert_eq!(bob.decrypt(&a, &c).unwrap(), b"contenu authentique");
}

#[test]
fn tampered_prekey_message_never_yields_forged_plaintext() {
    // Tant que Bob n'a pas répondu, Alice envoie des messages PreKey. Une fois la session établie,
    // libsignal ignore les champs d'établissement (pré-clés, chiffré Kyber) d'un message PreKey et ne
    // déchiffre que le message Signal interne, authentifié. Une modification de ces champs peut donc
    // être acceptée, mais le texte obtenu est toujours l'original (voir DECISIONS.md).
    let (mut alice, mut bob, b, a) = pair();
    let c = alice.encrypt(&b, b"init").unwrap();
    bob.decrypt(&a, &c).unwrap();
    let original = b"modifie-moi".to_vec();
    let c = alice.encrypt(&b, &original).unwrap();
    assert_eq!(parse_wire(&c).unwrap(), WireKind::PreKey);
    for i in 0..c.len() {
        let mut t = c.clone();
        t[i] ^= 0x80;
        if let Ok(plain) = bob.decrypt(&a, &t) {
            assert_eq!(plain, original, "texte falsifié accepté (octet {i})");
            // Le message authentique a été consommé : on en produit un nouveau.
            return tampered_prekey_message_never_yields_forged_plaintext_rest(alice, bob, b, a);
        }
    }
}

fn tampered_prekey_message_never_yields_forged_plaintext_rest(
    mut alice: Client,
    mut bob: Client,
    b: ContactId,
    a: ContactId,
) {
    let c = alice.encrypt(&b, b"suite").unwrap();
    assert_eq!(bob.decrypt(&a, &c).unwrap(), b"suite");
}

#[test]
fn third_party_cannot_decrypt() {
    let (mut alice, _bob, b, _a) = pair();
    let mut eve = client();
    let c = alice.encrypt(&b, b"secret").unwrap();
    let alice_at_eve = ContactId::random().unwrap();
    assert!(eve.decrypt(&alice_at_eve, &c).is_err());
}

#[test]
fn ciphertexts_differ_and_hide_plaintext() {
    let (mut alice, mut bob, b, a) = pair();
    let plaintext = b"texte repete texte repete";
    let c1 = alice.encrypt(&b, plaintext).unwrap();
    let c2 = alice.encrypt(&b, plaintext).unwrap();
    assert_ne!(c1, c2);
    for c in [&c1, &c2] {
        assert!(!c.windows(plaintext.len()).any(|w| w == plaintext));
    }
    assert_eq!(bob.decrypt(&a, &c1).unwrap(), plaintext);
    assert_eq!(bob.decrypt(&a, &c2).unwrap(), plaintext);
}

#[test]
fn malformed_input_is_rejected_without_panic() {
    let (_alice, mut bob, _b, a) = pair();
    assert!(parse_wire(&[]).is_err());
    assert!(parse_wire(&[0]).is_err());
    assert!(parse_wire(&[99, 1, 2, 3]).is_err());
    assert!(bob.decrypt(&a, &[]).is_err());
    assert!(bob.decrypt(&a, &[1, 0xff, 0xff]).is_err());
    assert!(bob.decrypt(&a, &[2; 200]).is_err());
    let too_long = vec![1u8; MAX_WIRE_LEN + 1];
    assert!(matches!(parse_wire(&too_long), Err(Error::Malformed)));
}

#[test]
fn changed_identity_of_known_contact_is_refused() {
    let (mut alice, mut bob, b, a) = pair();
    let c = alice.encrypt(&b, b"hello").unwrap();
    bob.decrypt(&a, &c).unwrap();
    // Un imposteur se présente avec une autre identité sous le même contact local chez Alice.
    let mut impostor = client();
    let bundle = impostor.prekey_bundle().unwrap();
    assert!(matches!(
        alice.start_session(&b, &bundle),
        Err(Error::IdentityChanged)
    ));
}

#[test]
fn encrypt_without_session_fails() {
    let mut alice = client();
    let unknown = ContactId::random().unwrap();
    assert!(matches!(
        alice.encrypt(&unknown, b"x"),
        Err(Error::NoSession)
    ));
}

#[test]
fn contact_ids_are_random_and_debug_is_masked() {
    let x = ContactId::random().unwrap();
    let y = ContactId::random().unwrap();
    assert_ne!(x, y);
    assert!(format!("{x:?}").contains("masqué"));
}

/// Règle B6 : dès que le premier message est accepté, toutes les pré-clés privées du bundle (unique,
/// signée, Kyber) sont effacées ; un rejeu du message PreKey ne peut plus rien déchiffrer.
#[test]
fn consumed_prekeys_are_erased() {
    let (mut alice, mut bob, b, a) = pair();
    assert_eq!(bob.stored_prekeys(), 3);
    let first = alice.encrypt(&b, b"premier").unwrap();
    // Un message PreKey forgé (altéré) ne consomme rien.
    let mut forged = first.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(bob.decrypt(&a, &forged).is_err());
    assert_eq!(bob.stored_prekeys(), 3);

    assert_eq!(bob.decrypt(&a, &first).unwrap(), b"premier");
    assert_eq!(bob.stored_prekeys(), 0);
    // Rejeu vers un autre contact (session vierge) : les pré-clés n'existent plus.
    let other = ContactId::random().unwrap();
    assert!(bob.decrypt(&other, &first).is_err());

    // Un second message PreKey de la même session reste lisible (session déjà établie).
    let second = alice.encrypt(&b, b"second").unwrap();
    assert_eq!(parse_wire(&second).unwrap(), WireKind::PreKey);
    assert_eq!(bob.decrypt(&a, &second).unwrap(), b"second");
}

/// Règle B6 : la clé d'un message déjà déchiffré est effacée ; le même chiffré ne se relit plus.
#[test]
fn message_keys_are_erased_after_decryption() {
    let (mut alice, mut bob, b, a) = pair();
    let c1 = alice.encrypt(&b, b"un").unwrap();
    bob.decrypt(&a, &c1).unwrap();
    let r = bob.encrypt(&a, b"deux").unwrap();
    assert_eq!(alice.decrypt(&b, &r).unwrap(), b"deux");
    assert!(alice.decrypt(&b, &r).is_err());
    assert!(bob.decrypt(&a, &c1).is_err());
}

/// Règle B7 : un bundle abandonné (invitation expirée) est effacé en entier.
#[test]
fn discarded_bundle_is_erased() {
    let mut bob = client();
    let b1 = bob.prekey_bundle().unwrap();
    let b2 = bob.prekey_bundle().unwrap();
    assert_eq!(bob.stored_prekeys(), 6);
    bob.discard_bundle(&b1).unwrap();
    assert_eq!(bob.stored_prekeys(), 3);
    // Une session ouverte sur le bundle effacé ne peut pas aboutir.
    let mut alice = client();
    let (x, y) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    alice.start_session(&x, &b1).unwrap();
    let c = alice.encrypt(&x, b"trop tard").unwrap();
    assert!(bob.decrypt(&y, &c).is_err());
    bob.discard_bundle(&b2).unwrap();
    assert_eq!(bob.stored_prekeys(), 0);
}
