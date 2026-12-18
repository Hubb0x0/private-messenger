//! Tests de la vérification des clés : numéro de sécurité, QR, alerte de changement de clé.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::session::{Client, ContactId, Trust};

fn client() -> Client {
    Client::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

/// Session complète Alice ↔ Bob (un message dans chaque sens).
fn pair() -> (Client, Client, ContactId, ContactId) {
    let (mut alice, mut bob) = (client(), client());
    let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    alice
        .start_session(&b, &bob.prekey_bundle().unwrap())
        .unwrap();
    let c = alice.encrypt(&b, b"salut").unwrap();
    bob.decrypt(&a, &c).unwrap();
    let r = bob.encrypt(&a, b"re").unwrap();
    alice.decrypt(&b, &r).unwrap();
    (alice, bob, b, a)
}

#[test]
fn safety_numbers_match_on_both_sides() {
    let (alice, bob, b, a) = pair();
    let na = alice.safety_number(&b).unwrap();
    let nb = bob.safety_number(&a).unwrap();
    assert_eq!(na.displayable(), nb.displayable());
    assert_eq!(na.displayable().len(), 60);
    assert!(na.displayable().chars().all(|c| c.is_ascii_digit()));

    let (carol, _dave, d, _c) = pair();
    assert_ne!(
        na.displayable(),
        carol.safety_number(&d).unwrap().displayable()
    );
}

#[test]
fn scanning_the_right_qr_marks_contact_verified() {
    let (mut alice, bob, b, a) = pair();
    assert_eq!(alice.trust(&b).unwrap(), Trust::Unverified);
    let qr = bob.safety_number(&a).unwrap().scannable().to_vec();
    assert!(alice.verify_scanned(&b, &qr).unwrap());
    assert_eq!(alice.trust(&b).unwrap(), Trust::Verified);
}

#[test]
fn scanning_a_wrong_or_garbage_qr_does_not_verify() {
    let (mut alice, _bob, b, _a) = pair();
    let (_carol, dave, _d, c) = pair();
    let other = dave.safety_number(&c).unwrap().scannable().to_vec();
    assert!(!alice.verify_scanned(&b, &other).unwrap());
    assert!(matches!(
        alice.verify_scanned(&b, &[0xff; 40]),
        Err(Error::Malformed)
    ));
    assert!(alice.verify_scanned(&b, &[]).is_err());
    assert_eq!(alice.trust(&b).unwrap(), Trust::Unverified);
}

#[test]
fn unknown_contact_has_no_safety_number() {
    let alice = client();
    let x = ContactId::random().unwrap();
    assert!(matches!(alice.safety_number(&x), Err(Error::NoSession)));
    assert!(matches!(alice.trust(&x), Err(Error::NoSession)));
}

#[test]
fn identity_change_via_bundle_is_refused_then_explicitly_accepted() {
    let (mut alice, bob, b, a) = pair();
    let qr = bob.safety_number(&a).unwrap().scannable().to_vec();
    assert!(alice.verify_scanned(&b, &qr).unwrap());
    let old_number = alice.safety_number(&b).unwrap();

    // Bob réinstalle l'application : nouvelle identité.
    let mut bob2 = client();
    let bundle = bob2.prekey_bundle().unwrap();
    assert!(matches!(
        alice.start_session(&b, &bundle),
        Err(Error::IdentityChanged)
    ));

    // Alerte : le changement est en attente, la conversation n'est plus considérée comme vérifiée.
    let pending = alice
        .pending_identity_change(&b)
        .unwrap()
        .expect("changement en attente");
    assert_ne!(pending.displayable(), old_number.displayable());
    assert_eq!(alice.trust(&b).unwrap(), Trust::Unverified);
    assert!(alice.identity_changed(&b).unwrap());
    // Tant que le changement n'est pas accepté, l'ancienne clé reste la seule de confiance.
    assert_eq!(
        alice.safety_number(&b).unwrap().displayable(),
        old_number.displayable()
    );

    alice.accept_identity_change(&b).unwrap();
    assert!(alice.pending_identity_change(&b).unwrap().is_none());
    assert_eq!(alice.trust(&b).unwrap(), Trust::Unverified);
    assert!(alice.identity_changed(&b).unwrap());
    assert_eq!(
        alice.safety_number(&b).unwrap().displayable(),
        pending.displayable()
    );

    // La session avec la nouvelle identité fonctionne.
    alice.start_session(&b, &bundle).unwrap();
    let c = alice.encrypt(&b, b"nouvelle session").unwrap();
    let alice_at_bob2 = ContactId::random().unwrap();
    assert_eq!(
        bob2.decrypt(&alice_at_bob2, &c).unwrap(),
        b"nouvelle session"
    );

    // Une nouvelle vérification lève le drapeau.
    let qr2 = bob2
        .safety_number(&alice_at_bob2)
        .unwrap()
        .scannable()
        .to_vec();
    assert!(alice.verify_scanned(&b, &qr2).unwrap());
    assert_eq!(alice.trust(&b).unwrap(), Trust::Verified);
    assert!(!alice.identity_changed(&b).unwrap());
}

#[test]
fn identity_change_via_incoming_message_is_refused() {
    let (mut alice, _bob, b, _a) = pair();
    let mut impostor = client();
    let alice_at_impostor = ContactId::random().unwrap();
    impostor
        .start_session(&alice_at_impostor, &alice.prekey_bundle().unwrap())
        .unwrap();
    let c = impostor
        .encrypt(&alice_at_impostor, b"c'est moi, Bob")
        .unwrap();
    // Le message arrive dans la conversation de Bob : refusé, alerte levée.
    assert!(matches!(alice.decrypt(&b, &c), Err(Error::IdentityChanged)));
    assert!(alice.pending_identity_change(&b).unwrap().is_some());
}

#[test]
fn accepting_without_pending_change_fails() {
    let (mut alice, _bob, b, _a) = pair();
    assert!(alice.accept_identity_change(&b).is_err());
}

/// Règle C9 : tant qu'un changement de clé attend une validation explicite, l'envoi est bloqué.
#[test]
fn sending_is_blocked_until_identity_change_is_accepted() {
    let (mut alice, _bob, b, _a) = pair();
    assert!(alice.encrypt(&b, b"avant").is_ok());
    let mut impostor = client();
    let alice_at_impostor = ContactId::random().unwrap();
    impostor
        .start_session(&alice_at_impostor, &alice.prekey_bundle().unwrap())
        .unwrap();
    let c = impostor
        .encrypt(&alice_at_impostor, b"nouvelle cle")
        .unwrap();
    assert!(matches!(alice.decrypt(&b, &c), Err(Error::IdentityChanged)));

    // Bloqué : rien ne part, ni vers l'ancienne session ni vers la nouvelle clé.
    for _ in 0..3 {
        assert!(matches!(
            alice.encrypt(&b, b"pendant"),
            Err(Error::IdentityChanged)
        ));
    }
    // Validation explicite par l'utilisateur. L'ancienne session (ancienne clé) n'est plus utilisable :
    // l'envoi reprend dès que la session avec la nouvelle clé est établie.
    alice.accept_identity_change(&b).unwrap();
    assert!(alice.encrypt(&b, b"apres").is_err());
    assert_eq!(alice.decrypt(&b, &c).unwrap(), b"nouvelle cle");
    let reply = alice.encrypt(&b, b"apres").unwrap();
    assert_eq!(
        impostor.decrypt(&alice_at_impostor, &reply).unwrap(),
        b"apres"
    );
}
