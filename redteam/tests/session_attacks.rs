//! Red team — attaques contre les sessions 1-à-1 (docs/REDTEAM.md, section « Cœur et protocole »).
//! Attaquant : opérateur du relais qui connaît aussi le lien d'invitation (donc le bundle publié).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::Error;
use pm_core::secrets::Identity;
use pm_core::session::{Client, ContactId};

fn client() -> Client {
    Client::new(&Identity::generate().unwrap()).unwrap()
}

/// RT-09 — Fausse alerte « clé changée » injectée. Alice et Bob ont une session établie. Mallory, qui a
/// le bundle de Bob publié dans l'invitation (déjà consommé), fabrique un message `PreKey` avec sa propre
/// identité et le dépose dans la file de Bob. libsignal contrôle la confiance de l'identité **avant**
/// tout calcul : l'alerte de changement (et le blocage de l'envoi, règle C9) se déclenchait sans aucune
/// preuve cryptographique. Un message qui vise des pré-clés déjà effacées ne peut pas venir d'une vraie
/// nouvelle session : il doit être rejeté comme indéchiffrable, sans alerte.
#[test]
fn rt09_a_forged_prekey_message_cannot_raise_a_key_change_alert() {
    let mut alice = client();
    let mut bob = client();
    let mut mallory = client();
    let bob_at_alice = ContactId::random().unwrap();
    let alice_at_bob = ContactId::random().unwrap();
    let bundle = bob.prekey_bundle().unwrap();
    alice.start_session(&bob_at_alice, &bundle).unwrap();
    let hello = alice.encrypt(&bob_at_alice, b"bonjour").unwrap();
    assert_eq!(bob.decrypt(&alice_at_bob, &hello).unwrap(), b"bonjour");
    let reply = bob.encrypt(&alice_at_bob, b"salut").unwrap();
    alice.decrypt(&bob_at_alice, &reply).unwrap();
    assert_eq!(bob.stored_prekeys(), 0);

    // Mallory réutilise le bundle (public) de l'invitation.
    let bob_at_mallory = ContactId::random().unwrap();
    mallory.start_session(&bob_at_mallory, &bundle).unwrap();
    let forged = mallory
        .encrypt(&bob_at_mallory, b"ta cle a change")
        .unwrap();

    assert!(matches!(
        bob.decrypt(&alice_at_bob, &forged),
        Err(Error::Decryption)
    ));
    assert!(!bob.identity_changed(&alice_at_bob).unwrap());
    assert!(
        bob.pending_identity_change(&alice_at_bob)
            .unwrap()
            .is_none()
    );
    // La conversation continue normalement dans les deux sens.
    let next = bob.encrypt(&alice_at_bob, b"toujours la").unwrap();
    assert_eq!(alice.decrypt(&bob_at_alice, &next).unwrap(), b"toujours la");
}

/// RT-09 (contrôle) — Un vrai changement d'identité reste signalé : le contact réinstallé utilise un
/// bundle **encore valide** de Bob (nouvelle invitation) sous le même contact local.
#[test]
fn rt09_a_genuine_identity_change_on_a_live_bundle_is_still_reported() {
    let mut alice = client();
    let mut bob = client();
    let bob_at_alice = ContactId::random().unwrap();
    let alice_at_bob = ContactId::random().unwrap();
    let bundle = bob.prekey_bundle().unwrap();
    alice.start_session(&bob_at_alice, &bundle).unwrap();
    let hello = alice.encrypt(&bob_at_alice, b"bonjour").unwrap();
    bob.decrypt(&alice_at_bob, &hello).unwrap();

    let mut reinstalled = client();
    let fresh = bob.prekey_bundle().unwrap();
    let c = ContactId::random().unwrap();
    reinstalled.start_session(&c, &fresh).unwrap();
    let wire = reinstalled.encrypt(&c, b"nouveau telephone").unwrap();
    assert!(matches!(
        bob.decrypt(&alice_at_bob, &wire),
        Err(Error::IdentityChanged)
    ));
    assert!(bob.identity_changed(&alice_at_bob).unwrap());
}
