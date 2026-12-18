//! Fuzzing de la vérification d'un QR scanné (entrée externe) : aucune panique, et aucune entrée
//! arbitraire ne doit faire passer le contact à l'état « vérifié ».
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use libsignal_protocol::IdentityKeyPair;
use pm_core::session::{Client, ContactId, Trust};

struct Fixture {
    alice: Client,
    bob_at_alice: ContactId,
}

thread_local! {
    static FIXTURE: RefCell<Option<Fixture>> = const { RefCell::new(None) };
}

fn fixture() -> Fixture {
    let mut rng = rand::rng();
    let mut alice = Client::new(&IdentityKeyPair::generate(&mut rng).into()).expect("client");
    let mut bob = Client::new(&IdentityKeyPair::generate(&mut rng).into()).expect("client");
    let bob_at_alice = ContactId::random().expect("id");
    alice
        .start_session(&bob_at_alice, &bob.prekey_bundle().expect("bundle"))
        .expect("session");
    Fixture {
        alice,
        bob_at_alice,
    }
}

fuzz_target!(|data: &[u8]| {
    FIXTURE.with(|f| {
        let mut f = f.borrow_mut();
        let fx = f.get_or_insert_with(fixture);
        assert!(!matches!(
            fx.alice.verify_scanned(&fx.bob_at_alice, data),
            Ok(true)
        ));
        assert_eq!(
            fx.alice.trust(&fx.bob_at_alice).expect("contact"),
            Trust::Unverified
        );
    });
});
