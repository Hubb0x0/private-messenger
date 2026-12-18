//! Fuzzing du déchiffrement : un message filaire arbitraire reçu d'un contact ne doit jamais provoquer de
//! panique, ni être accepté s'il n'a pas été produit par l'expéditeur légitime.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use libsignal_protocol::IdentityKeyPair;
use pm_core::session::{Client, ContactId, parse_wire};

struct Fixture {
    bob: Client,
    alice_at_bob: ContactId,
}

thread_local! {
    static FIXTURE: RefCell<Option<Fixture>> = const { RefCell::new(None) };
}

fn fixture() -> Fixture {
    let mut rng = rand::rng();
    let mut alice = Client::new(&IdentityKeyPair::generate(&mut rng).into()).expect("client");
    let mut bob = Client::new(&IdentityKeyPair::generate(&mut rng).into()).expect("client");
    let bob_at_alice = ContactId::random().expect("id");
    let alice_at_bob = ContactId::random().expect("id");
    let bundle = bob.prekey_bundle().expect("bundle");
    alice.start_session(&bob_at_alice, &bundle).expect("session");
    let c = alice.encrypt(&bob_at_alice, b"init").expect("chiffrement");
    bob.decrypt(&alice_at_bob, &c).expect("déchiffrement");
    Fixture { bob, alice_at_bob }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_wire(data);
    FIXTURE.with(|f| {
        let mut f = f.borrow_mut();
        let fx = f.get_or_insert_with(fixture);
        // Aucune entrée aléatoire ne peut être un message authentique d'Alice.
        assert!(fx.bob.decrypt(&fx.alice_at_bob, data).is_err());
    });
});
