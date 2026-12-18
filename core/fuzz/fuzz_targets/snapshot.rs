//! Fuzzing de la relecture d'un instantané d'état (`Messenger::restore`) : aucune panique, et rien
//! n'est accepté sans empreinte valide.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pm_core::messenger::Messenger;
use pm_core::secrets::Identity;

fn identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate().expect("identité"))
}

fuzz_target!(|data: &[u8]| {
    assert!(Messenger::restore(identity(), data).is_err());
});
