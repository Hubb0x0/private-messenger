//! Fuzzing de l'analyse de l'en-tête de coffre : aucune entrée ne doit provoquer de panique, et toute
//! entrée acceptée doit se resérialiser à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::store::VaultParams;

fuzz_target!(|data: &[u8]| {
    if let Ok(params) = VaultParams::parse(data) {
        assert_eq!(&params.to_bytes()[..], data);
    }
});
