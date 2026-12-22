//! Fuzzing de l'en-tête du coffre à deux emplacements : aucune entrée ne doit provoquer de panique, et
//! toute entrée acceptée doit se resérialiser à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::slots::Header;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = Header::parse(data) {
        assert_eq!(&header.to_bytes()[..], data);
    }
});
