//! Fuzzing du décodeur de bundle de clés publiques (règle A2) : aucune panique, et tout bundle accepté
//! se ré-encode exactement à l'identique et donne une clé d'identité.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::bundle::PublicKeyBundle;

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = PublicKeyBundle::decode(data) {
        assert_eq!(bundle.as_bytes(), data);
        assert!(bundle.identity_fingerprint().is_ok());
    }
});
