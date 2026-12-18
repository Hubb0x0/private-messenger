//! Fuzzing du décodeur d'invitation (binaire et lien) : aucune panique, et toute invitation acceptée se
//! ré-encode exactement à l'identique (encodage canonique).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::invitation::Invitation;

fuzz_target!(|data: &[u8]| {
    if let Ok(inv) = Invitation::decode(data) {
        assert_eq!(&inv.encode()[..], data);
        // Règle C11 : une invitation acceptée porte toujours l'empreinte de l'identité de son bundle.
        assert_eq!(inv.bundle().identity_fingerprint().ok().as_ref(), Some(inv.identity_fingerprint()));
        assert_eq!(Invitation::from_link(&inv.to_link()).ok(), Some(inv));
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Invitation::from_link(s);
    }
});
