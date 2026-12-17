//! Fuzzing du décodeur de message applicatif : aucune panique, et tout message accepté se ré-encode
//! exactement à l'identique (pas de malléabilité ni d'ambiguïté).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::message::{APP_MESSAGE_LEN, AppMessage};

fuzz_target!(|data: &[u8]| {
    // Entrée brute (longueurs quelconques).
    if let Ok(m) = AppMessage::decode(data) {
        assert_eq!(&m.encode().expect("ré-encodage")[..], data);
    }
    // Entrée complétée à la taille fixe pour explorer en profondeur le décodage.
    let mut padded = data.to_vec();
    padded.resize(APP_MESSAGE_LEN, 0);
    if let Ok(m) = AppMessage::decode(&padded) {
        assert_eq!(&m.encode().expect("ré-encodage")[..], &padded[..]);
    }
});
