//! Fuzzing du décodeur de poignée de main : aucune panique, ré-encodage identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::handshake::Handshake;
use pm_core::message::APP_MESSAGE_LEN;

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Handshake::decode(data) {
        assert_eq!(&h.encode().expect("ré-encodage")[..], data);
    }
    let mut padded = data.to_vec();
    padded.resize(APP_MESSAGE_LEN, 0);
    if let Ok(h) = Handshake::decode(&padded) {
        assert_eq!(&h.encode().expect("ré-encodage")[..], &padded[..]);
    }
});
