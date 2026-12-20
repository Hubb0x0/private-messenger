//! Fuzzing du chargement de l'état enregistré du facteur : décodage strict sans panique, et tout état
//! accepté se réenregistre à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_courier::Courier;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut c) = Courier::load(data, 0) {
        let saved = c.save().unwrap();
        let mut again = Courier::load(&saved, 0).unwrap();
        assert_eq!(*again.save().unwrap(), *saved);
    }
});
