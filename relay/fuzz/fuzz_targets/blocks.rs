//! Fuzzing du décodage des blocs (commandes et réponses) : aucune panique, et tout bloc accepté se
//! ré-encode à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_proto::{BLOCK_LEN, Response, SignedCommand};

fuzz_target!(|data: &[u8]| {
    let mut block = data.to_vec();
    block.resize(BLOCK_LEN, 0);
    for input in [data, &block[..]] {
        if let Ok(c) = SignedCommand::decode(input) {
            assert_eq!(&c.encode()[..], input);
        }
        if let Ok(r) = Response::decode(input) {
            assert_eq!(&r.encode()[..], input);
        }
    }
});
