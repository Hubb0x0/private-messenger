//! Fuzzing du décodage des blocs (commandes et réponses) : aucune panique, et tout bloc accepté se
//! ré-encode à l'identique ; la vérification de preuve de travail ne panique jamais.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_proto::{BLOCK_LEN, Response, SessionNonce, SignedCommand};

fuzz_target!(|data: &[u8]| {
    let mut block = data.to_vec();
    block.resize(BLOCK_LEN, 0);
    for input in [data, &block[..]] {
        if let Ok(c) = SignedCommand::decode(input) {
            assert_eq!(&c.encode()[..], input);
            // Vérification de preuve de travail sur entrée arbitraire (difficulté quelconque, y compris
            // hors bornes) : jamais de panique.
            let bits = data.first().copied().unwrap_or(0);
            let _ = c.check_pow(&SessionNonce::from_bytes([0; 32]), bits);
        }
        if let Ok(r) = Response::decode(input) {
            assert_eq!(&r.encode()[..], input);
        }
    }
});
