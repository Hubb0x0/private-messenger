//! Fuzzing du décodage des blocs (commandes et réponses) : aucune panique, et tout bloc accepté se
//! ré-encode à l'identique ; la vérification de preuve de travail ne panique jamais.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_proto::{BLOCK_LEN, Response, SMALL_BLOCK_LEN, SessionNonce, SignedCommand, command_block_len};

fuzz_target!(|data: &[u8]| {
    // L'entrée brute, puis complétée à chacune des deux tailles de bloc du protocole.
    let mut small = data.to_vec();
    small.resize(SMALL_BLOCK_LEN, 0);
    let mut large = data.to_vec();
    large.resize(BLOCK_LEN, 0);
    let _ = command_block_len(data);
    for input in [data, &small[..], &large[..]] {
        if let Ok(c) = SignedCommand::decode(input) {
            assert_eq!(&c.encode()[..], input);
            assert_eq!(command_block_len(input), Ok(input.len()));
            // Vérification de preuve de travail sur entrée arbitraire (difficulté quelconque, y compris
            // hors bornes) : jamais de panique.
            let bits = data.first().copied().unwrap_or(0);
            let _ = c.check_pow(&SessionNonce::from_bytes([0; 32]), bits);
        }
        if let Ok(r) = Response::decode(input) {
            assert_eq!(&r.encode(input.len())[..], input);
        }
    }
});
