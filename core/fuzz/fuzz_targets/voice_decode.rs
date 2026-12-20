//! Fuzzing du décodeur Opus des messages vocaux (`opus-decoder`, Rust sans `unsafe`). Ce décodeur n'est
//! **pas** tenu pour fiable : avec l'arithmétique vérifiée, cette cible lui trouve une panique en quelques
//! minutes (décalage trop grand dans `celt/vq.rs`, entrée gardée dans `core/tests/data/decoder-overflow.pmv`).
//! C'est pourquoi l'application ne l'appelle que dans son processus isolé jetable (DECISIONS, « Messages
//! vocaux »). À lancer dans la configuration livrée : `cargo +nightly fuzz run -O voice_decode`.
//! Propriété vérifiée : ce que le conteneur accepte est rendu sans dépasser la durée audible, ou refusé ;
//! ce qu'il refuse n'atteint jamais le décodeur.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::voice::{SAMPLE_RATE, decode, inspect};

fuzz_target!(|data: &[u8]| {
    match inspect(data) {
        Ok(info) => {
            if let Ok(pcm) = decode(data) {
                let limit = u64::from(info.audible_ms) * u64::from(SAMPLE_RATE) / 1_000;
                assert!(u64::try_from(pcm.len()).expect("taille") <= limit);
            }
        }
        Err(_) => assert!(decode(data).is_err()),
    }
});
