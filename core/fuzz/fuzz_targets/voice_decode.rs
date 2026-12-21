//! Fuzzing du décodeur Opus des messages vocaux (`ruopus`, Rust ; `unsafe` limité à des noyaux SIMD
//! x86-64, aucun sur les téléphones arm64). Ce décodeur remplace `opus-decoder` 0.1.1, auquel cette cible
//! trouvait une panique en quelques minutes avec l'arithmétique vérifiée (RT-20, entrée gardée dans
//! `core/tests/data/decoder-overflow.pmv`). Aucun décodeur n'est tenu pour sûr : l'application ne
//! l'appelle que dans son processus isolé jetable (DECISIONS, « Messages vocaux »). À lancer dans les
//! deux configurations : `cargo +nightly fuzz run voice_decode` (arithmétique vérifiée) et
//! `cargo +nightly fuzz run -O voice_decode` (configuration livrée).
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
