//! Fuzzing du nettoyage des images (tâche 15) : aucune panique ; une image acceptée est du même format,
//! se nettoie à l'identique une seconde fois (idempotence) et ne grandit jamais ; tout autre contenu est
//! rendu inchangé.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::media::{MediaKind, detect, sanitize};

fuzz_target!(|data: &[u8]| {
    let kind = detect(data);
    match sanitize(data) {
        Ok(out) => {
            assert_eq!(detect(&out), kind);
            assert!(out.len() <= data.len());
            if kind == MediaKind::Other {
                assert_eq!(out, data);
            } else {
                assert_eq!(sanitize(&out).expect("idempotence"), out);
            }
        }
        Err(_) => assert_ne!(kind, MediaKind::Other),
    }
});
