//! Fuzzing des parseurs de l'outil de release (tâche 24) : manifeste `SHA256SUMS` et journal de
//! transparence. Aucune panique ; un manifeste accepté est canonique (se réécrit à l'identique) ; un
//! journal construit honnêtement à partir de données arbitraires se relit et vérifie ses releases.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_release::{Log, Manifest, ReleaseSigningKey, to_hex};

fuzz_target!(|data: &[u8]| {
    let key = ReleaseSigningKey::from_seed(&mut [7u8; 32]);
    let pk = key.verifying_key();

    if let Ok(m) = Manifest::parse(data) {
        let text: String = m.entries().iter().map(|(h, n)| format!("{}  {n}\n", to_hex(h))).collect();
        assert_eq!(text.as_bytes(), data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Log::parse(text, &pk);
        // Version et manifeste arbitraires : l'ajout refuse ou produit une ligne relisible.
        let (version, manifest) = text.split_once('|').unwrap_or((text, ""));
        let empty = Log::parse("", &pk).unwrap_or_else(|_| unreachable!());
        if let Ok(line) = empty.append(&key, version, manifest.as_bytes()) {
            let log = Log::parse(&line, &pk).unwrap_or_else(|_| unreachable!());
            assert!(log.verify_release(version, manifest.as_bytes()).is_ok());
            assert!(log.extends(&empty));
        }
    }
});
