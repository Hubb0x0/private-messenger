//! Fuzzing du lecteur de sauvegarde (B4) : aucune panique ; tout contenu accepté se ré-encode à
//! l'identique (forme canonique) ; un fichier arbitraire est refusé sans calcul coûteux.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::backup::{Backup, BackupPhrase};

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = Backup::decode(data) {
        assert_eq!(&b.encode().expect("ré-encodage")[..], data);
    }
    let phrase = BackupPhrase::parse("abacus zoom abacus zoom abacus zoom").expect("phrase");
    assert!(Backup::open(data, &phrase).is_err());
});
