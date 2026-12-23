//! Fuzzing des lignes de pont collées par l'utilisateur : jamais de panique, bornes respectées, et jamais
//! de ligne obfs4 traitée comme un pont simple (elle serait jointe sans déguisement).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_transport::tor::{Bridges, MAX_BRIDGES};

fuzz_target!(|text: &str| {
    let Ok(bridges) = Bridges::parse(text) else {
        return;
    };
    assert!(bridges.len() <= MAX_BRIDGES);
    // Le transport est le premier mot de la ligne, ou le second après `Bridge`. Chercher « obfs4 » n'importe
    // où serait faux : ces lettres peuvent apparaître dans l'empreinte Ed25519 d'un pont simple.
    let obfs4 = text
        .lines()
        .any(|l| l.split_whitespace().take(2).any(|w| w == "obfs4"));
    assert_eq!(bridges.need_helper(), obfs4);
});
