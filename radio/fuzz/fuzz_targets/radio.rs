//! Tout ce que le module Bluetooth lit : plan, liste de blobs, annonce captée, et octets reçus d'un appareil
//! inconnu pendant l'échange. Jamais de panique, et tout ce qui est accepté se réécrit à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_radio::{Action, Exchange, Plan, decode_blobs, encode_blobs, first_key, slot};

fuzz_target!(|data: &[u8]| {
    if let Ok(plan) = Plan::decode(data) {
        assert_eq!(plan.encode().expect("réécriture").as_slice(), data);
    }
    if let Ok(blobs) = decode_blobs(data) {
        assert_eq!(encode_blobs(&blobs).expect("réécriture"), data);
    }
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let key = first_key(&[1; 32], &[2; 32]).expect("clé");
    let slot = slot(&key, 1000).expect("fenêtre");
    let _ = slot.port(rest);

    // Un inconnu envoie n'importe quoi : soit il est refusé, soit il n'a pas encore tout envoyé.
    let mut side = Exchange::new(&slot, first & 1 == 1, Vec::new()).expect("échange");
    let mut rest = rest;
    let mut input: &[u8] = &[];
    for _ in 0..64 {
        match side.step(input) {
            Ok(Action::Write(_)) => input = &[],
            Ok(Action::Read(n)) => {
                // Moitié du temps : une longueur fausse, que l'appelant ne devrait jamais donner.
                let n = if first & 2 == 2 { rest.len().min(n) } else { n };
                if rest.len() < n {
                    return;
                }
                (input, rest) = rest.split_at(n);
            }
            Ok(Action::Done) => panic!("échange terminé sans le secret"),
            Err(_) => {
                assert!(side.take_received().is_empty());
                assert!(side.step(&[]).is_err(), "une erreur est définitive");
                return;
            }
        }
    }
});
