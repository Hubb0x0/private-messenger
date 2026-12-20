//! Fuzzing du conteneur des messages vocaux (partie 3, point 2) : l'analyseur strict, seul code des
//! messages vocaux qui tourne dans le processus principal face à des octets hostiles. Aucune panique ;
//! ce qui est accepté a des durées cohérentes et se reconstruit à l'identique à partir de ses paquets.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::voice::{MAX_DURATION_MS, MAX_PACKET, inspect, pack};

fuzz_target!(|data: &[u8]| {
    let Ok(info) = inspect(data) else { return };
    assert!(info.audible_ms >= 1 && info.audible_ms <= info.duration_ms);
    assert!(info.duration_ms <= MAX_DURATION_MS);
    // Relecture indépendante des paquets : le conteneur accepté n'a ni champ libre ni octet en trop.
    let mut rest = data.get(10..).expect("en-tête");
    let mut packets = Vec::new();
    while let Some((len, after)) = rest.split_at_checked(2) {
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        assert!((1..=MAX_PACKET).contains(&len));
        let (packet, after) = after.split_at_checked(len).expect("paquet entier");
        packets.push(packet.to_vec());
        rest = after;
    }
    assert!(rest.is_empty());
    assert_eq!(pack(&packets, info.audible_ms).expect("réemballage"), data);
});
