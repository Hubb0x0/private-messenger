//! Fuzzing des parseurs de groupe : blocs de boîte (lecture et réassemblage bornés) et cartes de
//! membre. Aucune panique ; tout message découpé se réassemble à l'identique.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::group::{FrameReader, check_member_card, frames_of};

fuzz_target!(|data: &[u8]| {
    let _ = check_member_card(data);
    // Entrée vue comme une suite de blocs : 2 octets de longueur puis le bloc.
    let mut reader = FrameReader::default();
    let mut rest = data;
    while let [a, b, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*a, *b])).min(tail.len());
        let (frame, next) = tail.split_at(len);
        let _ = reader.feed(frame);
        rest = next;
    }
    // Aller-retour.
    if let Ok(frames) = frames_of(data) {
        assert!(frames.len().is_power_of_two());
        let mut reader = FrameReader::default();
        let mut out = None;
        for f in &frames {
            if let Some(m) = reader.feed(f).expect("bloc valide") {
                assert!(out.is_none());
                out = Some(m);
            }
        }
        assert_eq!(out.as_deref(), Some(data));
    }
});
