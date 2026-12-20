//! Messages vocaux (partie 3, point 2) : conteneur strict, décodage réel, fichiers mal formés refusés,
//! aucune métadonnée, durée par paliers.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::Error;
use pm_core::voice::{
    MAGIC, MAX_DURATION_MS, MAX_PACKET, SAMPLE_RATE, VoiceInfo, decode, inspect, pack,
    padded_duration_ms,
};

/// 2,3 s de sinus à 440 Hz, encodé par libopus 1.4 (16 kbit/s, mono, trames de 20 ms), puis rangé dans
/// le conteneur du projet. Fabrication : `ffmpeg -f lavfi -i sine=frequency=440:sample_rate=16000:duration=2.3
/// -ac 1 -c:a libopus -b:a 16k -frame_duration 20 -application voip` ; paquets extraits de l'Ogg (sans
/// OpusHead ni OpusTags).
const TONE: &[u8] = include_bytes!("data/tone-440hz.pmv");

fn packets(data: &[u8]) -> Vec<Vec<u8>> {
    let count = usize::from(u16::from_be_bytes([data[8], data[9]]));
    let mut rest = &data[10..];
    let mut out = Vec::new();
    for _ in 0..count {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        out.push(rest[2..2 + len].to_vec());
        rest = &rest[2 + len..];
    }
    assert!(rest.is_empty());
    out
}

/// Nombre de passages par zéro montants : un sinus à 440 Hz en fait 440 par seconde.
fn rising_zero_crossings(pcm: &[i16]) -> usize {
    pcm.windows(2).filter(|w| w[0] < 0 && w[1] >= 0).count()
}

#[test]
fn a_real_opus_recording_is_decoded_to_the_expected_sound() {
    let info = inspect(TONE).unwrap();
    assert_eq!(info.audible_ms, 2_300);
    assert!(
        info.duration_ms >= 2_300 && info.duration_ms <= 2_400,
        "{info:?}"
    );

    let pcm = decode(TONE).unwrap();
    // Exactement la durée audible, à 16 kHz mono.
    assert_eq!(pcm.len(), 2_300 * 16);
    assert_eq!(SAMPLE_RATE, 16_000);
    // Le son décodé est bien le sinus d'origine : fréquence et niveau (hors amorce de l'encodeur).
    let steady = &pcm[3_200..35_200]; // 2 s
    let crossings = rising_zero_crossings(steady);
    assert!(
        (870..=890).contains(&crossings),
        "≈ 880 attendus, {crossings} trouvés"
    );
    let peak = steady.iter().map(|s| i32::from(*s).abs()).max().unwrap();
    assert!(peak > 2_000, "son presque nul : {peak}");
}

#[test]
fn packing_keeps_nothing_but_the_sound() {
    let source = packets(TONE);
    let packed = pack(&source, 2_300).unwrap();
    assert_eq!(packed, TONE, "format stable, octet pour octet");
    // En-tête : signature, durée audible, nombre de paquets ; puis seulement les paquets. Taille exacte :
    // aucun champ libre où loger un nom de logiciel, une date ou une étiquette.
    let payload: usize = source.iter().map(Vec::len).sum();
    assert_eq!(packed.len(), 10 + 2 * source.len() + payload);
    assert_eq!(&packed[..4], &MAGIC);
    for marker in [
        &b"OggS"[..],
        b"OpusHead",
        b"OpusTags",
        b"Lavf",
        b"libopus",
        b"ENCODER",
    ] {
        assert!(
            !packed.windows(marker.len()).any(|w| w == marker),
            "métadonnée de conteneur présente"
        );
    }
}

#[test]
fn packing_refuses_what_the_recipient_would_refuse() {
    let source = packets(TONE);
    assert!(matches!(pack(&[], 100), Err(Error::InvalidParams)));
    assert!(matches!(pack(&source, 0), Err(Error::InvalidParams)));
    // Durée audible plus longue que le son fourni.
    assert!(matches!(pack(&source, 60_000), Err(Error::InvalidParams)));
    assert!(matches!(pack(&[Vec::new()], 10), Err(Error::InvalidParams)));
    assert!(matches!(
        pack(&[vec![0x98; MAX_PACKET + 1]], 10),
        Err(Error::InvalidParams)
    ));
    // Paquet à trames multiples sans son octet de compte, ou annonçant zéro trame.
    assert!(matches!(pack(&[vec![0x9B]], 10), Err(Error::InvalidParams)));
    assert!(matches!(
        pack(&[vec![0x9B, 0x00]], 10),
        Err(Error::InvalidParams)
    ));
    // Trop long : plus de cinq minutes (trames CELT de 20 ms, premier octet seul = trame perdue).
    let too_long = vec![vec![0x98u8]; usize::try_from(MAX_DURATION_MS / 20).unwrap() + 1];
    assert!(matches!(pack(&too_long, 1_000), Err(Error::InvalidParams)));
}

#[test]
fn malformed_voice_messages_are_refused_without_panic() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"PMV1".to_vec(),
        b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        // Mauvaise version.
        [b"PMV2", &TONE[4..]].concat(),
        // Tronqué au milieu d'un paquet, puis au milieu d'une longueur.
        TONE[..TONE.len() - 7].to_vec(),
        TONE[..11].to_vec(),
        // Octets en trop après le dernier paquet (données cachées).
        [TONE, b"GPS=48.85,2.35"].concat(),
        // Zéro paquet ; durée audible nulle ; durée audible supérieure au son.
        b"PMV1\x00\x00\x00\x64\x00\x00".to_vec(),
        [b"PMV1", &0u32.to_be_bytes()[..], &TONE[8..]].concat(),
        [b"PMV1", &999_999u32.to_be_bytes()[..], &TONE[8..]].concat(),
        // Paquet de longueur nulle.
        b"PMV1\x00\x00\x00\x0a\x00\x01\x00\x00".to_vec(),
    ];
    for (i, case) in cases.iter().enumerate() {
        assert!(
            matches!(inspect(case), Err(Error::Malformed)),
            "cas {i} accepté par inspect"
        );
        assert!(
            matches!(decode(case), Err(Error::Malformed)),
            "cas {i} accepté par decode"
        );
    }
}

#[test]
fn corrupted_sound_never_panics_and_never_exceeds_the_announced_duration() {
    // Chaque octet de son altéré tour à tour (un sur sept, pour la durée du test) : le décodeur rend du
    // son (faux) ou une erreur, jamais une panique, jamais plus que la durée audible.
    let mut data = TONE.to_vec();
    for i in (10..data.len()).step_by(7) {
        let original = data[i];
        data[i] ^= 0xA5;
        if let Ok(pcm) = decode(&data) {
            assert!(pcm.len() <= 2_300 * 16);
        }
        data[i] = original;
    }
    // Bruit pur derrière un premier octet valide.
    let noise: Vec<Vec<u8>> = (0u8..50)
        .map(|n| {
            std::iter::once(0x98)
                .chain((0..60).map(|k| n.wrapping_mul(37) ^ k))
                .collect()
        })
        .collect();
    if let Ok(packed) = pack(&noise, 1_000) {
        let _ = decode(&packed);
    }
}

#[test]
fn durations_are_rounded_up_to_steps() {
    assert_eq!(padded_duration_ms(1), 5_000);
    assert_eq!(padded_duration_ms(0), 5_000);
    assert_eq!(padded_duration_ms(5_000), 5_000);
    assert_eq!(padded_duration_ms(5_001), 10_000);
    assert_eq!(padded_duration_ms(59_999), 60_000);
    assert_eq!(padded_duration_ms(60_001), 75_000);
    assert_eq!(padded_duration_ms(299_000), 300_000);
    assert_eq!(padded_duration_ms(u32::MAX), MAX_DURATION_MS);
    // Peu de valeurs possibles : la taille d'un message vocal ne trahit pas sa durée exacte.
    let distinct: std::collections::BTreeSet<u32> = (1..=MAX_DURATION_MS)
        .step_by(250)
        .map(padded_duration_ms)
        .collect();
    assert_eq!(distinct.len(), 12 + 16);
    let info = VoiceInfo {
        duration_ms: 5_000,
        audible_ms: 2_300,
    };
    assert_eq!(padded_duration_ms(info.audible_ms), info.duration_ms);
}

/// Trouvée par la cible de fuzzing `voice_decode` : conteneur valide dont un paquet fait paniquer le
/// décodeur quand l'arithmétique est vérifiée (décalage trop grand dans `opus-decoder`, `celt/vq.rs`).
/// Sans vérification (version livrée), le même paquet est décodé en un son quelconque. Le décodeur n'a
/// pas de code `unsafe` : le pire cas est l'arrêt du processus qui décode — d'où le décodage dans le
/// processus isolé jetable de l'application, jamais dans celui du coffre.
const DECODER_OVERFLOW: &[u8] = include_bytes!("data/decoder-overflow.pmv");

#[test]
fn a_valid_container_can_still_upset_the_decoder_which_is_why_decoding_is_confined() {
    // Le conteneur est irréprochable : seul le confinement protège du décodeur.
    let info = inspect(DECODER_OVERFLOW).unwrap();
    assert!(info.audible_ms <= info.duration_ms);
    // Résultat, refus ou panique selon la configuration de compilation ; jamais plus que la durée audible.
    let outcome = std::panic::catch_unwind(|| decode(DECODER_OVERFLOW));
    if let Ok(Ok(pcm)) = outcome {
        assert!(pcm.len() <= usize::try_from(info.audible_ms).unwrap() * 16);
    }
}
