//! Suppression des métadonnées des images (tâche 15) : JPEG et PNG, par liste blanche de segments.
//! Les images de test (`tests/fixtures/`) ont été produites avec Pillow et portent des métadonnées :
//! EXIF (marque, modèle, logiciel, coordonnées GPS), XMP, profil ICC, commentaires, textes PNG.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_core::Error;
use pm_core::media::{MediaKind, detect, sanitize};

const GPS_JPG: &[u8] = include_bytes!("fixtures/gps.jpg");
const PROGRESSIVE_JPG: &[u8] = include_bytes!("fixtures/progressive.jpg");
const META_PNG: &[u8] = include_bytes!("fixtures/meta.png");

/// Chaînes qu'aucune image nettoyée ne doit contenir.
const LEAKS: &[&[u8]] = &[
    b"Exif",
    b"Secret",
    b"xmpmeta",
    b"MarqueSecrete",
    b"ModeleSecret",
];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_clean(out: &[u8]) {
    for leak in LEAKS {
        assert!(
            !contains(out, leak),
            "fuite : {}",
            String::from_utf8_lossy(leak)
        );
    }
}

/// Marqueurs JPEG de l'en-tête (jusqu'au premier SOS inclus).
fn jpeg_header_markers(d: &[u8]) -> Vec<u8> {
    let mut i = 2;
    let mut out = Vec::new();
    loop {
        let m = d[i + 1];
        out.push(m);
        if m == 0xDA {
            return out;
        }
        i += 2 + usize::from(u16::from_be_bytes([d[i + 2], d[i + 3]]));
    }
}

fn png_chunks(d: &[u8]) -> Vec<String> {
    let mut i = 8;
    let mut out = Vec::new();
    while i < d.len() {
        let n = usize::try_from(u32::from_be_bytes(d[i..i + 4].try_into().unwrap())).unwrap();
        out.push(String::from_utf8_lossy(&d[i + 4..i + 8]).into_owned());
        i += 12 + n;
    }
    out
}

/// Position du premier SOS (début des données d'image).
fn first_sos(d: &[u8]) -> usize {
    d.windows(2).position(|w| w == [0xFF, 0xDA]).unwrap()
}

#[test]
fn formats_are_detected_by_content_not_by_name() {
    assert_eq!(detect(GPS_JPG), MediaKind::Jpeg);
    assert_eq!(detect(META_PNG), MediaKind::Png);
    assert_eq!(detect(b"%PDF-1.7 ..."), MediaKind::Other);
    assert_eq!(detect(b""), MediaKind::Other);
}

#[test]
fn jpeg_exif_gps_xmp_icc_and_comments_are_removed() {
    assert!(contains(GPS_JPG, b"Exif") && contains(GPS_JPG, b"Secret"));
    let out = sanitize(GPS_JPG).unwrap();
    assert_clean(&out);
    // Seuls restent les segments nécessaires au décodage.
    assert_eq!(
        jpeg_header_markers(&out),
        [0xDB, 0xDB, 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xDA]
    );
    // Les données d'image sont intactes, octet pour octet.
    assert_eq!(&out[first_sos(&out)..], &GPS_JPG[first_sos(GPS_JPG)..]);
    assert_eq!(&out[out.len() - 2..], [0xFF, 0xD9]);
}

#[test]
fn jpeg_segments_between_progressive_scans_and_trailing_data_are_removed() {
    // Segment APP1 glissé avant le dernier balayage, et données cachées après la fin d'image.
    let last_sos = PROGRESSIVE_JPG
        .windows(2)
        .rposition(|w| w == [0xFF, 0xDA])
        .unwrap();
    let mut doctored = PROGRESSIVE_JPG[..last_sos].to_vec();
    let app1 = b"Exif\0\0GPS SecretEntreBalayages";
    doctored.extend_from_slice(&[0xFF, 0xE1]);
    doctored.extend_from_slice(&u16::try_from(app1.len() + 2).unwrap().to_be_bytes());
    doctored.extend_from_slice(app1);
    doctored.extend_from_slice(&PROGRESSIVE_JPG[last_sos..]);
    doctored.extend_from_slice(b"TrailerSecret apres EOI");

    let out = sanitize(&doctored).unwrap();
    assert_clean(&out);
    assert!(!contains(&out, b"Trailer"));
    // Même résultat que l'image d'origine nettoyée : seules les métadonnées ont disparu.
    assert_eq!(out, sanitize(PROGRESSIVE_JPG).unwrap());
    // Tous les balayages sont conservés.
    let scans = |d: &[u8]| d.windows(2).filter(|w| *w == [0xFF, 0xDA]).count();
    assert_eq!(scans(&out), scans(PROGRESSIVE_JPG));
}

#[test]
fn png_text_exif_icc_private_chunks_and_trailer_are_removed() {
    let mut doctored = META_PNG.to_vec();
    doctored.extend_from_slice(b"TrailerSecret apres IEND");
    let out = sanitize(&doctored).unwrap();
    assert_clean(&out);
    assert!(!contains(&out, b"Trailer"));
    assert_eq!(
        png_chunks(META_PNG),
        [
            "IHDR", "iCCP", "tEXt", "zTXt", "iTXt", "eXIf", "IDAT", "IEND"
        ]
    );
    assert_eq!(png_chunks(&out), ["IHDR", "IDAT", "IEND"]);
    let idat = |d: &[u8]| d.windows(4).position(|w| w == b"IDAT").unwrap() - 4;
    assert_eq!(&out[idat(&out)..], &META_PNG[idat(META_PNG)..]);
}

#[test]
fn sanitizing_is_idempotent() {
    for img in [GPS_JPG, PROGRESSIVE_JPG, META_PNG] {
        let once = sanitize(img).unwrap();
        assert_eq!(sanitize(&once).unwrap(), once);
    }
}

#[test]
fn other_files_are_returned_unchanged() {
    let pdf = b"%PDF-1.7\n1 0 obj << /Author (Alice) >> endobj\n%%EOF\n";
    assert_eq!(sanitize(pdf).unwrap(), pdf);
}

#[test]
fn corrupted_images_are_refused() {
    let jpeg_cut_in_header = &GPS_JPG[..40];
    let jpeg_without_end = &GPS_JPG[..GPS_JPG.len() - 2];
    let mut jpeg_bad_length = GPS_JPG.to_vec();
    jpeg_bad_length[4] = 0xFF;
    jpeg_bad_length[5] = 0xFF;
    let png_without_end = &META_PNG[..META_PNG.len() - 12];
    let mut png_bad_length = META_PNG.to_vec();
    png_bad_length[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    for bad in [
        jpeg_cut_in_header,
        jpeg_without_end,
        &jpeg_bad_length,
        png_without_end,
        &png_bad_length,
        &[0xFF, 0xD8][..],
        &META_PNG[..8],
    ] {
        assert!(matches!(sanitize(bad), Err(Error::Malformed)));
    }
}
