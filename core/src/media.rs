//! Suppression des métadonnées des images avant envoi (tâche 15).
//!
//! Approche par **liste blanche** : seuls les segments nécessaires au décodage de l'image sont recopiés,
//! octet pour octet ; tout le reste disparaît (EXIF dont GPS, marque et modèle de l'appareil, XMP, IPTC,
//! profils ICC, commentaires, vignettes, segments privés, données cachées après la fin de l'image). Les
//! pixels ne sont jamais décodés ni réencodés.
//!
//! - **JPEG** : conservés SOFn, DHT, DAC, DQT, DRI, DNL, SOS et données compressées (y compris entre les
//!   balayages d'une image progressive), APP14 « Adobe » (transformation de couleurs). Supprimés : APP0 à
//!   APP13, APP15, COM, tout marqueur inconnu, tout ce qui suit EOI. Conséquence : l'orientation EXIF est
//!   perdue (l'application doit appliquer la rotation avant l'envoi).
//! - **PNG** : conservés IHDR, PLTE, IDAT, IEND, tRNS, gAMA, cHRM, sRGB, sBIT, bKGD et les segments
//!   d'animation (acTL, fcTL, fdAT). Supprimés : textes (tEXt, zTXt, iTXt), eXIf, iCCP, tIME, pHYs, tout
//!   segment inconnu ou privé, tout ce qui suit IEND.
//! - **Autres formats** : renvoyés tels quels (voir `docs/FEATURES.md` : leurs métadonnées ne sont pas
//!   retirées ; l'application convertit les autres formats d'image en JPEG avant l'envoi).
//!
//! Les entrées sont des fichiers choisis par l'utilisateur, mais le code est écrit comme pour des données
//! hostiles : lecture bornée, aucune indexation directe, cible de fuzzing `media`.

use crate::error::{Error, Result};

const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const JPEG_EOI: u8 = 0xD9;
const JPEG_SOS: u8 = 0xDA;
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
/// Longueur maximale d'un segment PNG (spécification : 2³¹ − 1).
const PNG_MAX_CHUNK: usize = 0x7FFF_FFFF;
const PNG_KEEP: [&[u8; 4]; 13] = [
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"bKGD",
    b"acTL", b"fcTL", b"fdAT",
];

/// Format reconnu d'après le contenu (jamais d'après le nom ou le type déclaré).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    /// Image JPEG.
    Jpeg,
    /// Image PNG.
    Png,
    /// Tout autre contenu.
    Other,
}

/// Reconnaît le format d'après les premiers octets.
pub fn detect(data: &[u8]) -> MediaKind {
    if data.starts_with(&JPEG_SOI) {
        MediaKind::Jpeg
    } else if data.starts_with(&PNG_SIGNATURE) {
        MediaKind::Png
    } else {
        MediaKind::Other
    }
}

/// Retire les métadonnées d'une image JPEG ou PNG ; renvoie tout autre contenu inchangé.
/// Une image JPEG ou PNG mal formée est refusée ([`Error::Malformed`]) plutôt qu'envoyée telle quelle.
pub fn sanitize(data: &[u8]) -> Result<Vec<u8>> {
    match detect(data) {
        MediaKind::Jpeg => strip_jpeg(data),
        MediaKind::Png => strip_png(data),
        MediaKind::Other => Ok(data.to_vec()),
    }
}

fn split(r: &[u8], n: usize) -> Result<(&[u8], &[u8])> {
    r.split_at_checked(n).ok_or(Error::Malformed)
}

fn keep_jpeg_segment(marker: u8, contents: &[u8]) -> bool {
    match marker {
        // 0xC8 (JPG) est réservé ; les autres 0xC0–0xCF sont SOFn, DHT (0xC4) et DAC (0xCC).
        0xC8 => false,
        0xC0..=0xCF => true,
        // SOS, DQT, DNL, DRI.
        0xDA..=0xDD => true,
        // APP14 « Adobe » : transformation de couleurs, nécessaire aux JPEG CMJN.
        0xEE => contents.starts_with(b"Adobe"),
        _ => false,
    }
}

/// Longueur des données compressées qui suivent un SOS : jusqu'au premier marqueur qui n'est ni un octet
/// de bourrage (`FF 00`) ni un marqueur de resynchronisation (`FF D0`–`FF D7`).
fn entropy_len(r: &[u8]) -> Result<usize> {
    let mut i = 0usize;
    while let Some(&b) = r.get(i) {
        if b == 0xFF {
            let next = i.checked_add(1).ok_or(Error::Malformed)?;
            match r.get(next) {
                Some(0x00 | 0xD0..=0xD7) => {
                    i = next.checked_add(1).ok_or(Error::Malformed)?;
                    continue;
                }
                Some(_) => return Ok(i),
                None => return Err(Error::Malformed),
            }
        }
        i = i.checked_add(1).ok_or(Error::Malformed)?;
    }
    Err(Error::Malformed)
}

fn strip_jpeg(data: &[u8]) -> Result<Vec<u8>> {
    let mut r = data.strip_prefix(&JPEG_SOI).ok_or(Error::Malformed)?;
    let mut out = JPEG_SOI.to_vec();
    loop {
        // Marqueur : un ou plusieurs 0xFF (remplissage), puis son code.
        let (&first, rest) = r.split_first().ok_or(Error::Malformed)?;
        if first != 0xFF {
            return Err(Error::Malformed);
        }
        r = rest;
        let marker = loop {
            let (&m, rest) = r.split_first().ok_or(Error::Malformed)?;
            r = rest;
            if m != 0xFF {
                break m;
            }
        };
        match marker {
            JPEG_EOI => {
                out.extend_from_slice(&[0xFF, JPEG_EOI]);
                // Tout ce qui suit la fin d'image est abandonné.
                return Ok(out);
            }
            // Marqueurs sans longueur : invalides hors des données compressées.
            0x00 | 0x01 | 0xD0..=0xD8 => return Err(Error::Malformed),
            _ => {}
        }
        let (len_bytes, rest) = split(r, 2)?;
        let len = u16::from_be_bytes(len_bytes.try_into().map_err(|_| Error::Malformed)?);
        let body_len = usize::from(len).checked_sub(2).ok_or(Error::Malformed)?;
        let (contents, rest) = split(rest, body_len)?;
        r = rest;
        let keep = keep_jpeg_segment(marker, contents);
        if keep {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(len_bytes);
            out.extend_from_slice(contents);
        }
        if marker == JPEG_SOS {
            let (entropy, rest) = split(r, entropy_len(r)?)?;
            out.extend_from_slice(entropy);
            r = rest;
        }
    }
}

fn strip_png(data: &[u8]) -> Result<Vec<u8>> {
    let mut r = data.strip_prefix(&PNG_SIGNATURE).ok_or(Error::Malformed)?;
    let mut out = PNG_SIGNATURE.to_vec();
    let mut first = true;
    loop {
        let (len_bytes, rest) = split(r, 4)?;
        let len = u32::from_be_bytes(len_bytes.try_into().map_err(|_| Error::Malformed)?);
        let len = usize::try_from(len).map_err(|_| Error::Malformed)?;
        if len > PNG_MAX_CHUNK {
            return Err(Error::Malformed);
        }
        let (kind, rest) = split(rest, 4)?;
        let (body, rest) = split(rest, len)?;
        let (crc, rest) = split(rest, 4)?;
        r = rest;
        if !kind.iter().all(u8::is_ascii_alphabetic) || (first && kind != b"IHDR") {
            return Err(Error::Malformed);
        }
        first = false;
        if PNG_KEEP.iter().any(|k| k.as_slice() == kind) {
            for part in [len_bytes, kind, body, crc] {
                out.extend_from_slice(part);
            }
        }
        if kind == b"IEND" {
            // Tout ce qui suit la fin d'image est abandonné.
            return Ok(out);
        }
    }
}
