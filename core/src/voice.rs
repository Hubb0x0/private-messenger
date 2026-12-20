//! Messages vocaux (plan de travail, partie 3, point 2) : conteneur minimal et décodage Opus.
//!
//! Un message vocal n'est **jamais** un fichier audio ordinaire (Ogg, WebM, MP4…) : ces conteneurs portent
//! des métadonnées (logiciel, date, étiquettes, images) et leur analyse est une surface d'attaque. Le
//! conteneur d'ici ne contient que ce qu'il faut pour rejouer le son :
//!
//! ```text
//! "PMV1" | durée audible en ms (u32 BE) | nombre de paquets (u16 BE) | { longueur (u16 BE) | paquet Opus }*
//! ```
//!
//! Aucun champ libre, aucun octet après le dernier paquet. Les paquets Opus viennent de l'encodeur du
//! téléphone de l'expéditeur ; ils sont décodés ici par un décodeur Rust sans `unsafe` (`opus-decoder`),
//! jamais par le lecteur multimédia du système. Tout est écrit pour des données hostiles (un contact peut
//! envoyer n'importe quoi) : tailles bornées avant toute allocation, cible de fuzzing `voice`.
//!
//! La durée totale est bornée à [`MAX_DURATION_MS`] ; la durée « audible » permet à l'application
//! d'arrêter la lecture avant le silence ajouté pour arrondir la durée par paliers (voir
//! [`padded_duration_ms`]).

use opus_decoder::OpusDecoder;

use crate::error::{Error, Result};

/// Type annoncé d'un message vocal (fixe : le destinataire ne s'y fie pas, il vérifie le contenu).
pub const MIME: &str = "audio/x-pm-voice";
/// Signature du conteneur (version 1).
pub const MAGIC: [u8; 4] = *b"PMV1";
/// Fréquence d'échantillonnage du son rendu (voix : 16 kHz, mono, 16 bits).
pub const SAMPLE_RATE: u32 = 16_000;
/// Durée maximale d'un message vocal, silence d'arrondi compris.
pub const MAX_DURATION_MS: u32 = 300_000;
/// Taille maximale d'un paquet Opus accepté (RFC 6716 : 1 275 octets par trame ; marge pour l'en-tête).
pub const MAX_PACKET: usize = 1_500;
/// Nombre maximal de paquets (trames de 2,5 ms au plus court sur la durée maximale).
pub const MAX_PACKETS: usize = 15_000;

const HEADER: usize = 10;
/// Durée maximale d'un paquet Opus (RFC 6716, §3.2.5).
const MAX_PACKET_MS_X2: u32 = 240;
const SAMPLES_PER_MS: u32 = SAMPLE_RATE / 1_000;

/// Ce que l'application affiche d'un message vocal sans le décoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceInfo {
    /// Durée totale en millisecondes (silence d'arrondi compris) : celle que voit un observateur.
    pub duration_ms: u32,
    /// Durée à faire entendre, en millisecondes (≤ `duration_ms`).
    pub audible_ms: u32,
}

/// Durée arrondie au palier supérieur : 5 s jusqu'à une minute, 15 s au-delà, bornée à
/// [`MAX_DURATION_MS`]. Un message vocal envoyé a toujours l'une de ces durées, pour que sa taille ne
/// trahisse pas sa durée exacte.
pub fn padded_duration_ms(audible_ms: u32) -> u32 {
    let step: u32 = if audible_ms <= 60_000 { 5_000 } else { 15_000 };
    let padded = audible_ms.max(1).div_ceil(step).saturating_mul(step);
    padded.min(MAX_DURATION_MS)
}

/// Durée d'un paquet Opus en demi-millisecondes d'après son premier octet (RFC 6716, §3.1) ; `None` si
/// le paquet est vide ou incohérent.
fn packet_half_ms(packet: &[u8]) -> Option<u32> {
    let toc = *packet.first()?;
    let config = toc >> 3;
    // Demi-millisecondes par trame : SILK 10/20/40/60 ms, hybride 10/20 ms, CELT 2,5/5/10/20 ms.
    let frame: u32 = match config {
        0..=11 => match config % 4 {
            0 => 20,
            1 => 40,
            2 => 80,
            _ => 120,
        },
        12..=15 => {
            if config % 2 == 0 {
                20
            } else {
                40
            }
        }
        _ => match config % 4 {
            0 => 5,
            1 => 10,
            2 => 20,
            _ => 40,
        },
    };
    let frames: u32 = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        _ => u32::from(*packet.get(1)? & 0x3F),
    };
    let total = frame.checked_mul(frames)?;
    (frames > 0 && total <= MAX_PACKET_MS_X2).then_some(total)
}

/// Assemble les paquets Opus produits par l'encodeur en un conteneur prêt à envoyer. Refuse un paquet
/// vide, trop gros ou incohérent, une durée nulle ou trop longue, une durée audible plus longue que le
/// son fourni.
pub fn pack(packets: &[Vec<u8>], audible_ms: u32) -> Result<Vec<u8>> {
    if packets.is_empty() || packets.len() > MAX_PACKETS {
        return Err(Error::InvalidParams);
    }
    let count = u16::try_from(packets.len()).map_err(|_| Error::InvalidParams)?;
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&audible_ms.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for packet in packets {
        if packet.len() > MAX_PACKET {
            return Err(Error::InvalidParams);
        }
        let len = u16::try_from(packet.len()).map_err(|_| Error::InvalidParams)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(packet);
    }
    // Même contrôle que chez le destinataire : ce qui part est relisible.
    inspect(&out).map_err(|_| Error::InvalidParams)?;
    Ok(out)
}

/// Conteneur vérifié : paquets (empruntés) et durées.
struct Parsed<'a> {
    packets: Vec<&'a [u8]>,
    info: VoiceInfo,
}

fn parse(data: &[u8]) -> Result<Parsed<'_>> {
    let (header, mut rest) = data.split_at_checked(HEADER).ok_or(Error::Malformed)?;
    let (magic, fields) = header
        .split_at_checked(MAGIC.len())
        .ok_or(Error::Malformed)?;
    if magic != MAGIC {
        return Err(Error::Malformed);
    }
    let (audible, count) = fields.split_at_checked(4).ok_or(Error::Malformed)?;
    let audible_ms = u32::from_be_bytes(audible.try_into().map_err(|_| Error::Malformed)?);
    let count = usize::from(u16::from_be_bytes(
        count.try_into().map_err(|_| Error::Malformed)?,
    ));
    if count == 0 || count > MAX_PACKETS {
        return Err(Error::Malformed);
    }
    let mut packets = Vec::with_capacity(count);
    let mut half_ms: u32 = 0;
    for _ in 0..count {
        let (len, after) = rest.split_at_checked(2).ok_or(Error::Malformed)?;
        let len = usize::from(u16::from_be_bytes(
            len.try_into().map_err(|_| Error::Malformed)?,
        ));
        if len == 0 || len > MAX_PACKET {
            return Err(Error::Malformed);
        }
        let (packet, after) = after.split_at_checked(len).ok_or(Error::Malformed)?;
        let duration = packet_half_ms(packet).ok_or(Error::Malformed)?;
        half_ms = half_ms.checked_add(duration).ok_or(Error::Malformed)?;
        if half_ms / 2 > MAX_DURATION_MS {
            return Err(Error::Malformed);
        }
        packets.push(packet);
        rest = after;
    }
    if !rest.is_empty() {
        return Err(Error::Malformed);
    }
    let duration_ms = half_ms / 2;
    if duration_ms == 0 || audible_ms == 0 || audible_ms > duration_ms {
        return Err(Error::Malformed);
    }
    Ok(Parsed {
        packets,
        info: VoiceInfo {
            duration_ms,
            audible_ms,
        },
    })
}

/// Vérifie un conteneur sans décoder le son et rend ses durées.
pub fn inspect(data: &[u8]) -> Result<VoiceInfo> {
    parse(data).map(|p| p.info)
}

/// Décode un message vocal en échantillons mono 16 bits à [`SAMPLE_RATE`], limités à la durée audible.
/// Un conteneur ou un paquet invalide est refusé ([`Error::Malformed`]) : rien n'est rendu à moitié.
pub fn decode(data: &[u8]) -> Result<Vec<i16>> {
    let parsed = parse(data)?;
    let mut decoder = OpusDecoder::new(SAMPLE_RATE, 1).map_err(|_| Error::Malformed)?;
    let wanted = usize::try_from(parsed.info.audible_ms.saturating_mul(SAMPLES_PER_MS))
        .map_err(|_| Error::Malformed)?;
    let mut frame = vec![0i16; decoder.max_frame_size_per_channel()];
    let mut pcm: Vec<i16> = Vec::with_capacity(wanted);
    for packet in parsed.packets {
        if pcm.len() >= wanted {
            break;
        }
        let samples = decoder
            .decode(packet, &mut frame, false)
            .map_err(|_| Error::Malformed)?;
        let decoded = frame.get(..samples).ok_or(Error::Malformed)?;
        let room = wanted.saturating_sub(pcm.len());
        pcm.extend_from_slice(
            decoded
                .get(..room.min(decoded.len()))
                .ok_or(Error::Malformed)?,
        );
    }
    Ok(pcm)
}
