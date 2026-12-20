// SPDX-License-Identifier: AGPL-3.0-only
//! Messages vocaux (partie 3, point 2) : fonctions pures, sans coffre ni réseau. L'application enregistre
//! et encode (Opus) ; tout ce qui *lit* un message vocal — reçu d'un contact, donc hostile — passe par
//! ici : décodeur Rust sans `unsafe`, jamais le lecteur multimédia du système.

use pm_core::voice;

use crate::{MessengerError, Result};

/// Durées d'un message vocal, lues sans décoder le son.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VoiceDetails {
    /// Durée totale en millisecondes (silence d'arrondi compris).
    pub duration_ms: u32,
    /// Durée à faire entendre, en millisecondes.
    pub audible_ms: u32,
}

/// Format du son rendu par [`voice_decode`] : fréquence d'échantillonnage (mono, 16 bits).
#[uniffi::export]
pub fn voice_sample_rate() -> u32 {
    voice::SAMPLE_RATE
}

/// Durée maximale d'un enregistrement, en millisecondes.
#[uniffi::export]
pub fn voice_max_duration_ms() -> u32 {
    voice::MAX_DURATION_MS
}

/// Durée arrondie au palier supérieur (5 s jusqu'à une minute, 15 s ensuite) : l'application complète
/// l'enregistrement par du silence jusqu'à cette durée avant de l'encoder.
#[uniffi::export]
pub fn voice_padded_duration_ms(audible_ms: u32) -> u32 {
    voice::padded_duration_ms(audible_ms)
}

/// Range les paquets Opus de l'encodeur dans le conteneur du projet (aucune métadonnée).
#[uniffi::export]
pub fn voice_pack(packets: Vec<Vec<u8>>, audible_ms: u32) -> Result<Vec<u8>> {
    voice::pack(&packets, audible_ms).map_err(MessengerError::from)
}

/// Vérifie un message vocal et rend ses durées, sans décoder le son.
#[uniffi::export]
pub fn voice_inspect(data: Vec<u8>) -> Result<VoiceDetails> {
    let info = voice::inspect(&data)?;
    Ok(VoiceDetails {
        duration_ms: info.duration_ms,
        audible_ms: info.audible_ms,
    })
}

/// Décode un message vocal : échantillons mono 16 bits, petit-boutistes, à [`voice_sample_rate`] Hz,
/// limités à la durée audible. Message mal formé : [`MessengerError::InvalidInput`].
#[uniffi::export]
pub fn voice_decode(data: Vec<u8>) -> Result<Vec<u8>> {
    let pcm = voice::decode(&data)?;
    Ok(pcm.iter().flat_map(|s| s.to_le_bytes()).collect())
}
