// SPDX-License-Identifier: AGPL-3.0-only
//! Mesures locales pour l'écran « Mesures (debug) » de l'APK de debug (docs/DEVICE_TESTING.md) :
//! temps de calcul de la preuve de travail du relais sur le téléphone (red team RT-06). Aucun réseau,
//! aucun secret, rien n'est écrit ni envoyé.

use std::time::Instant;

use pm_proto::pow::{self, MAX_WAKE_POW_BITS};
use pm_proto::{Command, QueueLifetime, SessionNonce};

use crate::{MessengerError, Result};

/// Nombre maximal d'essais par mesure (borne le temps passé sur l'écran de debug).
pub const MAX_POW_RUNS: u32 = 100;

/// Résultat d'une mesure de preuve de travail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PowMeasure {
    /// Difficulté mesurée, en bits.
    pub bits: u8,
    /// Nombre d'essais.
    pub runs: u32,
    /// Temps moyen d'une preuve, en millisecondes.
    pub mean_ms: u64,
    /// Temps maximal d'une preuve, en millisecondes.
    pub max_ms: u64,
}

/// Calcule `runs` preuves de `bits` bits (défis tous différents, comme ceux d'un relais) et renvoie le
/// temps moyen et maximal. `bits` : 1 à 22 ; `runs` : 1 à [`MAX_POW_RUNS`].
#[uniffi::export]
pub fn measure_pow(bits: u8, runs: u32) -> Result<PowMeasure> {
    if bits == 0 || bits > MAX_WAKE_POW_BITS || runs == 0 || runs > MAX_POW_RUNS {
        return Err(MessengerError::InvalidInput);
    }
    let (mut total, mut max) = (0u128, 0u128);
    for i in 0..runs {
        // Défi propre à chaque essai : nonce et commande dérivés du numéro d'essai (aucun aléa requis,
        // seul le temps compte).
        let mut nonce = [0u8; 32];
        for (dst, src) in nonce
            .iter_mut()
            .zip(i.to_be_bytes().into_iter().chain([bits]))
        {
            *dst = src;
        }
        let command = Command::New {
            recipient_pub: nonce,
            lifetime: QueueLifetime::Relay,
        };
        let start = Instant::now();
        pow::solve(&SessionNonce::from_bytes(nonce), &command, bits)
            .ok_or(MessengerError::InvalidInput)?;
        let ms = start.elapsed().as_millis();
        total = total.saturating_add(ms);
        max = max.max(ms);
    }
    let mean = total.checked_div(u128::from(runs)).unwrap_or(0);
    Ok(PowMeasure {
        bits,
        runs,
        mean_ms: u64::try_from(mean).unwrap_or(u64::MAX),
        max_ms: u64::try_from(max).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_are_bounded_and_ordered() {
        assert!(measure_pow(0, 1).is_err());
        assert!(measure_pow(23, 1).is_err(), "au-delà de 22 bits : refusé");
        assert!(measure_pow(8, 0).is_err());
        assert!(measure_pow(8, MAX_POW_RUNS + 1).is_err());
        let m = measure_pow(8, 5).map_err(|_| ()).unwrap_or(PowMeasure {
            bits: 0,
            runs: 0,
            mean_ms: u64::MAX,
            max_ms: 0,
        });
        assert_eq!((m.bits, m.runs), (8, 5));
        assert!(m.mean_ms <= m.max_ms);
    }
}
