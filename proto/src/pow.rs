//! Preuve de travail anti-spam anonyme (PROTOCOL.md §9).
//!
//! Exigée uniquement pour les commandes **non authentifiées** : création de file (`NEW`) et dépôt non
//! signé (premier contact). Construction de type hashcash sur SHA-256 (`sha2`, RustCrypto) :
//!
//! ```text
//! défi     = SHA-256("pm-pow-v1" ‖ nonce_de_session ‖ cmd ‖ corps_de_la_commande)
//! valide   ⇔ SHA-256(défi ‖ solution u64 big-endian) commence par `bits` bits nuls
//! ```
//!
//! Le défi lie la preuve à la session (aucun précalcul ni rejeu possible : le nonce est tiré par le
//! relais à chaque connexion) et à la commande exacte (une preuve ne vaut que pour une commande).
//! La vérification coûte deux hachages ; la recherche en coûte 2^bits en moyenne.

use sha2::{Digest, Sha256};

use crate::{Command, SessionNonce};

/// Difficulté maximale acceptée (au-delà, la recherche serait déraisonnable sur un téléphone).
pub const MAX_POW_BITS: u8 = 28;
/// Difficulté par défaut du relais (~1 million de hachages, une fraction de seconde).
pub const DEFAULT_POW_BITS: u8 = 20;

const POW_CONTEXT: &[u8] = b"pm-pow-v1";

fn challenge(nonce: &SessionNonce, command: &Command) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(POW_CONTEXT);
    h.update(nonce.as_bytes());
    h.update([command.code()]);
    h.update(command.body());
    h.finalize().into()
}

fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut n = 0u32;
    for &b in digest {
        if b == 0 {
            n = n.saturating_add(8);
        } else {
            return n.saturating_add(b.leading_zeros());
        }
    }
    n
}

fn valid(challenge: &[u8; 32], solution: u64, bits: u8) -> bool {
    let mut h = Sha256::new();
    h.update(challenge);
    h.update(solution.to_be_bytes());
    leading_zero_bits(&h.finalize()) >= u32::from(bits)
}

/// Vérifie une preuve. Toujours faux si `bits` dépasse [`MAX_POW_BITS`].
pub fn check(nonce: &SessionNonce, command: &Command, solution: u64, bits: u8) -> bool {
    if bits > MAX_POW_BITS {
        return false;
    }
    if bits == 0 {
        return true;
    }
    valid(&challenge(nonce, command), solution, bits)
}

/// Cherche une preuve (côté client). `None` si `bits` dépasse [`MAX_POW_BITS`] ou si l'espace des
/// solutions est épuisé (probabilité négligeable).
pub fn solve(nonce: &SessionNonce, command: &Command, bits: u8) -> Option<u64> {
    if bits > MAX_POW_BITS {
        return None;
    }
    if bits == 0 {
        return Some(0);
    }
    let c = challenge(nonce, command);
    (0..=u64::MAX).find(|&s| valid(&c, s, bits))
}
