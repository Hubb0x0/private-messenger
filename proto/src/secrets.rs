//! Types secrets du protocole relais (règle anti-compromission A1, CLAUDE.md §1 bis).
//!
//! Un type secret n'implémente ni `Debug`, ni `Display`, ni `Serialize`, s'efface de la mémoire à la
//! destruction et n'expose jamais ses octets hors du crate. Seule sa partie publique peut sortir.

use ed25519_dalek::{Signature, Signer, SigningKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::PUB_LEN;

/// Taille de la graine d'une clé d'authentification.
pub const AUTH_SEED_LEN: usize = 32;

/// Clé d'authentification d'une file (Ed25519). Effacée de la mémoire à la destruction (la clé
/// `ed25519-dalek` s'efface elle-même : fonctionnalité `zeroize`, activée par défaut).
pub struct AuthKey(SigningKey);

impl AuthKey {
    /// Construit la clé à partir d'une graine secrète tirée par l'appelant depuis l'aléa système.
    /// La graine de l'appelant est effacée : aucune copie ne subsiste hors de la clé.
    pub fn from_seed(seed: &mut [u8; AUTH_SEED_LEN]) -> Self {
        let key = SigningKey::from_bytes(seed);
        seed.zeroize();
        Self(key)
    }

    /// Clé publique correspondante (seule partie qui quitte l'appareil).
    pub fn public(&self) -> [u8; PUB_LEN] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Signature {
        self.0.sign(msg)
    }
}

impl ZeroizeOnDrop for AuthKey {}
