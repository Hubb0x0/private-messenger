//! Chiffrement de file (PROTOCOL.md §3.3).
//!
//! Chaque file possède une clé symétrique de 32 octets partagée entre son destinataire et son unique
//! expéditeur (transmise dans l'invitation ou la poignée de main, jamais au relais). Le message filaire
//! libsignal est complété à [`PADDED_LEN`] octets puis chiffré par XChaCha20-Poly1305 (RustCrypto) :
//!
//! ```text
//! clair    = longueur u16 (big-endian) || message filaire || zéros   (PADDED_LEN octets)
//! blob     = nonce aléatoire (24 o) || chiffré (PADDED_LEN o) || étiquette (16 o)   (BLOB_LEN octets)
//! données associées = identifiant de dépôt de la file (send_id)
//! ```
//!
//! Ce chiffrement masque au relais les champs en clair des messages libsignal (clé d'identité dans un
//! message PreKey, compteurs) et rend tous les blobs indiscernables et de même taille. Les données
//! associées lient un blob à sa file : un relais ne peut pas le déplacer vers une autre file.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pm_proto::{BLOB_LEN, Blob, PADDED_LEN, SendId};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Longueur d'une clé de file.
pub const QUEUE_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const LEN_PREFIX: usize = 2;
/// Taille maximale d'un message filaire transporté dans un blob.
pub const MAX_BLOB_PAYLOAD: usize = PADDED_LEN - LEN_PREFIX;

/// Clé symétrique d'une file. Effacée de la mémoire à la destruction, jamais affichée.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QueueKey([u8; QUEUE_KEY_LEN]);

impl QueueKey {
    /// Tire une clé aléatoire.
    pub fn random() -> Result<Self> {
        let mut k = [0u8; QUEUE_KEY_LEN];
        OsRng.try_fill_bytes(&mut k).map_err(|_| Error::Crypto)?;
        Ok(Self(k))
    }

    /// Construit une clé à partir de ses octets.
    pub fn from_bytes(b: [u8; QUEUE_KEY_LEN]) -> Self {
        Self(b)
    }

    /// Octets de la clé (à ne jamais journaliser).
    pub fn as_bytes(&self) -> &[u8; QUEUE_KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }
}

impl std::fmt::Debug for QueueKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueueKey(<masqué>)")
    }
}

/// Chiffre un message filaire en un blob de taille fixe pour la file `send_id`.
pub fn seal_blob(key: &QueueKey, send_id: &SendId, wire: &[u8]) -> Result<Blob> {
    if wire.len() > MAX_BLOB_PAYLOAD {
        return Err(Error::Malformed);
    }
    let len = u16::try_from(wire.len()).map_err(|_| Error::Malformed)?;
    let mut plain = Zeroizing::new(vec![0u8; PADDED_LEN]);
    plain
        .get_mut(..LEN_PREFIX)
        .ok_or(Error::Malformed)?
        .copy_from_slice(&len.to_be_bytes());
    plain
        .get_mut(LEN_PREFIX..LEN_PREFIX.saturating_add(wire.len()))
        .ok_or(Error::Malformed)?
        .copy_from_slice(wire);

    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::Crypto)?;
    let sealed = key
        .cipher()
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plain,
                aad: send_id.as_bytes(),
            },
        )
        .map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(BLOB_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Blob::from_bytes(&out).map_err(|_| Error::Crypto)
}

/// Déchiffre un blob reçu de la file `send_id` et renvoie le message filaire. Tout blob altéré, déplacé
/// d'une autre file ou mal complété est rejeté.
pub fn open_blob(key: &QueueKey, send_id: &SendId, blob: &Blob) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = blob.as_bytes();
    let (nonce, sealed) = bytes
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(Error::Malformed)?;
    let plain = Zeroizing::new(
        key.cipher()
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: send_id.as_bytes(),
                },
            )
            .map_err(|_| Error::Decryption)?,
    );
    let (len, rest) = plain
        .split_first_chunk::<LEN_PREFIX>()
        .ok_or(Error::Malformed)?;
    let len = usize::from(u16::from_be_bytes(*len));
    let (wire, padding) = rest.split_at_checked(len).ok_or(Error::Malformed)?;
    if padding.iter().any(|&b| b != 0) {
        return Err(Error::Malformed);
    }
    Ok(Zeroizing::new(wire.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(b: u8) -> SendId {
        SendId::from_bytes([b; 32])
    }

    #[test]
    fn roundtrip_and_fixed_size() {
        let k = QueueKey::random().unwrap();
        for len in [0usize, 1, 100, MAX_BLOB_PAYLOAD] {
            let wire = vec![0xA5u8; len];
            let blob = seal_blob(&k, &sid(1), &wire).unwrap();
            assert_eq!(blob.as_bytes().len(), BLOB_LEN);
            assert_eq!(&*open_blob(&k, &sid(1), &blob).unwrap(), &wire);
        }
        assert!(seal_blob(&k, &sid(1), &vec![0u8; MAX_BLOB_PAYLOAD + 1]).is_err());
    }

    #[test]
    fn same_plaintext_gives_different_blobs() {
        let k = QueueKey::random().unwrap();
        let a = seal_blob(&k, &sid(1), b"x").unwrap();
        let b = seal_blob(&k, &sid(1), b"x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_queue_or_tampering_rejected() {
        let k = QueueKey::random().unwrap();
        let blob = seal_blob(&k, &sid(1), b"secret").unwrap();
        assert!(open_blob(&QueueKey::random().unwrap(), &sid(1), &blob).is_err());
        assert!(open_blob(&k, &sid(2), &blob).is_err());
        for pos in [0, 30, BLOB_LEN - 1] {
            let mut raw = blob.as_bytes().to_vec();
            raw[pos] ^= 1;
            let t = Blob::from_bytes(&raw).unwrap();
            assert!(open_blob(&k, &sid(1), &t).is_err());
        }
    }

    #[test]
    fn plaintext_not_visible_and_debug_masked() {
        let k = QueueKey::random().unwrap();
        let blob = seal_blob(&k, &sid(1), b"bonjour tout le monde").unwrap();
        assert!(!blob.as_bytes().windows(7).any(|w| w == b"bonjour"));
        assert_eq!(format!("{k:?}"), "QueueKey(<masqué>)");
    }
}
