//! Dérivation de la clé de stockage local.
//!
//! `clé = HKDF-SHA256(sel = secret d'appareil, ikm = Argon2id(phrase de passe, sel), info)`.
//! Les deux facteurs sont nécessaires : la phrase de passe (connue de l'utilisateur) et le secret
//! d'appareil (protégé par le keystore matériel : StrongBox / Secure Enclave). Aucune primitive n'est
//! implémentée ici : Argon2id (`argon2`) et HKDF (`hkdf`, `sha2`) proviennent de RustCrypto.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Taille des clés et secrets manipulés ici (octets).
pub const KEY_LEN: usize = 32;
/// Taille du sel Argon2id (octets).
pub const SALT_LEN: usize = 16;

const HKDF_INFO: &[u8] = b"pm-core/storage-key/v1";

/// Bornes acceptées pour les paramètres Argon2id (protection contre un en-tête malveillant).
const M_COST_KIB_MIN: u32 = 8;
const M_COST_KIB_MAX: u32 = 1024 * 1024; // 1 Gio
const T_COST_MIN: u32 = 1;
const T_COST_MAX: u32 = 16;
const P_COST_MIN: u8 = 1;
const P_COST_MAX: u8 = 8;

/// Paramètres Argon2id, toujours dans des bornes sûres.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u8,
}

impl KdfParams {
    /// Crée des paramètres en vérifiant leurs bornes.
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u8) -> Result<Self> {
        let ok = (M_COST_KIB_MIN..=M_COST_KIB_MAX).contains(&m_cost_kib)
            && (T_COST_MIN..=T_COST_MAX).contains(&t_cost)
            && (P_COST_MIN..=P_COST_MAX).contains(&p_cost);
        if ok {
            Ok(Self {
                m_cost_kib,
                t_cost,
                p_cost,
            })
        } else {
            Err(Error::InvalidParams)
        }
    }

    /// Mémoire utilisée (Kio).
    pub fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    /// Nombre d'itérations.
    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    /// Parallélisme.
    pub fn p_cost(&self) -> u8 {
        self.p_cost
    }
}

impl Default for KdfParams {
    /// 64 Mio, 3 itérations, 1 voie : au-delà des recommandations OWASP (19 Mio, 2 itérations) tout en
    /// restant supportable sur mobile.
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Secret d'appareil fourni par le keystore matériel. Effacé de la mémoire à la destruction.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecret([u8; KEY_LEN]);

impl DeviceSecret {
    /// Construit le secret à partir des octets fournis par le keystore.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSecret(<masqué>)")
    }
}

/// Clé de chiffrement de la base locale. Effacée de la mémoire à la destruction.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StorageKey([u8; KEY_LEN]);

impl StorageKey {
    /// Octets de la clé (à ne jamais journaliser).
    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageKey(<masqué>)")
    }
}

/// Dérive la clé de stockage à partir des deux facteurs.
pub fn derive_storage_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    device: &DeviceSecret,
    params: KdfParams,
) -> Result<StorageKey> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        u32::from(params.p_cost),
        Some(KEY_LEN),
    )
    .map_err(|_| Error::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut stretched = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase, salt, stretched.as_mut())
        .map_err(|_| Error::Crypto)?;

    let hk = Hkdf::<Sha256>::new(Some(&device.0), stretched.as_ref());
    let mut key = StorageKey([0u8; KEY_LEN]);
    hk.expand(HKDF_INFO, &mut key.0)
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams::new(64, 1, 1).unwrap()
    }

    #[test]
    fn derivation_is_deterministic() {
        let d = DeviceSecret::from_bytes([1; 32]);
        let a = derive_storage_key(b"pp", &[2; 16], &d, fast()).unwrap();
        let b = derive_storage_key(b"pp", &[2; 16], &d, fast()).unwrap();
        assert_eq!(a.expose(), b.expose());
    }

    #[test]
    fn derivation_depends_on_every_input() {
        let d = DeviceSecret::from_bytes([1; 32]);
        let base = derive_storage_key(b"pp", &[2; 16], &d, fast()).unwrap();
        let other_pass = derive_storage_key(b"pq", &[2; 16], &d, fast()).unwrap();
        let other_salt = derive_storage_key(b"pp", &[3; 16], &d, fast()).unwrap();
        let other_dev =
            derive_storage_key(b"pp", &[2; 16], &DeviceSecret::from_bytes([9; 32]), fast())
                .unwrap();
        let other_params =
            derive_storage_key(b"pp", &[2; 16], &d, KdfParams::new(64, 2, 1).unwrap()).unwrap();
        for k in [&other_pass, &other_salt, &other_dev, &other_params] {
            assert_ne!(base.expose(), k.expose());
        }
    }

    #[test]
    fn params_bounds_are_enforced() {
        assert!(KdfParams::new(7, 1, 1).is_err());
        assert!(KdfParams::new(M_COST_KIB_MAX + 1, 1, 1).is_err());
        assert!(KdfParams::new(64, 0, 1).is_err());
        assert!(KdfParams::new(64, 17, 1).is_err());
        assert!(KdfParams::new(64, 1, 0).is_err());
        assert!(KdfParams::new(64, 1, 9).is_err());
        let d = KdfParams::default();
        assert!(KdfParams::new(d.m_cost_kib(), d.t_cost(), d.p_cost()).is_ok());
    }

    #[test]
    fn debug_never_reveals_secret_bytes() {
        let d = DeviceSecret::from_bytes([0xAA; 32]);
        let k = derive_storage_key(b"pp", &[2; 16], &d, fast()).unwrap();
        for s in [format!("{d:?}"), format!("{k:?}")] {
            assert!(s.contains("masqué"));
            assert!(!s.contains("170") && !s.to_lowercase().contains("aa"));
        }
    }
}
