//! Types secrets du cœur (règle anti-compromission A1, CLAUDE.md §1 bis).
//!
//! Tout type de ce module :
//! - n'implémente ni `Debug`, ni `Display`, ni `Serialize` (vérifié par `core/tests/secrets.rs`) ;
//! - implémente `Zeroize` + `ZeroizeOnDrop` : ses octets sont effacés à la destruction ;
//! - n'expose **jamais** ses octets hors du crate : on peut y faire entrer un secret (keystore, saisie
//!   de l'utilisateur), pas l'en faire sortir. Les accesseurs internes (`pub(crate)`) ne servent qu'aux
//!   primitives qui en ont besoin (Argon2id, HKDF, SQLCipher, XChaCha20-Poly1305, libsignal) et à
//!   l'encodage chiffré de bout en bout de l'invitation et de la poignée de main.
//!
//! Seules des clés publiques quittent l'appareil, via [`crate::bundle::PublicKeyBundle`]. Exception
//! documentée (DECISIONS.md, 2026-12-18) : la clé d'une file ([`QueueKey`]) est un secret **partagé
//! avec le seul contact**, transmis dans l'invitation (canal choisi par l'utilisateur) ou chiffré de bout
//! en bout dans la poignée de main ; jamais au relais.

use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use rand::SeedableRng;
use rand::TryRngCore;
use rand::rngs::{OsRng, StdRng};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

pub use pm_proto::secrets::AuthKey;

/// Taille des clés et secrets symétriques (octets).
pub const KEY_LEN: usize = 32;
/// Longueur d'une clé de file.
pub const QUEUE_KEY_LEN: usize = 32;
/// Longueur maximale d'une phrase de passe (octets).
pub const MAX_PASSPHRASE_LEN: usize = 1024;

/// Phrase de passe de l'utilisateur.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Passphrase(Vec<u8>);

impl Passphrase {
    /// Copie la phrase de passe saisie. Refuse une phrase vide ou de plus de
    /// [`MAX_PASSPHRASE_LEN`] octets.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PASSPHRASE_LEN {
            return Err(Error::InvalidParams);
        }
        Ok(Self(bytes.to_vec()))
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// Secret d'appareil fourni par le keystore matériel.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecret([u8; KEY_LEN]);

impl DeviceSecret {
    /// Construit le secret à partir des octets fournis par le keystore. Les octets de l'appelant sont
    /// effacés.
    pub fn from_bytes(bytes: &mut [u8; KEY_LEN]) -> Self {
        let s = Self(*bytes);
        bytes.zeroize();
        s
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Clé de chiffrement de la base locale.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StorageKey([u8; KEY_LEN]);

impl StorageKey {
    pub(crate) fn zeroed() -> Self {
        Self([0u8; KEY_LEN])
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub(crate) fn expose_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }
}

/// Clé symétrique d'une file, partagée avec le seul contact.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QueueKey([u8; QUEUE_KEY_LEN]);

impl QueueKey {
    /// Tire une clé aléatoire.
    pub fn random() -> Result<Self> {
        let mut k = Self([0u8; QUEUE_KEY_LEN]);
        OsRng.try_fill_bytes(&mut k.0).map_err(|_| Error::Crypto)?;
        Ok(k)
    }

    pub(crate) fn from_bytes(b: &[u8; QUEUE_KEY_LEN]) -> Self {
        Self(*b)
    }

    pub(crate) fn expose(&self) -> &[u8; QUEUE_KEY_LEN] {
        &self.0
    }
}

/// Clé d'authentification d'une file avec sa graine : la graine n'est gardée que pour être écrite dans le
/// coffre local chiffré (persistance de l'état, `crate::snapshot`). Effacée à la destruction.
pub(crate) struct AuthSeed {
    seed: [u8; pm_proto::secrets::AUTH_SEED_LEN],
    key: AuthKey,
}

impl AuthSeed {
    /// Tire une graine depuis l'aléa système.
    pub(crate) fn random() -> Result<Self> {
        let mut seed = [0u8; pm_proto::secrets::AUTH_SEED_LEN];
        let drawn = OsRng.try_fill_bytes(&mut seed).map_err(|_| Error::Crypto);
        let out = drawn.map(|()| Self::from_bytes(&seed));
        seed.zeroize();
        out
    }

    /// Reconstruit la clé depuis une graine lue dans le coffre.
    pub(crate) fn from_bytes(seed: &[u8; pm_proto::secrets::AUTH_SEED_LEN]) -> Self {
        let mut copy = *seed;
        Self {
            seed: *seed,
            key: AuthKey::from_seed(&mut copy),
        }
    }

    pub(crate) fn key(&self) -> &AuthKey {
        &self.key
    }

    pub(crate) fn expose(&self) -> &[u8; pm_proto::secrets::AUTH_SEED_LEN] {
        &self.seed
    }
}

impl Drop for AuthSeed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Identité de l'utilisateur (paire de clés libsignal), conservée sérialisée.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity(Vec<u8>);

impl Identity {
    /// Génère une identité neuve depuis l'aléa système.
    pub fn generate() -> Result<Self> {
        let mut rng = StdRng::try_from_os_rng().map_err(|_| Error::Crypto)?;
        Ok(Self::from(IdentityKeyPair::generate(&mut rng)))
    }

    /// Clé d'identité **publique**.
    pub fn public_key(&self) -> Result<IdentityKey> {
        Ok(*self.key_pair()?.identity_key())
    }

    pub(crate) fn key_pair(&self) -> Result<IdentityKeyPair> {
        IdentityKeyPair::try_from(self.0.as_slice()).map_err(|_| Error::Corrupted)
    }

    pub(crate) fn from_serialized(bytes: &[u8]) -> Result<Self> {
        IdentityKeyPair::try_from(bytes).map_err(|_| Error::Corrupted)?;
        Ok(Self(bytes.to_vec()))
    }

    pub(crate) fn serialized(&self) -> &[u8] {
        &self.0
    }
}

impl From<IdentityKeyPair> for Identity {
    /// Importe une paire libsignal (entrée seulement : aucune méthode ne la ressort).
    fn from(pair: IdentityKeyPair) -> Self {
        Self(pair.serialize().into_vec())
    }
}
