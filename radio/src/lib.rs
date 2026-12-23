//! Échange entre deux contacts par Bluetooth, sans Internet (partie 2, module 5).
//!
//! Ce module ne chiffre aucun message : il transporte des **copies** de blobs déjà chiffrés (les mêmes que
//! ceux destinés au relais). Il ne connaît ni le coffre, ni les sessions, ni les clés de file. Il fournit :
//! - [`slot`] : ce qui est émis par radio, renouvelé toutes les [`WINDOW_SECS`] secondes et dérivé (HKDF)
//!   d'un secret propre à la paire de contacts. Un tiers n'y voit que des octets aléatoires ;
//! - [`Exchange`] : la conversation une fois les deux téléphones reliés, protégée par le protocole Noise
//!   (`NNpsk0`, crate `snow`). Sans le secret de la paire, rien n'est envoyé ;
//! - [`Plan`] : ce que le processus principal confie au processus `:radio` pour **une** activation.

mod exchange;
mod plan;

pub use exchange::{Action, Exchange, HANDSHAKE_LEN, ROUND, ROUND_LEN};
pub use plan::{MAX_BLOBS, MAX_SLOTS, Plan, decode_blobs, encode_blobs};

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Durée de vie d'un identifiant émis, en secondes.
pub const WINDOW_SECS: u64 = 120;
/// Durée maximale d'une activation, en secondes : l'arrêt est automatique.
pub const ACTIVE_SECS: u64 = 300;
/// Un jour, en secondes : la clé de la paire change chaque jour, l'ancienne est effacée.
pub const DAY_SECS: u64 = 86_400;

/// Erreurs du module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioError {
    /// Octets invalides.
    Malformed,
    /// L'autre appareil n'a pas le secret de la paire, ou les données ont été modifiées.
    Refused,
}

impl std::fmt::Display for RadioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "données radio invalides",
            Self::Refused => "liaison radio refusée",
        })
    }
}

impl std::error::Error for RadioError {}

/// Clé d'un jour, propre à une paire de contacts.
pub type DayKey = Zeroizing<[u8; 32]>;

fn expand(key: &[u8; 32], info: &[&[u8]], out: &mut [u8]) -> Result<(), RadioError> {
    Hkdf::<Sha256>::new(None, key)
        .expand_multi_info(info, out)
        .map_err(|_| RadioError::Malformed)
}

/// Clé du premier jour, à partir des deux moitiés échangées par la session chiffrée (ordre indifférent).
pub fn first_key(a: &[u8; 32], b: &[u8; 32]) -> Result<DayKey, RadioError> {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    let mut out = DayKey::default();
    let mut both = Zeroizing::new([0u8; 64]);
    let (l, h) = both.split_at_mut(32);
    l.copy_from_slice(low);
    h.copy_from_slice(high);
    Hkdf::<Sha256>::new(Some(b"pm-radio v1"), both.as_slice())
        .expand(b"jour", out.as_mut_slice())
        .map_err(|_| RadioError::Malformed)?;
    Ok(out)
}

/// Clé du lendemain. On ne peut pas revenir en arrière : qui obtient la clé d'aujourd'hui ne reconnaît pas
/// les captures radio des jours précédents.
pub fn next_key(key: &DayKey) -> Result<DayKey, RadioError> {
    let mut out = DayKey::default();
    expand(key, &[b"lendemain"], out.as_mut_slice())?;
    Ok(out)
}

/// Ce qui vaut pendant une fenêtre de [`WINDOW_SECS`] secondes.
#[derive(Clone, PartialEq, Eq)]
pub struct Slot {
    /// Numéro de la fenêtre (secondes Unix divisées par [`WINDOW_SECS`]).
    pub window: u64,
    /// Identifiant émis.
    pub(crate) id: [u8; 15],
    /// Masque du numéro de port Bluetooth, émis avec l'identifiant.
    pub(crate) mask: u8,
    pub(crate) psk: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot(<masqué>)")
    }
}

/// Valeurs d'une fenêtre, à partir de la clé de son jour.
pub fn slot(key: &DayKey, window: u64) -> Result<Slot, RadioError> {
    let number = window.to_be_bytes();
    let mut seen = [0u8; 16];
    expand(key, &[b"annonce", &number], &mut seen)?;
    let mut psk = Zeroizing::new([0u8; 32]);
    expand(key, &[b"liaison", &number], psk.as_mut_slice())?;
    let (id, mask) = seen
        .split_first_chunk::<15>()
        .ok_or(RadioError::Malformed)?;
    Ok(Slot {
        window,
        id: *id,
        mask: mask.first().copied().ok_or(RadioError::Malformed)?,
        psk,
    })
}

impl Slot {
    /// Octets émis pendant cette fenêtre pour le port `port` (seule donnée de l'application dans l'annonce
    /// Bluetooth).
    pub fn advert(&self, port: u8) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (o, v) in out
            .iter_mut()
            .zip(self.id.iter().chain([&(port ^ self.mask)]))
        {
            *o = *v;
        }
        out
    }

    /// Port annoncé, si ces octets sont ceux de cette fenêtre.
    pub fn port(&self, advert: &[u8]) -> Option<u8> {
        let advert: &[u8; 16] = advert.try_into().ok()?;
        let (id, port) = advert.split_first_chunk::<15>()?;
        (*id == self.id).then_some(port.first()? ^ self.mask)
    }
}
