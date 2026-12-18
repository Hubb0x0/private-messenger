//! Réveils groupés, côté appareil (PROTOCOL.md §11, option c des notifications ; désactivés par défaut).
//!
//! - L'appareil inscrit **une** file de réveil sur un relais de réveil (`pm-wake`) distinct de ses relais
//!   de messages, avec une clé propre (aucun lien avec les clés des files de messages).
//! - L'adresse de réveil (relais + identifiant) est envoyée à chaque contact par le canal chiffré
//!   ([`crate::message::Body::WakeAddress`]) ; elle est retirée par [`crate::message::Body::WakeClear`].
//! - Après chaque dépôt chez un contact qui a partagé son adresse, l'appareil demande au relais de réveil
//!   de le réveiller (commande `WAKE`, sans contenu, via Tor, au mieux).
//! - À la réception d'un réveil, l'application ne fait **qu'une relève normale**
//!   ([`crate::messenger::Messenger::handle_wake`]) ; la charge utile du push n'est jamais lue.

use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use pm_proto::wake::{P256DH_LEN, WEBPUSH_AUTH_LEN};
use pm_proto::{PushTarget, WakeId};
use rand::TryRngCore as _;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::messenger::RelayAddress;
use crate::secrets::AuthSeed;
use crate::snapshot::{Reader, Writer};

/// Intervalle entre deux prolongations de l'inscription auprès du relais de réveil (secondes).
pub const TOUCH_INTERVAL_SECS: u64 = 24 * 3600;

/// Cible UnifiedPush pour un point de terminaison donné par le distributeur. La spécification UnifiedPush
/// impose un message chiffré (RFC 8291) : une clé de destinataire P-256 et un secret d'authentification
/// sont tirés ici, et la **clé privée est effacée aussitôt**. Le relais de réveil chiffre une charge utile
/// vide pour cette clé : personne ne peut lire le push, et l'appareil n'en lit jamais rien.
pub fn unified_push_target(endpoint: &str) -> Result<PushTarget> {
    let secret = loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(bytes.as_mut())
            .map_err(|_| Error::Crypto)?;
        // Probabilité négligeable de tomber hors de l'intervalle des scalaires : nouveau tirage.
        if let Ok(k) = p256::SecretKey::from_slice(bytes.as_ref()) {
            break k;
        }
    };
    let point = secret.public_key().to_encoded_point(false);
    drop(secret); // `SecretKey` s'efface à la destruction.
    let p256dh: [u8; P256DH_LEN] = point.as_bytes().try_into().map_err(|_| Error::Crypto)?;
    let mut auth = [0u8; WEBPUSH_AUTH_LEN];
    OsRng.try_fill_bytes(&mut auth).map_err(|_| Error::Crypto)?;
    PushTarget::unified_push(endpoint, p256dh, auth).map_err(|_| Error::InvalidParams)
}

/// Adresse de réveil d'un appareil : connue de lui, de ses contacts et du relais de réveil.
#[derive(Clone, PartialEq, Eq)]
pub struct WakeAddress {
    relay: RelayAddress,
    wake_id: WakeId,
}

impl std::fmt::Debug for WakeAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WakeAddress(<masqué>)")
    }
}

impl WakeAddress {
    /// Construit une adresse.
    pub fn new(relay: RelayAddress, wake_id: WakeId) -> Self {
        Self { relay, wake_id }
    }

    /// Relais de réveil.
    pub fn relay(&self) -> &RelayAddress {
        &self.relay
    }

    /// Identifiant de la file de réveil.
    pub fn wake_id(&self) -> WakeId {
        self.wake_id
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(self.relay.as_str())?;
        w.raw(self.wake_id.as_bytes());
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            relay: RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?,
            wake_id: WakeId::from_bytes(r.array()?),
        })
    }

    pub(crate) fn write_opt(a: Option<&Self>, w: &mut Writer) -> Result<()> {
        match a {
            None => w.u8(0),
            Some(a) => {
                w.u8(1);
                a.write(w)?;
            }
        }
        Ok(())
    }

    pub(crate) fn read_opt(r: &mut Reader<'_>) -> Result<Option<Self>> {
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(Self::read(r)?)),
            _ => Err(Error::Corrupted),
        }
    }
}

/// Inscription de l'appareil auprès d'un relais de réveil.
pub(crate) struct WakeRegistration {
    pub(crate) address: WakeAddress,
    /// Clé propre au réveil (signe `WTOUCH` et `WDEL`) : secrète, effacée à la destruction.
    pub(crate) owner: AuthSeed,
    /// Dernière prolongation réussie (secondes Unix).
    pub(crate) touched_at: u64,
}

impl WakeRegistration {
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        self.address.write(w)?;
        w.raw(self.owner.expose());
        w.u64(self.touched_at);
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            address: WakeAddress::read(r)?,
            owner: AuthSeed::from_bytes(&r.array()?),
            touched_at: r.u64()?,
        })
    }
}
