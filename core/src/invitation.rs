//! Invitations à usage unique (PROTOCOL.md §4.1).
//!
//! Une invitation contient tout ce qu'il faut pour écrire **une fois** dans une file créée par l'invitant
//! et ouvrir une session libsignal avec lui. Elle est transmise hors bande : QR code en personne, ou lien
//! `pm://invite/<base64url>` sur un canal de confiance. Le relais garantit l'usage unique (un seul dépôt
//! non signé par file) ; l'expiration est vérifiée par celui qui accepte et la file est détruite par
//! l'invitant après expiration.
//!
//! Encodage binaire (entiers big-endian) :
//!
//! | champ | taille |
//! |---|---|
//! | version (= 2) | 1 |
//! | expiration (secondes Unix) | 8 |
//! | longueur de l'adresse du relais | 1 |
//! | adresse du relais | variable (1 à 255) |
//! | `send_id` de la file | 32 |
//! | clé de la file | 32 |
//! | empreinte de la clé d'identité de l'invitant | 32 |
//! | bundle de clés publiques ([`PublicKeyBundle`]) | reste |
//!
//! Le décodage est strict : taille exacte, encodages canoniques, aucun octet superflu. Une invitation
//! dont l'empreinte ne correspond pas à la clé d'identité du bundle est refusée
//! ([`Error::IdentityMismatch`], règle C11) ; [`crate::messenger::Messenger::accept_invitation`] vérifie
//! en outre que la session ouverte l'est bien avec cette identité.

use data_encoding::BASE64URL_NOPAD;
use pm_proto::{QUEUE_ID_LEN, SendId};
use zeroize::Zeroizing;

use crate::bundle::{FINGERPRINT_LEN, PublicKeyBundle, Reader};
use crate::error::{Error, Result};
use crate::messenger::RelayAddress;
use crate::secrets::{QUEUE_KEY_LEN, QueueKey};

/// Préfixe d'un lien d'invitation.
pub const LINK_PREFIX: &str = "pm://invite/";
/// Version de l'encodage.
pub const INVITATION_VERSION: u8 = 2;
/// Durée de validité d'une invitation (7 jours).
pub const INVITATION_TTL_SECS: u64 = 7 * 24 * 3600;
/// Longueur maximale d'un lien accepté (bien au-delà d'une invitation réelle, ~2,6 Ko).
pub const MAX_LINK_LEN: usize = 4096;
/// Longueur maximale d'une invitation binaire.
pub const MAX_INVITATION_LEN: usize = 3072;

/// Invitation à usage unique. Contient une clé de file : ne jamais la journaliser.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitation {
    expires_at: u64,
    relay: RelayAddress,
    send_id: SendId,
    queue_key: QueueKey,
    identity_fingerprint: [u8; FINGERPRINT_LEN],
    bundle: PublicKeyBundle,
}

impl std::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Invitation(<masqué>)")
    }
}

impl Invitation {
    /// Construit une invitation.
    pub fn new(
        expires_at: u64,
        relay: RelayAddress,
        send_id: SendId,
        queue_key: QueueKey,
        bundle: PublicKeyBundle,
    ) -> Result<Self> {
        Ok(Self {
            expires_at,
            relay,
            send_id,
            queue_key,
            identity_fingerprint: bundle.identity_fingerprint()?,
            bundle,
        })
    }

    /// Date d'expiration (secondes Unix).
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Relais hébergeant la file d'invitation.
    pub fn relay(&self) -> &RelayAddress {
        &self.relay
    }

    /// Identifiant de dépôt de la file d'invitation.
    pub fn send_id(&self) -> &SendId {
        &self.send_id
    }

    /// Clé de la file d'invitation.
    pub fn queue_key(&self) -> &QueueKey {
        &self.queue_key
    }

    /// Empreinte de la clé d'identité de l'invitant.
    pub fn identity_fingerprint(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.identity_fingerprint
    }

    /// Bundle de clés publiques de l'invitant.
    pub fn bundle(&self) -> &PublicKeyBundle {
        &self.bundle
    }

    /// Encodage binaire (pour un QR code).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let relay = self.relay.as_str().as_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_INVITATION_LEN));
        out.push(INVITATION_VERSION);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        // RelayAddress garantit 1..=255 octets.
        out.push(u8::try_from(relay.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(relay);
        out.extend_from_slice(self.send_id.as_bytes());
        out.extend_from_slice(self.queue_key.expose());
        out.extend_from_slice(&self.identity_fingerprint);
        out.extend_from_slice(self.bundle.as_bytes());
        out
    }

    /// Décodage strict d'une invitation binaire.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INVITATION_LEN {
            return Err(Error::Malformed);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != INVITATION_VERSION {
            return Err(Error::Malformed);
        }
        let expires_at = u64::from_be_bytes(r.array()?);
        let relay_len = usize::from(r.u8()?);
        let relay = std::str::from_utf8(r.take(relay_len)?).map_err(|_| Error::Malformed)?;
        let relay = RelayAddress::new(relay)?;
        let send_id = SendId::from_bytes(r.array::<QUEUE_ID_LEN>()?);
        let queue_key = QueueKey::from_bytes(&r.array::<QUEUE_KEY_LEN>()?);
        let identity_fingerprint = r.array::<FINGERPRINT_LEN>()?;
        // Validation complète (et canonicité) du bundle.
        let bundle = PublicKeyBundle::decode(r.rest())?;
        if bundle.identity_fingerprint()? != identity_fingerprint {
            return Err(Error::IdentityMismatch);
        }
        Ok(Self {
            expires_at,
            relay,
            send_id,
            queue_key,
            identity_fingerprint,
            bundle,
        })
    }

    /// Lien `pm://invite/<base64url sans bourrage>`.
    pub fn to_link(&self) -> String {
        format!("{LINK_PREFIX}{}", BASE64URL_NOPAD.encode(&self.encode()))
    }

    /// Analyse un lien d'invitation.
    pub fn from_link(link: &str) -> Result<Self> {
        if link.len() > MAX_LINK_LEN {
            return Err(Error::Malformed);
        }
        let data = link.strip_prefix(LINK_PREFIX).ok_or(Error::Malformed)?;
        let bytes = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(data.as_bytes())
                .map_err(|_| Error::Malformed)?,
        );
        Self::decode(&bytes)
    }
}
