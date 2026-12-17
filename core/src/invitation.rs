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
//! | version (= 1) | 1 |
//! | expiration (secondes Unix) | 8 |
//! | longueur de l'adresse du relais | 1 |
//! | adresse du relais | variable (1 à 255) |
//! | `send_id` de la file | 32 |
//! | clé de la file | 32 |
//! | identifiant d'enregistrement libsignal | 4 |
//! | identifiant d'appareil | 1 |
//! | pré-clé unique : identifiant + clé publique | 4 + 33 |
//! | pré-clé signée : identifiant + clé publique + signature | 4 + 33 + 64 |
//! | pré-clé Kyber : identifiant + longueur u16 + clé publique + signature | 4 + 2 + n + 64 |
//! | clé d'identité | 33 |
//!
//! Le décodage est strict : taille exacte, encodages canoniques, aucun octet superflu.

use data_encoding::BASE64URL_NOPAD;
use libsignal_protocol::{IdentityKey, PreKeyBundle, PublicKey, kem};
use pm_proto::{QUEUE_ID_LEN, SendId};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::messenger::RelayAddress;
use crate::queue::{QUEUE_KEY_LEN, QueueKey};

/// Préfixe d'un lien d'invitation.
pub const LINK_PREFIX: &str = "pm://invite/";
/// Version de l'encodage.
pub const INVITATION_VERSION: u8 = 1;
/// Durée de validité d'une invitation (7 jours).
pub const INVITATION_TTL_SECS: u64 = 7 * 24 * 3600;
/// Longueur maximale d'un lien accepté (bien au-delà d'une invitation réelle, ~2,6 Ko).
pub const MAX_LINK_LEN: usize = 4096;
/// Longueur maximale d'une invitation binaire.
pub const MAX_INVITATION_LEN: usize = 3072;

const EC_PUB_LEN: usize = 33;
const SIG_LEN: usize = 64;
const MAX_KYBER_PUB_LEN: usize = 2048;

/// Invitation à usage unique. Contient une clé de file : ne jamais la journaliser.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitation {
    expires_at: u64,
    relay: RelayAddress,
    send_id: SendId,
    queue_key: QueueKey,
    /// Partie « bundle libsignal », déjà validée et sous forme canonique.
    bundle: Vec<u8>,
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
        bundle: &PreKeyBundle,
    ) -> Result<Self> {
        Ok(Self {
            expires_at,
            relay,
            send_id,
            queue_key,
            bundle: encode_bundle(bundle)?,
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

    /// Bundle libsignal de l'invitant.
    pub fn bundle(&self) -> Result<PreKeyBundle> {
        decode_bundle(&self.bundle)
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
        out.extend_from_slice(self.queue_key.as_bytes());
        out.extend_from_slice(&self.bundle);
        out
    }

    /// Décodage strict d'une invitation binaire.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INVITATION_LEN {
            return Err(Error::Malformed);
        }
        let mut r = Reader(bytes);
        if r.u8()? != INVITATION_VERSION {
            return Err(Error::Malformed);
        }
        let expires_at = u64::from_be_bytes(r.array()?);
        let relay_len = usize::from(r.u8()?);
        let relay = std::str::from_utf8(r.take(relay_len)?).map_err(|_| Error::Malformed)?;
        let relay = RelayAddress::new(relay)?;
        let send_id = SendId::from_bytes(r.array::<QUEUE_ID_LEN>()?);
        let queue_key = QueueKey::from_bytes(r.array::<QUEUE_KEY_LEN>()?);
        let bundle = r.0.to_vec();
        // Validation complète (et canonicité) du bundle.
        let parsed = decode_bundle(&bundle)?;
        if encode_bundle(&parsed)? != bundle {
            return Err(Error::Malformed);
        }
        Ok(Self {
            expires_at,
            relay,
            send_id,
            queue_key,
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

fn encode_bundle(b: &PreKeyBundle) -> Result<Vec<u8>> {
    let e = |_| Error::Malformed;
    let mut out = Vec::with_capacity(2048);
    out.extend_from_slice(&b.registration_id().map_err(e)?.to_be_bytes());
    out.push(u8::from(b.device_id().map_err(e)?));
    let pre_id = b.pre_key_id().map_err(e)?.ok_or(Error::Malformed)?;
    let pre_pub = b.pre_key_public().map_err(e)?.ok_or(Error::Malformed)?;
    out.extend_from_slice(&u32::from(pre_id).to_be_bytes());
    push_exact(&mut out, &pre_pub.serialize(), EC_PUB_LEN)?;
    out.extend_from_slice(&u32::from(b.signed_pre_key_id().map_err(e)?).to_be_bytes());
    push_exact(
        &mut out,
        &b.signed_pre_key_public().map_err(e)?.serialize(),
        EC_PUB_LEN,
    )?;
    push_exact(&mut out, b.signed_pre_key_signature().map_err(e)?, SIG_LEN)?;
    out.extend_from_slice(&u32::from(b.kyber_pre_key_id().map_err(e)?).to_be_bytes());
    let kyber = b.kyber_pre_key_public().map_err(e)?.serialize();
    if kyber.len() > MAX_KYBER_PUB_LEN {
        return Err(Error::Malformed);
    }
    out.extend_from_slice(
        &u16::try_from(kyber.len())
            .map_err(|_| Error::Malformed)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&kyber);
    push_exact(&mut out, b.kyber_pre_key_signature().map_err(e)?, SIG_LEN)?;
    push_exact(
        &mut out,
        &b.identity_key().map_err(e)?.serialize(),
        EC_PUB_LEN,
    )?;
    Ok(out)
}

fn decode_bundle(bytes: &[u8]) -> Result<PreKeyBundle> {
    let mut r = Reader(bytes);
    let registration_id = u32::from_be_bytes(r.array()?);
    let device_id = r.u8()?.try_into().map_err(|_| Error::Malformed)?;
    let pre_id = u32::from_be_bytes(r.array()?);
    let pre_pub = ec_key(r.take(EC_PUB_LEN)?)?;
    let signed_id = u32::from_be_bytes(r.array()?);
    let signed_pub = ec_key(r.take(EC_PUB_LEN)?)?;
    let signed_sig = r.take(SIG_LEN)?.to_vec();
    let kyber_id = u32::from_be_bytes(r.array()?);
    let kyber_len = usize::from(u16::from_be_bytes(r.array()?));
    if kyber_len > MAX_KYBER_PUB_LEN {
        return Err(Error::Malformed);
    }
    let kyber_raw = r.take(kyber_len)?;
    let kyber = kem::PublicKey::deserialize(kyber_raw).map_err(|_| Error::Malformed)?;
    let kyber_sig = r.take(SIG_LEN)?.to_vec();
    let identity = IdentityKey::new(ec_key(r.take(EC_PUB_LEN)?)?);
    if !r.0.is_empty() {
        return Err(Error::Malformed);
    }
    PreKeyBundle::new(
        registration_id,
        device_id,
        Some((pre_id.into(), pre_pub)),
        signed_id.into(),
        signed_pub,
        signed_sig,
        kyber_id.into(),
        kyber,
        kyber_sig,
        identity,
    )
    .map_err(|_| Error::Malformed)
}

fn ec_key(raw: &[u8]) -> Result<PublicKey> {
    let key = PublicKey::deserialize(raw).map_err(|_| Error::Malformed)?;
    if *key.serialize() != *raw {
        return Err(Error::Malformed);
    }
    Ok(key)
}

fn push_exact(out: &mut Vec<u8>, data: &[u8], len: usize) -> Result<()> {
    if data.len() != len {
        return Err(Error::Malformed);
    }
    out.extend_from_slice(data);
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk::<N>().ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }
}
