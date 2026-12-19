//! Bundle de clés **publiques** (règle anti-compromission A2, CLAUDE.md §1 bis).
//!
//! [`PublicKeyBundle`] est le seul type par lequel des clés de l'utilisateur quittent l'appareil : il ne
//! peut contenir que des clés publiques et des signatures (construit à partir d'un `PreKeyBundle`
//! libsignal, qui n'a pas de partie privée). Il voyage dans l'invitation.
//!
//! Encodage (entiers big-endian), strict et canonique :
//!
//! | champ | taille |
//! |---|---|
//! | identifiant d'enregistrement libsignal | 4 |
//! | identifiant d'appareil | 1 |
//! | pré-clé unique : identifiant + clé publique | 4 + 33 |
//! | pré-clé signée : identifiant + clé publique + signature | 4 + 33 + 64 |
//! | pré-clé Kyber : identifiant + longueur u16 + clé publique + signature | 4 + 2 + n + 64 |
//! | clé d'identité | 33 |
//!
//! L'empreinte d'identité ([`identity_fingerprint`]) est `SHA-256("pm-identity-fp-v1" ‖ clé
//! d'identité sérialisée)` (règle C11).

use libsignal_protocol::{
    IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, PublicKey, SignedPreKeyId, kem,
};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Taille de l'empreinte d'une clé d'identité.
pub const FINGERPRINT_LEN: usize = 32;
/// Taille maximale d'un bundle encodé.
pub const MAX_BUNDLE_LEN: usize = 2560;

const FINGERPRINT_DOMAIN: &[u8] = b"pm-identity-fp-v1";
const EC_PUB_LEN: usize = 33;
const SIG_LEN: usize = 64;
const MAX_KYBER_PUB_LEN: usize = 2048;

/// Empreinte d'une clé d'identité publique.
pub fn identity_fingerprint(key: &IdentityKey) -> [u8; FINGERPRINT_LEN] {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(key.serialize());
    h.finalize().into()
}

/// Empreinte lisible, à comparer à voix haute ou des yeux : hexadécimal majuscule par groupes de 4.
pub fn display_fingerprint(fp: &[u8; FINGERPRINT_LEN]) -> String {
    let hex: Vec<String> = fp
        .chunks(2)
        .map(|c| c.iter().map(|b| format!("{b:02X}")).collect())
        .collect();
    hex.join(" ")
}

/// Identifiants des pré-clés d'un bundle.
#[derive(Clone, Copy)]
pub(crate) struct BundleIds {
    pub(crate) one_time: PreKeyId,
    pub(crate) signed: SignedPreKeyId,
    pub(crate) kyber: KyberPreKeyId,
}

/// Bundle de clés publiques, validé et sous forme canonique.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKeyBundle(Vec<u8>);

impl std::fmt::Debug for PublicKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicKeyBundle(<masqué>)")
    }
}

impl PublicKeyBundle {
    pub(crate) fn from_libsignal(b: &PreKeyBundle) -> Result<Self> {
        Ok(Self(encode_bundle(b)?))
    }

    pub(crate) fn to_libsignal(&self) -> Result<PreKeyBundle> {
        decode_bundle(&self.0)
    }

    /// Encodage binaire (clés publiques et signatures uniquement).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Décodage strict : taille bornée, clés canoniques, aucun octet superflu.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BUNDLE_LEN {
            return Err(Error::Malformed);
        }
        let parsed = decode_bundle(bytes)?;
        if encode_bundle(&parsed)? != bytes {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Clé d'identité publique de l'émetteur du bundle.
    pub fn identity_key(&self) -> Result<IdentityKey> {
        self.to_libsignal()?
            .identity_key()
            .copied()
            .map_err(|_| Error::Malformed)
    }

    /// Empreinte de la clé d'identité du bundle.
    pub fn identity_fingerprint(&self) -> Result<[u8; FINGERPRINT_LEN]> {
        Ok(identity_fingerprint(&self.identity_key()?))
    }

    pub(crate) fn ids(&self) -> Result<BundleIds> {
        let b = self.to_libsignal()?;
        let e = |_| Error::Malformed;
        Ok(BundleIds {
            one_time: b.pre_key_id().map_err(e)?.ok_or(Error::Malformed)?,
            signed: b.signed_pre_key_id().map_err(e)?,
            kyber: b.kyber_pre_key_id().map_err(e)?,
        })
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

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk::<N>().ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }
}
