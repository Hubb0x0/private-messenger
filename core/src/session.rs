//! Sessions 1-à-1 chiffrées de bout en bout avec libsignal (PQXDH + Double Ratchet).
//!
//! Aucune primitive cryptographique n'est implémentée ici : ce module ne fait qu'orchestrer libsignal.
//! Les contacts sont désignés par un [`ContactId`] aléatoire **local**, jamais transmis.
//!
//! Format filaire d'un message chiffré : `[type u8] || message libsignal sérialisé`, avec
//! `type = 1` (PreKey, premier message d'une session) ou `type = 2` (Signal). Taille totale bornée par
//! [`MAX_WIRE_LEN`].

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair, IdentityKeyStore,
    InMemSignalProtocolStore, KeyPair, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle,
    PreKeyRecord, PreKeySignalMessage, PreKeyStore, ProtocolAddress, SignalMessage,
    SignalProtocolError, SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem, message_decrypt,
    message_encrypt, process_prekey_bundle,
};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, SeedableRng, TryRngCore};

use crate::error::{Error, Result};

/// Taille maximale d'un message chiffré sur le réseau (octets).
pub const MAX_WIRE_LEN: usize = 16 * 1024;
/// Taille maximale d'un texte clair chiffré par [`Client::encrypt`] (octets).
pub const MAX_PLAINTEXT_LEN: usize = 12 * 1024;

const WIRE_PREKEY: u8 = 1;
const WIRE_SIGNAL: u8 = 2;
const CONTACT_ID_LEN: usize = 16;

/// Type d'un message filaire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireKind {
    /// Premier message d'une session (contient l'établissement PQXDH).
    PreKey,
    /// Message d'une session établie.
    Signal,
}

/// Identifiant local et aléatoire d'un contact. N'est jamais transmis ni dérivé d'une donnée du contact.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ContactId([u8; CONTACT_ID_LEN]);

impl ContactId {
    /// Tire un identifiant aléatoire.
    pub fn random() -> Result<Self> {
        let mut id = [0u8; CONTACT_ID_LEN];
        OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Crypto)?;
        Ok(Self(id))
    }

    fn address(&self) -> Result<ProtocolAddress> {
        let mut name = String::with_capacity(CONTACT_ID_LEN.saturating_mul(2));
        for b in self.0 {
            name.push_str(&format!("{b:02x}"));
        }
        Ok(ProtocolAddress::new(name, device_id()?))
    }
}

impl std::fmt::Debug for ContactId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContactId(<masqué>)")
    }
}

/// Analyse l'en-tête d'un message filaire (taille et type) sans le déchiffrer.
pub fn parse_wire(wire: &[u8]) -> Result<WireKind> {
    if wire.len() > MAX_WIRE_LEN {
        return Err(Error::Malformed);
    }
    match wire.split_first() {
        Some((&WIRE_PREKEY, body)) if !body.is_empty() => Ok(WireKind::PreKey),
        Some((&WIRE_SIGNAL, body)) if !body.is_empty() => Ok(WireKind::Signal),
        _ => Err(Error::Malformed),
    }
}

/// Client de messagerie : identité et état des sessions (en mémoire pour l'instant).
pub struct Client {
    store: InMemSignalProtocolStore,
    local: ProtocolAddress,
    rng: StdRng,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client(<masqué>)")
    }
}

impl Client {
    /// Crée un client à partir de l'identité de l'utilisateur.
    pub fn new(identity: IdentityKeyPair) -> Result<Self> {
        let mut rng = StdRng::try_from_os_rng().map_err(|_| Error::Crypto)?;
        // Identifiant d'enregistrement libsignal : local, aléatoire, jamais publié hors des bundles.
        let registration_id = rng.random_range(1..=16380);
        Ok(Self {
            store: InMemSignalProtocolStore::new(identity, registration_id).map_err(map_err)?,
            local: ProtocolAddress::new("local".to_owned(), device_id()?),
            rng,
        })
    }

    /// Génère un bundle de pré-clés neuf (pré-clé unique, pré-clé signée, pré-clé Kyber1024) et
    /// conserve les parties privées. Un bundle est destiné à une seule invitation.
    pub fn prekey_bundle(&mut self) -> Result<PreKeyBundle> {
        let identity = run(self.store.get_identity_key_pair())?.map_err(map_err)?;
        let registration_id = run(self.store.get_local_registration_id())?.map_err(map_err)?;
        let now = now_timestamp()?;

        let pre_key_id: u32 = self.rng.random();
        let pre_key = KeyPair::generate(&mut self.rng);
        let signed_id: u32 = self.rng.random();
        let signed = KeyPair::generate(&mut self.rng);
        let signed_sig = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut self.rng)
            .map_err(|_| Error::Crypto)?;
        let kyber_id: u32 = self.rng.random();
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut self.rng);
        let kyber_sig = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut self.rng)
            .map_err(|_| Error::Crypto)?;

        let bundle = PreKeyBundle::new(
            registration_id,
            device_id()?,
            Some((pre_key_id.into(), pre_key.public_key)),
            signed_id.into(),
            signed.public_key,
            signed_sig.to_vec(),
            kyber_id.into(),
            kyber.public_key.clone(),
            kyber_sig.to_vec(),
            *identity.identity_key(),
        )
        .map_err(map_err)?;

        run(self.store.save_pre_key(
            pre_key_id.into(),
            &PreKeyRecord::new(pre_key_id.into(), &pre_key),
        ))?
        .map_err(map_err)?;
        run(self.store.save_signed_pre_key(
            signed_id.into(),
            &SignedPreKeyRecord::new(signed_id.into(), now, &signed, &signed_sig),
        ))?
        .map_err(map_err)?;
        run(self.store.save_kyber_pre_key(
            kyber_id.into(),
            &KyberPreKeyRecord::new(kyber_id.into(), now, &kyber, &kyber_sig),
        ))?
        .map_err(map_err)?;
        Ok(bundle)
    }

    /// Établit une session (PQXDH) avec le contact à partir de son bundle. Refuse un bundle dont la clé
    /// d'identité diffère de celle déjà connue pour ce contact.
    pub fn start_session(&mut self, contact: &ContactId, bundle: &PreKeyBundle) -> Result<()> {
        let remote = contact.address()?;
        let now = SystemTime::now();
        run(process_prekey_bundle(
            &remote,
            &self.local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            bundle,
            now,
            &mut self.rng,
        ))?
        .map_err(map_err)
    }

    /// Chiffre un message pour le contact.
    pub fn encrypt(&mut self, contact: &ContactId, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Malformed);
        }
        let remote = contact.address()?;
        let msg = run(message_encrypt(
            plaintext,
            &remote,
            &self.local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut self.rng,
        ))?
        .map_err(map_err)?;
        let (kind, body) = match &msg {
            CiphertextMessage::PreKeySignalMessage(m) => (WIRE_PREKEY, m.serialized()),
            CiphertextMessage::SignalMessage(m) => (WIRE_SIGNAL, m.serialized()),
            _ => return Err(Error::Crypto),
        };
        let mut wire = Vec::with_capacity(body.len().saturating_add(1));
        wire.push(kind);
        wire.extend_from_slice(body);
        if wire.len() > MAX_WIRE_LEN {
            return Err(Error::Malformed);
        }
        Ok(wire)
    }

    /// Déchiffre un message filaire reçu du contact.
    pub fn decrypt(&mut self, contact: &ContactId, wire: &[u8]) -> Result<Vec<u8>> {
        let kind = parse_wire(wire)?;
        let body = wire.get(1..).ok_or(Error::Malformed)?;
        let msg = match kind {
            WireKind::PreKey => CiphertextMessage::PreKeySignalMessage(
                PreKeySignalMessage::try_from(body).map_err(|_| Error::Malformed)?,
            ),
            WireKind::Signal => CiphertextMessage::SignalMessage(
                SignalMessage::try_from(body).map_err(|_| Error::Malformed)?,
            ),
        };
        let remote = contact.address()?;
        run(message_decrypt(
            &msg,
            &remote,
            &self.local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &self.store.signed_pre_key_store,
            &mut self.store.kyber_pre_key_store,
            &mut self.rng,
        ))?
        .map_err(|e| match map_err(e) {
            Error::IdentityChanged => Error::IdentityChanged,
            _ => Error::Decryption,
        })
    }
}

/// Exécute une future des magasins en mémoire de libsignal, qui se termine sans jamais suspendre.
/// Une suspension inattendue est une erreur (jamais de blocage).
fn run<F: Future>(fut: F) -> Result<F::Output> {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Ok(v),
        Poll::Pending => Err(Error::Storage),
    }
}

fn device_id() -> Result<DeviceId> {
    DeviceId::new(1).map_err(|_| Error::Crypto)
}

fn now_timestamp() -> Result<Timestamp> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Crypto)?
        .as_millis();
    Ok(Timestamp::from_epoch_millis(
        u64::try_from(ms).map_err(|_| Error::Crypto)?,
    ))
}

/// Convertit les erreurs libsignal en erreurs génériques (aucun détail ni contenu transmis).
fn map_err(e: SignalProtocolError) -> Error {
    match e {
        SignalProtocolError::UntrustedIdentity(_) => Error::IdentityChanged,
        SignalProtocolError::SessionNotFound(_) => Error::NoSession,
        SignalProtocolError::InvalidProtobufEncoding
        | SignalProtocolError::CiphertextMessageTooShort(_)
        | SignalProtocolError::UnrecognizedMessageVersion(_)
        | SignalProtocolError::UnrecognizedCiphertextVersion(_)
        | SignalProtocolError::LegacyCiphertextVersion(_) => Error::Malformed,
        _ => Error::Decryption,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_header_parsing() {
        assert_eq!(parse_wire(&[1, 0]).unwrap(), WireKind::PreKey);
        assert_eq!(parse_wire(&[2, 0]).unwrap(), WireKind::Signal);
        assert!(parse_wire(&[1]).is_err());
        assert!(parse_wire(&[3, 0]).is_err());
        assert!(parse_wire(&vec![2; MAX_WIRE_LEN]).is_ok());
        assert!(parse_wire(&vec![2; MAX_WIRE_LEN + 1]).is_err());
    }

    #[test]
    fn oversized_plaintext_is_refused() {
        let mut rng = rand::rng();
        let mut c = Client::new(IdentityKeyPair::generate(&mut rng)).unwrap();
        let id = ContactId::random().unwrap();
        assert!(matches!(
            c.encrypt(&id, &vec![0; MAX_PLAINTEXT_LEN + 1]),
            Err(Error::Malformed)
        ));
    }
}
