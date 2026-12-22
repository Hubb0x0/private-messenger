//! Sessions 1-à-1 chiffrées de bout en bout avec libsignal (PQXDH + Double Ratchet).
//!
//! Aucune primitive cryptographique n'est implémentée ici : ce module ne fait qu'orchestrer libsignal.
//! Les contacts sont désignés par un [`ContactId`] aléatoire **local**, jamais transmis.
//!
//! Format filaire d'un message chiffré : `[type u8] || message libsignal sérialisé`, avec
//! `type = 1` (PreKey, premier message d'une session) ou `type = 2` (Signal). Taille totale bornée par
//! [`MAX_WIRE_LEN`].

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_protocol::{
    CiphertextMessage, DeviceId, Fingerprint, GenericSignedPreKey, IdentityKey, IdentityKeyStore,
    KeyPair, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyRecord, PreKeySignalMessage,
    PreKeyStore, ProtocolAddress, ScannableFingerprint, SignalMessage, SignalProtocolError,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem, message_decrypt, message_encrypt,
    process_prekey_bundle,
};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, SeedableRng, TryRngCore};

use crate::bundle::{FINGERPRINT_LEN, PublicKeyBundle, identity_fingerprint};
use crate::contact_keys::{Identities, Sessions};
use crate::error::{Error, Result};
use crate::prekeys::{KyberStore, OneTimeStore, SignedStore};
use crate::secrets::Identity;
use crate::snapshot::{Reader, Writer};

/// Taille maximale d'un message chiffré sur le réseau (octets).
pub const MAX_WIRE_LEN: usize = 16 * 1024;
/// Taille maximale d'un texte clair chiffré par [`Client::encrypt`] (octets).
pub const MAX_PLAINTEXT_LEN: usize = 12 * 1024;

const WIRE_PREKEY: u8 = 1;
const WIRE_SIGNAL: u8 = 2;
/// Taille d'un [`ContactId`].
pub const CONTACT_ID_LEN: usize = 16;
/// Paramètres du numéro de sécurité : version et itérations de Signal. L'identifiant est une constante :
/// sans identifiant global, le numéro ne dépend que des deux clés d'identité.
const FINGERPRINT_VERSION: u32 = 2;
const FINGERPRINT_ITERATIONS: u32 = 5200;
const FINGERPRINT_ID: &[u8] = b"pm-v1";
/// Taille maximale acceptée pour le contenu d'un QR de vérification scanné.
pub const MAX_SCANNED_LEN: usize = 1024;

/// Niveau de confiance dans la clé d'identité d'un contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Numéro de sécurité non comparé (ou clé changée depuis la dernière vérification).
    Unverified,
    /// Numéro de sécurité vérifié (QR scanné) pour la clé actuelle.
    Verified,
}

/// Numéro de sécurité d'une conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyNumber {
    displayable: String,
    scannable: Vec<u8>,
}

impl SafetyNumber {
    /// Numéro à comparer visuellement (60 chiffres), identique chez les deux contacts.
    pub fn displayable(&self) -> &str {
        &self.displayable
    }

    /// Contenu du QR de vérification à faire scanner par le contact.
    pub fn scannable(&self) -> &[u8] {
        &self.scannable
    }
}

/// État de confiance local d'un contact.
#[derive(Default)]
struct ContactState {
    verified: bool,
    /// Alerte visible : la clé a changé (ou un changement a été refusé) depuis la dernière vérification.
    changed: bool,
    /// Nouvelle clé reçue et refusée, en attente d'acceptation explicite.
    pending: Option<IdentityKey>,
}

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

    /// Octets de l'identifiant (pour le coffre local uniquement ; jamais transmis).
    pub fn as_bytes(&self) -> &[u8; CONTACT_ID_LEN] {
        &self.0
    }

    /// Reconstruit un identifiant lu dans le coffre local.
    pub fn from_bytes(bytes: [u8; CONTACT_ID_LEN]) -> Self {
        Self(bytes)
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
    identity_store: Identities,
    session_store: Sessions,
    one_time: OneTimeStore,
    signed: SignedStore,
    kyber: KyberStore,
    local: ProtocolAddress,
    rng: StdRng,
    contacts: HashMap<ContactId, ContactState>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client(<masqué>)")
    }
}

impl Client {
    /// Crée un client à partir de l'identité de l'utilisateur.
    pub fn new(identity: &Identity) -> Result<Self> {
        let identity = identity.key_pair()?;
        let mut rng = StdRng::try_from_os_rng().map_err(|_| Error::Crypto)?;
        // Identifiant d'enregistrement libsignal : local, aléatoire, jamais publié hors des bundles.
        let registration_id = rng.random_range(1..=16380);
        Ok(Self {
            identity_store: Identities::new(identity, registration_id),
            session_store: Sessions::default(),
            one_time: OneTimeStore::default(),
            signed: SignedStore::default(),
            kyber: KyberStore::default(),
            local: ProtocolAddress::new("local".to_owned(), device_id()?),
            rng,
            contacts: HashMap::new(),
        })
    }

    /// Instantané de l'état (coffre local uniquement ; la paire de clés d'identité vient du coffre).
    pub(crate) fn write_state(&self, w: &mut Writer) -> Result<()> {
        self.identity_store.write(w)?;
        self.session_store.write(w)?;
        crate::prekeys::write_all(w, &self.one_time, &self.signed, &self.kyber)?;
        w.len(self.contacts.len())?;
        for (id, state) in &self.contacts {
            w.raw(id.as_bytes());
            w.bool(state.verified);
            w.bool(state.changed);
            match &state.pending {
                None => w.u8(0),
                Some(key) => {
                    w.u8(1);
                    w.bytes(&key.serialize())?;
                }
            }
        }
        Ok(())
    }

    /// Relit l'état écrit par [`Client::write_state`] pour l'identité donnée.
    pub(crate) fn read_state(identity: &Identity, r: &mut Reader<'_>) -> Result<Self> {
        let key_pair = identity.key_pair()?;
        let identity_store = Identities::read(r, key_pair)?;
        let session_store = Sessions::read(r)?;
        let (one_time, signed, kyber) = crate::prekeys::read_all(r)?;
        let mut contacts = HashMap::new();
        for _ in 0..r.count()? {
            let id = ContactId(r.array()?);
            let verified = r.bool()?;
            let changed = r.bool()?;
            let pending = match r.u8()? {
                0 => None,
                1 => Some(IdentityKey::decode(r.bytes()?).map_err(|_| Error::Corrupted)?),
                _ => return Err(Error::Corrupted),
            };
            let state = ContactState {
                verified,
                changed,
                pending,
            };
            if contacts.insert(id, state).is_some() {
                return Err(Error::Corrupted);
            }
        }
        Ok(Self {
            identity_store,
            session_store,
            one_time,
            signed,
            kyber,
            local: ProtocolAddress::new("local".to_owned(), device_id()?),
            rng: StdRng::try_from_os_rng().map_err(|_| Error::Crypto)?,
            contacts,
        })
    }

    /// Génère un bundle de pré-clés neuf (pré-clé unique, pré-clé signée, pré-clé Kyber1024) et
    /// conserve les parties privées. Un bundle est destiné à une seule invitation ; seules ses parties
    /// publiques sont renvoyées (règle A2).
    pub fn prekey_bundle(&mut self) -> Result<PublicKeyBundle> {
        let identity = run(self.identity_store.get_identity_key_pair())?.map_err(map_err)?;
        let registration_id =
            run(self.identity_store.get_local_registration_id())?.map_err(map_err)?;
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

        run(self.one_time.save_pre_key(
            pre_key_id.into(),
            &PreKeyRecord::new(pre_key_id.into(), &pre_key),
        ))?
        .map_err(map_err)?;
        run(self.signed.save_signed_pre_key(
            signed_id.into(),
            &SignedPreKeyRecord::new(signed_id.into(), now, &signed, &signed_sig),
        ))?
        .map_err(map_err)?;
        run(self.kyber.save_kyber_pre_key(
            kyber_id.into(),
            &KyberPreKeyRecord::new(kyber_id.into(), now, &kyber, &kyber_sig),
        ))?
        .map_err(map_err)?;
        PublicKeyBundle::from_libsignal(&bundle)
    }

    /// Efface toutes les pré-clés privées d'un bundle (invitation expirée ou abandonnée).
    pub fn discard_bundle(&mut self, bundle: &PublicKeyBundle) -> Result<()> {
        let ids = bundle.ids()?;
        self.one_time.remove(ids.one_time);
        self.signed.remove(ids.signed);
        self.kyber.remove(ids.kyber);
        Ok(())
    }

    /// Règle B7 : efface toute pré-clé privée qui n'appartient à aucun des lots donnés (ceux des
    /// invitations encore en attente). Il n'existe pas de pré-clé signée durable : chacune naît avec
    /// une invitation et disparaît avec elle ; ce balayage garantit qu'aucune ne reste en dehors.
    pub(crate) fn retain_bundles(&mut self, bundles: &[&PublicKeyBundle]) -> Result<()> {
        let mut ids = Vec::new();
        for bundle in bundles {
            ids.push(bundle.ids()?);
        }
        self.one_time
            .retain(|id| ids.iter().any(|i| i.one_time == id));
        self.signed.retain(|id| ids.iter().any(|i| i.signed == id));
        self.kyber.retain(|id| ids.iter().any(|i| i.kyber == id));
        Ok(())
    }

    /// Nombre de pré-clés privées encore conservées (uniques, signées et Kyber). Sert à vérifier
    /// qu'aucune pré-clé consommée ou abandonnée ne subsiste.
    pub fn stored_prekeys(&self) -> usize {
        self.one_time
            .len()
            .saturating_add(self.signed.len())
            .saturating_add(self.kyber.len())
    }

    /// Établit une session (PQXDH) avec le contact à partir de son bundle. Refuse un bundle dont la clé
    /// d'identité diffère de celle déjà connue pour ce contact.
    pub fn start_session(&mut self, contact: &ContactId, bundle: &PublicKeyBundle) -> Result<()> {
        let bundle = &bundle.to_libsignal()?;
        let remote = contact.address()?;
        let now = SystemTime::now();
        let result = run(process_prekey_bundle(
            &remote,
            &self.local,
            &mut self.session_store,
            &mut self.identity_store,
            bundle,
            now,
            &mut self.rng,
        ))?
        .map_err(map_err);
        match result {
            Ok(()) => {
                self.contacts.entry(contact.clone()).or_default();
                Ok(())
            }
            Err(Error::IdentityChanged) => {
                let key = *bundle.identity_key().map_err(|_| Error::Malformed)?;
                self.record_identity_change(contact, key);
                Err(Error::IdentityChanged)
            }
            Err(e) => Err(e),
        }
    }

    /// Chiffre un message pour le contact. Refusé ([`Error::IdentityChanged`]) tant qu'un changement de
    /// clé du contact attend une validation explicite (règle C9) : voir
    /// [`Client::accept_identity_change`].
    pub fn encrypt(&mut self, contact: &ContactId, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Malformed);
        }
        if self
            .contacts
            .get(contact)
            .is_some_and(|s| s.pending.is_some())
        {
            return Err(Error::IdentityChanged);
        }
        let remote = contact.address()?;
        let msg = run(message_encrypt(
            plaintext,
            &remote,
            &self.local,
            &mut self.session_store,
            &mut self.identity_store,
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

    /// Vrai si `wire` est un message `PreKey` qui vise des pré-clés encore détenues **autres** que
    /// celles de `own` (le bundle de l'invitation du contact qui le reçoit, s'il en a encore un). Les
    /// pré-clés de l'appareil sont communes à toutes les invitations en attente : sans ce contrôle,
    /// une demande préparée pour une invitation se déchiffrerait dans la file d'une autre (relevé par
    /// le modèle formel, `formal/README.md`). Aucun calcul cryptographique : comparaison d'identifiants.
    pub fn targets_foreign_prekeys(&self, wire: &[u8], own: Option<&PublicKeyBundle>) -> bool {
        let Ok(WireKind::PreKey) = parse_wire(wire) else {
            return false;
        };
        let Some(Ok(m)) = wire.get(1..).map(PreKeySignalMessage::try_from) else {
            return false;
        };
        let (signed, kyber) = (m.signed_pre_key_id(), m.kyber_pre_key_id());
        let live = self.signed.contains(signed) && kyber.is_some_and(|k| self.kyber.contains(k));
        if !live {
            return false;
        }
        let own_ids = own
            .and_then(|b| b.to_libsignal().ok())
            .and_then(|b| Some((b.signed_pre_key_id().ok()?, b.kyber_pre_key_id().ok()?)));
        own_ids != kyber.map(|k| (signed, k))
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
        // Nouvelle identité proposée par un message `PreKey`, retenue seulement s'il vise des pré-clés que
        // nous détenons encore : libsignal contrôle la confiance de l'identité avant tout calcul, et un
        // message forgé à partir d'un bundle déjà consommé ne doit pas lever d'alerte de changement ni
        // bloquer l'envoi (red team RT-09). Une vraie nouvelle session passe forcément par un bundle
        // encore valide (nouvelle invitation).
        let offered_identity = match &msg {
            CiphertextMessage::PreKeySignalMessage(m)
                if self.signed.contains(m.signed_pre_key_id())
                    && m.kyber_pre_key_id().is_some_and(|k| self.kyber.contains(k)) =>
            {
                Some(*m.identity_key())
            }
            _ => None,
        };
        let remote = contact.address()?;
        let result = run(message_decrypt(
            &msg,
            &remote,
            &self.local,
            &mut self.session_store,
            &mut self.identity_store,
            &mut self.one_time,
            &self.signed,
            &mut self.kyber,
            &mut self.rng,
        ))?
        .map_err(|e| match map_err(e) {
            Error::IdentityChanged => Error::IdentityChanged,
            _ => Error::Decryption,
        });
        // Bundle consommé : sa pré-clé signée est effacée à son tour (règle B6).
        for signed in self.kyber.take_spent_signed() {
            self.signed.remove(signed);
        }
        match (result, offered_identity) {
            (Ok(plain), _) => {
                self.contacts.entry(contact.clone()).or_default();
                Ok(plain)
            }
            (Err(Error::IdentityChanged), Some(key)) => {
                self.record_identity_change(contact, key);
                Err(Error::IdentityChanged)
            }
            (Err(Error::IdentityChanged), None) => Err(Error::Decryption),
            (Err(e), _) => Err(e),
        }
    }

    /// Numéro de sécurité de la conversation, pour la clé d'identité **actuellement de confiance**.
    pub fn safety_number(&self, contact: &ContactId) -> Result<SafetyNumber> {
        let remote = self.trusted_identity(contact)?;
        self.fingerprint(&remote)
    }

    /// Vrai si `scanned` a la forme d'un QR de vérification (taille bornée, format libsignal) ; ne
    /// calcule aucune empreinte et ne touche à aucun état.
    pub fn is_verification_code(scanned: &[u8]) -> bool {
        scanned.len() <= MAX_SCANNED_LEN && ScannableFingerprint::deserialize(scanned).is_ok()
    }

    /// Compare le QR scanné chez le contact (en temps constant, via libsignal). En cas d'égalité, le
    /// contact devient vérifié et l'alerte de changement est levée.
    pub fn verify_scanned(&mut self, contact: &ContactId, scanned: &[u8]) -> Result<bool> {
        if scanned.len() > MAX_SCANNED_LEN {
            return Err(Error::Malformed);
        }
        // Validation du format avant le calcul coûteux de l'empreinte (2 × 5 200 SHA-512).
        ScannableFingerprint::deserialize(scanned).map_err(|_| Error::Malformed)?;
        let remote = self.trusted_identity(contact)?;
        let ours = self.fingerprint_raw(&remote)?;
        let same = ours
            .scannable
            .compare(scanned)
            .map_err(|_| Error::Malformed)?;
        if same {
            let state = self.contacts.entry(contact.clone()).or_default();
            state.verified = true;
            state.changed = false;
        }
        Ok(same)
    }

    /// Empreinte de notre propre clé d'identité (affichée avec une invitation, pour comparaison).
    pub fn own_fingerprint(&self) -> Result<[u8; FINGERPRINT_LEN]> {
        let local = run(self.identity_store.get_identity_key_pair())?.map_err(map_err)?;
        Ok(identity_fingerprint(local.identity_key()))
    }

    /// Empreinte de la clé d'identité actuellement de confiance pour ce contact (règle C11).
    pub fn identity_fingerprint(&self, contact: &ContactId) -> Result<[u8; FINGERPRINT_LEN]> {
        Ok(identity_fingerprint(&self.trusted_identity(contact)?))
    }

    /// Niveau de confiance dans la clé du contact.
    pub fn trust(&self, contact: &ContactId) -> Result<Trust> {
        self.trusted_identity(contact)?;
        Ok(match self.contacts.get(contact) {
            Some(s) if s.verified => Trust::Verified,
            _ => Trust::Unverified,
        })
    }

    /// Vrai si la clé du contact a changé (ou si un changement a été refusé) depuis la dernière
    /// vérification : l'application doit afficher une alerte visible.
    pub fn identity_changed(&self, contact: &ContactId) -> Result<bool> {
        self.trusted_identity(contact)?;
        Ok(self.contacts.get(contact).is_some_and(|s| s.changed))
    }

    /// Numéro de sécurité qu'aurait la conversation avec la nouvelle clé en attente, s'il y en a une.
    pub fn pending_identity_change(&self, contact: &ContactId) -> Result<Option<SafetyNumber>> {
        self.trusted_identity(contact)?;
        match self.contacts.get(contact).and_then(|s| s.pending) {
            Some(key) => Ok(Some(self.fingerprint(&key)?)),
            None => Ok(None),
        }
    }

    /// Accepte explicitement la nouvelle clé en attente : elle remplace l'ancienne, le contact redevient
    /// « non vérifié » et l'alerte reste levée jusqu'à une nouvelle vérification.
    pub fn accept_identity_change(&mut self, contact: &ContactId) -> Result<()> {
        let state = self.contacts.get_mut(contact).ok_or(Error::NoSession)?;
        let key = state.pending.take().ok_or(Error::NoPendingChange)?;
        state.verified = false;
        state.changed = true;
        let remote = contact.address()?;
        run(self.identity_store.save_identity(&remote, &key))?.map_err(map_err)?;
        Ok(())
    }

    /// Oublie un contact : session (octets écrasés) et clé d'identité mémorisée sont supprimées (`crate::contact_keys`).
    pub fn forget(&mut self, contact: &ContactId) -> Result<()> {
        let remote = contact.address()?;
        self.session_store.remove(&remote);
        self.identity_store.remove(&remote);
        self.contacts.remove(contact);
        Ok(())
    }

    fn record_identity_change(&mut self, contact: &ContactId, key: IdentityKey) {
        let state = self.contacts.entry(contact.clone()).or_default();
        state.pending = Some(key);
        state.verified = false;
        state.changed = true;
    }

    fn trusted_identity(&self, contact: &ContactId) -> Result<IdentityKey> {
        let remote = contact.address()?;
        run(self.identity_store.get_identity(&remote))?
            .map_err(map_err)?
            .ok_or(Error::NoSession)
    }

    fn fingerprint_raw(&self, remote: &IdentityKey) -> Result<Fingerprint> {
        let local = run(self.identity_store.get_identity_key_pair())?.map_err(map_err)?;
        Fingerprint::new(
            FINGERPRINT_VERSION,
            FINGERPRINT_ITERATIONS,
            FINGERPRINT_ID,
            local.identity_key(),
            FINGERPRINT_ID,
            remote,
        )
        .map_err(|_| Error::Crypto)
    }

    fn fingerprint(&self, remote: &IdentityKey) -> Result<SafetyNumber> {
        let f = self.fingerprint_raw(remote)?;
        Ok(SafetyNumber {
            displayable: f.display_string().map_err(|_| Error::Crypto)?,
            scannable: f.scannable.serialize().map_err(|_| Error::Crypto)?,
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
    fn forgetting_a_contact_erases_its_session_and_identity_key() {
        let new = || Client::new(&Identity::generate().unwrap()).unwrap();
        let (mut alice, mut bob) = (new(), new());
        let (b, other) = (ContactId::random().unwrap(), ContactId::random().unwrap());
        let bundle = bob.prekey_bundle().unwrap();
        alice.start_session(&b, &bundle).unwrap();
        let bundle = bob.prekey_bundle().unwrap();
        alice.start_session(&other, &bundle).unwrap();
        alice.encrypt(&b, b"x").unwrap();
        assert_eq!(alice.session_store.len(), 2);
        assert_eq!(alice.identity_store.len(), 2);
        alice.forget(&b).unwrap();
        assert_eq!(alice.session_store.len(), 1, "seule l'autre session reste");
        assert_eq!(alice.identity_store.len(), 1);
        assert!(matches!(alice.encrypt(&b, b"x"), Err(Error::NoSession)));
        assert!(matches!(alice.safety_number(&b), Err(Error::NoSession)));
        assert!(alice.encrypt(&other, b"x").is_ok());
    }

    /// Une demande ne vise une autre invitation que si ses **deux** pré-clés sont encore détenues ; une
    /// demande tardive, dont une pré-clé a disparu, suit le chemin ordinaire (échec du déchiffrement).
    #[test]
    fn a_request_missing_one_prekey_does_not_target_another_invitation() {
        let new = || Client::new(&Identity::generate().unwrap()).unwrap();
        let (mut alice, mut bob) = (new(), new());
        let id = ContactId::random().unwrap();
        let bundle = bob.prekey_bundle().unwrap();
        alice.start_session(&id, &bundle).unwrap();
        let wire = alice.encrypt(&id, b"x").unwrap();
        assert!(bob.targets_foreign_prekeys(&wire, None));
        assert!(!bob.targets_foreign_prekeys(&wire, Some(&bundle)));
        bob.kyber.remove(bundle.ids().unwrap().kyber);
        assert!(!bob.targets_foreign_prekeys(&wire, None));
    }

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
        let mut c = Client::new(&Identity::generate().unwrap()).unwrap();
        let id = ContactId::random().unwrap();
        assert!(matches!(
            c.encrypt(&id, &vec![0; MAX_PLAINTEXT_LEN + 1]),
            Err(Error::Malformed)
        ));
    }
}
