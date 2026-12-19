//! Groupes MLS (RFC 9420, OpenMLS) — tâche 18, PROTOCOL §8.
//!
//! - **Clés de groupe** : uniquement MLS (règle C10) ; suite hybride post-quantique
//!   `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (ML-KEM-768 + X25519, RustCrypto). Tout message
//!   MLS est chiffré (`PrivateMessage`, y compris les commits).
//! - **Administrateur** : le créateur (feuille 0) est le seul à valider des commits (ajout, retrait,
//!   rotation des clés) ; un commit d'un autre membre est ignoré. Cela évite aussi les bifurcations
//!   d'époque sans serveur d'ordonnancement.
//! - **Consentement** : on n'entre dans un groupe qu'avec une clé de groupe (`KeyPackage`) que l'on a
//!   soi-même partagée avec l'administrateur ([`Messenger::share_key_package`]).
//! - **Transport** : chaque membre a, par groupe, une boîte (file) dont l'adresse, la clé de file et la
//!   clé d'envoi partagée sont dans l'extension de sa feuille MLS (« carte de membre »), connue des seuls
//!   membres. Un message MLS est découpé en blocs déposés dans la boîte de chaque autre membre : le relais
//!   ne voit que des blobs de taille fixe, déposés sous une clé d'envoi commune à tout le groupe ; il
//!   n'apprend ni la liste ni la taille du groupe, ni qui écrit.
//! - Messages d'une époque pas encore connue gardés de côté (bornés) ; dépôts échoués faute de réseau
//!   réessayés à la relève suivante (bornés).

use std::collections::HashMap;

use crate::mls_storage::{MlsProvider, SafeStorage};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialWithKey, Extension, ExtensionType,
    Extensions, GroupId as MlsGroupId, KeyPackage, KeyPackageIn, KeyPackageRef, LeafNode,
    LeafNodeIndex, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage,
    ProtocolVersion, Sender, StagedWelcome, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::StorageProvider as _;
use pm_proto::{AuthKey, Command, Response, SendId};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::message::{AppMessage, Body};
use crate::messenger::{
    Event, MAX_BLOBS_PER_POLL, Messenger, RecvQueue, RelayAddress, RelayLink, create_queue,
    delete_queue, expect_ok,
};
use crate::queue::{MAX_BLOB_PAYLOAD, open_blob, seal_blob};
use crate::secrets::QueueKey;
use crate::session::{CONTACT_ID_LEN, ContactId};
use crate::snapshot::{Reader as SnapReader, Writer};

/// Suite MLS des groupes (hybride ML-KEM-768 + X25519).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// Nombre maximal de membres d'un groupe (taille des messages MLS bornée).
pub const MAX_GROUP_MEMBERS: usize = 32;
/// Longueur maximale (octets UTF-8) du nom affiché d'un membre.
pub const MAX_MEMBER_NAME_LEN: usize = 64;
/// Clés de groupe partagées en attente d'une invitation (au-delà, la plus ancienne est détruite).
pub const MAX_PENDING_JOINS: usize = 4;

/// Type d'extension de feuille privé (plage 0xF000–0xFFFF de la RFC 9420) : carte de membre.
const MEMBER_EXTENSION: u16 = 0xF0A1;
const CARD_VERSION: u8 = 1;
/// Longueur d'un identifiant de groupe.
pub const GROUP_ID_LEN: usize = 16;
const SEED_LEN: usize = 32;
const KEY_LEN: usize = 32;
const MAX_PAST_EPOCHS: usize = 3;
/// Blocs : `[genre][id 16][indice][nombre][données]` ; genre 1 = données, 0 = factice.
const FRAME_DATA: u8 = 1;
const FRAME_NOISE: u8 = 0;
const FRAME_HEADER: usize = 1 + 16 + 1 + 1;
const FRAME_CAPACITY: usize = MAX_BLOB_PAYLOAD - FRAME_HEADER;
/// Blocs au plus par message MLS (puissance de deux : les rafales sont arrondies à une puissance de deux).
const MAX_FRAMES: usize = 8;
const MAX_PARTIALS: usize = 8;
const MAX_EARLY: usize = 32;
const MAX_OUTBOX: usize = 256;
/// Nombre maximal de groupes relus d'un instantané (garde-fou).
const MAX_GROUPS: usize = 4096;

/// Identifiant d'un groupe (identifiant MLS aléatoire, commun aux membres, jamais envoyé au relais).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GroupId([u8; GROUP_ID_LEN]);

impl GroupId {
    /// Octets de l'identifiant (identifiant de groupe MLS, aléatoire ; pour l'application locale).
    pub fn as_bytes(&self) -> &[u8; GROUP_ID_LEN] {
        &self.0
    }

    /// Reconstruit un identifiant (fourni par l'application locale).
    pub fn from_bytes(bytes: [u8; GROUP_ID_LEN]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for GroupId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupId(<masqué>)")
    }
}

/// Membre d'un groupe tel qu'affiché.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    /// Indice de feuille MLS (expéditeur des [`Event::GroupMessage`]).
    pub index: u32,
    /// Nom choisi par le membre lui-même (non vérifié).
    pub name: String,
    /// Administrateur du groupe.
    pub admin: bool,
    /// L'utilisateur lui-même.
    pub me: bool,
}

/// Carte de membre : sa boîte de groupe et son nom affiché, dans l'extension de sa feuille.
#[derive(Clone)]
pub(crate) struct MemberCard {
    relay: RelayAddress,
    send_id: SendId,
    queue_key: QueueKey,
    sender_seed: Zeroizing<[u8; SEED_LEN]>,
    name: String,
}

impl MemberCard {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let relay = self.relay.as_str().as_bytes();
        let mut out = Zeroizing::new(Vec::new());
        out.push(CARD_VERSION);
        out.push(u8::try_from(relay.len()).map_err(|_| Error::InvalidParams)?);
        out.extend_from_slice(relay);
        out.extend_from_slice(self.send_id.as_bytes());
        out.extend_from_slice(self.queue_key.expose());
        out.extend_from_slice(&*self.sender_seed);
        out.push(u8::try_from(self.name.len()).map_err(|_| Error::InvalidParams)?);
        out.extend_from_slice(self.name.as_bytes());
        Ok(out)
    }

    /// Lecture stricte (contenu fourni par un autre membre ou par un contact).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != CARD_VERSION {
            return Err(Error::Malformed);
        }
        let relay_len = usize::from(r.u8()?);
        let relay = std::str::from_utf8(r.take(relay_len)?).map_err(|_| Error::Malformed)?;
        let relay = RelayAddress::new(relay).map_err(|_| Error::Malformed)?;
        let send_id = SendId::from_bytes(r.array()?);
        let queue_key = QueueKey::from_bytes(&r.array::<KEY_LEN>()?);
        let sender_seed = Zeroizing::new(r.array::<SEED_LEN>()?);
        let name_len = usize::from(r.u8()?);
        let name = std::str::from_utf8(r.take(name_len)?).map_err(|_| Error::Malformed)?;
        check_name(name).map_err(|_| Error::Malformed)?;
        if !r.0.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            relay,
            send_id,
            queue_key,
            sender_seed,
            name: name.to_owned(),
        })
    }

    fn extensions(&self) -> Result<Extensions<LeafNode>> {
        let ext = Extension::Unknown(MEMBER_EXTENSION, UnknownExtension(self.encode()?.to_vec()));
        Extensions::single(ext).map_err(|_| Error::Crypto)
    }

    fn of_leaf(leaf: &LeafNode) -> Option<Self> {
        let ext = leaf.extensions().unknown(MEMBER_EXTENSION)?;
        Self::parse(&ext.0).ok()
    }
}

impl std::fmt::Debug for MemberCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberCard(<masqué>)")
    }
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_MEMBER_NAME_LEN || name.chars().any(char::is_control) {
        return Err(Error::InvalidParams);
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }
}

/// Bloc reçu dans une boîte de groupe.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    /// Bloc factice (rafale arrondie).
    Noise,
    /// Bloc de données d'un message MLS.
    Data {
        id: [u8; 16],
        index: usize,
        count: usize,
        data: &'a [u8],
    },
}

/// Découpe un message MLS en blocs, complétés par des blocs factices jusqu'à une puissance de deux.
pub(crate) fn split_frames(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.is_empty() {
        return Err(Error::InvalidParams);
    }
    let parts: Vec<&[u8]> = bytes.chunks(FRAME_CAPACITY).collect();
    if parts.len() > MAX_FRAMES {
        return Err(Error::GroupFull);
    }
    let count = u8::try_from(parts.len()).map_err(|_| Error::InvalidParams)?;
    let mut id = [0u8; 16];
    OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Crypto)?;
    let mut frames = Vec::new();
    for (index, data) in parts.into_iter().enumerate() {
        let mut f = Vec::with_capacity(FRAME_HEADER.saturating_add(data.len()));
        f.push(FRAME_DATA);
        f.extend_from_slice(&id);
        f.push(u8::try_from(index).map_err(|_| Error::InvalidParams)?);
        f.push(count);
        f.extend_from_slice(data);
        frames.push(f);
    }
    let target = frames
        .len()
        .checked_next_power_of_two()
        .unwrap_or(MAX_FRAMES);
    while frames.len() < target {
        frames.push(vec![FRAME_NOISE]);
    }
    Ok(frames)
}

/// Lecture stricte d'un bloc.
pub(crate) fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    let mut r = Reader(bytes);
    match r.u8()? {
        FRAME_NOISE if r.0.is_empty() => Ok(Frame::Noise),
        FRAME_DATA => {
            let id = r.array()?;
            let index = usize::from(r.u8()?);
            let count = usize::from(r.u8()?);
            let data = r.0;
            if count == 0
                || count > MAX_FRAMES
                || index >= count
                || data.is_empty()
                || data.len() > FRAME_CAPACITY
            {
                return Err(Error::Malformed);
            }
            Ok(Frame::Data {
                id,
                index,
                count,
                data,
            })
        }
        _ => Err(Error::Malformed),
    }
}

/// Message MLS en cours de réassemblage.
struct Partial {
    id: [u8; 16],
    parts: Vec<Option<Vec<u8>>>,
}

/// Réassemblage borné des blocs d'une boîte (plusieurs expéditeurs entrelacés).
#[derive(Default)]
pub(crate) struct Reassembly(Vec<Partial>);

impl Reassembly {
    /// Ajoute un bloc ; renvoie le message complet quand tous ses blocs sont arrivés.
    pub(crate) fn push(&mut self, frame: Frame<'_>) -> Option<Vec<u8>> {
        let Frame::Data {
            id,
            index,
            count,
            data,
        } = frame
        else {
            return None;
        };
        let pos = match self.0.iter().position(|p| p.id == id) {
            Some(pos) => pos,
            None => {
                if self.0.len() >= MAX_PARTIALS {
                    self.0.remove(0);
                }
                self.0.push(Partial {
                    id,
                    parts: vec![None; count],
                });
                self.0.len().checked_sub(1)?
            }
        };
        let partial = self.0.get_mut(pos)?;
        if partial.parts.len() != count {
            // Incohérence : le message est abandonné.
            self.0.remove(pos);
            return None;
        }
        *partial.parts.get_mut(index)? = Some(data.to_vec());
        if partial.parts.iter().any(Option::is_none) {
            return None;
        }
        let done = self.0.remove(pos);
        Some(done.parts.into_iter().flatten().flatten().collect())
    }
}

impl Reassembly {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.len(self.0.len())?;
        for p in &self.0 {
            w.raw(&p.id);
            w.len(p.parts.len())?;
            for part in &p.parts {
                match part {
                    None => w.u8(0),
                    Some(b) => {
                        w.u8(1);
                        w.bytes(b)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn read(r: &mut SnapReader<'_>) -> Result<Self> {
        let n = r.count()?;
        if n > MAX_PARTIALS {
            return Err(Error::Corrupted);
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let id = r.array()?;
            let count = r.count()?;
            if count == 0 || count > MAX_FRAMES {
                return Err(Error::Corrupted);
            }
            let mut parts = Vec::new();
            for _ in 0..count {
                parts.push(match r.u8()? {
                    0 => None,
                    1 => {
                        let b = r.bytes()?;
                        if b.is_empty() || b.len() > FRAME_CAPACITY {
                            return Err(Error::Corrupted);
                        }
                        Some(b.to_vec())
                    }
                    _ => return Err(Error::Corrupted),
                });
            }
            out.push(Partial { id, parts });
        }
        Ok(Self(out))
    }
}

fn write_list(w: &mut Writer, list: &[Vec<u8>]) -> Result<()> {
    w.len(list.len())?;
    list.iter().try_for_each(|b| w.bytes(b))
}

fn read_list(r: &mut SnapReader<'_>, max: usize) -> Result<Vec<Vec<u8>>> {
    let n = r.count()?;
    if n > max {
        return Err(Error::Corrupted);
    }
    (0..n).map(|_| Ok(r.bytes()?.to_vec())).collect()
}

/// Écrit une clé de signature MLS : passe par un magasin OpenMLS temporaire (seule façon d'obtenir sa
/// forme sérialisée), aussitôt détruit.
fn write_signer(w: &mut Writer, signer: &SignatureKeyPair) -> Result<()> {
    let tmp = SafeStorage::default();
    signer.store(&tmp).map_err(|_| Error::Crypto)?;
    w.bytes(signer.public())?;
    write_storage(w, &tmp)
}

fn read_signer(r: &mut SnapReader<'_>) -> Result<SignatureKeyPair> {
    let public = r.bytes()?.to_vec();
    let tmp = SafeStorage::default();
    read_storage(r, &tmp)?;
    SignatureKeyPair::read(&tmp, &public, CIPHERSUITE.signature_algorithm()).ok_or(Error::Corrupted)
}

fn write_storage(w: &mut Writer, storage: &SafeStorage) -> Result<()> {
    let values = storage.values.read().map_err(|_| Error::Crypto)?;
    w.len(values.len())?;
    for (k, v) in values.iter() {
        w.bytes(k)?;
        w.bytes(v)?;
    }
    Ok(())
}

fn read_storage(r: &mut SnapReader<'_>, storage: &SafeStorage) -> Result<()> {
    let mut values = storage.values.write().map_err(|_| Error::Crypto)?;
    for _ in 0..r.count()? {
        let k = r.bytes()?.to_vec();
        let v = r.bytes()?.to_vec();
        if values.insert(k, zeroize::Zeroizing::new(v)).is_some() {
            return Err(Error::Corrupted);
        }
    }
    Ok(())
}

/// Lecteur public des blocs d'une boîte de groupe : la même lecture stricte et le même réassemblage
/// borné que la relève, exposés pour le fuzzing et les auditeurs (voir docs/FEATURES.md). Ne fait
/// rien d'autre que décoder.
#[derive(Default)]
pub struct FrameReader(Reassembly);

impl FrameReader {
    /// Lit un bloc déchiffré ; renvoie le message MLS complet quand tous ses blocs sont arrivés.
    pub fn feed(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.push(parse_frame(frame)?))
    }
}

/// Découpe publique d'un message MLS en blocs (pendant de [`FrameReader`], pour le fuzzing).
pub fn frames_of(message: &[u8]) -> Result<Vec<Vec<u8>>> {
    split_frames(message)
}

/// Vérifie qu'une carte de membre (extension de feuille) est bien formée, sans rien en exposer.
pub fn check_member_card(bytes: &[u8]) -> Result<()> {
    MemberCard::parse(bytes).map(|_| ())
}

/// Dépôt en attente (réseau injoignable).
struct Outgoing {
    card: MemberCard,
    frame: Vec<u8>,
}

/// État local d'un groupe.
struct GroupState {
    mls: MlsGroup,
    signer: SignatureKeyPair,
    inbox: RecvQueue,
    reassembly: Reassembly,
    /// Messages MLS d'une époque future, rejoués après le prochain commit.
    early: Vec<Vec<u8>>,
    outbox: Vec<Outgoing>,
}

/// Clé de groupe partagée, en attente d'une invitation (`Welcome`).
struct PendingJoin {
    inbox: RecvQueue,
    signer: SignatureKeyPair,
    key_package: KeyPackageRef,
    reassembly: Reassembly,
    early: Vec<Vec<u8>>,
}

/// Groupes de l'utilisateur et état MLS.
pub(crate) struct Groups {
    provider: MlsProvider,
    groups: HashMap<GroupId, GroupState>,
    pending: Vec<PendingJoin>,
    /// Clés de groupe reçues, une par contact (la plus récente).
    received: HashMap<ContactId, KeyPackage>,
}

impl Groups {
    pub(crate) fn new() -> Self {
        Self {
            provider: MlsProvider::default(),
            groups: HashMap::new(),
            pending: Vec::new(),
            received: HashMap::new(),
        }
    }

    /// Relais des boîtes de groupe (y compris celles en attente d'une invitation).
    pub(crate) fn mailbox_relays(&self) -> Vec<crate::messenger::RelayAddress> {
        self.groups
            .values()
            .map(|g| g.inbox.relay.clone())
            .chain(self.pending.iter().map(|p| p.inbox.relay.clone()))
            .collect()
    }

    /// Instantané : état MLS (magasin OpenMLS), groupes, clés en attente, clés reçues.
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        write_storage(w, self.provider.storage())?;
        w.len(self.groups.len())?;
        for (id, st) in &self.groups {
            w.raw(&id.0);
            write_signer(w, &st.signer)?;
            st.inbox.write(w)?;
            st.reassembly.write(w)?;
            write_list(w, &st.early)?;
            w.len(st.outbox.len())?;
            for o in &st.outbox {
                w.bytes(&o.card.encode()?)?;
                w.bytes(&o.frame)?;
            }
        }
        w.len(self.pending.len())?;
        for p in &self.pending {
            p.inbox.write(w)?;
            write_signer(w, &p.signer)?;
            w.bytes(
                &p.key_package
                    .tls_serialize_detached()
                    .map_err(|_| Error::Crypto)?,
            )?;
            p.reassembly.write(w)?;
            write_list(w, &p.early)?;
        }
        w.len(self.received.len())?;
        for (contact, kp) in &self.received {
            w.raw(contact.as_bytes());
            w.bytes(&kp.tls_serialize_detached().map_err(|_| Error::Crypto)?)?;
        }
        Ok(())
    }

    /// Relit un instantané écrit par [`Groups::write`].
    pub(crate) fn read(r: &mut SnapReader<'_>) -> Result<Self> {
        let mut out = Self::new();
        read_storage(r, out.provider.storage())?;
        let n = r.count()?;
        if n > MAX_GROUPS {
            return Err(Error::Corrupted);
        }
        for _ in 0..n {
            let id = GroupId(r.array()?);
            let signer = read_signer(r)?;
            let mls = MlsGroup::load(out.provider.storage(), &MlsGroupId::from_slice(&id.0))
                .map_err(|_| Error::Corrupted)?
                .ok_or(Error::Corrupted)?;
            let inbox = RecvQueue::read(r)?;
            let reassembly = Reassembly::read(r)?;
            let early = read_list(r, MAX_EARLY)?;
            let k = r.count()?;
            if k > MAX_OUTBOX {
                return Err(Error::Corrupted);
            }
            let mut outbox = Vec::new();
            for _ in 0..k {
                let card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
                let frame = r.bytes()?.to_vec();
                parse_frame(&frame).map_err(|_| Error::Corrupted)?;
                outbox.push(Outgoing { card, frame });
            }
            let state = GroupState {
                mls,
                signer,
                inbox,
                reassembly,
                early,
                outbox,
            };
            if out.groups.insert(id, state).is_some() {
                return Err(Error::Corrupted);
            }
        }
        let n = r.count()?;
        if n > MAX_PENDING_JOINS {
            return Err(Error::Corrupted);
        }
        for _ in 0..n {
            out.pending.push(PendingJoin {
                inbox: RecvQueue::read(r)?,
                signer: read_signer(r)?,
                key_package: KeyPackageRef::tls_deserialize_exact(r.bytes()?)
                    .map_err(|_| Error::Corrupted)?,
                reassembly: Reassembly::read(r)?,
                early: read_list(r, MAX_EARLY)?,
            });
        }
        for _ in 0..r.count()? {
            let contact = ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?);
            let kp = KeyPackageIn::tls_deserialize_exact(r.bytes()?)
                .map_err(|_| Error::Corrupted)?
                .validate(out.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| Error::Corrupted)?;
            if out.received.insert(contact, kp).is_some() {
                return Err(Error::Corrupted);
            }
        }
        Ok(out)
    }

    /// Oublie la clé de groupe reçue d'un contact supprimé.
    pub(crate) fn forget_contact(&mut self, contact: &ContactId) {
        self.received.remove(contact);
    }

    /// Clé de groupe reçue d'un contact (message de type 12) : validée et conservée, rien d'autre.
    pub(crate) fn on_key_package(&mut self, contact: &ContactId, bytes: &[u8]) -> Option<Event> {
        let kp = KeyPackageIn::tls_deserialize_exact(bytes)
            .ok()?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .ok()?;
        if kp.ciphersuite() != CIPHERSUITE || MemberCard::of_leaf(kp.leaf_node()).is_none() {
            return None;
        }
        self.received.insert(contact.clone(), kp);
        Some(Event::KeyPackageReceived {
            contact: contact.clone(),
        })
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(MEMBER_EXTENSION)]),
        None,
        None,
    )
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// Identité MLS d'une appartenance : clé de signature et identifiant aléatoires, propres à ce groupe
/// (aucun lien entre les groupes d'un même utilisateur, règle 2).
fn new_member_identity() -> Result<(SignatureKeyPair, CredentialWithKey)> {
    let signer =
        SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(|_| Error::Crypto)?;
    let mut id = [0u8; 16];
    OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Crypto)?;
    let credential = CredentialWithKey {
        credential: BasicCredential::new(id.to_vec()).into(),
        signature_key: signer.public().into(),
    };
    Ok((signer, credential))
}

/// Boîte de groupe : file dont la clé d'envoi est partagée avec les membres.
fn create_inbox(
    link: &mut dyn RelayLink,
    relay: &RelayAddress,
    lifetime: pm_proto::QueueLifetime,
    name: &str,
) -> Result<(RecvQueue, MemberCard)> {
    let inbox = create_queue(link, relay, lifetime)?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| Error::Crypto)?;
    let mut copy = *seed;
    let sender = AuthKey::from_seed(&mut copy);
    let registered = expect_ok(link.request(
        relay,
        Command::Key {
            recv_id: inbox.recv_id,
            sender_pub: sender.public(),
        },
        Some(inbox.auth.key()),
    ));
    if let Err(e) = registered {
        let _ = delete_queue(link, &inbox);
        return Err(e);
    }
    let card = MemberCard {
        relay: relay.clone(),
        send_id: inbox.send_id,
        queue_key: inbox.key.clone(),
        sender_seed: seed,
        name: name.to_owned(),
    };
    Ok((inbox, card))
}

/// Dépose un bloc dans la boîte d'un membre.
/// Issue d'un dépôt dans la boîte d'un membre.
enum Deposit {
    /// Accepté par le relais.
    Done,
    /// Refusé définitivement (boîte supprimée : membre parti) : abandonné.
    Gone,
    /// À refaire plus tard : relais injoignable, ou boîte pleine. Une boîte pleine ne doit pas faire
    /// perdre un commit : le membre resterait à l'ancienne époque pour toujours (red team RT-10).
    Later { offline: bool },
}

fn deposit(link: &mut dyn RelayLink, card: &MemberCard, frame: &[u8]) -> Result<Deposit> {
    let blob = seal_blob(&card.queue_key, &card.send_id, frame)?;
    let mut seed = *card.sender_seed;
    let key = AuthKey::from_seed(&mut seed);
    Ok(
        match link.request(
            &card.relay,
            Command::Send {
                send_id: card.send_id,
                blob,
            },
            Some(&key),
        ) {
            Ok(Response::Ok) => Deposit::Done,
            Ok(Response::Err(pm_proto::ErrorCode::Quota)) => Deposit::Later { offline: false },
            Err(Error::Network) => Deposit::Later { offline: true },
            Ok(_) | Err(_) => Deposit::Gone,
        },
    )
}

/// Envoie un message MLS à des membres. Un dépôt refusé (boîte supprimée : membre parti) est ignoré ;
/// un dépôt sur une boîte pleine est mis en attente ; un dépôt impossible faute de réseau est mis en
/// attente et [`Error::Network`] est renvoyé.
fn fan_out(
    link: &mut dyn RelayLink,
    outbox: &mut Vec<Outgoing>,
    cards: &[MemberCard],
    bytes: &[u8],
) -> Result<()> {
    let frames = split_frames(bytes)?;
    let mut offline = false;
    for card in cards {
        for frame in &frames {
            if let Ok(Deposit::Later { offline: now }) = deposit(link, card, frame) {
                offline |= now;
                if outbox.len() >= MAX_OUTBOX {
                    outbox.remove(0);
                }
                outbox.push(Outgoing {
                    card: card.clone(),
                    frame: frame.clone(),
                });
            }
        }
    }
    if offline {
        return Err(Error::Network);
    }
    Ok(())
}

fn member_cards(mls: &MlsGroup, except: &[LeafNodeIndex]) -> Vec<MemberCard> {
    mls.members()
        .filter(|m| !except.contains(&m.index))
        .filter_map(|m| {
            mls.public_group()
                .leaf(m.index)
                .and_then(MemberCard::of_leaf)
        })
        .collect()
}

fn is_admin(mls: &MlsGroup) -> bool {
    mls.own_leaf_index().u32() == 0
}

/// Contenus admis dans un groupe : texte, modification, suppression, sans expiration (l'éphémère et les
/// pièces jointes de groupe ne sont pas encore pris en charge).
fn allowed_in_group(m: &AppMessage) -> bool {
    m.expire_secs() == 0
        && matches!(
            m.body(),
            Body::Text(_) | Body::Edit { .. } | Body::Delete { .. }
        )
}

/// Vérifie l'état d'un groupe rejoint ou modifié : taille bornée, administrateur présent, carte valide
/// pour chaque membre.
fn group_is_sound(mls: &MlsGroup) -> bool {
    let mut count = 0usize;
    for m in mls.members() {
        count = count.saturating_add(1);
        if mls
            .public_group()
            .leaf(m.index)
            .and_then(MemberCard::of_leaf)
            .is_none()
        {
            return false;
        }
    }
    count <= MAX_GROUP_MEMBERS && mls.public_group().leaf(LeafNodeIndex::new(0)).is_some()
}

fn group_id_of(mls: &MlsGroup) -> Option<GroupId> {
    mls.group_id().as_slice().try_into().ok().map(GroupId)
}

impl Messenger {
    /// Partage une clé de groupe avec un contact connecté, pour qu'il puisse ajouter l'utilisateur à un
    /// groupe (consentement explicite). Crée la boîte de groupe sur `relay`. `name` (≤ 64 octets) sera
    /// le nom affiché aux autres membres. Au plus [`MAX_PENDING_JOINS`] clés en attente : la plus
    /// ancienne est alors détruite.
    pub fn share_key_package(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        relay: &RelayAddress,
        name: &str,
    ) -> Result<()> {
        check_name(name)?;
        self.check_ready(contact)?;
        let (inbox, card) = create_inbox(link, relay, self.queue_lifetime(), name)?;
        let result = (|| {
            let (signer, credential) = new_member_identity()?;
            let groups = &mut self.groups;
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(capabilities())
                .leaf_node_extensions(card.extensions()?)
                .build(CIPHERSUITE, &groups.provider, &signer, credential)
                .map_err(|_| Error::Crypto)?;
            let kp = bundle.key_package();
            let bytes = kp.tls_serialize_detached().map_err(|_| Error::Crypto)?;
            let key_package = kp
                .hash_ref(groups.provider.crypto())
                .map_err(|_| Error::Crypto)?;
            Ok::<_, Error>((signer, bytes, key_package))
        })();
        let (signer, bytes, key_package) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = delete_queue(link, &inbox);
                return Err(e);
            }
        };
        let message = AppMessage::new(
            crate::message::MessageId::random()?,
            None,
            0,
            Body::GroupKey(bytes),
        )?;
        if let Err(e) = self.send(link, contact, &message) {
            let _ = delete_queue(link, &inbox);
            let _ = self
                .groups
                .provider
                .storage()
                .delete_key_package(&key_package);
            return Err(e);
        }
        if self.groups.pending.len() >= MAX_PENDING_JOINS {
            let old = self.groups.pending.remove(0);
            let _ = delete_queue(link, &old.inbox);
            let _ = self
                .groups
                .provider
                .storage()
                .delete_key_package(&old.key_package);
        }
        self.groups.pending.push(PendingJoin {
            inbox,
            signer,
            key_package,
            reassembly: Reassembly::default(),
            early: Vec::new(),
        });
        Ok(())
    }

    /// Crée un groupe dont l'utilisateur est l'administrateur, avec sa boîte de groupe sur `relay`.
    pub fn create_group(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        name: &str,
    ) -> Result<GroupId> {
        check_name(name)?;
        let (inbox, card) = create_inbox(link, relay, self.queue_lifetime(), name)?;
        let result = (|| {
            let (signer, credential) = new_member_identity()?;
            let mut raw = [0u8; GROUP_ID_LEN];
            OsRng.try_fill_bytes(&mut raw).map_err(|_| Error::Crypto)?;
            let config = MlsGroupCreateConfig::builder()
                .ciphersuite(CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .capabilities(capabilities())
                .with_leaf_node_extensions(card.extensions()?)
                .map_err(|_| Error::Crypto)?
                .max_past_epochs(MAX_PAST_EPOCHS)
                .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
                .build();
            let mls = MlsGroup::new_with_group_id(
                &self.groups.provider,
                &signer,
                &config,
                MlsGroupId::from_slice(&raw),
                credential,
            )
            .map_err(|_| Error::Crypto)?;
            Ok::<_, Error>((GroupId(raw), mls, signer))
        })();
        let (id, mls, signer) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = delete_queue(link, &inbox);
                return Err(e);
            }
        };
        self.groups.groups.insert(
            id.clone(),
            GroupState {
                mls,
                signer,
                inbox,
                reassembly: Reassembly::default(),
                early: Vec::new(),
                outbox: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Ajoute au groupe le contact qui a partagé une clé de groupe (administrateur seulement). La clé
    /// ne sert qu'une fois. Nouvelle époque : clés du groupe renouvelées.
    pub fn add_member(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        contact: &ContactId,
    ) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        if !is_admin(&state.mls) {
            return Err(Error::NotAdmin);
        }
        if state.mls.members().count() >= MAX_GROUP_MEMBERS {
            return Err(Error::GroupFull);
        }
        let kp = groups.received.remove(contact).ok_or(Error::NotFound)?;
        let newcomer = MemberCard::of_leaf(kp.leaf_node()).ok_or(Error::Malformed)?;
        let existing = member_cards(&state.mls, &[state.mls.own_leaf_index()]);
        let (commit, welcome, _) = state
            .mls
            .add_members(&groups.provider, &state.signer, &[kp])
            .map_err(|_| Error::Crypto)?;
        state
            .mls
            .merge_pending_commit(&groups.provider)
            .map_err(|_| Error::Crypto)?;
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(|_| Error::Crypto)?;
        let commit = commit.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        // Nouvelle époque rendue durable avant tout dépôt (red team RT-11).
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        // L'invitation d'abord : le nouveau membre la reçoit avant tout message de la nouvelle époque.
        let a = fan_out(link, &mut state.outbox, &[newcomer], &welcome);
        let b = fan_out(link, &mut state.outbox, &existing, &commit);
        a.and(b)
    }

    /// Retire un membre (administrateur seulement ; l'administrateur ne peut se retirer lui-même).
    /// Nouvelle époque : le membre retiré ne peut plus rien lire.
    pub fn remove_member(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        index: u32,
    ) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        if !is_admin(&state.mls) {
            return Err(Error::NotAdmin);
        }
        let target = LeafNodeIndex::new(index);
        if target == state.mls.own_leaf_index() {
            return Err(Error::InvalidParams);
        }
        if !state.mls.members().any(|m| m.index == target) {
            return Err(Error::NotFound);
        }
        // Le membre retiré reçoit aussi le commit : il apprend son retrait.
        let recipients = member_cards(&state.mls, &[state.mls.own_leaf_index()]);
        let (commit, _, _) = state
            .mls
            .remove_members(&groups.provider, &state.signer, &[target])
            .map_err(|_| Error::Crypto)?;
        state
            .mls
            .merge_pending_commit(&groups.provider)
            .map_err(|_| Error::Crypto)?;
        let commit = commit.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        fan_out(link, &mut state.outbox, &recipients, &commit)
    }

    /// Envoie un message au groupe (texte, modification ou suppression, sans expiration ;
    /// [`Error::InvalidParams`] sinon, rien n'est envoyé).
    pub fn send_group(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        message: &AppMessage,
    ) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        if !allowed_in_group(message) {
            return Err(Error::InvalidParams);
        }
        let plain = message.encode()?;
        let recipients = member_cards(&state.mls, &[state.mls.own_leaf_index()]);
        let out = state
            .mls
            .create_message(&groups.provider, &state.signer, &plain)
            .map_err(|_| Error::Crypto)?;
        let bytes = out.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        fan_out(link, &mut state.outbox, &recipients, &bytes)
    }

    /// Quitte un groupe : état local et boîte de groupe détruits. Les autres membres ne sont pas
    /// prévenus (l'administrateur retire le membre ; voir PROTOCOL §8).
    pub fn leave_group(&mut self, link: &mut dyn RelayLink, group: &GroupId) -> Result<()> {
        let mut state = self.groups.groups.remove(group).ok_or(Error::NotFound)?;
        let _ = state.mls.delete(self.groups.provider.storage());
        delete_queue(link, &state.inbox)
    }

    /// Groupes dont l'utilisateur est membre.
    pub fn groups(&self) -> Vec<GroupId> {
        self.groups.groups.keys().cloned().collect()
    }

    /// Membres d'un groupe, par indice de feuille.
    pub fn group_members(&self, group: &GroupId) -> Result<Vec<MemberInfo>> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        let me = state.mls.own_leaf_index();
        let mut members: Vec<MemberInfo> = state
            .mls
            .members()
            .map(|m| MemberInfo {
                index: m.index.u32(),
                name: state
                    .mls
                    .public_group()
                    .leaf(m.index)
                    .and_then(MemberCard::of_leaf)
                    .map(|c| c.name)
                    .unwrap_or_default(),
                admin: m.index.u32() == 0,
                me: m.index == me,
            })
            .collect();
        members.sort_by_key(|m| m.index);
        Ok(members)
    }

    /// Époque MLS courante du groupe (augmente à chaque changement de membres).
    pub fn group_epoch(&self, group: &GroupId) -> Result<u64> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        Ok(state.mls.epoch().as_u64())
    }

    /// Nombre de dépôts en attente de réseau pour ce groupe.
    pub fn group_outbox_len(&self, group: &GroupId) -> Result<usize> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        Ok(state.outbox.len())
    }

    /// Relève des boîtes de groupe et des clés en attente ; renvoie les dépôts en attente. Appelée par
    /// [`Messenger::poll`].
    pub(crate) fn poll_groups(
        &mut self,
        link: &mut dyn RelayLink,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        for state in self.groups.groups.values_mut() {
            let pending = std::mem::take(&mut state.outbox);
            for item in pending {
                if let Ok(Deposit::Later { .. }) | Err(Error::Network) =
                    deposit(link, &item.card, &item.frame)
                {
                    state.outbox.push(item);
                }
            }
        }
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        for id in ids {
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(state) = self.groups.groups.get_mut(&id) else {
                    break;
                };
                let Some(bytes) = next_message(link, &state.inbox, &mut state.reassembly)? else {
                    break;
                };
                if let Some(bytes) = bytes {
                    self.on_group_message(link, &id, bytes, events);
                }
            }
        }
        let mut i = 0usize;
        while let Some(pending) = self.groups.pending.get_mut(i) {
            let mut joined = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(bytes) = next_message(link, &pending.inbox, &mut pending.reassembly)?
                else {
                    break;
                };
                let Some(bytes) = bytes else { continue };
                match try_welcome(&self.groups.provider, &bytes) {
                    Some(mls) => {
                        joined = Some(mls);
                        break;
                    }
                    None => {
                        if pending.early.len() < MAX_EARLY {
                            pending.early.push(bytes);
                        }
                    }
                }
            }
            let Some(mls) = joined else {
                i = i.saturating_add(1);
                continue;
            };
            let pending = self.groups.pending.remove(i);
            self.join(link, mls, pending, events);
        }
        Ok(())
    }

    fn join(
        &mut self,
        link: &mut dyn RelayLink,
        mut mls: MlsGroup,
        pending: PendingJoin,
        events: &mut Vec<Event>,
    ) {
        let own = mls.own_leaf_node().and_then(MemberCard::of_leaf);
        let ours = own.is_some_and(|c| c.send_id == pending.inbox.send_id);
        let id = group_id_of(&mls);
        let fresh = id
            .as_ref()
            .is_some_and(|id| !self.groups.groups.contains_key(id));
        let Some(id) = id.filter(|_| ours && fresh && group_is_sound(&mls) && !is_admin(&mls))
        else {
            let _ = mls.delete(self.groups.provider.storage());
            let _ = delete_queue(link, &pending.inbox);
            return;
        };
        self.groups.groups.insert(
            id.clone(),
            GroupState {
                mls,
                signer: pending.signer,
                inbox: pending.inbox,
                reassembly: pending.reassembly,
                early: Vec::new(),
                outbox: Vec::new(),
            },
        );
        events.push(Event::GroupJoined { group: id.clone() });
        for bytes in pending.early {
            self.on_group_message(link, &id, bytes, events);
        }
    }

    /// Traite un message MLS complet reçu dans la boîte d'un groupe. Tout message illisible, d'un autre
    /// groupe, rejoué, ou commit d'un autre membre que l'administrateur est ignoré.
    fn on_group_message(
        &mut self,
        link: &mut dyn RelayLink,
        id: &GroupId,
        bytes: Vec<u8>,
        events: &mut Vec<Event>,
    ) {
        let groups = &mut self.groups;
        let Some(state) = groups.groups.get_mut(id) else {
            return;
        };
        let Some(message) = protocol_message(&bytes) else {
            return;
        };
        if message.group_id().as_slice() != id.0 {
            return;
        }
        let epoch = message.epoch();
        let processed = match state.mls.process_message(&groups.provider, message) {
            Ok(p) => p,
            Err(_) => {
                if epoch > state.mls.epoch() && state.early.len() < MAX_EARLY {
                    state.early.push(bytes);
                }
                return;
            }
        };
        let Sender::Member(sender) = *processed.sender() else {
            return;
        };
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let Ok(message) = AppMessage::decode(&Zeroizing::new(app.into_bytes())) else {
                    return;
                };
                if allowed_in_group(&message) {
                    events.push(Event::GroupMessage {
                        group: id.clone(),
                        sender: sender.u32(),
                        message,
                    });
                }
            }
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                if sender.u32() != 0 {
                    return;
                }
                let adds = commit.add_proposals().count();
                let sound_adds = commit.add_proposals().all(|p| {
                    MemberCard::of_leaf(p.add_proposal().key_package().leaf_node()).is_some()
                });
                if !sound_adds
                    || state.mls.members().count().saturating_add(adds) > MAX_GROUP_MEMBERS
                {
                    return;
                }
                if state
                    .mls
                    .merge_staged_commit(&groups.provider, *commit)
                    .is_err()
                {
                    return;
                }
                if !state.mls.is_active() {
                    if let Some(mut state) = groups.groups.remove(id) {
                        let _ = state.mls.delete(groups.provider.storage());
                        let _ = delete_queue(link, &state.inbox);
                    }
                    events.push(Event::GroupRemoved { group: id.clone() });
                    return;
                }
                events.push(Event::GroupMembersChanged { group: id.clone() });
                let early = std::mem::take(&mut state.early);
                for bytes in early {
                    self.on_group_message(link, id, bytes, events);
                }
            }
            _ => {}
        }
    }
}

fn protocol_message(bytes: &[u8]) -> Option<ProtocolMessage> {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .ok()?
        .try_into_protocol_message()
        .ok()
}

fn try_welcome(provider: &MlsProvider, bytes: &[u8]) -> Option<MlsGroup> {
    let MlsMessageBodyIn::Welcome(welcome) =
        MlsMessageIn::tls_deserialize_exact(bytes).ok()?.extract()
    else {
        return None;
    };
    StagedWelcome::new_from_welcome(provider, &join_config(), welcome, None)
        .ok()?
        .into_group(provider)
        .ok()
}

/// Relève un blob d'une boîte et l'acquitte : `None` si la boîte est vide, `Some(None)` si le blob ne
/// complète aucun message, `Some(Some(message))` sinon.
fn next_message(
    link: &mut dyn RelayLink,
    inbox: &RecvQueue,
    reassembly: &mut Reassembly,
) -> Result<Option<Option<Vec<u8>>>> {
    let response = link.request(
        &inbox.relay,
        Command::Recv {
            recv_id: inbox.recv_id,
        },
        Some(inbox.auth.key()),
    )?;
    let Response::Msg { blob_id, blob } = response else {
        return Ok(None);
    };
    let complete = open_blob(&inbox.key, &inbox.send_id, &blob)
        .ok()
        .and_then(|frame| parse_frame(&frame).ok().and_then(|f| reassembly.push(f)));
    expect_ok(link.request(
        &inbox.relay,
        Command::Ack {
            recv_id: inbox.recv_id,
            blob_id,
        },
        Some(inbox.auth.key()),
    ))?;
    Ok(Some(complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MessageId;
    use crate::secrets::Identity;
    use openmls::prelude::LeafNodeParameters;
    use pm_proto::{Blob, SignedCommand};
    use pm_relay::state::{Limits, RelayState};

    const NOW: u64 = 1_800_000_000;
    const RELAY: &str = "relais.test:5223";

    /// Relais local qui garde aussi une copie de chaque dépôt (relais complice dans les tests).
    struct Net {
        state: RelayState,
        deposits: Vec<(SendId, Blob)>,
    }

    impl RelayLink for Net {
        fn request(
            &mut self,
            _relay: &RelayAddress,
            command: Command,
            key: Option<&AuthKey>,
        ) -> Result<Response> {
            if let Command::Send { send_id, blob } = &command {
                self.deposits.push((*send_id, blob.clone()));
            }
            let nonce = self.state.session_nonce();
            let mut signed = match key {
                Some(k) => SignedCommand::sign(command, k, &nonce),
                None => SignedCommand::unsigned(command),
            };
            if signed.needs_pow() {
                signed = signed.solve_pow(&nonce, self.state.pow_bits()).unwrap();
            }
            Ok(self.state.handle(&signed, &nonce, NOW / 3600))
        }
    }

    fn relay() -> RelayAddress {
        RelayAddress::new(RELAY).unwrap()
    }

    fn user() -> Messenger {
        Messenger::new(&Identity::generate().unwrap()).unwrap()
    }

    fn connect(net: &mut Net, a: &mut Messenger, b: &mut Messenger) -> (ContactId, ContactId) {
        let inv = a.create_invitation(net, &relay(), NOW).unwrap();
        let a_for_b = b.accept_invitation(net, &inv, &relay(), "", NOW).unwrap();
        let Some(Event::ContactRequested { contact }) = a.poll(net, NOW).unwrap().first().cloned()
        else {
            panic!()
        };
        b.poll(net, NOW).unwrap();
        a.poll(net, NOW).unwrap();
        (contact, a_for_b)
    }

    /// Alice administratrice ; Bob et Carol membres.
    fn world() -> (Net, Messenger, Messenger, Messenger, GroupId) {
        let mut net = Net {
            state: RelayState::new(Limits {
                pow_bits: 4,
                ..Limits::default()
            })
            .unwrap(),
            deposits: Vec::new(),
        };
        let (mut alice, mut bob, mut carol) = (user(), user(), user());
        let (b, a_b) = connect(&mut net, &mut alice, &mut bob);
        let (c, a_c) = connect(&mut net, &mut alice, &mut carol);
        bob.share_key_package(&mut net, &a_b, &relay(), "Bob")
            .unwrap();
        carol
            .share_key_package(&mut net, &a_c, &relay(), "Carol")
            .unwrap();
        alice.poll(&mut net, NOW).unwrap();
        let g = alice.create_group(&mut net, &relay(), "Alice").unwrap();
        alice.add_member(&mut net, &g, &b).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        alice.add_member(&mut net, &g, &c).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        carol.poll(&mut net, NOW).unwrap();
        (net, alice, bob, carol, g)
    }

    fn text(t: &str) -> AppMessage {
        AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
    }

    /// Tâche 25 : le magasin MLS renvoie une erreur au lieu de paniquer, quelle que soit la valeur
    /// abîmée (le `MemoryStorage` d'OpenMLS paniquait).
    #[test]
    fn a_corrupted_mls_storage_gives_errors_not_panics() {
        let (_net, alice, _bob, _carol, g) = world();
        let id = MlsGroupId::from_slice(&g.0);
        let snapshot: Vec<(Vec<u8>, Vec<u8>)> = {
            let values = alice.groups.provider.storage().values.read().unwrap();
            values
                .iter()
                .map(|(k, v)| (k.clone(), v.to_vec()))
                .collect()
        };
        assert!(snapshot.len() > 5);
        for (target, original) in &snapshot {
            for bad in [
                b"{".to_vec(),
                b"[]".to_vec(),
                b"null".to_vec(),
                original[..original.len() / 2].to_vec(),
            ] {
                let storage = SafeStorage::default();
                {
                    let mut values = storage.values.write().unwrap();
                    for (k, v) in &snapshot {
                        let v = if k == target { bad.clone() } else { v.clone() };
                        values.insert(k.clone(), zeroize::Zeroizing::new(v));
                    }
                }
                // Erreur ou groupe chargé : jamais de panique.
                let _ = MlsGroup::load(&storage, &id);
            }
        }
    }

    /// Tâche 25 : supprimer un groupe ne laisse aucune proposition en attente dans le magasin
    /// (corrige `clear_proposal_queue` d'OpenMLS, qui oubliait le libellé de la clé).
    #[test]
    fn deleting_a_group_leaves_no_queued_proposal() {
        let (mut net, mut alice, _bob, _carol, g) = world();
        {
            let groups = &mut alice.groups;
            let st = groups.groups.get_mut(&g).unwrap();
            st.mls
                .propose_self_update(&groups.provider, &st.signer, LeafNodeParameters::default())
                .unwrap();
        }
        let queued = |m: &Messenger| {
            let values = m.groups.provider.storage().values.read().unwrap();
            values
                .keys()
                .filter(|k| k.starts_with(b"QueuedProposal"))
                .count()
        };
        assert_eq!(queued(&alice), 1);
        alice.leave_group(&mut net, &g).unwrap();
        assert_eq!(queued(&alice), 0);
    }

    #[test]
    fn a_damaged_snapshot_is_rejected_without_panicking() {
        let (mut net, mut alice, _bob, _carol, g) = world();
        alice.send_group(&mut net, &g, &text("état")).unwrap();
        let identity = Identity::generate().unwrap();
        let snap = alice.snapshot().unwrap();
        // L'instantané complet se relit et se réécrit à l'identique (taille : l'ordre des tables varie).
        let back = Messenger::restore(&identity, &snap).unwrap();
        assert_eq!(back.snapshot().unwrap().len(), snap.len());
        assert_eq!(back.groups(), vec![g.clone()]);
        // Toute troncature et toute altération sont refusées (empreinte vérifiée avant lecture).
        let step = (snap.len() / 3000).max(1);
        for cut in (0..snap.len()).step_by(step) {
            assert!(
                Messenger::restore(&identity, &snap[..cut]).is_err(),
                "{cut}"
            );
            let mut bad = snap.to_vec();
            bad[cut] ^= 0x41;
            assert!(Messenger::restore(&identity, &bad).is_err(), "{cut}");
        }
        let mut longer = snap.to_vec();
        longer.push(0);
        assert!(Messenger::restore(&identity, &longer).is_err());
    }

    #[test]
    fn a_commit_from_a_non_administrator_is_ignored() {
        let (mut net, mut alice, mut bob, mut carol, g) = world();
        let epoch = carol.group_epoch(&g).unwrap();
        // Bob contourne l'API et forge un commit valide pour MLS (mise à jour de sa feuille).
        let groups = &mut bob.groups;
        let st = groups.groups.get_mut(&g).unwrap();
        let bundle = st
            .mls
            .self_update(&groups.provider, &st.signer, LeafNodeParameters::default())
            .unwrap();
        let forged = bundle.into_commit().tls_serialize_detached().unwrap();
        let mut events = Vec::new();
        carol.on_group_message(&mut net, &g, forged, &mut events);
        assert!(events.is_empty());
        assert_eq!(carol.group_epoch(&g).unwrap(), epoch, "commit non appliqué");
        // Le groupe reste utilisable.
        alice.send_group(&mut net, &g, &text("toujours")).unwrap();
        let ev = carol.poll(&mut net, NOW).unwrap();
        assert!(
            matches!(ev.as_slice(), [Event::GroupMessage { sender: 0, .. }]),
            "{ev:?}"
        );
    }

    #[test]
    fn a_removed_member_colluding_with_the_relay_reads_nothing_new() {
        let (mut net, mut alice, bob, mut carol, g) = world();
        let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
        alice.remove_member(&mut net, &g, carol_index).unwrap();
        net.deposits.clear();
        alice.send_group(&mut net, &g, &text("secret")).unwrap();
        // Carol connaît la carte de Bob (clé de file, clé d'envoi) et le relais lui donne le blob déposé
        // pour Bob ; elle n'a pas encore traité son retrait (ancienne époque).
        let bob_inbox = bob.groups.groups[&g].inbox.send_id;
        let card = member_cards(&carol.groups.groups[&g].mls, &[])
            .into_iter()
            .find(|c| c.send_id == bob_inbox)
            .unwrap();
        let (_, blob) = net.deposits.iter().find(|(s, _)| *s == bob_inbox).unwrap();
        let frame = open_blob(&card.queue_key, &card.send_id, blob).unwrap();
        let mls = Reassembly::default()
            .push(parse_frame(&frame).unwrap())
            .unwrap();
        let mut events = Vec::new();
        carol.on_group_message(&mut net, &g, mls, &mut events);
        assert!(events.is_empty(), "nouvelle époque illisible");
        // Puis son retrait arrive : le message mis de côté disparaît avec le groupe.
        assert_eq!(
            carol.poll(&mut net, NOW).unwrap(),
            vec![Event::GroupRemoved { group: g.clone() }]
        );
    }

    #[test]
    fn frames_roundtrip_and_bursts_are_rounded() {
        let msg: Vec<u8> = (0..FRAME_CAPACITY * 2 + 5)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let frames = split_frames(&msg).unwrap();
        assert_eq!(frames.len(), 4, "3 blocs de données + 1 factice");
        let mut r = Reassembly::default();
        let mut out = None;
        for f in frames.iter().rev() {
            out = out.or(r.push(parse_frame(f).unwrap()));
        }
        assert_eq!(out.unwrap(), msg);
        assert!(split_frames(&vec![1; FRAME_CAPACITY * MAX_FRAMES + 1]).is_err());
        assert!(split_frames(&[]).is_err());
    }

    #[test]
    fn frames_are_parsed_strictly() {
        assert_eq!(parse_frame(&[FRAME_NOISE]).unwrap(), Frame::Noise);
        assert!(parse_frame(&[FRAME_NOISE, 0]).is_err());
        assert!(parse_frame(&[]).is_err());
        assert!(parse_frame(&[2]).is_err());
        let mut f = vec![FRAME_DATA];
        f.extend_from_slice(&[0; 16]);
        for (index, count) in [(0u8, 0u8), (1, 1), (0, 9)] {
            let mut g = f.clone();
            g.extend_from_slice(&[index, count, 7]);
            assert!(parse_frame(&g).is_err(), "{index}/{count}");
        }
        let mut g = f.clone();
        g.extend_from_slice(&[0, 1]);
        assert!(parse_frame(&g).is_err(), "données vides");
    }

    #[test]
    fn member_cards_roundtrip_and_reject_garbage() {
        let card = MemberCard {
            relay: RelayAddress::new("relais.test:5223").unwrap(),
            send_id: SendId::from_bytes([1; 32]),
            queue_key: QueueKey::from_bytes(&[2; 32]),
            sender_seed: Zeroizing::new([3; 32]),
            name: "Zoé".into(),
        };
        let bytes = card.encode().unwrap();
        let back = MemberCard::parse(&bytes).unwrap();
        assert!(back.relay == card.relay && back.send_id == card.send_id);
        assert_eq!(back.name, "Zoé");
        assert_eq!(*back.sender_seed, [3; 32]);
        for cut in 0..bytes.len() {
            assert!(MemberCard::parse(&bytes[..cut]).is_err());
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(MemberCard::parse(&longer).is_err());
        let mut bad = bytes.to_vec();
        bad[0] = 2;
        assert!(MemberCard::parse(&bad).is_err());
        let mut ctl = card.clone();
        ctl.name = "a\nb".into();
        assert!(MemberCard::parse(&ctl.encode().unwrap()).is_err());
        assert!(format!("{card:?}").contains("masqué"));
    }
}
