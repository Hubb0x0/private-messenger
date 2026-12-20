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
/// Avance maximale (en époques) d'un message mis de côté en attendant son commit (relecture
/// indépendante, G4) : au-delà, le message est jeté — il ne pourrait être lu qu'après autant de
/// changements de membres, et un tampon plein de messages d'époques lointaines ne se viderait jamais.
const MAX_EARLY_AHEAD: u64 = 4;
const MAX_OUTBOX: usize = 256;
/// Relèves au plus pendant lesquelles un dépôt refusé est retenté (la boîte du destinataire n'a peut-être
/// pas encore adopté la clé de l'époque ; au-delà, le membre est considéré comme parti).
const MAX_DEPOSIT_TRIES: u8 = 32;
/// Époques passées dont les graines d'envoi sont gardées pour atteindre un membre en retard.
const PAST_SEED_EPOCHS: usize = 3;
/// Borne de la liste des graines passées.
const MAX_PREVIOUS: usize = PAST_SEED_EPOCHS * MAX_GROUP_MEMBERS;
/// Libellé de l'exporteur MLS qui dérive la graine d'envoi d'une boîte pour l'époque courante (RT-12).
const INBOX_SENDER_LABEL: &str = "pm-inbox-sender-v1";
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

/// Dépôt en attente (réseau injoignable, boîte pleine, ou boîte pas encore passée à la nouvelle époque).
struct Outgoing {
    card: MemberCard,
    frame: Vec<u8>,
    /// Graine d'envoi utilisée au premier essai (celle de l'époque d'envoi).
    seed: Zeroizing<[u8; SEED_LEN]>,
    /// Essais refusés déjà faits.
    tries: u8,
}

/// Graine d'envoi de la boîte `send_id` pour l'époque courante du groupe : exporteur MLS (RFC 9420
/// §8.5), connu des seuls membres de cette époque. Chaque membre enregistre la clé publique qui en dérive
/// sur sa boîte à chaque changement d'époque ; un membre retiré ne connaît pas l'exporteur des époques
/// suivantes et ne peut donc plus déposer (red team RT-12). La graine de la carte ne sert qu'au Welcome.
fn epoch_seed(
    mls: &MlsGroup,
    provider: &MlsProvider,
    send_id: &SendId,
) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    let secret = Zeroizing::new(
        mls.export_secret(
            provider.crypto(),
            INBOX_SENDER_LABEL,
            send_id.as_bytes(),
            SEED_LEN,
        )
        .map_err(|_| Error::Crypto)?,
    );
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(secret.get(..SEED_LEN).ok_or(Error::Crypto)?);
    Ok(seed)
}

/// Enregistre sur sa propre boîte la clé d'envoi de l'époque courante, si ce n'est pas déjà fait.
/// Sans réseau, rien n'est changé : la relève suivante recommence.
fn rekey_inbox(
    link: &mut dyn RelayLink,
    provider: &MlsProvider,
    state: &mut GroupState,
) -> Result<()> {
    let epoch = state.mls.epoch().as_u64();
    if state.keyed_epoch == Some(epoch) {
        return Ok(());
    }
    let mut seed = epoch_seed(&state.mls, provider, &state.inbox.send_id)?;
    let sender = AuthKey::from_seed(&mut seed);
    expect_ok(link.request(
        &state.inbox.relay,
        Command::Key {
            recv_id: state.inbox.recv_id,
            sender_pub: sender.public(),
        },
        Some(state.inbox.auth.key()),
    ))?;
    // L'ancienne boîte, encore relevée, suit l'époque elle aussi : les membres qui n'ont pas encore
    // relevé l'annonce y déposent avec la clé de l'époque courante. Au mieux.
    if let Some(old) = &state.retiring
        && let Ok(mut seed) = epoch_seed(&state.mls, provider, &old.inbox.send_id)
    {
        let sender = AuthKey::from_seed(&mut seed);
        let _ = link.request(
            &old.inbox.relay,
            Command::Key {
                recv_id: old.inbox.recv_id,
                sender_pub: sender.public(),
            },
            Some(old.inbox.auth.key()),
        );
    }
    state.keyed_epoch = Some(epoch);
    Ok(())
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
    /// Époque dont la clé d'envoi est enregistrée sur la boîte (`None` : graine de la carte).
    keyed_epoch: Option<u64>,
    /// Graines d'envoi de l'époque précédente, par boîte : un membre qui n'a pas encore relevé le
    /// dernier commit garde l'ancienne clé sur sa boîte ; on la réessaie pour ne pas retarder les
    /// messages. N'ouvre rien à un membre retiré, qui connaît déjà cette époque.
    previous: Vec<(SendId, Zeroizing<[u8; SEED_LEN]>)>,
    /// Boîtes déplacées par leur membre (« renouveler toutes mes files ») : indice de feuille → carte
    /// qui remplace celle de la feuille MLS pour les dépôts.
    moved: Vec<(u32, MemberCard)>,
    /// Notre propre boîte déplacée, telle qu'annoncée (`None` : celle de notre feuille), et l'époque
    /// de la dernière annonce (ré-annoncée à l'entretien après un changement d'époque, pour les
    /// membres ajoutés entre-temps).
    own_card: Option<(MemberCard, u64)>,
    /// Ancienne boîte, encore relevée pendant la période de grâce.
    retiring: Option<Retiring>,
}

/// Ancienne boîte de groupe après un déplacement : relevée jusqu'à `until`, puis détruite.
struct Retiring {
    inbox: RecvQueue,
    until: u64,
    reassembly: Reassembly,
}

impl GroupState {
    /// Retient les graines de l'époque courante, juste avant d'en changer.
    /// Les graines des [`PAST_SEED_EPOCHS`] dernières époques sont gardées, les plus récentes en
    /// tête (relecture indépendante, G2 : un membre en retard de plusieurs changements a encore sa
    /// boîte sur une époque plus ancienne que la précédente).
    fn remember_epoch(&mut self, provider: &MlsProvider) {
        let own = self.mls.own_leaf_index();
        let mut seeds: Vec<_> = epoch_targets(&self.mls, provider, &self.moved, &[own])
            .unwrap_or_default()
            .into_iter()
            .map(|(card, seed)| (card.send_id, seed))
            .collect();
        seeds.append(&mut self.previous);
        seeds.truncate(MAX_PREVIOUS);
        self.previous = seeds;
    }

    /// Oublie les boîtes déplacées des feuilles données et de celles qui ne sont plus membres.
    fn prune_moved(&mut self, removed: &[u32]) {
        let mls = &self.mls;
        self.moved.retain(|(leaf, _)| {
            !removed.contains(leaf) && mls.members().any(|m| m.index.u32() == *leaf)
        });
    }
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
            .flat_map(|g| std::iter::once(&g.inbox).chain(g.retiring.as_ref().map(|r| &r.inbox)))
            .map(|q| q.relay.clone())
            .chain(self.pending.iter().map(|p| p.inbox.relay.clone()))
            .collect()
    }

    /// Boîtes de groupe à relever par le facteur (relais, identifiant, graine ; aucune clé).
    pub(crate) fn courier_entries(&self) -> Vec<pm_courier::RecvEntry> {
        self.groups
            .values()
            .flat_map(|g| std::iter::once(&g.inbox).chain(g.retiring.as_ref().map(|r| &r.inbox)))
            .chain(self.pending.iter().map(|p| &p.inbox))
            .map(|q| crate::courier::recv_entry(&q.relay, q.recv_id, q.auth.expose()))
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
                w.raw(&*o.seed);
                w.u8(o.tries);
            }
            match st.keyed_epoch {
                None => w.u8(0),
                Some(e) => {
                    w.u8(1);
                    w.u64(e);
                }
            }
            w.len(st.previous.len())?;
            for (send_id, seed) in &st.previous {
                w.raw(send_id.as_bytes());
                w.raw(&**seed);
            }
            w.len(st.moved.len())?;
            for (leaf, card) in &st.moved {
                w.u32(*leaf);
                w.bytes(&card.encode()?)?;
            }
            match &st.own_card {
                None => w.u8(0),
                Some((card, epoch)) => {
                    w.u8(1);
                    w.bytes(&card.encode()?)?;
                    w.u64(*epoch);
                }
            }
            match &st.retiring {
                None => w.u8(0),
                Some(old) => {
                    w.u8(1);
                    old.inbox.write(w)?;
                    w.u64(old.until);
                    old.reassembly.write(w)?;
                }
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
                let seed = Zeroizing::new(r.array::<SEED_LEN>()?);
                let tries = r.u8()?;
                if tries >= MAX_DEPOSIT_TRIES {
                    return Err(Error::Corrupted);
                }
                outbox.push(Outgoing {
                    card,
                    frame,
                    seed,
                    tries,
                });
            }
            let keyed_epoch = match r.u8()? {
                0 => None,
                1 => Some(r.u64()?),
                _ => return Err(Error::Corrupted),
            };
            let n_previous = r.count()?;
            if n_previous > MAX_PREVIOUS {
                return Err(Error::Corrupted);
            }
            let mut previous = Vec::new();
            for _ in 0..n_previous {
                let send_id = SendId::from_bytes(r.array()?);
                previous.push((send_id, Zeroizing::new(r.array::<SEED_LEN>()?)));
            }
            let n_moved = r.count()?;
            if n_moved > MAX_GROUP_MEMBERS {
                return Err(Error::Corrupted);
            }
            let mut moved: Vec<(u32, MemberCard)> = Vec::new();
            for _ in 0..n_moved {
                let leaf = r.u32()?;
                let card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
                if moved.iter().any(|(l, _)| *l == leaf) {
                    return Err(Error::Corrupted);
                }
                moved.push((leaf, card));
            }
            let own_card = match r.u8()? {
                0 => None,
                1 => {
                    let card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
                    Some((card, r.u64()?))
                }
                _ => return Err(Error::Corrupted),
            };
            let retiring = match r.u8()? {
                0 => None,
                1 => Some(Retiring {
                    inbox: RecvQueue::read(r)?,
                    until: r.u64()?,
                    reassembly: Reassembly::read(r)?,
                }),
                _ => return Err(Error::Corrupted),
            };
            let state = GroupState {
                mls,
                signer,
                inbox,
                reassembly,
                early,
                outbox,
                keyed_epoch,
                previous,
                moved,
                own_card,
                retiring,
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

/// Issue d'un dépôt dans la boîte d'un membre.
enum Deposit {
    /// Accepté par le relais.
    Done,
    /// Réponse inattendue : abandonné.
    Gone,
    /// Refusé : boîte supprimée (membre parti), ou boîte pas encore passée à la clé de cette époque
    /// (le membre n'a pas encore relevé le commit). Retenté un nombre borné de fois.
    Refused,
    /// À refaire plus tard : relais injoignable, ou boîte pleine. Une boîte pleine ne doit pas faire
    /// perdre un commit : le membre resterait à l'ancienne époque pour toujours (red team RT-10).
    Later { offline: bool },
}

/// Dépose un bloc dans la boîte d'un membre, signé par la clé dérivée de `seed`.
fn deposit(
    link: &mut dyn RelayLink,
    card: &MemberCard,
    seed: &[u8; SEED_LEN],
    frame: &[u8],
) -> Result<Deposit> {
    let blob = seal_blob(&card.queue_key, &card.send_id, frame)?;
    let mut seed = Zeroizing::new(*seed);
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
            Ok(Response::Err(pm_proto::ErrorCode::Refused)) => Deposit::Refused,
            Err(Error::Network) => Deposit::Later { offline: true },
            Ok(_) | Err(_) => Deposit::Gone,
        },
    )
}

/// Dépose un bloc en essayant, tant que la boîte refuse, les graines que le destinataire a pu garder :
/// d'abord `first`, puis `others` (époque courante), puis celles des époques passées connues pour
/// cette boîte, enfin celle de sa carte (boîte d'un membre qui n'a pas encore relevé son invitation).
/// Relecture indépendante, G2. Aucune graine nouvelle n'est exposée : toutes sont déjà connues de
/// l'expéditeur, et seule celle que la boîte a enregistrée est acceptée par le relais.
fn deposit_any(
    link: &mut dyn RelayLink,
    card: &MemberCard,
    first: &[u8; SEED_LEN],
    others: &[&[u8; SEED_LEN]],
    previous: &[(SendId, Zeroizing<[u8; SEED_LEN]>)],
    frame: &[u8],
) -> Result<Deposit> {
    let mut tried: Vec<&[u8; SEED_LEN]> = vec![first];
    let mut outcome = deposit(link, card, first, frame);
    let past = previous
        .iter()
        .filter(|(id, _)| *id == card.send_id)
        .map(|(_, seed)| &**seed);
    let card_seed: &[u8; SEED_LEN] = &card.sender_seed;
    for seed in others.iter().copied().chain(past).chain([card_seed]) {
        if !matches!(outcome, Ok(Deposit::Refused)) {
            break;
        }
        if tried.contains(&seed) {
            continue;
        }
        tried.push(seed);
        outcome = deposit(link, card, seed, frame);
    }
    outcome
}

/// Destinataire d'un envoi : sa carte et la graine qui signe les dépôts dans sa boîte.
type Target = (MemberCard, Zeroizing<[u8; SEED_LEN]>);

/// Cartes des membres (sauf `except`) avec la graine d'envoi de l'époque courante.
fn epoch_targets(
    mls: &MlsGroup,
    provider: &MlsProvider,
    moved: &[(u32, MemberCard)],
    except: &[LeafNodeIndex],
) -> Result<Vec<Target>> {
    member_cards(mls, moved, except)
        .into_iter()
        .map(|card| {
            let seed = epoch_seed(mls, provider, &card.send_id)?;
            Ok((card, seed))
        })
        .collect()
}

/// Envoie un message MLS à des membres. Un dépôt refusé (boîte supprimée, ou pas encore passée à
/// l'époque) ou sur une boîte pleine est mis en attente (retenté à la relève, borné) ; un dépôt
/// impossible faute de réseau est mis en attente et [`Error::Network`] est renvoyé.
fn fan_out(
    link: &mut dyn RelayLink,
    outbox: &mut Vec<Outgoing>,
    previous: &[(SendId, Zeroizing<[u8; SEED_LEN]>)],
    targets: &[Target],
    bytes: &[u8],
) -> Result<()> {
    let frames = split_frames(bytes)?;
    let mut offline = false;
    for (card, seed) in targets {
        for frame in &frames {
            let outcome = deposit_any(link, card, seed, &[], previous, frame);
            let retry = match outcome {
                Ok(Deposit::Later { offline: now }) => {
                    offline |= now;
                    true
                }
                Ok(Deposit::Refused) => true,
                Ok(Deposit::Done | Deposit::Gone) | Err(_) => false,
            };
            if retry {
                if outbox.len() >= MAX_OUTBOX {
                    outbox.remove(0);
                }
                outbox.push(Outgoing {
                    card: card.clone(),
                    frame: frame.clone(),
                    seed: seed.clone(),
                    tries: 0,
                });
            }
        }
    }
    if offline {
        return Err(Error::Network);
    }
    Ok(())
}

/// Carte où déposer pour chaque membre (sauf `except`) : celle de sa feuille MLS, ou celle qu'il a
/// annoncée après avoir déplacé sa boîte.
fn member_cards(
    mls: &MlsGroup,
    moved: &[(u32, MemberCard)],
    except: &[LeafNodeIndex],
) -> Vec<MemberCard> {
    mls.members()
        .filter(|m| !except.contains(&m.index))
        .filter_map(|m| member_card(mls, moved, m.index))
        .collect()
}

fn member_card(
    mls: &MlsGroup,
    moved: &[(u32, MemberCard)],
    index: LeafNodeIndex,
) -> Option<MemberCard> {
    let leaf = mls
        .public_group()
        .leaf(index)
        .and_then(MemberCard::of_leaf)?;
    Some(
        moved
            .iter()
            .find(|(l, _)| *l == index.u32())
            .map_or(leaf, |(_, card)| card.clone()),
    )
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
                keyed_epoch: None,
                previous: Vec::new(),
                moved: Vec::new(),
                own_card: None,
                retiring: None,
            },
        );
        // Clé de l'époque 0 ; sans réseau, la relève suivante l'enregistrera.
        if let Some(state) = self.groups.groups.get_mut(&id) {
            let _ = rekey_inbox(link, &self.groups.provider, state);
        }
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
        // Le Welcome est signé par la graine de la carte du nouveau membre (sa boîte n'a pas d'autre clé) ;
        // le commit, par les clés de l'époque qu'il clôt (celle des boîtes des membres actuels).
        let newcomer_seed = newcomer.sender_seed.clone();
        let existing = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        let (commit, welcome, _) = state
            .mls
            .add_members(&groups.provider, &state.signer, &[kp])
            .map_err(|_| Error::Crypto)?;
        // Relecture indépendante, G5 : rien n'est fusionné tant que le commit et l'invitation ne sont
        // pas sérialisés et découpables ; sinon l'administrateur avancerait seul d'une époque.
        let wires = welcome
            .tls_serialize_detached()
            .ok()
            .zip(commit.tls_serialize_detached().ok())
            .filter(|(w, c)| split_frames(w).is_ok() && split_frames(c).is_ok());
        let Some((welcome, commit)) = wires else {
            let _ = state.mls.clear_pending_commit(groups.provider.storage());
            return Err(Error::GroupFull);
        };
        state.remember_epoch(&groups.provider);
        state
            .mls
            .merge_pending_commit(&groups.provider)
            .map_err(|_| Error::Crypto)?;
        // Nouvelle époque rendue durable avant tout dépôt (red team RT-11).
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        // L'invitation d'abord : le nouveau membre la reçoit avant tout message de la nouvelle époque.
        let a = fan_out(
            link,
            &mut state.outbox,
            &[],
            &[(newcomer, newcomer_seed)],
            &welcome,
        );
        let b = fan_out(link, &mut state.outbox, &[], &existing, &commit);
        let _ = rekey_inbox(link, &self.groups.provider, state);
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
        // Le membre retiré reçoit aussi le commit : il apprend son retrait. Clés de l'époque close.
        let recipients = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        let (commit, _, _) = state
            .mls
            .remove_members(&groups.provider, &state.signer, &[target])
            .map_err(|_| Error::Crypto)?;
        state.remember_epoch(&groups.provider);
        state
            .mls
            .merge_pending_commit(&groups.provider)
            .map_err(|_| Error::Crypto)?;
        state.prune_moved(&[index]);
        let commit = commit.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        let sent = fan_out(link, &mut state.outbox, &[], &recipients, &commit);
        // Nouvelle clé sur sa propre boîte : le membre retiré ne peut plus y déposer.
        let _ = rekey_inbox(link, &self.groups.provider, state);
        sent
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
        let recipients = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        let out = state
            .mls
            .create_message(&groups.provider, &state.signer, &plain)
            .map_err(|_| Error::Crypto)?;
        let bytes = out.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        fan_out(
            link,
            &mut state.outbox,
            &state.previous,
            &recipients,
            &bytes,
        )
    }

    /// Quitte un groupe : état local et boîte de groupe détruits. Les autres membres ne sont pas
    /// prévenus (l'administrateur retire le membre ; voir PROTOCOL §8).
    pub fn leave_group(&mut self, link: &mut dyn RelayLink, group: &GroupId) -> Result<()> {
        let mut state = self.groups.groups.remove(group).ok_or(Error::NotFound)?;
        let _ = state.mls.delete(self.groups.provider.storage());
        if let Some(old) = &state.retiring {
            let _ = delete_queue(link, &old.inbox);
        }
        delete_queue(link, &state.inbox)
    }

    /// « Renouveler toutes mes files », côté groupes : pour chaque groupe, crée une nouvelle boîte sur
    /// le même relais, l'annonce aux membres par un message chiffré du groupe, et garde l'ancienne
    /// relevée pendant [`crate::courier::RETIRE_GRACE_SECS`]. Renvoie le nombre de boîtes remplacées.
    /// Un groupe dont le déplacement précédent n'est pas terminé est laissé tel quel. Les clés de groupe
    /// partagées mais pas encore utilisées ne sont pas concernées (elles peuvent être partagées de
    /// nouveau).
    pub(crate) fn renew_group_boxes(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
    ) -> Result<usize> {
        let lifetime = self.queue_lifetime();
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        let mut renewed = 0usize;
        for id in ids {
            let groups = &mut self.groups;
            let Some(state) = groups.groups.get_mut(&id) else {
                continue;
            };
            if state.retiring.is_some() {
                continue;
            }
            let Some(own) = state.mls.own_leaf_node().and_then(MemberCard::of_leaf) else {
                continue;
            };
            let relay = state.inbox.relay.clone();
            let (inbox, card) = create_inbox(link, &relay, lifetime, &own.name)?;
            let old = std::mem::replace(&mut state.inbox, inbox);
            let reassembly = std::mem::take(&mut state.reassembly);
            state.retiring = Some(Retiring {
                inbox: old,
                until: now.saturating_add(crate::courier::RETIRE_GRACE_SECS),
                reassembly,
            });
            // Jamais annoncée encore : l'époque « impossible » force l'annonce ci-dessous.
            state.own_card = Some((card, u64::MAX));
            // La nouvelle boîte reçoit la clé d'envoi de l'époque courante (RT-12).
            state.keyed_epoch = None;
            let _ = rekey_inbox(link, &groups.provider, state);
            // Hors ligne : l'annonce attend dans la sortie du groupe, l'entretien la refera au besoin.
            match self.announce_box(link, &id) {
                Ok(()) | Err(Error::Network) => {}
                Err(e) => return Err(e),
            }
            renewed = renewed.saturating_add(1);
        }
        Ok(renewed)
    }

    /// Annonce notre boîte déplacée aux membres du groupe (message chiffré du groupe, signé par notre
    /// feuille MLS), et note l'époque de l'annonce.
    fn announce_box(&mut self, link: &mut dyn RelayLink, id: &GroupId) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(id).ok_or(Error::NotFound)?;
        let Some((card, _)) = &state.own_card else {
            return Ok(());
        };
        let notice = AppMessage::new(
            crate::message::MessageId::random()?,
            None,
            0,
            Body::GroupBox {
                leaf: state.mls.own_leaf_index().u32(),
                card: card.encode()?.to_vec(),
            },
        )?;
        let plain = notice.encode()?;
        let recipients = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        let out = state
            .mls
            .create_message(&groups.provider, &state.signer, &plain)
            .map_err(|_| Error::Crypto)?;
        let bytes = out.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        let epoch = state.mls.epoch().as_u64();
        if let Some((_, announced)) = &mut state.own_card {
            *announced = epoch;
        }
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(id).ok_or(Error::NotFound)?;
        fan_out(
            link,
            &mut state.outbox,
            &state.previous,
            &recipients,
            &bytes,
        )
    }

    /// Entretien des groupes, appelé par l'application et jamais par un message réseau (règle A4) :
    /// détruit l'ancienne boîte en fin de grâce, et ré-annonce une boîte déplacée quand l'époque a
    /// changé depuis la dernière annonce (un membre ajouté entre-temps ne la connaît pas).
    pub(crate) fn maintain_groups(&mut self, link: &mut dyn RelayLink, now: u64) {
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        for id in ids {
            let Some(state) = self.groups.groups.get_mut(&id) else {
                continue;
            };
            if state.retiring.as_ref().is_some_and(|old| now >= old.until)
                && let Some(old) = state.retiring.take()
            {
                // Au pire, elle expirera d'elle-même sur le relais.
                let _ = delete_queue(link, &old.inbox);
            }
            let epoch = state.mls.epoch().as_u64();
            if state
                .own_card
                .as_ref()
                .is_some_and(|(_, announced)| *announced != epoch)
            {
                let _ = self.announce_box(link, &id);
            }
        }
    }

    /// Vrai si ce contact a partagé sa clé de groupe (il a consenti à être ajouté) et qu'elle n'a pas
    /// encore servi.
    pub fn group_key_received(&self, contact: &ContactId) -> bool {
        self.groups.received.contains_key(contact)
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
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        let provider = &self.groups.provider;
        // Relecture indépendante, G3 : relais injoignables pendant cette relève. Après un échec de
        // réseau, les autres dépôts en attente pour ce relais attendent la relève suivante, au lieu de
        // coûter chacun une tentative de connexion.
        let mut down: Vec<RelayAddress> = Vec::new();
        for state in self.groups.groups.values_mut() {
            // Clé de l'époque sur sa boîte (si un essai précédent a échoué faute de réseau).
            let _ = rekey_inbox(link, provider, state);
            let pending = std::mem::take(&mut state.outbox);
            for mut item in pending {
                if down.contains(&item.card.relay) {
                    state.outbox.push(item);
                    continue;
                }
                // Refusé avec la graine de l'époque d'envoi : le destinataire a peut-être déjà adopté
                // une époque plus récente, que l'on connaît aussi, ou n'a pas quitté une plus ancienne.
                let current = epoch_seed(&state.mls, provider, &item.card.send_id).ok();
                let others: Vec<&[u8; SEED_LEN]> = current.iter().map(|s| &**s).collect();
                let outcome = deposit_any(
                    link,
                    &item.card,
                    &item.seed,
                    &others,
                    &state.previous,
                    &item.frame,
                );
                if matches!(
                    outcome,
                    Ok(Deposit::Later { offline: true }) | Err(Error::Network)
                ) {
                    down.push(item.card.relay.clone());
                }
                let keep = match outcome {
                    Ok(Deposit::Later { .. }) | Err(Error::Network) => true,
                    Ok(Deposit::Refused) => {
                        item.tries = item.tries.saturating_add(1);
                        item.tries < MAX_DEPOSIT_TRIES
                    }
                    Ok(Deposit::Done | Deposit::Gone) | Err(_) => false,
                };
                if keep {
                    state.outbox.push(item);
                }
            }
        }
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        for id in ids {
            // Blob traité, à acquitter par la relève suivante de la même boîte.
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(state) = self.groups.groups.get_mut(&id) else {
                    break;
                };
                let Some(bytes) =
                    next_message(link, &state.inbox, &mut state.reassembly, &mut ack)?
                else {
                    break;
                };
                if let Some(bytes) = bytes {
                    self.on_group_message(link, &id, bytes, events);
                }
            }
            if let (Some(blob_id), Some(state)) = (ack, self.groups.groups.get(&id)) {
                crate::messenger::acknowledge(link, &state.inbox, blob_id)?;
            }
            // Ancienne boîte (après un déplacement) : relevée de la même façon pendant la grâce.
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(old) = self
                    .groups
                    .groups
                    .get_mut(&id)
                    .and_then(|s| s.retiring.as_mut())
                    .filter(|old| now < old.until)
                else {
                    break;
                };
                let Some(bytes) = next_message(link, &old.inbox, &mut old.reassembly, &mut ack)?
                else {
                    break;
                };
                if let Some(bytes) = bytes {
                    self.on_group_message(link, &id, bytes, events);
                }
            }
            let old = self
                .groups
                .groups
                .get(&id)
                .and_then(|s| s.retiring.as_ref());
            if let (Some(blob_id), Some(old)) = (ack, old) {
                crate::messenger::acknowledge(link, &old.inbox, blob_id)?;
            }
        }
        let mut i = 0usize;
        while let Some(pending) = self.groups.pending.get_mut(i) {
            let mut joined = None;
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(bytes) =
                    next_message(link, &pending.inbox, &mut pending.reassembly, &mut ack)?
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
            if let Some(blob_id) = ack {
                crate::messenger::acknowledge(link, &pending.inbox, blob_id)?;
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
                keyed_epoch: None,
                previous: Vec::new(),
                moved: Vec::new(),
                own_card: None,
                retiring: None,
            },
        );
        if let Some(state) = self.groups.groups.get_mut(&id) {
            let _ = rekey_inbox(link, &self.groups.provider, state);
        }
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
                let ahead = epoch.as_u64().saturating_sub(state.mls.epoch().as_u64());
                if (1..=MAX_EARLY_AHEAD).contains(&ahead) {
                    // Tampon plein : le plus ancien cède la place (un flot de messages illisibles
                    // ne bloque pas durablement les messages légitimes arrivés avant leur commit).
                    if state.early.len() >= MAX_EARLY {
                        state.early.remove(0);
                    }
                    state.early.push(bytes);
                }
                return;
            }
        };
        let Sender::Member(sender) = *processed.sender() else {
            return;
        };
        // Relecture indépendante, G1 : OpenMLS déchiffre encore les messages des époques passées
        // récentes, y compris ceux d'un membre retiré depuis. Un message d'une ancienne époque n'est
        // retenu que si sa feuille appartient toujours au même membre (même identité MLS) ; une
        // annonce de boîte d'une ancienne époque n'est jamais suivie.
        let stale = epoch != state.mls.epoch();
        let same_member = state
            .mls
            .members()
            .any(|m| m.index == sender && m.credential == *processed.credential());
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                if stale && !same_member {
                    return;
                }
                let Ok(message) = AppMessage::decode(&Zeroizing::new(app.into_bytes())) else {
                    return;
                };
                if stale && matches!(message.body(), Body::GroupBox { .. }) {
                    return;
                }
                // Boîte déplacée : un membre ne peut annoncer que la sienne (le message est signé par
                // sa feuille MLS). La carte est conservée, les dépôts en attente pour l'ancienne boîte
                // sont redirigés ; rien n'est envoyé, rien n'est affiché (règle A4).
                if let Body::GroupBox { leaf, card } = message.body() {
                    let index = LeafNodeIndex::new(*leaf);
                    let own = state.mls.own_leaf_index();
                    let old = member_card(&state.mls, &state.moved, index);
                    if sender.u32() == *leaf
                        && index != own
                        && let Some(old) = old
                        && let Ok(mut new) = MemberCard::parse(card)
                    {
                        // Le nom affiché reste celui de la feuille : une annonce ne renomme personne.
                        new.name = old.name.clone();
                        if let Ok(seed) = epoch_seed(&state.mls, &groups.provider, &new.send_id) {
                            for item in &mut state.outbox {
                                if item.card.send_id == old.send_id {
                                    item.card = new.clone();
                                    item.seed = seed.clone();
                                    item.tries = 0;
                                }
                            }
                        }
                        state.moved.retain(|(l, _)| l != leaf);
                        state.moved.push((*leaf, new));
                    }
                    return;
                }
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
                let removed: Vec<u32> = commit
                    .remove_proposals()
                    .map(|p| p.remove_proposal().removed().u32())
                    .collect();
                state.remember_epoch(&groups.provider);
                if state
                    .mls
                    .merge_staged_commit(&groups.provider, *commit)
                    .is_err()
                {
                    state.previous.clear();
                    return;
                }
                state.prune_moved(&removed);
                if !state.mls.is_active() {
                    if let Some(mut state) = groups.groups.remove(id) {
                        let _ = state.mls.delete(groups.provider.storage());
                        let _ = delete_queue(link, &state.inbox);
                        if let Some(old) = &state.retiring {
                            let _ = delete_queue(link, &old.inbox);
                        }
                    }
                    events.push(Event::GroupRemoved { group: id.clone() });
                    return;
                }
                // Nouvelle époque : nouvelle clé d'envoi sur sa boîte (RT-12).
                let _ = rekey_inbox(link, &groups.provider, state);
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
    let staged = StagedWelcome::new_from_welcome(provider, &join_config(), welcome, None).ok()?;
    // Relecture indépendante, G7 : seul l'administrateur (feuille 0) invite. Une invitation fabriquée
    // par un simple membre sur une branche à lui ferait croire au nouveau venu qu'il a rejoint le
    // vrai groupe.
    if staged.welcome_sender_index().u32() != 0 {
        return None;
    }
    staged.into_group(provider).ok()
}

/// Relève un blob d'une boîte, en acquittant au passage le blob précédent (`ack`) : `None` si la boîte
/// est vide, `Some(None)` si le blob ne complète aucun message, `Some(Some(message))` sinon. Le blob
/// rendu devient le prochain à acquitter.
fn next_message(
    link: &mut dyn RelayLink,
    inbox: &RecvQueue,
    reassembly: &mut Reassembly,
    ack: &mut Option<pm_proto::BlobId>,
) -> Result<Option<Option<Vec<u8>>>> {
    let response = link.request(
        &inbox.relay,
        Command::Recv {
            recv_id: inbox.recv_id,
            ack: ack.take(),
        },
        Some(inbox.auth.key()),
    )?;
    let Response::Msg { blob_id, blob } = response else {
        return Ok(None);
    };
    let complete = open_blob(&inbox.key, &inbox.send_id, &blob)
        .ok()
        .and_then(|frame| parse_frame(&frame).ok().and_then(|f| reassembly.push(f)));
    *ack = Some(blob_id);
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

    /// Relecture indépendante, G7 : Bob, simple membre, contourne l'API et invite Dave sur une
    /// branche du groupe qu'il est seul à connaître. Dave ne doit pas croire qu'il a rejoint le groupe.
    #[test]
    fn g7_a_welcome_from_a_non_administrator_is_refused() {
        let (mut net, _alice, mut bob, _carol, g) = world();
        let mut dave = user();
        let (d, b_d) = connect(&mut net, &mut bob, &mut dave);
        dave.share_key_package(&mut net, &b_d, &relay(), "Dave")
            .unwrap();
        bob.poll(&mut net, NOW).unwrap();
        let groups = &mut bob.groups;
        let kp = groups.received.remove(&d).unwrap();
        let st = groups.groups.get_mut(&g).unwrap();
        let (_, welcome, _) = st
            .mls
            .add_members(&groups.provider, &st.signer, &[kp])
            .unwrap();
        let welcome = welcome.tls_serialize_detached().unwrap();
        assert!(try_welcome(&dave.groups.provider, &welcome).is_none());
    }

    /// Relecture indépendante, G4 : des messages d'époques lointaines ne s'installent pas dans le
    /// tampon des messages « en avance », et un tampon plein laisse entrer le message le plus récent.
    #[test]
    fn g4_far_future_messages_do_not_poison_the_early_buffer() {
        let (mut net, _alice, mut bob, mut carol, g) = world();
        let groups = &mut bob.groups;
        let st = groups.groups.get_mut(&g).unwrap();
        let wire = st
            .mls
            .create_message(&groups.provider, &st.signer, &text("x").encode().unwrap())
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        // L'époque est en clair dans l'en-tête : version (2), format (2), identifiant du groupe
        // (longueur sur un octet), puis l'époque sur huit octets.
        let at = 5 + usize::from(wire[4]);
        let current = carol.group_epoch(&g).unwrap();
        let with_epoch = |epoch: u64, mark: u8| {
            let mut w = wire.clone();
            w[at..at + 8].copy_from_slice(&epoch.to_be_bytes());
            *w.last_mut().unwrap() = mark;
            w
        };
        let mut events = Vec::new();
        for i in 0..40u8 {
            carol.on_group_message(&mut net, &g, with_epoch(1 << 60, i), &mut events);
        }
        assert!(
            carol.groups.groups[&g].early.is_empty(),
            "époque lointaine jetée"
        );
        for i in 0..40u8 {
            carol.on_group_message(&mut net, &g, with_epoch(current + 1, i), &mut events);
        }
        let early = &carol.groups.groups[&g].early;
        assert_eq!(early.len(), MAX_EARLY);
        assert_eq!(
            early.last().unwrap().last(),
            Some(&39),
            "le plus récent est gardé"
        );
        assert!(events.is_empty());
    }

    /// Un membre ne peut annoncer que sa propre boîte : Bob, qui contourne l'API, ne détourne pas les
    /// dépôts destinés à Alice vers une boîte qu'il contrôle.
    #[test]
    fn a_box_notice_for_someone_else_is_ignored() {
        let (mut net, _alice, mut bob, mut carol, g) = world();
        let groups = &mut bob.groups;
        let st = groups.groups.get_mut(&g).unwrap();
        let own = st
            .mls
            .own_leaf_node()
            .and_then(MemberCard::of_leaf)
            .unwrap();
        let forge = |st: &mut GroupState, provider: &MlsProvider, leaf: u32| {
            let notice = AppMessage::new(
                crate::message::MessageId::random().unwrap(),
                None,
                0,
                Body::GroupBox {
                    leaf,
                    card: own.encode().unwrap().to_vec(),
                },
            )
            .unwrap();
            st.mls
                .create_message(provider, &st.signer, &notice.encode().unwrap())
                .unwrap()
                .tls_serialize_detached()
                .unwrap()
        };
        // Pour la feuille d'Alice (0), puis pour celle de Carol elle-même (2) : refusées.
        for leaf in [0u32, 2] {
            let forged = forge(st, &groups.provider, leaf);
            let mut events = Vec::new();
            carol.on_group_message(&mut net, &g, forged, &mut events);
            assert!(events.is_empty());
            assert!(carol.groups.groups[&g].moved.is_empty(), "feuille {leaf}");
        }
        // Pour la sienne (1) : acceptée, sans événement.
        let honest = forge(st, &groups.provider, 1);
        let mut events = Vec::new();
        carol.on_group_message(&mut net, &g, honest, &mut events);
        assert!(events.is_empty());
        let moved = &carol.groups.groups[&g].moved;
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].0, 1);
    }

    /// Relecture indépendante, G1 : OpenMLS garde les secrets de trois époques passées, et un membre
    /// retiré y figurait. Son message tardif ne doit ni rediriger la boîte du nouveau venu qui occupe
    /// sa feuille, ni s'afficher sous le nom de ce nouveau venu.
    #[test]
    fn g1_a_removed_member_cannot_act_as_the_newcomer_who_took_its_leaf() {
        let (mut net, mut alice, mut bob, mut carol, g) = world();
        let mut dave = user();
        let (d, a_d) = connect(&mut net, &mut alice, &mut dave);
        dave.share_key_package(&mut net, &a_d, &relay(), "Dave")
            .unwrap();
        alice.poll(&mut net, NOW).unwrap();
        let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
        // Carol prépare, tant qu'elle est membre, une annonce de boîte et un texte.
        let groups = &mut carol.groups;
        let st = groups.groups.get_mut(&g).unwrap();
        let own = st
            .mls
            .own_leaf_node()
            .and_then(MemberCard::of_leaf)
            .unwrap();
        let notice = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::GroupBox {
                leaf: carol_index,
                card: own.encode().unwrap().to_vec(),
            },
        )
        .unwrap();
        let mut forge = |m: &AppMessage| {
            st.mls
                .create_message(&groups.provider, &st.signer, &m.encode().unwrap())
                .unwrap()
                .tls_serialize_detached()
                .unwrap()
        };
        let late_notice = forge(&notice);
        let late_text = forge(&text("je suis Dave"));
        // Carol est retirée, Dave prend sa feuille ; Bob suit les deux changements.
        alice.remove_member(&mut net, &g, carol_index).unwrap();
        alice.add_member(&mut net, &g, &d).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        dave.poll(&mut net, NOW).unwrap();
        assert_eq!(
            dave.groups.groups[&g].mls.own_leaf_index().u32(),
            carol_index,
            "Dave occupe l'ancienne feuille de Carol"
        );
        for late in [late_notice, late_text] {
            let mut events = Vec::new();
            bob.on_group_message(&mut net, &g, late, &mut events);
            assert!(events.is_empty(), "rien n'est affiché au nom de Dave");
            assert!(
                bob.groups.groups[&g].moved.is_empty(),
                "boîte de Dave intacte"
            );
        }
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
        let card = member_cards(&carol.groups.groups[&g].mls, &[], &[])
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

    /// Red team RT-12 : un membre retiré connaît la carte (relais, file, graine d'envoi) de chaque autre
    /// membre. Après son retrait, et dès que la victime a relevé le commit, il ne doit plus pouvoir
    /// déposer dans sa boîte (remplissage, tampon des messages « en avance », réassemblages évincés).
    #[test]
    fn rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes() {
        let (mut net, mut alice, mut bob, carol, g) = world();
        let bob_inbox = bob.groups.groups[&g].inbox.send_id;
        let card = member_cards(&carol.groups.groups[&g].mls, &[], &[])
            .into_iter()
            .find(|c| c.send_id == bob_inbox)
            .unwrap();
        // Toutes les clés que Carol peut connaître : la graine de la carte, et celles de ses époques.
        let mut stolen = vec![*card.sender_seed];
        stolen.push(
            *epoch_seed(
                &carol.groups.groups[&g].mls,
                &carol.groups.provider,
                &card.send_id,
            )
            .unwrap(),
        );
        let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
        alice.remove_member(&mut net, &g, carol_index).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        for seed in stolen {
            let frame = vec![FRAME_NOISE];
            let blob = seal_blob(&card.queue_key, &card.send_id, &frame).unwrap();
            let mut seed = seed;
            let key = AuthKey::from_seed(&mut seed);
            let r = net
                .request(
                    &card.relay,
                    Command::Send {
                        send_id: card.send_id,
                        blob,
                    },
                    Some(&key),
                )
                .unwrap();
            assert_eq!(
                r,
                Response::Err(pm_proto::ErrorCode::Refused),
                "dépôt accepté"
            );
        }
        // Les membres restants, eux, continuent d'écrire à Bob.
        alice.send_group(&mut net, &g, &text("sans Carol")).unwrap();
        let ev = bob.poll(&mut net, NOW).unwrap();
        assert!(
            matches!(ev.as_slice(), [Event::GroupMessage { .. }]),
            "{ev:?}"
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
