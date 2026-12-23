//! État des groupes (`Groups`, `GroupState`, boîtes en cours de retrait, clés de groupe en attente) et son
//! format d'instantané.

use std::collections::HashMap;

use crate::mls_storage::{MlsProvider, SafeStorage};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    GroupId as MlsGroupId, KeyPackage, KeyPackageIn, KeyPackageRef, MlsGroup, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use pm_proto::SendId;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::messenger::{Event, Incoming, RecvQueue, Spare, valid_timer};
use crate::session::{CONTACT_ID_LEN, ContactId};
use crate::snapshot::{KEPT_MEDIA_VERSION, Reader as SnapReader, Writer};

use super::attachments::media_allowed;
use super::card::MemberCard;
use super::frames::{Reassembly, parse_frame};
use super::membership::join_config;
use super::transport::epoch_targets;
use super::{
    CIPHERSUITE, GROUP_MEDIA_DEPOSITS, GroupId, MAX_DEPOSIT_TRIES, MAX_EARLY, MAX_GROUP_MEMBERS,
    MAX_GROUPS, MAX_KEPT_MEDIA, MAX_OUTBOX, MAX_PENDING_JOINS, MAX_PREVIOUS, SEED_LEN,
};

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

/// Boîtes par feuille, sans doublon.
fn read_boxes(r: &mut SnapReader<'_>) -> Result<Vec<(u32, MemberCard)>> {
    let n = r.count()?;
    if n > MAX_GROUP_MEMBERS {
        return Err(Error::Corrupted);
    }
    let mut out: Vec<(u32, MemberCard)> = Vec::new();
    for _ in 0..n {
        let leaf = r.u32()?;
        let seq = r.u32()?;
        let mut card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
        card.seq = seq;
        if out.iter().any(|(l, _)| *l == leaf) {
            return Err(Error::Corrupted);
        }
        out.push((leaf, card));
    }
    Ok(out)
}

/// Médias gardés : nombre, blocs et boîtes bornés.
fn read_kept(r: &mut SnapReader<'_>) -> Result<Vec<KeptMedia>> {
    let n = r.count()?;
    if n > MAX_KEPT_MEDIA {
        return Err(Error::Corrupted);
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let frames = read_list(r, GROUP_MEDIA_DEPOSITS)?;
        if frames.len() != GROUP_MEDIA_DEPOSITS || frames.iter().any(|f| parse_frame(f).is_err()) {
            return Err(Error::Corrupted);
        }
        let boxes = r.count()?;
        if boxes > MAX_GROUP_MEMBERS {
            return Err(Error::Corrupted);
        }
        let mut waiting = Vec::new();
        for _ in 0..boxes {
            let card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
            let next = r.u8()?;
            if usize::from(next) >= GROUP_MEDIA_DEPOSITS {
                return Err(Error::Corrupted);
            }
            waiting.push((card, next));
        }
        out.push(KeptMedia { frames, waiting });
    }
    Ok(out)
}

/// Dépôt en attente (réseau injoignable, boîte pleine, ou boîte pas encore passée à la nouvelle époque).
pub(super) struct Outgoing {
    pub(super) card: MemberCard,
    pub(super) frame: Vec<u8>,
    /// Graine d'envoi utilisée au premier essai (celle de l'époque d'envoi).
    pub(super) seed: Zeroizing<[u8; SEED_LEN]>,
    /// Essais refusés déjà faits.
    pub(super) tries: u8,
}

/// Photo ou vocal envoyé, gardé jusqu'à ce que le facteur ait pris tous ses blocs (RT-38).
pub(super) struct KeptMedia {
    /// Blocs déjà chiffrés (MLS), communs à tous les membres : toujours [`GROUP_MEDIA_DEPOSITS`].
    pub(super) frames: Vec<Vec<u8>>,
    /// Boîtes à servir, dans l'ordre, et nombre de blocs déjà pris pour chacune.
    pub(super) waiting: Vec<(MemberCard, u8)>,
}

/// État local d'un groupe.
pub(super) struct GroupState {
    pub(super) mls: MlsGroup,
    pub(super) signer: SignatureKeyPair,
    pub(super) inbox: RecvQueue,
    pub(super) reassembly: Reassembly,
    /// Messages MLS d'une époque future, rejoués après le prochain commit.
    pub(super) early: Vec<Vec<u8>>,
    pub(super) outbox: Vec<Outgoing>,
    /// Époque dont la clé d'envoi est enregistrée sur la boîte (`None` : graine de la carte).
    pub(super) keyed_epoch: Option<u64>,
    /// Graines d'envoi de l'époque précédente, par boîte : un membre qui n'a pas encore relevé le
    /// dernier commit garde l'ancienne clé sur sa boîte ; on la réessaie pour ne pas retarder les
    /// messages. N'ouvre rien à un membre retiré, qui connaît déjà cette époque.
    pub(super) previous: Vec<(SendId, Zeroizing<[u8; SEED_LEN]>)>,
    /// Boîtes déplacées par leur membre (« renouveler toutes mes files ») : indice de feuille → carte
    /// qui remplace celle de la feuille MLS pour les dépôts.
    pub(super) moved: Vec<(u32, MemberCard)>,
    /// Notre propre boîte déplacée, telle qu'annoncée (`None` : celle de notre feuille), et l'époque
    /// de la dernière annonce (ré-annoncée à l'entretien après un changement d'époque, pour les
    /// membres ajoutés entre-temps).
    pub(super) own_card: Option<(MemberCard, u64)>,
    /// Ancienne boîte, encore relevée pendant la période de grâce.
    pub(super) retiring: Option<Retiring>,
    /// Boîte de réserve demandée au facteur (« renouveler toutes mes files », relecture indépendante,
    /// M7) : créée par lui à un instant qui lui est propre, adoptée à l'entretien suivant.
    pub(super) spare: Option<Spare>,
    /// Boîte précédente de chaque membre qui a déménagé (la dernière seulement) : un média déjà confié au
    /// facteur y arrive encore.
    pub(super) former: Vec<(u32, MemberCard)>,
    /// Photos et vocaux en cours de réception, un par membre.
    pub(super) incoming: Vec<GroupIncoming>,
    /// Durée éphémère de ce que l'utilisateur envoie dans ce groupe (0 = durable). Réglage local.
    pub(super) ephemeral: u32,
    /// Tant que cet instant n'est pas passé, les boîtes des membres figurent dans la table du facteur
    /// (envoi étalé en cours) ; 0 : elles n'y figurent pas.
    pub(super) spread_until: u64,
    /// Photos et vocaux pas encore confiés en entier au facteur, dans l'ordre d'envoi.
    pub(super) kept: Vec<KeptMedia>,
}

/// Photo ou vocal reçu en partie.
pub(super) struct GroupIncoming {
    /// Feuille de l'expéditeur.
    pub(super) leaf: u32,
    /// Arrivée de l'en-tête.
    pub(super) since: u64,
    pub(super) part: Incoming,
}

/// Ancienne boîte de groupe après un déplacement : relevée jusqu'à `until`, puis détruite.
pub(super) struct Retiring {
    pub(super) inbox: RecvQueue,
    pub(super) until: u64,
    pub(super) reassembly: Reassembly,
    /// Dernière annonce de la nouvelle boîte (secondes) : ré-annoncée une fois par jour tant que
    /// l'ancienne est relevée, pour réparer une annonce perdue (relecture indépendante, G6).
    pub(super) announced_at: u64,
}

impl GroupState {
    /// Retient les graines de l'époque courante, juste avant d'en changer.
    /// Les graines des [`PAST_SEED_EPOCHS`](super::PAST_SEED_EPOCHS) dernières époques sont gardées, les plus récentes en
    /// tête (relecture indépendante, G2 : un membre en retard de plusieurs changements a encore sa
    /// boîte sur une époque plus ancienne que la précédente).
    pub(super) fn remember_epoch(&mut self, provider: &MlsProvider) {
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
    pub(super) fn prune_moved(&mut self, removed: &[u32]) {
        let mls = &self.mls;
        self.moved.retain(|(leaf, _)| {
            !removed.contains(leaf) && mls.members().any(|m| m.index.u32() == *leaf)
        });
        self.former.retain(|(leaf, _)| {
            !removed.contains(leaf) && mls.members().any(|m| m.index.u32() == *leaf)
        });
        // La feuille d'un membre retiré peut être attribuée à un nouveau : rien ne lui est laissé.
        self.incoming.retain(|i| {
            !removed.contains(&i.leaf) && mls.members().any(|m| m.index.u32() == i.leaf)
        });
    }
}

/// Clé de groupe partagée, en attente d'une invitation (`Welcome`).
pub(super) struct PendingJoin {
    pub(super) inbox: RecvQueue,
    pub(super) signer: SignatureKeyPair,
    pub(super) key_package: KeyPackageRef,
    pub(super) reassembly: Reassembly,
    pub(super) early: Vec<Vec<u8>>,
}

/// Groupes de l'utilisateur et état MLS.
pub(crate) struct Groups {
    pub(super) provider: MlsProvider,
    pub(super) groups: HashMap<GroupId, GroupState>,
    pub(super) pending: Vec<PendingJoin>,
    /// Clés de groupe reçues, une par contact (la plus récente).
    pub(super) received: HashMap<ContactId, KeyPackage>,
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

    /// Boîtes de réserve demandées au facteur (M7).
    pub(crate) fn spares(&self) -> impl Iterator<Item = &Spare> {
        self.groups.values().filter_map(|g| g.spare.as_ref())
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
                w.u32(card.seq);
                w.bytes(&card.encode()?)?;
            }
            match &st.own_card {
                None => w.u8(0),
                Some((card, epoch)) => {
                    w.u8(1);
                    w.u32(card.seq);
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
                    w.u64(old.announced_at);
                }
            }
            match &st.spare {
                None => w.u8(0),
                Some(spare) => {
                    w.u8(1);
                    spare.write(w)?;
                }
            }
            w.len(st.former.len())?;
            for (leaf, card) in &st.former {
                w.u32(*leaf);
                w.u32(card.seq);
                w.bytes(&card.encode()?)?;
            }
            w.len(st.incoming.len())?;
            for i in &st.incoming {
                w.u32(i.leaf);
                w.u64(i.since);
                i.part.write(w)?;
            }
            w.u32(st.ephemeral);
            w.u64(st.spread_until);
            w.len(st.kept.len())?;
            for m in &st.kept {
                write_list(w, &m.frames)?;
                w.len(m.waiting.len())?;
                for (card, next) in &m.waiting {
                    w.bytes(&card.encode()?)?;
                    w.u8(*next);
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
            let mut mls = MlsGroup::load(out.provider.storage(), &MlsGroupId::from_slice(&id.0))
                .map_err(|_| Error::Corrupted)?
                .ok_or(Error::Corrupted)?;
            // La configuration est enregistrée avec le groupe : un groupe créé par une version précédente
            // reçoit la tolérance actuelle à l'ordre d'arrivée.
            mls.set_configuration(out.provider.storage(), &join_config())
                .map_err(|_| Error::Corrupted)?;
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
            let moved = read_boxes(r)?;
            let own_card = match r.u8()? {
                0 => None,
                1 => {
                    let seq = r.u32()?;
                    let mut card = MemberCard::parse(r.bytes()?).map_err(|_| Error::Corrupted)?;
                    card.seq = seq;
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
                    announced_at: r.u64()?,
                }),
                _ => return Err(Error::Corrupted),
            };
            let spare = match r.u8()? {
                0 => None,
                1 => Some(Spare::read(r)?),
                _ => return Err(Error::Corrupted),
            };
            let former = read_boxes(r)?;
            let n_incoming = r.count()?;
            if n_incoming > MAX_GROUP_MEMBERS {
                return Err(Error::Corrupted);
            }
            let mut incoming: Vec<GroupIncoming> = Vec::new();
            for _ in 0..n_incoming {
                let (leaf, since) = (r.u32()?, r.u64()?);
                let part = Incoming::read(r)?;
                if !media_allowed(&part.info) || incoming.iter().any(|i| i.leaf == leaf) {
                    return Err(Error::Corrupted);
                }
                incoming.push(GroupIncoming { leaf, since, part });
            }
            let ephemeral = r.u32()?;
            if !valid_timer(ephemeral) {
                return Err(Error::Corrupted);
            }
            let spread_until = r.u64()?;
            let kept = if r.version() >= KEPT_MEDIA_VERSION {
                read_kept(r)?
            } else {
                Vec::new()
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
                spare,
                former,
                incoming,
                ephemeral,
                spread_until,
                kept,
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
