//! Composition des groupes : partage d'une clé de groupe, création, ajout, retrait, départ, invitation
//! (`Welcome`) et traitement des commits et messages MLS reçus.

use crate::mls_storage::MlsProvider;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialWithKey, ExtensionType, GroupId as MlsGroupId,
    KeyPackage, LeafNodeIndex, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent,
    ProtocolMessage, Sender, SenderRatchetConfiguration, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::StorageProvider as _;
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::message::{AppMessage, Body};
use crate::messenger::{Event, Messenger, RelayAddress, RelayLink, delete_queue};
use crate::session::ContactId;

use super::card::{MemberCard, check_name, member_card};
use super::frames::{Reassembly, split_frames};
use super::state::{GroupState, PendingJoin};
use super::transport::{create_inbox, epoch_seed, epoch_targets, fan_out, rekey_inbox};
use super::{
    CIPHERSUITE, GROUP_ID_LEN, GroupId, MAX_EARLY, MAX_EARLY_AHEAD, MAX_FORWARD, MAX_GROUP_MEMBERS,
    MAX_PAST_EPOCHS, MAX_PENDING_JOINS, MEMBER_EXTENSION, OUT_OF_ORDER,
};

pub(super) fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(MEMBER_EXTENSION)]),
        None,
        None,
    )
}

/// Tolérance à l'ordre d'arrivée des messages d'un membre (voir [`OUT_OF_ORDER`]).
fn ratchet_config() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(OUT_OF_ORDER, MAX_FORWARD)
}

pub(super) fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .sender_ratchet_configuration(ratchet_config())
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

fn is_admin(mls: &MlsGroup) -> bool {
    mls.own_leaf_index().u32() == 0
}

/// Contenus d'un seul message admis dans un groupe : texte, modification, suppression. Les photos et les
/// messages vocaux passent par `attachments` ; tout le reste est ignoré.
pub(super) fn allowed_in_group(m: &AppMessage) -> bool {
    matches!(
        m.body(),
        Body::Text(_) | Body::Edit { .. } | Body::Delete { .. }
    )
}

/// Vrai si `adds` nouveaux membres tiennent dans un groupe qui en compte `members`.
pub(super) fn has_room(members: usize, adds: usize) -> bool {
    members.saturating_add(adds) <= MAX_GROUP_MEMBERS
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

fn protocol_message(bytes: &[u8]) -> Option<ProtocolMessage> {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .ok()?
        .try_into_protocol_message()
        .ok()
}

pub(super) fn try_welcome(provider: &MlsProvider, bytes: &[u8]) -> Option<MlsGroup> {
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
                .sender_ratchet_configuration(ratchet_config())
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
        let ephemeral = self.default_ephemeral();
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
                spare: None,
                former: Vec::new(),
                incoming: Vec::new(),
                ephemeral,
                spread_until: 0,
                kept: Vec::new(),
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
        if !has_room(state.mls.members().count(), 1) {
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

    pub(super) fn join(
        &mut self,
        link: &mut dyn RelayLink,
        mut mls: MlsGroup,
        pending: PendingJoin,
        now: u64,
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
        let ephemeral = self.default_ephemeral();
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
                spare: None,
                former: Vec::new(),
                incoming: Vec::new(),
                ephemeral,
                spread_until: 0,
                kept: Vec::new(),
            },
        );
        if let Some(state) = self.groups.groups.get_mut(&id) {
            let _ = rekey_inbox(link, &self.groups.provider, state);
        }
        events.push(Event::GroupJoined { group: id.clone() });
        for bytes in pending.early {
            self.on_group_message(link, &id, bytes, now, events);
        }
    }

    /// Traite un message MLS complet reçu dans la boîte d'un groupe. Tout message illisible, d'un autre
    /// groupe, rejoué, ou commit d'un autre membre que l'administrateur est ignoré.
    pub(super) fn on_group_message(
        &mut self,
        link: &mut dyn RelayLink,
        id: &GroupId,
        bytes: Vec<u8>,
        now: u64,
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
                if let Body::GroupBox { leaf, seq, card } = message.body() {
                    let index = LeafNodeIndex::new(*leaf);
                    let own = state.mls.own_leaf_index();
                    let old = member_card(&state.mls, &state.moved, index);
                    // G6 : une annonce plus ancienne que la carte suivie (livrée en retard par le
                    // relais), ou la même annonce répétée, ne change rien.
                    if sender.u32() == *leaf
                        && index != own
                        && let Some(old) = old
                        && *seq > old.seq
                        && let Ok(mut new) = MemberCard::parse(card)
                    {
                        new.seq = *seq;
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
                        // Un média en route vers l'ancienne boîte continue d'y arriver : son
                        // propriétaire la relève encore pendant la grâce.
                        state.former.retain(|(l, _)| l != leaf);
                        state.former.push((*leaf, old));
                    }
                    return;
                }
                if let Some(event) = state.on_media_part(id, sender.u32(), &message, now) {
                    events.push(event);
                } else if allowed_in_group(&message) {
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
                if !sound_adds || !has_room(state.mls.members().count(), adds) {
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
                    self.on_group_message(link, id, bytes, now, events);
                }
            }
            _ => {}
        }
    }
}
