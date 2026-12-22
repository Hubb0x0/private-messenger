//! Photos et messages vocaux de groupe : envoi étalé dans le temps, réassemblage borné, durée éphémère.
//!
//! Une photo déposée d'un coup dans la boîte de chaque membre se verrait chez le relais comme une rafale
//! (red team RT-24). Chaque média compte donc toujours [`GROUP_MEDIA_DEPOSITS`] dépôts par boîte, confiés
//! au facteur qui les fait partir un par un, à des instants aléatoires propres à chaque boîte. Tout est
//! chiffré ici (MLS, puis clé de la boîte) avant d'attendre : le facteur ne garde rien de lisible.

use openmls::prelude::tls_codec::Serialize as _;
use pm_proto::SendId;

use crate::error::{Error, Result};
use crate::message::{AppMessage, AttachmentInfo, AttachmentKind, Body, MessageId};
use crate::messenger::{
    Event, Incoming, Messenger, OutgoingAttachment, RelayLink, SentAttachment, prepare_attachment,
    valid_timer,
};
use crate::queue::seal_blob;

use super::frames::{noise_frame, split_frames};
use super::state::{GroupIncoming, GroupState, Groups};
use super::transport::{Target, epoch_targets, fan_out_frames};
use super::{GROUP_MEDIA_DEPOSITS, GroupId, MAX_GROUP_MEDIA_LEN, SPREAD_SECS};

/// Seuls une photo ou un message vocal, dans la limite de taille, entrent dans un groupe.
pub(super) fn media_allowed(info: &AttachmentInfo) -> bool {
    matches!(info.kind(), AttachmentKind::Image | AttachmentKind::Voice)
        && usize::try_from(info.size()).is_ok_and(|n| n <= MAX_GROUP_MEDIA_LEN)
}

impl GroupState {
    /// Réassemblage strict, comme dans une conversation à deux, avec **un** média en cours par membre : un
    /// nouvel en-tête ne remplace que celui du même expéditeur, donc personne ne peut faire perdre le
    /// média d'un autre. Rien n'est jamais répondu (règle A4).
    pub(super) fn on_media_part(
        &mut self,
        group: &GroupId,
        leaf: u32,
        message: &AppMessage,
        now: u64,
    ) -> Option<Event> {
        match message.body() {
            Body::Attachment(info) if media_allowed(info) => {
                self.incoming.retain(|i| i.leaf != leaf);
                self.incoming.push(GroupIncoming {
                    leaf,
                    since: now,
                    part: Incoming::start(message.clone())?,
                });
                None
            }
            Body::Chunk {
                attachment,
                index,
                data,
            } => {
                let pos = self
                    .incoming
                    .iter()
                    .position(|i| i.leaf == leaf && i.part.header.id() == *attachment)?;
                let finished = self.incoming.get_mut(pos)?.part.push(*index, data);
                if finished == Some(false) {
                    return None;
                }
                let done = self.incoming.remove(pos).part;
                finished.map(|_| Event::GroupAttachment {
                    group: group.clone(),
                    sender: leaf,
                    header: done.header,
                    data: done.data,
                })
            }
            _ => None,
        }
    }

    /// Oublie les médias restés incomplets, et les boîtes confiées au facteur pour un envoi terminé.
    pub(super) fn expire_media(&mut self, now: u64) {
        self.incoming
            .retain(|i| now < i.since.saturating_add(SPREAD_SECS));
        if now >= self.spread_until {
            self.spread_until = 0;
        }
    }
}

impl Groups {
    /// Boîtes des autres membres à confier au facteur, pour les groupes où un envoi étalé est en cours : la
    /// boîte actuelle de chacun et, s'il a déménagé, la précédente (il la relève encore).
    pub(crate) fn spread_entries(&self) -> Vec<pm_courier::SendEntry> {
        let mut out = Vec::new();
        for state in self.groups.values().filter(|s| s.spread_until != 0) {
            let own = state.mls.own_leaf_index();
            let mut targets: Vec<Target> =
                epoch_targets(&state.mls, &self.provider, &state.moved, &[own]).unwrap_or_default();
            for (_, card) in &state.former {
                if let Ok(seed) =
                    super::transport::epoch_seed(&state.mls, &self.provider, &card.send_id)
                {
                    targets.push((card.clone(), seed));
                }
            }
            for (card, seed) in targets {
                let mut entry = crate::courier::send_entry(&card.relay, card.send_id, &seed);
                entry.pace = pm_courier::Pace::Spread;
                // Un membre en retard garde sur sa boîte la clé d'une époque passée, ou celle de sa carte.
                let past = state
                    .previous
                    .iter()
                    .filter(|(id, _)| *id == card.send_id)
                    .map(|(_, seed)| &**seed)
                    .chain([&*card.sender_seed])
                    .take(pm_courier::table::MAX_PREVIOUS_SEEDS);
                entry.previous = past.map(pm_courier::Seed::from_bytes).collect();
                out.push(entry);
            }
        }
        out
    }
}

impl Messenger {
    /// Durée éphémère de ce que l'utilisateur envoie dans ce groupe (0 = durable).
    pub fn group_ephemeral(&self, group: &GroupId) -> Result<u32> {
        Ok(self
            .groups
            .groups
            .get(group)
            .ok_or(Error::NotFound)?
            .ephemeral)
    }

    /// Règle la durée éphémère de ce que l'utilisateur envoie dans ce groupe : 0, ou dans les bornes du
    /// format. Réglage local : rien n'est envoyé, chaque message porte sa propre durée, et celle des
    /// autres membres ne change pas.
    pub fn set_group_ephemeral(&mut self, group: &GroupId, seconds: u32) -> Result<()> {
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        if !valid_timer(seconds) {
            return Err(Error::InvalidParams);
        }
        state.ephemeral = seconds;
        Ok(())
    }

    /// Compose un message de contenu qui porte la durée éphémère du groupe.
    pub fn compose_group(
        &self,
        group: &GroupId,
        body: Body,
        reply_to: Option<MessageId>,
    ) -> Result<AppMessage> {
        AppMessage::new(
            MessageId::random()?,
            reply_to,
            self.group_ephemeral(group)?,
            body,
        )
    }

    /// Annonce un envoi étalé dans ce groupe : les boîtes des membres entrent dans la table du facteur
    /// ([`Self::courier_table`]) pour trois jours. À appeler, puis à suivre d'une mise à jour de la table,
    /// avant [`Self::send_group_attachment`].
    pub fn open_group_spread(&mut self, group: &GroupId, now: u64) -> Result<()> {
        let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        state.spread_until = now.saturating_add(SPREAD_SECS);
        Ok(())
    }

    /// Envoie une photo ou un message vocal au groupe : métadonnées retirées, toujours
    /// [`GROUP_MEDIA_DEPOSITS`] dépôts par membre, étalés par le facteur. [`Error::InvalidParams`] (rien
    /// n'est envoyé) pour un autre genre, un contenu invalide ou plus grand que
    /// [`MAX_GROUP_MEDIA_LEN`] ; [`Error::TooManyPending`] si trop de médias attendent encore. Un média est
    /// accepté en entier ou pas du tout.
    pub fn send_group_attachment(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        out: &OutgoingAttachment<'_>,
    ) -> Result<SentAttachment> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        let (sent, parts) = prepare_attachment(out, state.ephemeral)?;
        if !matches!(sent.header.body(), Body::Attachment(info) if media_allowed(info)) {
            return Err(Error::InvalidParams);
        }
        let own = state.mls.own_leaf_index();
        let targets = epoch_targets(&state.mls, &groups.provider, &state.moved, &[own])?;
        let boxes: Vec<SendId> = targets.iter().map(|(card, _)| card.send_id).collect();
        let room = link.spread_room(&boxes)?;
        if room.is_some_and(|n| n < GROUP_MEDIA_DEPOSITS) {
            return Err(Error::TooManyPending);
        }
        let mut frames = Vec::with_capacity(GROUP_MEDIA_DEPOSITS);
        for part in &parts {
            let wire = state
                .mls
                .create_message(&groups.provider, &state.signer, &part.encode()?)
                .map_err(|_| Error::Crypto)?
                .tls_serialize_detached()
                .map_err(|_| Error::Crypto)?;
            frames.extend(split_frames(&wire)?);
        }
        // Un message tient dans un seul bloc : garanti par les tailles, vérifié ici.
        if frames.len() != parts.len() || frames.len() > GROUP_MEDIA_DEPOSITS {
            return Err(Error::Crypto);
        }
        frames.resize_with(GROUP_MEDIA_DEPOSITS, noise_frame);
        // Clés de message avancées : état enregistré avant que quoi que ce soit ne parte (RT-11).
        link.checkpoint(self)?;
        if room.is_none() {
            let state = self.groups.groups.get_mut(group).ok_or(Error::NotFound)?;
            fan_out_frames(link, &mut state.outbox, &state.previous, &targets, &frames)?;
            return Ok(sent);
        }
        for (card, _) in &targets {
            for frame in &frames {
                let blob = seal_blob(&card.queue_key, &card.send_id, frame)?;
                link.spread(&card.send_id, blob)?;
            }
        }
        Ok(sent)
    }
}
