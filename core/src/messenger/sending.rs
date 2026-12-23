//! Envois : messages, pièces jointes, durée éphémère, bruit de trafic, réveil du contact et file des
//! messages non envoyés.

use pm_proto::Command;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::media::{self, MediaKind};
use crate::message::{AppMessage, AttachmentInfo, AttachmentKind, Body, CHUNK_LEN, MessageId};
use crate::queue::{MAX_BLOB_PAYLOAD, seal_blob};
use crate::session::ContactId;
use crate::voice;

use super::relay_ops::expect_ok;
use super::state::Stage;
use super::{
    MAX_WAITING, Messenger, OutgoingAttachment, RelayLink, SentAttachment, attachment_deposits,
};

/// Prépare une pièce jointe : métadonnées retirées, genre vérifié, puis en-tête et blocs, tous construits
/// et validés avant le premier envoi. Commun aux conversations et aux groupes.
pub(crate) fn prepare_attachment(
    out: &OutgoingAttachment<'_>,
    expire_secs: u32,
) -> Result<(SentAttachment, Vec<AppMessage>)> {
    let clean = media::sanitize(out.data)?;
    let mime = match (out.kind, media::detect(&clean)) {
        (AttachmentKind::Image, MediaKind::Other) => return Err(Error::InvalidParams),
        (AttachmentKind::Image, MediaKind::Jpeg) => "image/jpeg",
        (AttachmentKind::Image, MediaKind::Png) => "image/png",
        // Message vocal : uniquement le conteneur du projet (paquets Opus, aucune métadonnée) ; un
        // fichier audio ordinaire est refusé. Type et nom fixes : rien ne vient de l'appelant.
        (AttachmentKind::Voice, _) => {
            voice::inspect(&clean).map_err(|_| Error::InvalidParams)?;
            voice::MIME
        }
        _ => out.mime,
    };
    let name = if out.kind == AttachmentKind::Voice {
        None
    } else {
        out.name
    };
    let size = u32::try_from(clean.len()).map_err(|_| Error::InvalidParams)?;
    let info = AttachmentInfo::new(out.kind, size, mime, name).map_err(|_| Error::InvalidParams)?;
    let info = if out.view_once {
        info.once().map_err(|_| Error::InvalidParams)?
    } else {
        info
    };
    let header = AppMessage::new(
        MessageId::random()?,
        out.reply_to,
        expire_secs,
        Body::Attachment(info),
    )?;
    // Tous les messages sont construits (et validés) avant le premier envoi.
    let mut parts = vec![header.clone()];
    for (index, data) in clean.chunks(CHUNK_LEN).enumerate() {
        parts.push(AppMessage::new(
            MessageId::random()?,
            None,
            expire_secs,
            Body::Chunk {
                attachment: header.id(),
                index: u16::try_from(index).map_err(|_| Error::InvalidParams)?,
                data: data.to_vec(),
            },
        )?);
    }
    let sent = SentAttachment {
        header,
        data: clean,
    };
    Ok((sent, parts))
}

impl Messenger {
    /// Envoie un message applicatif à un contact connecté.
    pub fn send(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        message: &AppMessage,
    ) -> Result<()> {
        self.send_recorded(link, contact, message, |m, link| link.checkpoint(m))
    }

    /// [`Self::send`], où `record` remplace le point de reprise ([`RelayLink::checkpoint`]) : l'appelant y
    /// enregistre **ensemble** l'état, qui contient le message chiffré, et son historique. Une erreur de
    /// `record` annule l'envoi : rien ne part. Ensuite, avec un lien qui garde les messages
    /// ([`RelayLink::keeps_unsent`]), l'envoi est réussi même si rien ne peut encore partir (RT-38).
    pub fn send_recorded(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        message: &AppMessage,
        record: impl FnOnce(&Self, &mut dyn RelayLink) -> Result<()>,
    ) -> Result<()> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        // Un contenu porte toujours la durée de la conversation : un bogue de l'application ne doit pas
        // rendre durable un message que les deux parties croient éphémère (ni l'inverse).
        if message.is_content() && message.expire_secs() != c.ephemeral {
            return Err(Error::InvalidParams);
        }
        let plain = message.encode()?;
        self.send_all(link, contact, &[plain], record)
    }

    /// Conversation tout juste établie : applique la durée par défaut et la propose au contact. Au
    /// mieux : si la proposition se perd, chaque message porte de toute façon sa propre durée.
    pub(super) fn open_timer(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let seconds = self.default_ephemeral;
        if let Some(c) = self.contacts.get_mut(id) {
            c.ephemeral = seconds;
            c.timer_open = true;
        }
        if seconds == 0 {
            return;
        }
        let proposal = MessageId::random()
            .and_then(|mid| AppMessage::new(mid, None, 0, Body::ProposeEphemeral { seconds }));
        if let Ok(proposal) = proposal {
            let _ = self.send(link, id, &proposal);
        }
    }

    /// Règle la durée des messages éphémères de la conversation : 0, ou de
    /// [`MIN_EXPIRY_SECS`](crate::message::MIN_EXPIRY_SECS) à
    /// [`MAX_EXPIRY_SECS`](crate::message::MAX_EXPIRY_SECS). Le changement est envoyé au contact
    /// (`Body::SetEphemeral`), puis appliqué localement. Valeur hors bornes : [`Error::InvalidParams`],
    /// rien n'est envoyé. Renvoie le message envoyé, à conserver dans l'historique.
    pub fn set_ephemeral(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        seconds: u32,
    ) -> Result<AppMessage> {
        let change = AppMessage::new(
            MessageId::random()?,
            None,
            0,
            Body::SetEphemeral { seconds },
        )
        .map_err(|_| Error::InvalidParams)?;
        self.send(link, contact, &change)?;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.ephemeral = seconds;
        c.timer_open = false;
        Ok(change)
    }

    /// Compose un message de contenu qui porte la durée éphémère de la conversation.
    pub fn compose(
        &self,
        contact: &ContactId,
        body: Body,
        reply_to: Option<MessageId>,
    ) -> Result<AppMessage> {
        AppMessage::new(
            MessageId::random()?,
            reply_to,
            self.ephemeral(contact)?,
            body,
        )
    }

    /// Envoie une pièce jointe : métadonnées retirées (toute image JPEG ou PNG, quel que soit le genre
    /// annoncé), puis un en-tête et ses blocs, chacun dans un message ordinaire de taille fixe.
    /// [`Error::InvalidParams`] (rien n'est envoyé) si le contenu dépasse la taille maximale, si une image
    /// n'est ni JPEG ni PNG, ou si le type ou le nom sont invalides ; [`Error::Malformed`] si une image
    /// est corrompue. Renvoie l'en-tête envoyé (son identifiant est celui de la pièce jointe) et le
    /// contenu réellement parti, pour l'historique de l'expéditeur.
    pub fn send_attachment(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        out: &OutgoingAttachment<'_>,
    ) -> Result<SentAttachment> {
        self.send_attachment_recorded(link, contact, out, |m, link, _| link.checkpoint(m))
    }

    /// [`Self::send_attachment`], avec un enregistrement par l'appelant comme dans
    /// [`Self::send_recorded`]. Tous les morceaux entrent dans l'état en une fois : une photo est gardée
    /// en entier ou pas du tout.
    pub fn send_attachment_recorded(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        out: &OutgoingAttachment<'_>,
        record: impl FnOnce(&Self, &mut dyn RelayLink, &SentAttachment) -> Result<()>,
    ) -> Result<SentAttachment> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        let (sent, mut parts) = prepare_attachment(out, c.ephemeral)?;
        // Taille masquée : le nombre de dépôts est arrondi à la puissance de deux supérieure (au plus le
        // maximum possible) par des messages factices, indiscernables des blocs pour le relais.
        let target = attachment_deposits(parts.len());
        while parts.len() < target {
            parts.push(AppMessage::new(MessageId::random()?, None, 0, Body::Noise)?);
        }
        let plains = parts
            .iter()
            .map(AppMessage::encode)
            .collect::<Result<Vec<_>>>()?;
        self.send_all(link, contact, &plains, |m, link| record(m, link, &sent))?;
        Ok(sent)
    }

    /// Bruit de trafic : envoie un message factice (`Body::Noise`) à un contact prêt tiré au hasard,
    /// indiscernable d'un vrai message pour le relais et le réseau, jeté sans trace à la réception.
    /// Les contacts dont l'envoi est bloqué (changement de clé non validé, règle C9) sont exclus.
    /// Renvoie `false`, sans aucune requête, s'il n'y a aucun contact éligible.
    pub fn send_noise(&mut self, link: &mut dyn RelayLink) -> Result<bool> {
        use rand::seq::IndexedRandom;
        let mut eligible = Vec::new();
        for (id, c) in &self.contacts {
            if c.stage == Stage::Ready && self.client.pending_identity_change(id)?.is_none() {
                eligible.push(id.clone());
            }
        }
        let Some(target) = eligible.choose(&mut rand::rng()).cloned() else {
            return Ok(false);
        };
        let noise = AppMessage::new(MessageId::random()?, None, 0, Body::Noise)?;
        self.send(link, &target, &noise)?;
        Ok(true)
    }

    pub(super) fn send_plain(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        plain: &[u8],
    ) -> Result<()> {
        self.send_all(link, contact, &[plain], |m, link| link.checkpoint(m))
    }

    /// Chiffre des messages, les ajoute à ceux à déposer, enregistre l'état (`record`), puis les confie au
    /// lien. Chacun reste dans l'état jusqu'à ce que le lien l'ait pris : le facteur ne répond « pris »
    /// qu'une fois le message sur le stockage (RT-38). Un message confié deux fois (réponse perdue, arrêt
    /// brutal) est le même chiffré : libsignal écarte le second chez le contact.
    fn send_all(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        plains: &[impl AsRef<[u8]>],
        record: impl FnOnce(&Self, &mut dyn RelayLink) -> Result<()>,
    ) -> Result<()> {
        let too_many = |m: &Self| {
            m.contacts
                .get(contact)
                .is_some_and(|c| c.upkeep.unsent.len().saturating_add(plains.len()) > MAX_WAITING)
        };
        if too_many(self) {
            self.flush_unsent(link, contact);
            if too_many(self) {
                return Err(Error::TooManyPending);
            }
        }
        if self.contacts.get(contact).is_none_or(|c| c.send.is_none()) {
            return Err(Error::NotReady);
        }
        let mut wires = Vec::with_capacity(plains.len());
        for plain in plains {
            let wire = Zeroizing::new(self.client.encrypt(contact, plain.as_ref())?);
            if wire.len() > MAX_BLOB_PAYLOAD {
                return Err(Error::Malformed);
            }
            wires.push(wire);
        }
        // Les messages déjà gardés passent avant (ordre conservé au mieux).
        if let Some(c) = self.contacts.get_mut(contact) {
            c.upkeep.unsent.append(&mut wires);
        }
        if let Err(e) = record(self, link) {
            self.forget_last_unsent(contact, plains.len());
            return Err(e);
        }
        match self.try_flush_unsent(link, contact) {
            Ok(()) => self.wake_contact(link, contact),
            Err(_) if link.keeps_unsent() => {}
            Err(e) => {
                self.forget_last_unsent(contact, plains.len());
                return Err(e);
            }
        }
        Ok(())
    }

    /// Retire les `n` derniers messages à déposer (ou moins, si certains sont déjà partis).
    fn forget_last_unsent(&mut self, contact: &ContactId, n: usize) {
        if let Some(c) = self.contacts.get_mut(contact) {
            let keep = c.upkeep.unsent.len().saturating_sub(n);
            c.upkeep.unsent.truncate(keep);
        }
    }

    /// Vrai si des messages sont encore gardés ici, faute d'avoir pu être confiés au facteur (stockage
    /// plein, facteur arrêté) ou déposés après un changement de file.
    pub fn has_unsent(&self) -> bool {
        self.contacts.values().any(|c| !c.upkeep.unsent.is_empty()) || self.groups.has_unsent()
    }

    /// Demande au relais de réveil du contact de le réveiller (s'il a partagé une adresse). Au mieux :
    /// un échec n'empêche pas l'envoi (le contact relèvera de toute façon à l'ouverture). Non signée :
    /// le relais de réveil ne sait pas qui réveille.
    pub(super) fn wake_contact(&self, link: &mut dyn RelayLink, contact: &ContactId) {
        if let Some(address) = self.contacts.get(contact).and_then(|c| c.wake.as_ref()) {
            let _ = link.request(
                address.relay(),
                Command::Wake {
                    wake_id: address.wake_id(),
                },
                None,
            );
        }
    }

    /// Dépose dans la file actuelle du contact les messages repris après un changement de file, dans
    /// l'ordre ; s'arrête au premier échec (réseau coupé, sortie pleine) sans rien perdre.
    pub(super) fn flush_unsent(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let _ = self.try_flush_unsent(link, id);
    }

    /// [`Self::flush_unsent`], en rendant l'erreur du premier dépôt qui échoue (`Network` : relais
    /// injoignable ou réponse perdue ; `Relay` : refus).
    pub(super) fn try_flush_unsent(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
    ) -> Result<()> {
        self.reclaim_pending(link, id);
        loop {
            let Some(c) = self.contacts.get(id) else {
                return Ok(());
            };
            let (Some(wire), Some(send)) = (c.upkeep.unsent.first(), c.send.as_ref()) else {
                return Ok(());
            };
            let blob = seal_blob(&send.key, &send.send_id, wire)?;
            let command = Command::Send {
                send_id: send.send_id,
                blob,
            };
            expect_ok(link.request(&send.relay, command, Some(send.auth.key())))?;
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.unsent.remove(0);
            }
        }
    }

    /// [`Self::flush_unsent`] pour tous les contacts qui ont des messages repris en attente.
    pub(super) fn flush_all_unsent(&mut self, link: &mut dyn RelayLink) {
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| !c.upkeep.unsent.is_empty() || !c.upkeep.replaced.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.flush_unsent(link, &id);
        }
    }
}
