//! État d'un contact : files des deux sens, étape de la poignée de main, entretien des files, files de
//! réserve, pièces jointes en cours de réception, et leur lecture/écriture dans l'instantané.

use pm_proto::{QueueLifetime, RecvId, SendId, WakeId};
use zeroize::Zeroizing;

use crate::bundle::PublicKeyBundle;
use crate::error::{Error, Result};
use crate::message::{AppMessage, AttachmentInfo, Body, CHUNK_LEN};
use crate::secrets::{AuthSeed, QueueKey};
use crate::snapshot::{REPLACED_VERSION, Reader, Writer};
use crate::wake::WakeAddress;

use super::{MAX_INCOMING_ATTACHMENTS, MAX_NAME_LEN, MAX_REPLACED, MAX_UNSENT, RelayAddress};

/// Pièce jointe en cours de réception.
pub(crate) struct Incoming {
    pub(crate) header: AppMessage,
    pub(crate) info: AttachmentInfo,
    pub(crate) next: u16,
    pub(crate) data: Vec<u8>,
}

/// File dont on est le destinataire.
pub(crate) struct RecvQueue {
    pub(crate) relay: RelayAddress,
    pub(crate) recv_id: RecvId,
    pub(crate) send_id: SendId,
    pub(crate) auth: AuthSeed,
    pub(crate) key: QueueKey,
}

impl RecvQueue {
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(self.relay.as_str())?;
        w.raw(self.recv_id.as_bytes());
        w.raw(self.send_id.as_bytes());
        w.raw(self.auth.expose());
        w.raw(self.key.expose());
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            relay: RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?,
            recv_id: RecvId::from_bytes(r.array()?),
            send_id: SendId::from_bytes(r.array()?),
            auth: AuthSeed::from_bytes(&r.array()?),
            key: QueueKey::from_bytes(&r.array()?),
        })
    }
}

/// File dont on est l'expéditeur.
pub(super) struct SendQueue {
    pub(super) relay: RelayAddress,
    pub(super) send_id: SendId,
    pub(super) auth: AuthSeed,
    pub(super) key: QueueKey,
}

impl SendQueue {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(self.relay.as_str())?;
        w.raw(self.send_id.as_bytes());
        w.raw(self.auth.expose());
        w.raw(self.key.expose());
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            relay: RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?,
            send_id: SendId::from_bytes(r.array()?),
            auth: AuthSeed::from_bytes(&r.array()?),
            key: QueueKey::from_bytes(&r.array()?),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    /// Invitation publiée, en attente d'une demande (côté invitant).
    Invited { expires_at: u64 },
    /// Demande envoyée, en attente de l'acceptation (côté invité).
    AwaitingAccept,
    /// Acceptation envoyée, en attente du message « prêt » (côté invitant).
    AwaitingReady,
    /// Conversation établie.
    Ready,
    /// Demande chiffrée, dépôt non confirmé par le relais (côté invité) : redéposée à chaque relève.
    Requesting,
    /// Demande reçue, acceptation pas encore confirmée par les relais (côté invitant).
    Accepting,
    /// Acceptation reçue, message « prêt » pas encore confirmé par les relais (côté invité).
    Finishing,
}

/// Demande chiffrée dont le dépôt n'a pas été confirmé par le relais (`None` : confirmé).
pub(super) type Unconfirmed = Option<Zeroizing<Vec<u8>>>;

/// Étape de poignée de main décidée mais pas encore confirmée par les relais (reprise après coupure).
/// Elle est gardée dans l'état, donc dans le coffre, et rejouée telle quelle : le même chiffré est
/// redéposé, aucune clé de message n'est consommée par tentative.
pub(super) struct Step {
    /// Clé publique d'expéditeur du contact à enregistrer sur notre file (`KEY`) ; `None` une fois
    /// confirmée (ou sans objet : demande).
    pub(super) register: Option<[u8; pm_proto::PUB_LEN]>,
    /// Message de poignée de main déjà chiffré par la session, à déposer dans la file du contact.
    pub(super) wire: Zeroizing<Vec<u8>>,
}

impl Step {
    fn write_opt(step: Option<&Self>, w: &mut Writer) -> Result<()> {
        let Some(step) = step else {
            w.u8(0);
            return Ok(());
        };
        w.u8(1);
        match &step.register {
            None => w.u8(0),
            Some(key) => {
                w.u8(1);
                w.raw(key);
            }
        }
        w.bytes(&step.wire)
    }

    fn read_opt(r: &mut Reader<'_>) -> Result<Option<Self>> {
        match r.u8()? {
            0 => return Ok(None),
            1 => {}
            _ => return Err(Error::Corrupted),
        }
        let register = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(Error::Corrupted),
        };
        let wire = r.bytes()?;
        if wire.is_empty() || wire.len() > crate::queue::MAX_BLOB_PAYLOAD {
            return Err(Error::Corrupted);
        }
        Ok(Some(Self {
            register,
            wire: Zeroizing::new(wire.to_vec()),
        }))
    }
}

/// Entretien des files d'une conversation (facteur) : signe de vie, rotation, ancienne file.
pub(super) struct Upkeep {
    /// Dernier signe de vie envoyé au contact.
    pub(super) last_signal: u64,
    /// Prochaine rotation automatique de notre file de réception (0 : à tirer).
    pub(super) next_rotation: u64,
    /// Dernière demande de renouvellement du contact servie.
    pub(super) renew_served: u64,
    /// Ancienne file de réception, encore relevée jusqu'à l'instant indiqué, puis détruite.
    pub(super) retiring: Option<(RecvQueue, u64)>,
    /// Destruction de l'ancienne file déjà confiée au facteur (elle reste relevée jusqu'à disparaître).
    pub(super) retire_asked: bool,
    /// File de réserve demandée au facteur (renouvellement quotidien décalé, red team RT-17).
    pub(super) spare: Option<Spare>,
    /// Messages déjà chiffrés (libsignal) repris au facteur après un changement de file du contact
    /// (`Handshake::Move`) et pas encore déposés dans la nouvelle file : gardés dans le coffre jusqu'au
    /// dépôt effectif, dans l'ordre (bug « messages en attente non rechiffrés », partie A, point 3).
    pub(super) unsent: Vec<Zeroizing<Vec<u8>>>,
    /// Files remplacées par le contact et pas encore entièrement reprises au facteur, de la plus ancienne à
    /// la plus récente. Elles restent dans sa table jusque-là : sinon il détruirait ce qui y attend, si la
    /// reprise est interrompue (RT-40).
    pub(super) replaced: Vec<SendQueue>,
    /// Numéro de notre dernière annonce `Handshake::Move` à ce contact (G6).
    pub(super) move_sent: u16,
    /// Numéro de la dernière annonce `Handshake::Move` suivie, venant de ce contact (G6).
    pub(super) move_seen: u16,
    /// « Renouveler toutes mes files » en cours pour ce contact : une fois la réserve urgente adoptée,
    /// lui demander de changer sa file aussi (`Handshake::Renew`) (relecture indépendante, M7).
    pub(super) renew_wanted: bool,
    /// Notre file de réception a disparu du relais (RT-13) : une réserve urgente la remplacera, sans
    /// délai de grâce puisqu'il n'y a plus rien à relever (M7).
    pub(super) recv_lost: bool,
}

impl Upkeep {
    pub(super) fn new(now: u64) -> Self {
        Self {
            last_signal: now,
            next_rotation: 0,
            renew_served: 0,
            retiring: None,
            retire_asked: false,
            spare: None,
            unsent: Vec::new(),
            replaced: Vec::new(),
            move_sent: 0,
            move_seen: 0,
            renew_wanted: false,
            recv_lost: false,
        }
    }

    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        w.u64(self.last_signal);
        w.u64(self.next_rotation);
        w.u64(self.renew_served);
        match &self.retiring {
            None => w.u8(0),
            Some((q, until)) => {
                w.u8(1);
                q.write(w)?;
                w.u64(*until);
            }
        }
        w.len(self.unsent.len())?;
        for wire in &self.unsent {
            w.bytes(wire)?;
        }
        w.u8(u8::from(self.retire_asked));
        match &self.spare {
            None => w.u8(0),
            Some(s) => {
                w.u8(1);
                s.write(w)?;
            }
        }
        w.u16(self.move_sent);
        w.u16(self.move_seen);
        w.u8(u8::from(self.renew_wanted));
        w.u8(u8::from(self.recv_lost));
        w.len(self.replaced.len())?;
        for q in &self.replaced {
            q.write(w)?;
        }
        Ok(())
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            last_signal: r.u64()?,
            next_rotation: r.u64()?,
            renew_served: r.u64()?,
            retiring: match r.u8()? {
                0 => None,
                1 => Some((RecvQueue::read(r)?, r.u64()?)),
                _ => return Err(Error::Corrupted),
            },
            unsent: {
                let n = r.count()?;
                if n > MAX_UNSENT {
                    return Err(Error::Corrupted);
                }
                let mut unsent = Vec::new();
                for _ in 0..n {
                    let wire = r.bytes()?;
                    if wire.is_empty() || wire.len() > crate::queue::MAX_BLOB_PAYLOAD {
                        return Err(Error::Corrupted);
                    }
                    unsent.push(Zeroizing::new(wire.to_vec()));
                }
                unsent
            },
            retire_asked: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Corrupted),
            },
            spare: match r.u8()? {
                0 => None,
                1 => Some(Spare::read(r)?),
                _ => return Err(Error::Corrupted),
            },
            move_sent: r.u16()?,
            move_seen: r.u16()?,
            renew_wanted: read_flag(r)?,
            recv_lost: read_flag(r)?,
            replaced: {
                let n = if r.version() >= REPLACED_VERSION {
                    r.count()?
                } else {
                    0
                };
                if n > MAX_REPLACED {
                    return Err(Error::Corrupted);
                }
                (0..n).map(|_| SendQueue::read(r)).collect::<Result<_>>()?
            },
        })
    }
}

fn read_flag(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Corrupted),
    }
}

/// File de réserve d'une conversation (red team RT-17) : graines générées ici et gardées dans le coffre ;
/// le facteur crée la file à un instant aléatoire et ne rend que ses identifiants.
pub(crate) struct Spare {
    /// Relais choisi (autre que celui de la file du contact si possible).
    pub(crate) relay: RelayAddress,
    /// Graine du destinataire (nous).
    pub(crate) auth: AuthSeed,
    /// Graine d'expéditeur, transmise au contact dans l'annonce `Move`.
    pub(crate) sender: AuthSeed,
    /// Réserve urgente : le facteur la crée vite (relecture indépendante, M7).
    pub(crate) urgent: bool,
}

impl Spare {
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(self.relay.as_str())?;
        w.raw(self.auth.expose());
        w.raw(self.sender.expose());
        w.u8(u8::from(self.urgent));
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            relay: RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?,
            auth: AuthSeed::from_bytes(&r.array()?),
            sender: AuthSeed::from_bytes(&r.array()?),
            urgent: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Corrupted),
            },
        })
    }

    pub(crate) fn entry(&self, lifetime: QueueLifetime) -> pm_courier::SpareEntry {
        pm_courier::SpareEntry {
            relay: self.relay.clone(),
            seed: pm_courier::Seed::from_bytes(self.auth.expose()),
            sender_pub: self.sender.key().public(),
            lifetime,
            urgent: self.urgent,
        }
    }
}

pub(super) struct Contact {
    pub(super) name: String,
    /// Bundle publié dans l'invitation (côté invitant, tant que la demande n'est pas arrivée) : ses
    /// pré-clés privées sont effacées si l'invitation expire ou est supprimée.
    pub(super) bundle: Option<PublicKeyBundle>,
    pub(super) stage: Stage,
    pub(super) recv: RecvQueue,
    pub(super) send: Option<SendQueue>,
    /// Pièces jointes en cours de réception, de la plus ancienne à la plus récente.
    pub(super) incoming: Vec<Incoming>,
    /// Durée des messages éphémères de la conversation (0 = désactivé).
    pub(super) ephemeral: u32,
    /// Vrai tant que la proposition de durée par défaut du contact peut encore être prise en compte :
    /// depuis l'établissement, jusqu'à la première proposition reçue ou au premier réglage explicite.
    pub(super) timer_open: bool,
    /// Dernier signe de vie du contact : création, ou dernier message déchiffré venant de lui.
    pub(super) last_seen: u64,
    /// Avertissement d'inactivité déjà émis pour le décompte en cours.
    pub(super) warned: bool,
    /// Adresse de réveil partagée par le contact (réveils groupés).
    pub(super) wake: Option<WakeAddress>,
    /// Notre adresse de réveil telle que le contact la connaît (`None` : aucune ou retirée).
    pub(super) wake_told: Option<WakeId>,
    /// Entretien des files (facteur).
    pub(super) upkeep: Upkeep,
    /// Étape de poignée de main en attente de confirmation par les relais.
    pub(super) step: Option<Step>,
    /// Conversation réglée sur Rapide par l'utilisateur (rythme par conversation) : ses files suivent
    /// le rythme Rapide du facteur, quel que soit le rythme général. Réglage local, jamais transmis.
    pub(super) fast: bool,
    /// Contact né d'une présentation (B1) : nom de la personne qui l'a présenté, tel qu'il était à ce
    /// moment. Sert à la mention « présenté par …, non vérifié en personne » ; ne vaut jamais vérification.
    pub(super) introduced_by: Option<String>,
}

impl Stage {
    fn write(self, w: &mut Writer) {
        match self {
            Self::Invited { expires_at } => {
                w.u8(0);
                w.u64(expires_at);
            }
            Self::AwaitingAccept => w.u8(1),
            Self::AwaitingReady => w.u8(2),
            Self::Ready => w.u8(3),
            Self::Requesting => w.u8(4),
            Self::Accepting => w.u8(5),
            Self::Finishing => w.u8(6),
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            0 => Self::Invited {
                expires_at: r.u64()?,
            },
            1 => Self::AwaitingAccept,
            2 => Self::AwaitingReady,
            3 => Self::Ready,
            4 => Self::Requesting,
            5 => Self::Accepting,
            6 => Self::Finishing,
            _ => return Err(Error::Corrupted),
        })
    }
}

impl Incoming {
    /// Début d'une pièce jointe (`None` si le message n'est pas un en-tête).
    pub(crate) fn start(header: AppMessage) -> Option<Self> {
        let Body::Attachment(info) = header.body() else {
            return None;
        };
        Some(Self {
            info: info.clone(),
            header,
            next: 0,
            data: Vec::new(),
        })
    }

    /// Range un bloc : `Some(true)` si la pièce jointe est complète, `None` si le bloc n'est pas exactement
    /// celui attendu (ordre, longueur) — la pièce jointe doit alors être abandonnée.
    pub(crate) fn push(&mut self, index: u16, data: &[u8]) -> Option<bool> {
        let size = usize::try_from(self.info.size()).ok()?;
        let expected = size.saturating_sub(self.data.len()).min(CHUNK_LEN);
        if index != self.next || data.len() != expected {
            return None;
        }
        self.data.extend_from_slice(data);
        self.next = self.next.checked_add(1)?;
        Some(self.next >= self.info.chunks())
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.raw(&self.header.encode()?);
        w.u16(self.next);
        w.bytes(&self.data)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let header = AppMessage::decode(r.take(crate::message::APP_MESSAGE_LEN)?)
            .map_err(|_| Error::Corrupted)?;
        let Body::Attachment(info) = header.body() else {
            return Err(Error::Corrupted);
        };
        let info = info.clone();
        let next = r.u16()?;
        let data = r.bytes()?.to_vec();
        let size = usize::try_from(info.size()).map_err(|_| Error::Corrupted)?;
        if next > info.chunks() || data.len() > size {
            return Err(Error::Corrupted);
        }
        Ok(Self {
            header,
            info,
            next,
            data,
        })
    }
}

impl Contact {
    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(&self.name)?;
        match &self.bundle {
            None => w.u8(0),
            Some(b) => {
                w.u8(1);
                w.bytes(b.as_bytes())?;
            }
        }
        self.stage.write(w);
        self.recv.write(w)?;
        match &self.send {
            None => w.u8(0),
            Some(q) => {
                w.u8(1);
                q.write(w)?;
            }
        }
        w.len(self.incoming.len())?;
        for i in &self.incoming {
            i.write(w)?;
        }
        w.u32(self.ephemeral);
        w.bool(self.timer_open);
        w.u64(self.last_seen);
        w.bool(self.warned);
        WakeAddress::write_opt(self.wake.as_ref(), w)?;
        match self.wake_told {
            None => w.u8(0),
            Some(id) => {
                w.u8(1);
                w.raw(id.as_bytes());
            }
        }
        self.upkeep.write(w)?;
        Step::write_opt(self.step.as_ref(), w)?;
        w.bool(self.fast);
        match &self.introduced_by {
            None => w.u8(0),
            Some(name) => {
                w.u8(1);
                w.str(name)?;
            }
        }
        Ok(())
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let name = r.str()?;
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Corrupted);
        }
        let bundle = match r.u8()? {
            0 => None,
            1 => Some(PublicKeyBundle::decode(r.bytes()?).map_err(|_| Error::Corrupted)?),
            _ => return Err(Error::Corrupted),
        };
        let stage = Stage::read(r)?;
        let recv = RecvQueue::read(r)?;
        let send = match r.u8()? {
            0 => None,
            1 => Some(SendQueue::read(r)?),
            _ => return Err(Error::Corrupted),
        };
        let n = r.count()?;
        if n > MAX_INCOMING_ATTACHMENTS {
            return Err(Error::Corrupted);
        }
        let mut incoming = Vec::new();
        for _ in 0..n {
            incoming.push(Incoming::read(r)?);
        }
        let contact = Self {
            name: name.to_owned(),
            bundle,
            stage,
            recv,
            send,
            incoming,
            ephemeral: r.u32()?,
            timer_open: r.bool()?,
            last_seen: r.u64()?,
            warned: r.bool()?,
            wake: WakeAddress::read_opt(r)?,
            wake_told: match r.u8()? {
                0 => None,
                1 => Some(WakeId::from_bytes(r.array()?)),
                _ => return Err(Error::Corrupted),
            },
            upkeep: Upkeep::read(r)?,
            step: Step::read_opt(r)?,
            fast: r.bool()?,
            introduced_by: match r.u8()? {
                0 => None,
                1 => {
                    let by = r.str()?;
                    if by.len() > MAX_NAME_LEN {
                        return Err(Error::Corrupted);
                    }
                    Some(by.to_owned())
                }
                _ => return Err(Error::Corrupted),
            },
        };
        // Une étape en attente n'existe que dans les états de reprise, et inversement.
        let resuming = matches!(
            contact.stage,
            Stage::Requesting | Stage::Accepting | Stage::Finishing
        );
        if resuming != contact.step.is_some() || (resuming && contact.send.is_none()) {
            return Err(Error::Corrupted);
        }
        Ok(contact)
    }
}
