//! Contacts reliés par des files unidirectionnelles (modèle SimpleX, PROTOCOL.md §4).
//!
//! Chaque contact utilise **deux files distinctes**, une par sens, éventuellement sur deux relais
//! différents. Chaque file a sa propre clé de destinataire, sa propre clé d'expéditeur et sa propre clé de
//! chiffrement : un relais ne peut relier ni deux files d'un même utilisateur, ni les deux sens d'une
//! conversation.
//!
//! Poignée de main (A invite, B accepte) :
//!
//! 1. A crée la file `QA`, génère un bundle libsignal et publie l'invitation (QR ou lien).
//! 2. B vérifie l'expiration, ouvre la session libsignal, crée sa file `QB`, génère sa clé d'envoi `sB`
//!    pour `QA`, puis dépose dans `QA` (dépôt non signé unique) une **demande** chiffrée contenant
//!    l'adresse de `QB`, sa clé de file et la partie publique de `sB`.
//! 3. A enregistre `sB` sur `QA` (commande KEY), génère `sA` pour `QB` et dépose dans `QB` (dépôt non
//!    signé unique) une **acceptation** contenant la partie publique de `sA`.
//! 4. B enregistre `sA` sur `QB` et dépose dans `QA`, signé par `sB`, le message **prêt**.
//!
//! Dès lors, chaque dépôt est signé par la clé d'expéditeur enregistrée : personne d'autre ne peut
//! écrire dans ces files. Ce module ne fait aucune entrée/sortie réseau : il passe par [`RelayLink`],
//! implémenté par la couche transport (Tor, tâche 11).

use std::collections::{HashMap, HashSet};

use pm_proto::{Command, CoverRate, PushTarget, QueueLifetime, RecvId, Response, SendId, WakeId};
use zeroize::Zeroizing;

use crate::bundle::PublicKeyBundle;
use crate::error::{Error, Result};
use crate::group::{GroupId, Groups};
use crate::handshake::{Handshake, is_handshake};
use crate::invitation::{INVITATION_TTL_SECS, Invitation};
use crate::media::{self, MediaKind};
use crate::message::{
    AppMessage, AttachmentInfo, AttachmentKind, Body, CHUNK_LEN, MAX_CHUNKS, MessageId,
};
use crate::queue::{open_blob, seal_blob};
use crate::secrets::{AuthKey, AuthSeed, Identity, QueueKey};
use crate::session::{CONTACT_ID_LEN, Client, ContactId};
use crate::snapshot::{Reader, Writer};
use crate::store::Store;
use crate::voice;
use crate::wake::{TOUCH_INTERVAL_SECS, WakeAddress, WakeRegistration};

pub use pm_proto::{MAX_RELAY_ADDRESS_LEN, RelayAddress};
/// Nombre maximal de blobs relevés par file et par appel à [`Messenger::poll`].
pub const MAX_BLOBS_PER_POLL: usize = 256;
/// Longueur maximale d'un nom local de contact (octets UTF-8).
pub const MAX_NAME_LEN: usize = 256;

/// Lien vers les relais, fourni par la couche transport.
pub trait RelayLink {
    /// Envoie une commande au relais et renvoie sa réponse. L'implémentation obtient le nonce de session
    /// du relais et signe la commande avec `key` (ou l'envoie non signée si `key` vaut `None`).
    /// Une erreur de transport doit être [`Error::Network`].
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response>;

    /// Appelé avec l'état de la messagerie juste après qu'une opération a fait avancer une clé (ratchet,
    /// époque de groupe) et **avant** que le chiffré qui en dépend ne quitte l'appareil. Une
    /// implémentation qui persiste l'état doit l'enregistrer ici : sinon, un arrêt brutal après l'envoi
    /// ferait repartir de l'ancien état et réutiliser la même clé de message pour un autre contenu
    /// (red team RT-11). Une erreur annule l'envoi. Par défaut : rien (état en mémoire seulement).
    fn checkpoint(&mut self, state: &Messenger) -> Result<()> {
        let _ = state;
        Ok(())
    }

    /// Rend (et retire) les blobs pas encore déposés dans la file `send_id` : appelé quand le contact a
    /// remplacé cette file (`Handshake::Move`), pour les resceller pour la nouvelle. Par défaut : aucun
    /// (le lien dépose immédiatement). Le lien du facteur (`crate::courier::ChannelLink`) les reprend
    /// dans sa sortie.
    fn take_pending(&mut self, send_id: &SendId) -> Result<Vec<pm_proto::Blob>> {
        let _ = send_id;
        Ok(Vec::new())
    }

    /// Vrai si le lien crée lui-même, à des instants aléatoires, les files de réserve demandées par la
    /// table (le facteur, red team RT-17). Par défaut : non (la rotation crée la file sur-le-champ).
    fn creates_spares(&self) -> bool {
        false
    }

    /// Files de réserve déjà créées par le lien (identifiants seulement). Par défaut : aucune.
    fn spares(&mut self) -> Result<Vec<pm_courier::SpareIds>> {
        Ok(Vec::new())
    }

    /// Retire une de nos files de réception : `Ok(true)` si elle est détruite, `Ok(false)` si sa
    /// destruction est confiée au lien (le facteur la vide puis la détruit à un instant aléatoire ; sa
    /// relève répond ensuite « refusé »). Par défaut : destruction immédiate (DEL).
    fn retire(&mut self, relay: &RelayAddress, recv_id: RecvId, key: &AuthKey) -> Result<bool> {
        expect_ok(self.request(relay, Command::Del { recv_id }, Some(key)))?;
        Ok(true)
    }
}

/// Événement produit par [`Messenger::poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Quelqu'un a accepté une de nos invitations (la poignée de main se poursuit).
    ContactRequested {
        /// Nouveau contact.
        contact: ContactId,
    },
    /// La poignée de main est terminée : on peut écrire au contact.
    ContactConnected {
        /// Contact.
        contact: ContactId,
    },
    /// La clé d'identité du contact a changé : alerte à afficher. L'envoi vers ce contact est bloqué
    /// jusqu'à validation explicite (`Client::accept_identity_change`, règle C9).
    IdentityChanged {
        /// Contact.
        contact: ContactId,
    },
    /// Message reçu.
    Message {
        /// Expéditeur.
        contact: ContactId,
        /// Message.
        message: AppMessage,
    },
    /// Contact silencieux depuis longtemps : il sera détruit à `deletes_at` sans nouveau signe de vie
    /// (avertissement local, émis une fois par décompte ; voir [`Messenger::postpone_expiry`]).
    InactivityWarning {
        /// Contact.
        contact: ContactId,
        /// Instant de la destruction.
        deletes_at: u64,
    },
    /// Contact détruit pour inactivité : clés, files et état effacés. L'application efface aussi
    /// l'historique de la conversation (`Store::delete_conversation`).
    ContactExpired {
        /// Contact (désormais inconnu).
        contact: ContactId,
    },
    /// Notre file de réception pour ce contact n'existe plus sur le relais (relais redémarré, file
    /// expirée ou supprimée) : le contact ne peut plus nous écrire. Il faut échanger une nouvelle
    /// invitation. Émis une fois par contact et par lancement (red team RT-13).
    QueueLost {
        /// Contact.
        contact: ContactId,
    },
    /// Notre file de réception pour ce contact avait disparu : une nouvelle file a été créée sur le
    /// même relais et annoncée au contact par sa propre file (red team RT-13). La conversation
    /// continue ; les messages déposés pendant la panne sont perdus.
    QueueRestored {
        /// Contact.
        contact: ContactId,
    },
    /// Un contact a partagé une clé de groupe : il peut être ajouté à un groupe
    /// ([`Messenger::add_member`]).
    KeyPackageReceived {
        /// Contact.
        contact: ContactId,
    },
    /// L'utilisateur a été ajouté à un groupe (avec une clé de groupe qu'il avait partagée).
    GroupJoined {
        /// Groupe.
        group: GroupId,
    },
    /// Message de groupe.
    GroupMessage {
        /// Groupe.
        group: GroupId,
        /// Indice de feuille de l'expéditeur ([`Messenger::group_members`]).
        sender: u32,
        /// Message.
        message: AppMessage,
    },
    /// Membres du groupe modifiés par l'administrateur (nouvelle époque, clés renouvelées).
    GroupMembersChanged {
        /// Groupe.
        group: GroupId,
    },
    /// L'utilisateur a été retiré du groupe : état local et boîte détruits.
    GroupRemoved {
        /// Groupe (désormais inconnu).
        group: GroupId,
    },
    /// Le relais de réveil ne connaît plus l'inscription (expirée ou effacée) : les réveils sont
    /// désactivés localement et les contacts prévenus ; l'application peut les réactiver.
    WakeLost,
    /// Pièce jointe reçue en entier (tous ses blocs, dans l'ordre, aux bonnes longueurs).
    Attachment {
        /// Expéditeur.
        contact: ContactId,
        /// Message d'en-tête (`Body::Attachment`) : identifiant, réponse, expiration, genre, type, nom.
        header: AppMessage,
        /// Contenu.
        data: Vec<u8>,
    },
}

/// Pièces jointes inachevées gardées par contact ; au-delà, la plus ancienne est abandonnée.
pub const MAX_INCOMING_ATTACHMENTS: usize = 2;

/// Messages repris après un changement de file et gardés par contact jusqu'au dépôt (autant que la
/// sortie d'une file du facteur, `pm_courier::courier::MAX_PENDING_PER_QUEUE`).
pub const MAX_UNSENT: usize = 512;

/// Durée minimale réglable avant la destruction d'un contact inactif (jours).
pub const MIN_INACTIVITY_DAYS: u32 = 14;
/// Durée maximale réglable avant la destruction d'un contact inactif (jours).
pub const MAX_INACTIVITY_DAYS: u32 = 365;
/// Délai entre l'avertissement d'inactivité et la destruction du contact.
pub const INACTIVITY_WARNING_SECS: u64 = 7 * 24 * 3600;

/// Pièce jointe à envoyer.
#[derive(Clone, Copy, Debug)]
pub struct OutgoingAttachment<'a> {
    /// Genre. Pour une image, le contenu doit être un JPEG ou un PNG.
    pub kind: AttachmentKind,
    /// Type MIME (remplacé par le type réel pour une image).
    pub mime: &'a str,
    /// Nom de fichier proposé au destinataire.
    pub name: Option<&'a str>,
    /// Contenu (les métadonnées de toute image JPEG ou PNG sont retirées avant l'envoi).
    pub data: &'a [u8],
    /// Message auquel la pièce jointe répond.
    pub reply_to: Option<MessageId>,
    /// Vue unique (image ou message vocal seulement) : voir [`AttachmentInfo::once`].
    pub view_once: bool,
}

/// Pièce jointe envoyée : ce que l'expéditeur peut garder dans son historique.
#[derive(Clone, Debug)]
pub struct SentAttachment {
    /// En-tête envoyé.
    pub header: AppMessage,
    /// Contenu réellement envoyé (métadonnées retirées).
    pub data: Vec<u8>,
}

/// Durée éphémère valide : 0 (aucune) ou dans les bornes du format.
fn valid_timer(seconds: u32) -> bool {
    seconds == 0
        || (crate::message::MIN_EXPIRY_SECS..=crate::message::MAX_EXPIRY_SECS).contains(&seconds)
}

/// Nombre de dépôts d'une pièce jointe de `parts` messages (en-tête + blocs) : la puissance de deux
/// supérieure, au plus le maximum (en-tête + [`MAX_CHUNKS`] blocs). Le relais n'apprend ainsi qu'un ordre
/// de grandeur de la taille (PROTOCOL §7).
pub fn attachment_deposits(parts: usize) -> usize {
    let max = usize::from(MAX_CHUNKS).saturating_add(1);
    parts.checked_next_power_of_two().unwrap_or(max).min(max)
}

/// Pièce jointe en cours de réception.
struct Incoming {
    header: AppMessage,
    info: AttachmentInfo,
    next: u16,
    data: Vec<u8>,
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
struct SendQueue {
    relay: RelayAddress,
    send_id: SendId,
    auth: AuthSeed,
    key: QueueKey,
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
enum Stage {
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
type Unconfirmed = Option<Zeroizing<Vec<u8>>>;

/// Étape de poignée de main décidée mais pas encore confirmée par les relais (reprise après coupure).
/// Elle est gardée dans l'état, donc dans le coffre, et rejouée telle quelle : le même chiffré est
/// redéposé, aucune clé de message n'est consommée par tentative.
struct Step {
    /// Clé publique d'expéditeur du contact à enregistrer sur notre file (`KEY`) ; `None` une fois
    /// confirmée (ou sans objet : demande).
    register: Option<[u8; pm_proto::PUB_LEN]>,
    /// Message de poignée de main déjà chiffré par la session, à déposer dans la file du contact.
    wire: Zeroizing<Vec<u8>>,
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
struct Upkeep {
    /// Dernier signe de vie envoyé au contact.
    last_signal: u64,
    /// Prochaine rotation automatique de notre file de réception (0 : à tirer).
    next_rotation: u64,
    /// Dernière demande de renouvellement du contact servie.
    renew_served: u64,
    /// Ancienne file de réception, encore relevée jusqu'à l'instant indiqué, puis détruite.
    retiring: Option<(RecvQueue, u64)>,
    /// Destruction de l'ancienne file déjà confiée au facteur (elle reste relevée jusqu'à disparaître).
    retire_asked: bool,
    /// File de réserve demandée au facteur (renouvellement quotidien décalé, red team RT-17).
    spare: Option<Spare>,
    /// Messages déjà chiffrés (libsignal) repris au facteur après un changement de file du contact
    /// (`Handshake::Move`) et pas encore déposés dans la nouvelle file : gardés dans le coffre jusqu'au
    /// dépôt effectif, dans l'ordre (bug « messages en attente non rechiffrés », partie A, point 3).
    unsent: Vec<Zeroizing<Vec<u8>>>,
}

impl Upkeep {
    fn new(now: u64) -> Self {
        Self {
            last_signal: now,
            next_rotation: 0,
            renew_served: 0,
            retiring: None,
            retire_asked: false,
            spare: None,
            unsent: Vec::new(),
        }
    }

    fn write(&self, w: &mut Writer) -> Result<()> {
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
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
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
        })
    }
}

/// File de réserve d'une conversation (red team RT-17) : graines générées ici et gardées dans le coffre ;
/// le facteur crée la file à un instant aléatoire et ne rend que ses identifiants.
struct Spare {
    /// Relais choisi (autre que celui de la file du contact si possible).
    relay: RelayAddress,
    /// Graine du destinataire (nous).
    auth: AuthSeed,
    /// Graine d'expéditeur, transmise au contact dans l'annonce `Move`.
    sender: AuthSeed,
}

impl Spare {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.str(self.relay.as_str())?;
        w.raw(self.auth.expose());
        w.raw(self.sender.expose());
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            relay: RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?,
            auth: AuthSeed::from_bytes(&r.array()?),
            sender: AuthSeed::from_bytes(&r.array()?),
        })
    }

    fn entry(&self, lifetime: QueueLifetime) -> pm_courier::SpareEntry {
        pm_courier::SpareEntry {
            relay: self.relay.clone(),
            seed: pm_courier::Seed::from_bytes(self.auth.expose()),
            sender_pub: self.sender.key().public(),
            lifetime,
        }
    }
}

struct Contact {
    name: String,
    /// Bundle publié dans l'invitation (côté invitant, tant que la demande n'est pas arrivée) : ses
    /// pré-clés privées sont effacées si l'invitation expire ou est supprimée.
    bundle: Option<PublicKeyBundle>,
    stage: Stage,
    recv: RecvQueue,
    send: Option<SendQueue>,
    /// Pièces jointes en cours de réception, de la plus ancienne à la plus récente.
    incoming: Vec<Incoming>,
    /// Durée des messages éphémères de la conversation (0 = désactivé).
    ephemeral: u32,
    /// Vrai tant que la proposition de durée par défaut du contact peut encore être prise en compte :
    /// depuis l'établissement, jusqu'à la première proposition reçue ou au premier réglage explicite.
    timer_open: bool,
    /// Dernier signe de vie du contact : création, ou dernier message déchiffré venant de lui.
    last_seen: u64,
    /// Avertissement d'inactivité déjà émis pour le décompte en cours.
    warned: bool,
    /// Adresse de réveil partagée par le contact (réveils groupés).
    wake: Option<WakeAddress>,
    /// Notre adresse de réveil telle que le contact la connaît (`None` : aucune ou retirée).
    wake_told: Option<WakeId>,
    /// Entretien des files (facteur).
    upkeep: Upkeep,
    /// Étape de poignée de main en attente de confirmation par les relais.
    step: Option<Step>,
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
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.raw(&self.header.encode()?);
        w.u16(self.next);
        w.bytes(&self.data)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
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
    fn write(&self, w: &mut Writer) -> Result<()> {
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
        Step::write_opt(self.step.as_ref(), w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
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

/// Messagerie : session libsignal, contacts et leurs files.
pub struct Messenger {
    client: Client,
    contacts: HashMap<ContactId, Contact>,
    /// Expiration des contacts inactifs, en jours (`None` = désactivée).
    inactivity_limit: Option<u32>,
    /// Classe d'expiration des files créées (expiration de l'identité sur les relais).
    queue_lifetime: QueueLifetime,
    /// Groupes MLS (`crate::group`).
    pub(crate) groups: Groups,
    /// Inscription aux réveils groupés (`None` : désactivés, le défaut).
    wake: Option<WakeRegistration>,
    /// Contacts dont la perte de file a déjà été signalée (en mémoire seulement).
    lost: HashSet<ContactId>,
    /// Contacts dont la file a déjà fait l'objet d'une tentative de rétablissement pendant ce lancement
    /// (en mémoire seulement) : un relais qui répondrait « refusé » à volonté ne peut déclencher qu'un
    /// seul rétablissement par contact et par lancement (RT-13).
    restored: HashSet<ContactId>,
    /// Période moyenne de rotation automatique des files, en jours (`None` : désactivée).
    rotation_days: Option<u32>,
    /// Relais de l'utilisateur (au plus [`MAX_RELAYS`]) : les deux sens d'une conversation sont placés
    /// sur des relais différents quand c'est possible (red team RT-17).
    relays: Vec<RelayAddress>,
    /// Pauses leurres par file et par jour confiées au facteur (0 : désactivées, le défaut).
    decoy_pauses: u8,
    /// Durée éphémère appliquée à toute nouvelle conversation (0 = aucune).
    default_ephemeral: u32,
}

/// Nombre maximal de relais dans la liste de l'utilisateur.
pub const MAX_RELAYS: usize = 16;

impl std::fmt::Debug for Messenger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Messenger(<masqué>)")
    }
}

impl Messenger {
    /// Crée une messagerie pour l'identité donnée.
    pub fn new(identity: &Identity) -> Result<Self> {
        Ok(Self {
            client: Client::new(identity)?,
            contacts: HashMap::new(),
            inactivity_limit: None,
            queue_lifetime: QueueLifetime::Relay,
            groups: Groups::new(),
            wake: None,
            lost: HashSet::new(),
            restored: HashSet::new(),
            rotation_days: Some(crate::courier::DEFAULT_ROTATION_DAYS),
            relays: Vec::new(),
            decoy_pauses: 0,
            default_ephemeral: 0,
        })
    }

    /// Enregistre tout l'état (sessions, pré-clés, contacts, files, groupes, réglages) dans le coffre
    /// chiffré, en remplaçant l'état précédent (les anciennes pages sont écrasées : `secure_delete`).
    /// À appeler après chaque opération qui modifie l'état (envoi, relève, réglage).
    pub fn save(&self, store: &Store) -> Result<()> {
        store.save_state(&self.snapshot()?)
    }

    /// Instantané de tout l'état (secrets compris) : réservé au coffre, jamais exposé hors du crate.
    pub(crate) fn snapshot(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut w = Writer::new();
        self.client.write_state(&mut w)?;
        w.len(self.contacts.len())?;
        for (id, contact) in &self.contacts {
            w.raw(id.as_bytes());
            contact.write(&mut w)?;
        }
        match self.inactivity_limit {
            None => w.u8(0),
            Some(days) => {
                w.u8(1);
                w.u32(days);
            }
        }
        w.u8(match self.queue_lifetime {
            QueueLifetime::Relay => 0,
            QueueLifetime::Week => 1,
            QueueLifetime::Month => 2,
        });
        match &self.wake {
            None => w.u8(0),
            Some(reg) => {
                w.u8(1);
                reg.write(&mut w)?;
            }
        }
        self.groups.write(&mut w)?;
        match self.rotation_days {
            None => w.u8(0),
            Some(days) => {
                w.u8(1);
                w.u32(days);
            }
        }
        w.len(self.relays.len())?;
        for relay in &self.relays {
            w.str(relay.as_str())?;
        }
        w.u8(self.decoy_pauses);
        w.u32(self.default_ephemeral);
        w.finish()
    }

    /// Recharge l'état enregistré dans le coffre, ou une messagerie neuve si aucun état n'y est encore.
    pub fn load(store: &Store) -> Result<Self> {
        let identity = store.identity()?;
        match store.load_state()? {
            Some(snapshot) => Self::restore(&identity, &snapshot),
            None => Self::new(&identity),
        }
    }

    /// Reconstruit une messagerie depuis un instantané écrit par [`Messenger::save`] (lecture stricte et
    /// bornée : [`Error::Corrupted`] sinon). Utilisée par [`Messenger::load`] et par le fuzzing.
    pub fn restore(identity: &Identity, snapshot: &[u8]) -> Result<Self> {
        let mut r = Reader::new(snapshot)?;
        let client = Client::read_state(identity, &mut r)?;
        let mut contacts = HashMap::new();
        for _ in 0..r.count()? {
            let id = ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?);
            let contact = Contact::read(&mut r)?;
            if contacts.insert(id, contact).is_some() {
                return Err(Error::Corrupted);
            }
        }
        let inactivity_limit = match r.u8()? {
            0 => None,
            1 => {
                let days = r.u32()?;
                if !(MIN_INACTIVITY_DAYS..=MAX_INACTIVITY_DAYS).contains(&days) {
                    return Err(Error::Corrupted);
                }
                Some(days)
            }
            _ => return Err(Error::Corrupted),
        };
        let queue_lifetime = match r.u8()? {
            0 => QueueLifetime::Relay,
            1 => QueueLifetime::Week,
            2 => QueueLifetime::Month,
            _ => return Err(Error::Corrupted),
        };
        let wake = match r.u8()? {
            0 => None,
            1 => Some(WakeRegistration::read(&mut r)?),
            _ => return Err(Error::Corrupted),
        };
        let groups = Groups::read(&mut r)?;
        let rotation_days = match r.u8()? {
            0 => None,
            1 => {
                let days = r.u32()?;
                if !(crate::courier::MIN_ROTATION_DAYS..=crate::courier::MAX_ROTATION_DAYS)
                    .contains(&days)
                {
                    return Err(Error::Corrupted);
                }
                Some(days)
            }
            _ => return Err(Error::Corrupted),
        };
        let n = r.count()?;
        if n > MAX_RELAYS {
            return Err(Error::Corrupted);
        }
        let mut relays: Vec<RelayAddress> = Vec::with_capacity(n);
        for _ in 0..n {
            let relay = RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?;
            if relays.contains(&relay) {
                return Err(Error::Corrupted);
            }
            relays.push(relay);
        }
        let decoy_pauses = r.u8()?;
        if decoy_pauses > pm_courier::table::MAX_DECOY_PAUSES {
            return Err(Error::Corrupted);
        }
        let default_ephemeral = r.u32()?;
        if !valid_timer(default_ephemeral) {
            return Err(Error::Corrupted);
        }
        r.end()?;
        let mut messenger = Self {
            client,
            contacts,
            inactivity_limit,
            queue_lifetime,
            groups,
            wake,
            lost: HashSet::new(),
            restored: HashSet::new(),
            rotation_days,
            relays,
            decoy_pauses,
            default_ephemeral,
        };
        messenger.sweep_prekeys();
        Ok(messenger)
    }

    /// Client libsignal (numéros de sécurité, vérification, changements de clé).
    pub fn client_mut(&mut self) -> &mut Client {
        &mut self.client
    }

    /// Expiration des contacts inactifs, en jours (`None` = désactivée, valeur par défaut).
    pub fn inactivity_limit(&self) -> Option<u32> {
        self.inactivity_limit
    }

    /// Règle l'expiration des contacts inactifs : `None`, ou de [`MIN_INACTIVITY_DAYS`] à
    /// [`MAX_INACTIVITY_DAYS`] jours ([`Error::InvalidParams`] sinon). Un contact qui ne donne aucun signe
    /// de vie pendant cette durée est averti ([`Event::InactivityWarning`]) puis détruit
    /// ([`Event::ContactExpired`]).
    pub fn set_inactivity_limit(&mut self, days: Option<u32>) -> Result<()> {
        if days.is_some_and(|d| !(MIN_INACTIVITY_DAYS..=MAX_INACTIVITY_DAYS).contains(&d)) {
            return Err(Error::InvalidParams);
        }
        self.inactivity_limit = days;
        Ok(())
    }

    /// Période moyenne de rotation automatique des files, en jours (`None` : désactivée).
    pub fn rotation(&self) -> Option<u32> {
        self.rotation_days
    }

    /// Règle la rotation automatique de nos files de réception : `None`, ou une période moyenne parmi
    /// [`crate::courier::ROTATION_CHOICES`] ([`Error::InvalidParams`] sinon). Chaque conversation change
    /// de file à des instants tirés au hasard (loi exponentielle), indépendamment des autres. Les
    /// réserves déjà demandées sont abandonnées (celles déjà créées expireront d'elles-mêmes).
    pub fn set_rotation(&mut self, days: Option<u32>) -> Result<()> {
        if days.is_some_and(|d| !crate::courier::ROTATION_CHOICES.contains(&d)) {
            return Err(Error::InvalidParams);
        }
        self.rotation_days = days;
        for c in self.contacts.values_mut() {
            c.upkeep.next_rotation = 0;
            c.upkeep.spare = None;
        }
        Ok(())
    }

    /// Relais de l'utilisateur.
    pub fn relays(&self) -> &[RelayAddress] {
        &self.relays
    }

    /// Remplace la liste des relais de l'utilisateur (au plus [`MAX_RELAYS`], sans doublon :
    /// [`Error::InvalidParams`] sinon). Sert à placer les deux sens d'une conversation, et les files de
    /// réserve, sur des relais différents.
    pub fn set_relays(&mut self, relays: Vec<RelayAddress>) -> Result<()> {
        let mut seen: Vec<&RelayAddress> = Vec::with_capacity(relays.len());
        for r in &relays {
            if seen.contains(&r) {
                return Err(Error::InvalidParams);
            }
            seen.push(r);
        }
        if relays.len() > MAX_RELAYS {
            return Err(Error::InvalidParams);
        }
        self.relays = relays;
        Ok(())
    }

    /// Un relais de la liste autre que `avoid`, tiré au hasard (`None` : aucun).
    fn pick_relay(&self, avoid: &RelayAddress) -> Option<RelayAddress> {
        use rand::seq::IndexedRandom;
        let others: Vec<&RelayAddress> = self.relays.iter().filter(|r| *r != avoid).collect();
        others.choose(&mut rand::rng()).map(|r| (*r).clone())
    }

    /// Avertissement « relais » (red team RT-17) : vrai si l'utilisateur n'a qu'un relais, ou si une
    /// conversation établie a ses deux sens sur le même relais (ce relais peut alors relier les deux
    /// côtés de la conversation par leurs coupures).
    pub fn relay_warning(&self) -> bool {
        self.relays.len() < 2
            || self.contacts.values().any(|c| {
                c.stage == Stage::Ready && c.send.as_ref().is_some_and(|q| q.relay == c.recv.relay)
            })
    }

    /// Pauses leurres par file et par jour (0 : désactivées).
    pub fn decoy_pauses(&self) -> u8 {
        self.decoy_pauses
    }

    /// Règle les pauses leurres du facteur (0 à [`pm_courier::table::MAX_DECOY_PAUSES`] par jour et par
    /// file ; [`Error::InvalidParams`] sinon). Désactivées par défaut : chaque pause coupe la file de 1 h
    /// à 8 h (messages retardés d'autant).
    pub fn set_decoy_pauses(&mut self, per_day: u8) -> Result<()> {
        if per_day > pm_courier::table::MAX_DECOY_PAUSES {
            return Err(Error::InvalidParams);
        }
        self.decoy_pauses = per_day;
        Ok(())
    }

    /// Table à confier au facteur : pour chaque file, relais, identifiant et graine d'authentification,
    /// **rien d'autre** (ni clé de file, ni identité, ni session, ni nom, ni identifiant de contact).
    /// Files relevées : conversations (y compris invitations en attente et anciennes files en fin de
    /// grâce) et boîtes de groupe ; files où déposer : conversations établies.
    pub fn courier_table(&self, mode: crate::courier::Mode) -> crate::courier::Table {
        use crate::courier::{recv_entry, send_entry};
        let mut recv = Vec::new();
        let mut send = Vec::new();
        for c in self.contacts.values() {
            recv.push(recv_entry(
                &c.recv.relay,
                c.recv.recv_id,
                c.recv.auth.expose(),
            ));
            if let Some((q, _)) = &c.upkeep.retiring {
                recv.push(recv_entry(&q.relay, q.recv_id, q.auth.expose()));
            }
            if let (Stage::Ready, Some(q)) = (c.stage, &c.send) {
                send.push(send_entry(&q.relay, q.send_id, q.auth.expose()));
            }
        }
        recv.extend(self.groups.courier_entries());
        // Relecture indépendante, M2 : jamais deux fois le même identifiant (le facteur refuserait
        // la table entière ; un relais ou un contact malveillant bloquerait ainsi toute mise à jour).
        let mut seen = HashSet::new();
        recv.retain(|e| seen.insert(*e.recv_id.as_bytes()));
        seen.clear();
        send.retain(|e| seen.insert(*e.send_id.as_bytes()));
        recv.truncate(pm_courier::table::MAX_QUEUES);
        send.truncate(pm_courier::table::MAX_QUEUES);
        let mut spares: Vec<pm_courier::SpareEntry> = self
            .contacts
            .values()
            .filter_map(|c| c.upkeep.spare.as_ref())
            .map(|s| s.entry(self.queue_lifetime))
            .collect();
        spares.truncate(pm_courier::table::MAX_QUEUES);
        let days = self
            .rotation_days
            .unwrap_or(crate::courier::DEFAULT_ROTATION_DAYS);
        crate::courier::Table {
            mode,
            recv,
            send,
            spares,
            renew_mean_ms: u64::from(days).saturating_mul(86_400_000),
            decoy_pauses: self.decoy_pauses,
        }
    }

    /// « Renouveler toutes mes files » (après saisie ou perte du téléphone) : pour chaque conversation
    /// établie, nouvelle file de réception (annoncée par `Handshake::Move`, l'ancienne restant relevée
    /// pendant [`crate::courier::RETIRE_GRACE_SECS`] puis détruite), et demande au contact de changer la
    /// sienne (`Handshake::Renew`). Les boîtes de groupe sont remplacées aussi (annonce chiffrée dans le
    /// groupe, [`Body::GroupBox`]). Renvoie le nombre de files remplacées (conversations et groupes) ;
    /// une erreur réseau arrête au premier échec (relancer plus tard).
    pub fn renew_all_queues(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<usize> {
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready && c.send.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        let mut renewed = 0usize;
        for id in ids {
            if !self.replace_recv(link, &id, Some(now))? {
                continue;
            }
            self.send_plain(link, &id, &Handshake::Renew.encode()?)?;
            if let (Some(c), Some(days)) = (self.contacts.get_mut(&id), self.rotation_days) {
                c.upkeep.next_rotation = now.saturating_add(crate::courier::rotation_delay(days));
            }
            renewed = renewed.saturating_add(1);
        }
        // Les boîtes de groupe aussi : elles figurent dans la table du facteur.
        Ok(renewed.saturating_add(self.renew_group_boxes(link, now)?))
    }

    /// Entretien des files, appelé par l'application (au déverrouillage, puis périodiquement tant
    /// qu'elle est ouverte) et **jamais** déclenché par un message réseau (ni relève ni réveil, règle
    /// A4) : destruction des anciennes files en fin de grâce, rotation automatique, signe de vie
    /// quotidien. Au mieux : une erreur arrête l'entretien jusqu'à l'appel suivant.
    pub fn maintain(&mut self, link: &mut dyn RelayLink, now: u64) {
        self.flush_all_unsent(link);
        self.maintain_groups(link, now);
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready)
            .map(|(id, _)| id.clone())
            .collect();
        // Réserves déjà créées par le facteur (renouvellement décalé, RT-17).
        let ready = if link.creates_spares() {
            link.spares().unwrap_or_default()
        } else {
            Vec::new()
        };
        for id in ids {
            let expired = self.contacts.get(&id).is_some_and(|c| {
                !c.upkeep.retire_asked
                    && c.upkeep
                        .retiring
                        .as_ref()
                        .is_some_and(|(_, until)| now >= *until)
            });
            if expired {
                // Fin de grâce sans dépôt du contact dans la nouvelle file.
                self.retire_old(link, &id);
            }
            if self.rotation_days.is_some() && link.creates_spares() {
                self.renew_with_spare(link, &id, &ready, now);
            } else if let Some(days) = self.rotation_days {
                let Some(c) = self.contacts.get_mut(&id) else {
                    continue;
                };
                if c.upkeep.next_rotation == 0 {
                    c.upkeep.next_rotation =
                        now.saturating_add(crate::courier::rotation_delay(days));
                } else if now >= c.upkeep.next_rotation {
                    match self.replace_recv(link, &id, Some(now)) {
                        Ok(_) => {
                            if let Some(c) = self.contacts.get_mut(&id) {
                                c.upkeep.next_rotation =
                                    now.saturating_add(crate::courier::rotation_delay(days));
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
            let due = self.contacts.get(&id).is_some_and(|c| {
                now >= c
                    .upkeep
                    .last_signal
                    .saturating_add(crate::courier::SIGN_OF_LIFE_SECS)
            });
            if due
                && self
                    .client
                    .pending_identity_change(&id)
                    .ok()
                    .flatten()
                    .is_none()
            {
                let Ok(noise) =
                    MessageId::random().and_then(|mid| AppMessage::new(mid, None, 0, Body::Noise))
                else {
                    return;
                };
                if self.send(link, &id, &noise).is_err() {
                    return;
                }
                if let Some(c) = self.contacts.get_mut(&id) {
                    c.upkeep.last_signal = now;
                }
            }
        }
    }

    /// Dernier signe de vie d'un contact (instant local).
    pub fn last_seen(&self, contact: &ContactId) -> Result<u64> {
        Ok(self.contacts.get(contact).ok_or(Error::NotFound)?.last_seen)
    }

    /// Choix explicite de l'utilisateur de garder un contact silencieux : le décompte repart de `now`.
    pub fn postpone_expiry(&mut self, contact: &ContactId, now: u64) -> Result<()> {
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.last_seen = now;
        c.warned = false;
        Ok(())
    }

    /// Classe d'expiration des files créées par la suite (expiration de l'identité sur les relais).
    pub fn queue_lifetime(&self) -> QueueLifetime {
        self.queue_lifetime
    }

    /// Règle la classe d'expiration des files créées par la suite : le relais efface une file que
    /// l'utilisateur ne relève plus pendant cette durée (au plus la limite du relais).
    pub fn set_queue_lifetime(&mut self, lifetime: QueueLifetime) {
        self.queue_lifetime = lifetime;
    }

    /// Avertit puis détruit les contacts inactifs (voir [`Messenger::set_inactivity_limit`]). La
    /// destruction locale (clés, état) a lieu même sans réseau ; l'effacement de la file sur le relais est
    /// tenté une fois (sinon le relais l'efface de lui-même après inactivité). Appelée par
    /// [`Messenger::poll`] après la relève ; à appeler aussi à l'ouverture de l'application.
    pub fn expire_inactive(&mut self, link: &mut dyn RelayLink, now: u64) -> Vec<Event> {
        let Some(days) = self.inactivity_limit else {
            return Vec::new();
        };
        let limit = u64::from(days).saturating_mul(24 * 3600);
        let mut events = Vec::new();
        let mut expired = Vec::new();
        for (id, c) in &mut self.contacts {
            // Les invitations en attente ont leur propre expiration.
            if matches!(c.stage, Stage::Invited { .. }) {
                continue;
            }
            let deletes_at = c.last_seen.saturating_add(limit);
            if now >= deletes_at {
                expired.push(id.clone());
            } else if !c.warned && now >= deletes_at.saturating_sub(INACTIVITY_WARNING_SECS) {
                c.warned = true;
                events.push(Event::InactivityWarning {
                    contact: id.clone(),
                    deletes_at,
                });
            }
        }
        for id in expired {
            // Erreur réseau sans conséquence : la destruction locale a eu lieu (voir `delete_contact`).
            let _ = self.delete_contact(link, &id);
            events.push(Event::ContactExpired { contact: id });
        }
        events
    }

    /// Contacts connus (hors invitations en attente).
    pub fn contacts(&self) -> Vec<ContactId> {
        self.contacts
            .iter()
            .filter(|(_, c)| !matches!(c.stage, Stage::Invited { .. }))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Nombre d'invitations en attente.
    pub fn pending_invitations(&self) -> usize {
        self.contacts
            .values()
            .filter(|c| matches!(c.stage, Stage::Invited { .. }))
            .count()
    }

    /// Nom local d'un contact (jamais transmis).
    pub fn name(&self, contact: &ContactId) -> Result<&str> {
        Ok(&self.known(contact)?.name)
    }

    /// Change le nom local d'un contact (stocké uniquement sur l'appareil).
    pub fn set_name(&mut self, contact: &ContactId, name: &str) -> Result<()> {
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Malformed);
        }
        self.known(contact)?;
        if let Some(c) = self.contacts.get_mut(contact) {
            c.name = name.to_owned();
        }
        Ok(())
    }

    /// Crée une file d'invitation sur `relay` et renvoie l'invitation à usage unique, valable
    /// [`INVITATION_TTL_SECS`] à partir de `now` (secondes Unix).
    pub fn create_invitation(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        now: u64,
    ) -> Result<Invitation> {
        let recv = create_queue(link, relay, self.queue_lifetime)?;
        let expires_at = now.saturating_add(INVITATION_TTL_SECS);
        let bundle = self.client.prekey_bundle()?;
        let invitation = Invitation::new(
            expires_at,
            relay.clone(),
            recv.send_id,
            recv.key.clone(),
            bundle.clone(),
        )?;
        self.contacts.insert(
            ContactId::random()?,
            Contact {
                name: String::new(),
                bundle: Some(bundle),
                stage: Stage::Invited { expires_at },
                recv,
                send: None,
                incoming: Vec::new(),
                ephemeral: 0,
                timer_open: false,
                last_seen: now,
                warned: false,
                wake: None,
                wake_told: None,
                upkeep: Upkeep::new(now),
                step: None,
            },
        );
        Ok(invitation)
    }

    /// Accepte une invitation : crée la file de réponse sur `my_relay` et envoie la demande. Si
    /// `my_relay` est le relais de l'invitation et que la liste des relais en offre un autre, la file de
    /// réponse est créée sur cet autre relais (les deux sens sur des relais différents, RT-17).
    pub fn accept_invitation(
        &mut self,
        link: &mut dyn RelayLink,
        invitation: &Invitation,
        my_relay: &RelayAddress,
        name: &str,
        now: u64,
    ) -> Result<ContactId> {
        if now >= invitation.expires_at() {
            return Err(Error::Expired);
        }
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Malformed);
        }
        let contact = ContactId::random()?;
        self.client.start_session(&contact, invitation.bundle())?;
        // Règle C11 : la session doit être ouverte avec l'identité annoncée par l'invitation.
        let pinned = self.client.identity_fingerprint(&contact);
        if !matches!(pinned, Ok(fp) if fp == *invitation.identity_fingerprint()) {
            let _ = self.client.forget(&contact);
            return Err(Error::IdentityMismatch);
        }
        let other = (my_relay == invitation.relay())
            .then(|| self.pick_relay(invitation.relay()))
            .flatten();
        let my_relay = other.as_ref().unwrap_or(my_relay);
        let result = self.send_request(link, &contact, invitation, my_relay);
        match result {
            Ok(recv) => {
                let send = SendQueue {
                    relay: invitation.relay().clone(),
                    send_id: *invitation.send_id(),
                    auth: recv.1,
                    key: invitation.queue_key().clone(),
                };
                // Dépôt non confirmé (réseau coupé) : la demande est gardée et redéposée à la relève.
                let (stage, step) = match recv.2 {
                    None => (Stage::AwaitingAccept, None),
                    Some(wire) => (
                        Stage::Requesting,
                        Some(Step {
                            register: None,
                            wire,
                        }),
                    ),
                };
                self.contacts.insert(
                    contact.clone(),
                    Contact {
                        name: name.to_owned(),
                        bundle: None,
                        stage,
                        recv: recv.0,
                        send: Some(send),
                        incoming: Vec::new(),
                        ephemeral: 0,
                        timer_open: false,
                        last_seen: now,
                        warned: false,
                        wake: None,
                        wake_told: None,
                        upkeep: Upkeep::new(now),
                        step,
                    },
                );
                Ok(contact)
            }
            Err(e) => {
                let _ = self.client.forget(&contact);
                Err(e)
            }
        }
    }

    fn send_request(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        invitation: &Invitation,
        my_relay: &RelayAddress,
    ) -> Result<(RecvQueue, AuthSeed, Unconfirmed)> {
        let recv = create_queue(link, my_relay, self.queue_lifetime)?;
        let sender = random_auth()?;
        let request = Handshake::Request {
            relay: my_relay.clone(),
            send_id: recv.send_id,
            queue_key: recv.key.clone(),
            sender_pub: sender.key().public(),
        };
        let wire = Zeroizing::new(self.client.encrypt(contact, &request.encode()?)?);
        let blob = seal_blob(invitation.queue_key(), invitation.send_id(), &wire)?;
        let sent = link.request(
            invitation.relay(),
            Command::Send {
                send_id: *invitation.send_id(),
                blob,
            },
            None,
        );
        match sent {
            Ok(Response::Ok) => Ok((recv, sender, None)),
            // Réseau coupé : on ne sait pas si la demande est arrivée. Elle est gardée pour être
            // redéposée (le relais n'accepte qu'un dépôt non signé : pas de doublon possible).
            Err(Error::Network) => Ok((recv, sender, Some(wire))),
            other => {
                // Invitation déjà utilisée ou file détruite : on détruit la file de réponse.
                let _ = delete_queue(link, &recv);
                match other {
                    Err(e) => Err(e),
                    Ok(_) => Err(Error::Relay),
                }
            }
        }
    }

    /// Vérifie qu'un contact existe et que la poignée de main est terminée.
    /// Vrai si la poignée de main avec ce contact est terminée (on peut lui écrire).
    pub fn is_connected(&self, contact: &ContactId) -> Result<bool> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        Ok(c.stage == Stage::Ready)
    }

    pub(crate) fn check_ready(&self, contact: &ContactId) -> Result<()> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        Ok(())
    }

    /// Envoie un message applicatif à un contact connecté.
    pub fn send(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        message: &AppMessage,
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
        self.send_plain(link, contact, &plain)
    }

    /// Durée éphémère appliquée à toute nouvelle conversation (0 = aucune, le défaut).
    pub fn default_ephemeral(&self) -> u32 {
        self.default_ephemeral
    }

    /// Règle la durée éphémère des nouvelles conversations : 0, ou de
    /// [`MIN_EXPIRY_SECS`](crate::message::MIN_EXPIRY_SECS) à
    /// [`MAX_EXPIRY_SECS`](crate::message::MAX_EXPIRY_SECS) ; [`Error::InvalidParams`] sinon. Les
    /// conversations existantes ne changent pas. À l'établissement d'une conversation, la durée est
    /// appliquée chez soi et proposée une fois au contact (`Body::ProposeEphemeral`) ; si les deux côtés
    /// ont un défaut, la plus courte durée non nulle l'emporte des deux côtés.
    pub fn set_default_ephemeral(&mut self, seconds: u32) -> Result<()> {
        if !valid_timer(seconds) {
            return Err(Error::InvalidParams);
        }
        self.default_ephemeral = seconds;
        Ok(())
    }

    /// Conversation tout juste établie : applique la durée par défaut et la propose au contact. Au
    /// mieux : si la proposition se perd, chaque message porte de toute façon sa propre durée.
    fn open_timer(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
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

    /// Durée des messages éphémères de la conversation (0 = désactivé).
    pub fn ephemeral(&self, contact: &ContactId) -> Result<u32> {
        Ok(self.contacts.get(contact).ok_or(Error::NotFound)?.ephemeral)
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
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        let expire_secs = c.ephemeral;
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
        let info =
            AttachmentInfo::new(out.kind, size, mime, name).map_err(|_| Error::InvalidParams)?;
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
        // Taille masquée : le nombre de dépôts est arrondi à la puissance de deux supérieure (au plus le
        // maximum possible) par des messages factices, indiscernables des blocs pour le relais.
        let target = attachment_deposits(parts.len());
        while parts.len() < target {
            parts.push(AppMessage::new(MessageId::random()?, None, 0, Body::Noise)?);
        }
        for part in &parts {
            self.send(link, contact, part)?;
        }
        Ok(SentAttachment {
            header,
            data: clean,
        })
    }

    /// Nombre de pièces jointes en cours de réception (tous contacts confondus).
    pub fn incoming_attachments(&self) -> usize {
        self.contacts.values().map(|c| c.incoming.len()).sum()
    }

    /// Réassemblage strict : en-tête d'abord, puis blocs dans l'ordre, chacun à la longueur exacte
    /// attendue. Toute incohérence abandonne la pièce jointe, sans réponse (règles A3, A4).
    fn on_attachment_part(&mut self, id: &ContactId, message: AppMessage) -> Option<Event> {
        let c = self.contacts.get_mut(id)?;
        match message.body() {
            Body::Attachment(info) => {
                let info = info.clone();
                if c.incoming.iter().any(|i| i.header.id() == message.id()) {
                    return None;
                }
                if c.incoming.len() >= MAX_INCOMING_ATTACHMENTS {
                    c.incoming.remove(0);
                }
                c.incoming.push(Incoming {
                    header: message,
                    info,
                    next: 0,
                    data: Vec::new(),
                });
                None
            }
            Body::Chunk {
                attachment,
                index,
                data,
            } => {
                let pos = c
                    .incoming
                    .iter()
                    .position(|i| i.header.id() == *attachment)?;
                let inc = c.incoming.get_mut(pos)?;
                let size = usize::try_from(inc.info.size()).ok()?;
                let expected = size.saturating_sub(inc.data.len()).min(CHUNK_LEN);
                if *index != inc.next || data.len() != expected {
                    c.incoming.remove(pos);
                    return None;
                }
                inc.data.extend_from_slice(data);
                inc.next = inc.next.checked_add(1)?;
                if inc.next < inc.info.chunks() {
                    return None;
                }
                let done = c.incoming.remove(pos);
                Some(Event::Attachment {
                    contact: id.clone(),
                    header: done.header,
                    data: done.data,
                })
            }
            _ => None,
        }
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

    fn send_plain(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        plain: &[u8],
    ) -> Result<()> {
        // Les messages repris après un changement de file passent avant (ordre conservé au mieux).
        self.flush_unsent(link, contact);
        let wire = self.client.encrypt(contact, plain)?;
        link.checkpoint(self)?;
        let send = self
            .contacts
            .get(contact)
            .and_then(|c| c.send.as_ref())
            .ok_or(Error::NotReady)?;
        let blob = seal_blob(&send.key, &send.send_id, &wire)?;
        expect_ok(link.request(
            &send.relay,
            Command::Send {
                send_id: send.send_id,
                blob,
            },
            Some(send.auth.key()),
        ))?;
        self.wake_contact(link, contact);
        Ok(())
    }

    /// Demande au relais de réveil du contact de le réveiller (s'il a partagé une adresse). Au mieux :
    /// un échec n'empêche pas l'envoi (le contact relèvera de toute façon à l'ouverture). Non signée :
    /// le relais de réveil ne sait pas qui réveille.
    fn wake_contact(&self, link: &mut dyn RelayLink, contact: &ContactId) {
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

    /// Supprime un contact : sa file de réception est détruite sur le relais, sa session et ses clés
    /// sont oubliées localement (même si le relais est injoignable ; l'erreur est alors renvoyée).
    pub fn delete_contact(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        let c = self.contacts.remove(contact).ok_or(Error::NotFound)?;
        self.groups.forget_contact(contact);
        if let Some(bundle) = &c.bundle {
            self.client.discard_bundle(bundle)?;
        }
        let deleted = delete_queue(link, &c.recv);
        if let Some((old, _)) = &c.upkeep.retiring {
            let _ = delete_queue(link, old);
        }
        self.client.forget(contact)?;
        deleted
    }

    /// Relève toutes les files : traite les poignées de main, renvoie les messages reçus, et détruit les
    /// invitations expirées. Les blobs illisibles (altérés, rejoués, inattendus) sont acquittés et
    /// ignorés.
    ///
    /// Relais injoignable en cours de relève : les événements déjà produits (messages déchiffrés,
    /// étapes de mise en relation) sont rendus quand même, la relève suivante reprendra ; l'erreur n'est
    /// renvoyée que si rien n'a été produit.
    pub fn poll(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        match self.poll_into(link, now, &mut events) {
            Err(e) if events.is_empty() => Err(e),
            _ => Ok(events),
        }
    }

    fn poll_into(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        self.expire_invitations(link, now);
        let ids: Vec<ContactId> = self.contacts.keys().cloned().collect();
        for id in ids {
            // Étape de poignée de main interrompue (réseau coupé) : reprise avant la relève.
            events.extend(self.advance(link, &id));
            // Un blob (même factice) dans la nouvelle file prouve que le contact a changé de file : file
            // d'où vient le dernier blob lu.
            let mut read_from: Option<RecvId> = None;
            // Blob traité, à acquitter par la relève suivante de la même file.
            let mut ack: Option<pm_proto::BlobId> = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(c) = self.contacts.get(&id) else {
                    break;
                };
                let response = link.request(
                    &c.recv.relay,
                    Command::Recv {
                        recv_id: c.recv.recv_id,
                        ack: ack.take(),
                    },
                    Some(c.recv.auth.key()),
                )?;
                let Response::Msg { blob_id, blob } = response else {
                    // « Refusé » à une relève signée de notre propre file : elle n'existe plus. On la
                    // remplace et on l'annonce par la file du contact (une tentative par lancement) ;
                    // sinon, la perte est signalée.
                    if response == Response::Err(pm_proto::ErrorCode::Refused) {
                        if !self.lost.contains(&id) {
                            if self.restored.insert(id.clone()) && self.restore_queue(link, &id)? {
                                events.push(Event::QueueRestored {
                                    contact: id.clone(),
                                });
                            } else {
                                self.lost.insert(id.clone());
                                events.push(Event::QueueLost {
                                    contact: id.clone(),
                                });
                            }
                        }
                    } else {
                        self.lost.remove(&id);
                    }
                    break;
                };
                self.lost.remove(&id);
                read_from = Some(c.recv.recv_id);
                let wire = open_blob(&c.recv.key, &c.recv.send_id, &blob);
                if let Ok(wire) = wire {
                    match self.process(link, &id, &wire, now, events) {
                        Ok(Some(ev)) => events.push(ev),
                        // Relais injoignable : le blob n'est pas acquitté, il sera relu (puis rejeté
                        // par libsignal comme doublon).
                        Err(Error::Network) => return Err(Error::Network),
                        // M1 : état non enregistré, blob non acquitté.
                        Err(Error::Storage) => return Err(Error::Storage),
                        Ok(None) | Err(_) => {}
                    }
                }
                ack = Some(blob_id);
            }
            // Relève interrompue par la borne : le dernier blob traité est acquitté à part.
            if let (Some(blob_id), Some(c)) = (ack, self.contacts.get(&id)) {
                acknowledge(link, &c.recv, blob_id)?;
            }
            let drained = self.poll_retiring(link, &id, now, events)?;
            // Seul un blob lu dans la file **actuelle** compte (pas celui qui annonçait le changement).
            let moved = self.contacts.get(&id).is_some_and(|c| {
                read_from == Some(c.recv.recv_id)
                    && !c.upkeep.retire_asked
                    && c.upkeep
                        .retiring
                        .as_ref()
                        .is_some_and(|(q, _)| q.recv_id != c.recv.recv_id)
            });
            if moved && drained {
                self.retire_old(link, &id);
            }
        }
        self.poll_groups(link, now, events)?;
        self.flush_all_unsent(link);
        // Après la relève : un contact dont un message attendait sur le relais n'est pas détruit.
        events.extend(self.expire_inactive(link, now));
        events.extend(self.maintain_wake(link, now));
        Ok(())
    }

    /// Relève l'ancienne file d'un contact pendant sa période de grâce (messages encore en route).
    /// Renvoie vrai si elle est vide (ou disparue).
    fn poll_retiring(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<bool> {
        let mut ack: Option<pm_proto::BlobId> = None;
        for _ in 0..MAX_BLOBS_PER_POLL {
            let Some((q, _)) = self
                .contacts
                .get(id)
                .and_then(|c| c.upkeep.retiring.as_ref())
            else {
                return Ok(true);
            };
            let command = Command::Recv {
                recv_id: q.recv_id,
                ack: ack.take(),
            };
            let response = link.request(&q.relay, command, Some(q.auth.key()))?;
            let Response::Msg { blob_id, blob } = response else {
                if response == Response::Err(pm_proto::ErrorCode::Refused) {
                    // Déjà disparue (ou détruite par le facteur) : rien de plus à attendre.
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.upkeep.retiring = None;
                        c.upkeep.retire_asked = false;
                    }
                }
                return Ok(true);
            };
            let wire = open_blob(&q.key, &q.send_id, &blob);
            if let Ok(wire) = wire {
                match self.process(link, id, &wire, now, events) {
                    Ok(Some(ev)) => events.push(ev),
                    Err(Error::Network) => return Err(Error::Network),
                    Err(Error::Storage) => return Err(Error::Storage),
                    Ok(None) | Err(_) => {}
                }
            }
            ack = Some(blob_id);
        }
        if let (Some(blob_id), Some((q, _))) = (
            ack,
            self.contacts
                .get(id)
                .and_then(|c| c.upkeep.retiring.as_ref()),
        ) {
            acknowledge(link, q, blob_id)?;
        }
        Ok(false)
    }

    /// Réception d'un réveil (push vide) : **une relève normale, rien d'autre** (règle A4). La charge
    /// utile du push n'est ni transmise ni lue ; un réveil factice donne une relève sans résultat.
    pub fn handle_wake(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<Vec<Event>> {
        self.poll(link, now)
    }

    /// Adresse de réveil de l'appareil (`None` : réveils désactivés).
    pub fn wake_address(&self) -> Option<&WakeAddress> {
        self.wake.as_ref().map(|w| &w.address)
    }

    /// Relais qui portent nos files de messages (contacts, invitations, boîtes de groupe).
    pub fn message_relays(&self) -> Vec<RelayAddress> {
        let mut relays: Vec<RelayAddress> = self
            .contacts
            .values()
            .map(|c| c.recv.relay.clone())
            .collect();
        relays.extend(self.groups.mailbox_relays());
        relays.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        relays.dedup();
        relays
    }

    /// Active (ou remplace) les réveils groupés : inscription sur `relay` via le lien (Tor), puis envoi
    /// de l'adresse aux contacts. `relay` doit être distinct de tous nos relais de messages, y compris
    /// `also_excluded` (relais par défaut de l'application) : [`Error::InvalidParams`] sinon, et rien
    /// n'est envoyé. Une inscription précédente est supprimée (au mieux) après la nouvelle.
    pub fn enable_wake(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        target: PushTarget,
        cover: CoverRate,
        also_excluded: &[RelayAddress],
        now: u64,
    ) -> Result<()> {
        if also_excluded.contains(relay) || self.message_relays().contains(relay) {
            return Err(Error::InvalidParams);
        }
        let owner = random_auth()?;
        let response = link.request(
            relay,
            Command::WakeRegister {
                owner_pub: owner.key().public(),
                target,
                cover,
            },
            Some(owner.key()),
        )?;
        let Response::WakeId { wake_id } = response else {
            return Err(Error::Relay);
        };
        let previous = self.wake.replace(WakeRegistration {
            address: WakeAddress::new(relay.clone(), wake_id),
            owner,
            touched_at: now,
        });
        if let Some(old) = previous {
            let _ = delete_wake(link, &old);
        }
        self.share_wake(link);
        Ok(())
    }

    /// Désactive les réveils : inscription supprimée sur le relais de réveil (au mieux) et contacts
    /// prévenus (`WakeClear`). L'état local est effacé même si le réseau est injoignable.
    pub fn disable_wake(&mut self, link: &mut dyn RelayLink) {
        if let Some(old) = self.wake.take() {
            let _ = delete_wake(link, &old);
        }
        self.share_wake(link);
    }

    /// Met les contacts prêts à jour de notre adresse de réveil (envoi de `WakeAddress` ou de
    /// `WakeClear` à ceux qui ne la connaissent pas encore). Au mieux : un échec sera repris à la
    /// prochaine relève.
    fn share_wake(&mut self, link: &mut dyn RelayLink) {
        let current = self.wake.as_ref().map(|w| w.address.clone());
        let current_id = current.as_ref().map(WakeAddress::wake_id);
        let pending: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready && c.wake_told != current_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in pending {
            // Pas d'envoi à un contact dont la clé a changé sans validation (règle C9).
            if !matches!(self.client.pending_identity_change(&id), Ok(None)) {
                continue;
            }
            let body = match &current {
                Some(a) => Body::WakeAddress(a.clone()),
                None => Body::WakeClear,
            };
            let Ok(id_msg) = MessageId::random() else {
                return;
            };
            let Ok(message) = AppMessage::new(id_msg, None, 0, body) else {
                return;
            };
            let Ok(plain) = message.encode() else {
                return;
            };
            if self.send_plain(link, &id, &plain).is_ok()
                && let Some(c) = self.contacts.get_mut(&id)
            {
                c.wake_told = current_id;
            }
        }
    }

    /// Après une relève : partage de l'adresse avec les nouveaux contacts et prolongation quotidienne de
    /// l'inscription. Une inscription inconnue du relais est oubliée ([`Event::WakeLost`]).
    fn maintain_wake(&mut self, link: &mut dyn RelayLink, now: u64) -> Option<Event> {
        let mut lost = false;
        if let Some(reg) = &mut self.wake
            && now.saturating_sub(reg.touched_at) >= TOUCH_INTERVAL_SECS
        {
            match link.request(
                reg.address.relay(),
                Command::WakeTouch {
                    wake_id: reg.address.wake_id(),
                },
                Some(reg.owner.key()),
            ) {
                Ok(Response::Ok) => reg.touched_at = now,
                Ok(Response::Err(pm_proto::ErrorCode::Refused)) => lost = true,
                // Réseau injoignable ou autre réponse : nouvel essai à la prochaine relève.
                _ => {}
            }
        }
        if lost {
            self.wake = None;
        }
        self.share_wake(link);
        lost.then_some(Event::WakeLost)
    }

    fn expire_invitations(&mut self, link: &mut dyn RelayLink, now: u64) {
        let expired: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| matches!(c.stage, Stage::Invited { expires_at } if now >= expires_at))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(c) = self.contacts.remove(&id) {
                if let Some(bundle) = &c.bundle {
                    // Règle B7 : la pré-clé signée de l'invitation disparaît avec elle.
                    let _ = self.client.discard_bundle(bundle);
                }
                // Au pire, la file expirera d'elle-même côté relais (inactivité).
                let _ = delete_queue(link, &c.recv);
            }
        }
        self.sweep_prekeys();
    }

    /// Règle B7 : ne garde que les pré-clés des invitations en attente (voir
    /// [`Client::retain_bundles`]). Sans effet sur une invitation valide.
    fn sweep_prekeys(&mut self) {
        let bundles: Vec<&PublicKeyBundle> = self
            .contacts
            .values()
            .filter(|c| matches!(c.stage, Stage::Invited { .. }))
            .filter_map(|c| c.bundle.as_ref())
            .collect();
        // Un lot illisible ne peut pas exister ici (validé à la création et au chargement) ; dans ce
        // cas, rien n'est effacé plutôt que de casser une invitation valide.
        let _ = self.client.retain_bundles(&bundles);
    }

    /// Traite un message filaire reçu. Une erreur de transport est propagée ; un message illisible ou
    /// inattendu est ignoré (`Ok(None)`).
    fn process(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        wire: &[u8],
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<Option<Event>> {
        let plain = match self.client.decrypt(id, wire) {
            Ok(plain) => plain,
            // Alerte locale uniquement : aucune action vers le réseau.
            Err(Error::IdentityChanged) => {
                return Ok(Some(Event::IdentityChanged {
                    contact: id.clone(),
                }));
            }
            Err(_) => return Ok(None),
        };
        let plain = zeroize::Zeroizing::new(plain);
        let Some(c) = self.contacts.get_mut(id) else {
            return Ok(None);
        };
        // Signe de vie : tout message authentifié par la session du contact (y compris le bruit).
        c.last_seen = c.last_seen.max(now);
        c.warned = false;
        let mut stage = c.stage;
        if !is_handshake(&plain) {
            // Relecture indépendante, M5 : le contact n'écrit un message ordinaire qu'une fois la
            // poignée de main finie de son côté. Ce message, authentifié par sa session et déposé
            // avec la clé d'expéditeur que notre file a donc bien enregistrée, prouve l'étape dont la
            // confirmation nous manquait (« prêt » perdu, ou réponse du relais à notre « prêt »).
            if matches!(
                stage,
                Stage::AwaitingReady | Stage::Accepting | Stage::Finishing
            ) {
                c.step = None;
                c.stage = Stage::Ready;
                stage = Stage::Ready;
                // M1 : l'étape franchie est enregistrée avant l'acquittement du blob.
                link.checkpoint(self)?;
                self.open_timer(link, id);
                events.push(Event::ContactConnected {
                    contact: id.clone(),
                });
            }
            if stage != Stage::Ready {
                return Ok(None);
            }
            let Ok(message) = AppMessage::decode(&plain) else {
                return Ok(None);
            };
            return Ok(match message.body() {
                Body::Noise => None,
                // Adresse de réveil du contact : conservée, rien d'autre (A4). Elle ne servira qu'après
                // nos propres dépôts chez lui.
                Body::WakeAddress(address) => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.wake = Some(address.clone());
                    }
                    None
                }
                Body::WakeClear => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.wake = None;
                    }
                    None
                }
                // Clé de groupe partagée par le contact : validée et conservée, rien d'autre (A4).
                Body::GroupKey(bytes) => self.groups.on_key_package(id, bytes),
                // N'a de sens que dans un groupe : ignorée dans une conversation.
                Body::GroupBox { .. } => None,
                Body::Attachment(_) | Body::Chunk { .. } => self.on_attachment_part(id, message),
                // Étape de protocole prévue (PROTOCOL §6) : ne modifie que le réglage local de cette
                // conversation, toujours visible par l'utilisateur dans l'historique.
                Body::SetEphemeral { seconds } => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.ephemeral = *seconds;
                        c.timer_open = false;
                    }
                    Some(Event::Message {
                        contact: id.clone(),
                        message,
                    })
                }
                // Durée par défaut du contact, proposée à l'établissement : prise en compte une seule
                // fois, et jamais après un réglage explicite. La plus courte durée non nulle l'emporte ;
                // rien n'est envoyé en réponse (A4). Un changement apparaît dans l'historique comme un
                // réglage ordinaire.
                Body::ProposeEphemeral { seconds } => {
                    let c = self.contacts.get_mut(id).filter(|c| c.timer_open);
                    let changed = c.and_then(|c| {
                        c.timer_open = false;
                        let merged = match (c.ephemeral, *seconds) {
                            (0, other) | (other, 0) => other,
                            (ours, theirs) => ours.min(theirs),
                        };
                        (merged != c.ephemeral).then(|| {
                            c.ephemeral = merged;
                            merged
                        })
                    });
                    changed
                        .and_then(|seconds| {
                            AppMessage::new(message.id(), None, 0, Body::SetEphemeral { seconds })
                                .ok()
                        })
                        .map(|message| Event::Message {
                            contact: id.clone(),
                            message,
                        })
                }
                _ => Some(Event::Message {
                    contact: id.clone(),
                    message,
                }),
            });
        }
        let Ok(hs) = Handshake::decode(&plain) else {
            return Ok(None);
        };
        match (stage, hs) {
            (
                Stage::Invited { .. },
                Handshake::Request {
                    relay,
                    send_id,
                    queue_key,
                    sender_pub,
                },
            ) => self.on_request(link, id, relay, send_id, queue_key, sender_pub),
            // L'acceptation prouve que notre demande est arrivée, même si son dépôt n'avait pas été
            // confirmé (`Requesting`).
            (Stage::AwaitingAccept | Stage::Requesting, Handshake::Accept { sender_pub }) => {
                let wire = Zeroizing::new(self.client.encrypt(id, &Handshake::Ready.encode()?)?);
                if let Some(c) = self.contacts.get_mut(id) {
                    c.stage = Stage::Finishing;
                    c.step = Some(Step {
                        register: Some(sender_pub),
                        wire,
                    });
                }
                // L'étape est enregistrée avant que le message reçu soit acquitté : une coupure ou un
                // arrêt brutal ne la perd pas.
                link.checkpoint(self)?;
                Ok(self.advance(link, id))
            }
            // Le contact a remplacé sa file de réception disparue (RT-13) : nos envois y vont
            // désormais. Seulement une conversation établie, et par la session authentifiée.
            (
                Stage::Ready,
                Handshake::Move {
                    relay,
                    send_id,
                    queue_key,
                    sender_seed,
                },
            ) => {
                // Relecture indépendante, M2 : l'identifiant annoncé ne doit pas être celui d'une
                // autre de nos files d'envoi (le facteur refuserait toute la table).
                if self.send_id_taken(&send_id, id) {
                    return Ok(None);
                }
                let old = match self.contacts.get_mut(id) {
                    Some(c) => c.send.replace(SendQueue {
                        relay,
                        send_id,
                        auth: AuthSeed::from_bytes(&sender_seed),
                        key: queue_key,
                    }),
                    None => None,
                };
                if let Some(old) = old {
                    self.reseal_pending(link, id, &old);
                }
                // Relecture indépendante, M1 : la nouvelle file d'envoi est enregistrée avant que
                // l'annonce soit acquittée (sinon un arrêt brutal ferait écrire dans l'ancienne file,
                // que le contact détruit à la fin du délai de grâce).
                link.checkpoint(self)?;
                Ok(None)
            }
            // Le contact demande que nous changions notre file pour lui (« renouveler toutes mes
            // files », après saisie de son téléphone). Étape de protocole prévue, par la session
            // authentifiée, au plus une fois par jour et par contact.
            (Stage::Ready, Handshake::Renew) => {
                let served = self
                    .contacts
                    .get(id)
                    .map_or(u64::MAX, |c| c.upkeep.renew_served);
                let allowed = served == 0
                    || now >= served.saturating_add(crate::courier::RENEW_MIN_INTERVAL_SECS);
                if allowed {
                    // Relecture indépendante, M3 : la limite compte les tentatives. Un contact dont
                    // la file refuse nos dépôts ne nous fait pas créer une file par demande.
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.upkeep.renew_served = now.max(1);
                    }
                    let _ = self.replace_recv(link, id, Some(now));
                }
                Ok(None)
            }
            // « Prêt » prouve que notre acceptation est arrivée, même non confirmée (`Accepting`) ; il
            // est signé par la clé d'expéditeur du contact, donc notre `KEY` est passé lui aussi.
            (Stage::AwaitingReady | Stage::Accepting, Handshake::Ready) => {
                if let Some(c) = self.contacts.get_mut(id) {
                    c.step = None;
                }
                self.set_stage(id, Stage::Ready);
                // M1 : conversation établie, enregistrée avant l'acquittement du « prêt ».
                link.checkpoint(self)?;
                self.open_timer(link, id);
                Ok(Some(Event::ContactConnected {
                    contact: id.clone(),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Remplace notre file de réception disparue pour ce contact (RT-13) : voir [`Self::replace_recv`].
    /// Erreur réseau : la relève suivante réessaiera.
    fn restore_queue(&mut self, link: &mut dyn RelayLink, id: &ContactId) -> Result<bool> {
        let r = self.replace_recv(link, id, None);
        if matches!(r, Err(Error::Network)) {
            self.restored.remove(id);
        }
        r
    }

    /// Reprend au lien les blobs pas encore déposés dans l'ancienne file du contact, les ouvre et garde
    /// les messages chiffrés (libsignal) dans l'état, enregistré aussitôt (point de reprise), avant de
    /// tenter de les déposer dans la nouvelle file. Rien n'est perdu si le réseau est coupé ou si
    /// l'application est arrêtée : [`Self::flush_unsent`] réessaie à chaque relève, entretien et envoi.
    fn reseal_pending(&mut self, link: &mut dyn RelayLink, id: &ContactId, old: &SendQueue) {
        let Ok(blobs) = link.take_pending(&old.send_id) else {
            return;
        };
        if blobs.is_empty() {
            return;
        }
        if let Some(c) = self.contacts.get_mut(id) {
            for blob in blobs {
                // Un blob que l'ancienne clé n'ouvre pas n'était pas de nous : ignoré.
                let Ok(wire) = open_blob(&old.key, &old.send_id, &blob) else {
                    continue;
                };
                if c.upkeep.unsent.len() < MAX_UNSENT {
                    c.upkeep.unsent.push(wire);
                }
            }
        }
        // Au mieux : un échec d'enregistrement laisse les messages en mémoire, déposés plus bas.
        let _ = link.checkpoint(self);
        self.flush_unsent(link, id);
    }

    /// Dépose dans la file actuelle du contact les messages repris après un changement de file, dans
    /// l'ordre ; s'arrête au premier échec (réseau coupé, sortie pleine) sans rien perdre.
    fn flush_unsent(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        loop {
            let Some(c) = self.contacts.get(id) else {
                return;
            };
            let (Some(wire), Some(send)) = (c.upkeep.unsent.first(), c.send.as_ref()) else {
                return;
            };
            let Ok(blob) = seal_blob(&send.key, &send.send_id, wire) else {
                return;
            };
            let command = Command::Send {
                send_id: send.send_id,
                blob,
            };
            if expect_ok(link.request(&send.relay, command, Some(send.auth.key()))).is_err() {
                return;
            }
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.unsent.remove(0);
            }
        }
    }

    /// [`Self::flush_unsent`] pour tous les contacts qui ont des messages repris en attente.
    fn flush_all_unsent(&mut self, link: &mut dyn RelayLink) {
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| !c.upkeep.unsent.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.flush_unsent(link, &id);
        }
    }

    /// Confie la destruction de l'ancienne file au lien (le facteur la vide puis la détruit à un instant
    /// aléatoire) ; un lien direct la détruit sur-le-champ. Au pire, elle expirera d'elle-même.
    fn retire_old(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let Some((relay, recv_id, seed)) = self
            .contacts
            .get(id)
            .and_then(|c| c.upkeep.retiring.as_ref())
            .map(|(q, _)| {
                (
                    q.relay.clone(),
                    q.recv_id,
                    AuthSeed::from_bytes(q.auth.expose()),
                )
            })
        else {
            return;
        };
        let retired = link.retire(&relay, recv_id, seed.key());
        let Some(c) = self.contacts.get_mut(id) else {
            return;
        };
        match retired {
            // Destruction différée : la file reste relevée jusqu'à ce qu'elle disparaisse.
            Ok(false) => c.upkeep.retire_asked = true,
            Ok(true) | Err(_) => {
                c.upkeep.retiring = None;
                c.upkeep.retire_asked = false;
            }
        }
    }

    /// Renouvellement décalé (red team RT-17) : demande une réserve au facteur s'il n'y en a pas ; si
    /// elle est créée (à un instant aléatoire choisi par le facteur) et que l'ancienne file précédente a
    /// disparu, l'adopte : clé de file tirée ici, annonce `Move` déposée à un créneau du facteur.
    fn renew_with_spare(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        ready: &[pm_courier::SpareIds],
        now: u64,
    ) {
        let Some(c) = self.contacts.get(id) else {
            return;
        };
        if c.stage != Stage::Ready {
            return;
        }
        let Some(send_relay) = c.send.as_ref().map(|q| q.relay.clone()) else {
            return;
        };
        let Some(spare) = &c.upkeep.spare else {
            // Les deux sens sur des relais différents si possible.
            let relay = self
                .pick_relay(&send_relay)
                .unwrap_or_else(|| c.recv.relay.clone());
            let (Ok(auth), Ok(sender)) = (random_auth(), random_auth()) else {
                return;
            };
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.spare = Some(Spare {
                    relay,
                    auth,
                    sender,
                });
            }
            return;
        };
        if c.upkeep.retiring.is_some() {
            return;
        }
        let public = spare.auth.key().public();
        let Some(ids) = ready.iter().find(|s| s.recipient_pub == public) else {
            return;
        };
        let Ok(key) = QueueKey::random() else {
            return;
        };
        let Some(c) = self.contacts.get_mut(id) else {
            return;
        };
        let Some(spare) = c.upkeep.spare.take() else {
            return;
        };
        let announce = Handshake::Move {
            relay: spare.relay.clone(),
            send_id: ids.send_id,
            queue_key: key.clone(),
            sender_seed: Zeroizing::new(*spare.sender.expose()),
        };
        let new = RecvQueue {
            relay: spare.relay.clone(),
            recv_id: ids.recv_id,
            send_id: ids.send_id,
            auth: AuthSeed::from_bytes(spare.auth.expose()),
            key,
        };
        // La nouvelle file est en place avant l'annonce (point de reprise de `send_plain`).
        let old = std::mem::replace(&mut c.recv, new);
        match announce
            .encode()
            .and_then(|plain| self.send_plain(link, id, &plain))
        {
            Ok(()) => {
                if let Some(c) = self.contacts.get_mut(id) {
                    c.upkeep.retiring =
                        Some((old, now.saturating_add(crate::courier::RETIRE_GRACE_SECS)));
                    c.upkeep.retire_asked = false;
                }
            }
            Err(_) => {
                // Annonce impossible : retour à l'ancienne file, la réserve sera réessayée.
                if let Some(c) = self.contacts.get_mut(id) {
                    c.recv = old;
                    c.upkeep.spare = Some(spare);
                }
            }
        }
    }

    /// Remplace notre file de réception pour ce contact (conversation établie) : nouvelle file sur le
    /// même relais, clé d'envoi enregistrée, annonce `Handshake::Move` déposée dans la file du contact.
    /// L'ancienne file est détruite (`retire_at` vaut `None` : elle a disparu, RT-13) ou encore relevée
    /// jusqu'à `retire_at + RETIRE_GRACE_SECS` (renouvellement, rotation). `Ok(false)` si c'est
    /// impossible (conversation non établie, relais qui refuse, file du contact disparue elle aussi) : la
    /// nouvelle file est alors détruite. Erreur réseau : propagée.
    fn replace_recv(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        retire_at: Option<u64>,
    ) -> Result<bool> {
        let Some(c) = self.contacts.get(id) else {
            return Ok(false);
        };
        if c.stage != Stage::Ready || c.send.is_none() {
            return Ok(false);
        }
        // Relecture indépendante, M4 : un remplacement volontaire attend la fin du délai de grâce du
        // précédent ; sinon l'ancienne file, où le contact écrit peut-être encore, serait détruite.
        if retire_at.is_some() && c.upkeep.retiring.is_some() {
            return Ok(false);
        }
        let relay = c.recv.relay.clone();
        let new = match create_queue(link, &relay, self.queue_lifetime) {
            Ok(q) => q,
            Err(Error::Network) => return Err(Error::Network),
            Err(_) => return Ok(false),
        };
        let sender = random_auth()?;
        let keyed = expect_ok(link.request(
            &relay,
            Command::Key {
                recv_id: new.recv_id,
                sender_pub: sender.key().public(),
            },
            Some(new.auth.key()),
        ));
        let announce = Handshake::Move {
            relay,
            send_id: new.send_id,
            queue_key: new.key.clone(),
            sender_seed: zeroize::Zeroizing::new(*sender.expose()),
        };
        // La nouvelle file est en place avant l'annonce : l'état enregistré au moment du dépôt
        // (point de reprise de `send_plain`) la contient déjà.
        let old = match self.contacts.get_mut(id) {
            Some(c) => std::mem::replace(&mut c.recv, new),
            None => return Ok(false),
        };
        let sent = match keyed {
            Ok(()) => announce
                .encode()
                .and_then(|plain| self.send_plain(link, id, &plain)),
            Err(e) => Err(e),
        };
        match sent {
            Ok(()) => {
                match retire_at {
                    // Au mieux : si le relais avait menti, l'ancienne file existe encore ; elle est
                    // détruite.
                    None => {
                        let _ = delete_queue(link, &old);
                    }
                    Some(now) => {
                        let until = now.saturating_add(crate::courier::RETIRE_GRACE_SECS);
                        let previous = self.contacts.get_mut(id).and_then(|c| {
                            c.upkeep.retire_asked = false;
                            c.upkeep.retiring.replace((old, until))
                        });
                        if let Some((previous, _)) = previous {
                            let _ = delete_queue(link, &previous);
                        }
                    }
                }
                Ok(true)
            }
            Err(e) => {
                let Some(c) = self.contacts.get_mut(id) else {
                    return Ok(false);
                };
                let new = std::mem::replace(&mut c.recv, old);
                // Au mieux : une file restée orpheline expire d'elle-même (inactivité).
                let _ = delete_queue(link, &new);
                if matches!(e, Error::Network) {
                    Err(Error::Network)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn on_request(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        relay: RelayAddress,
        send_id: SendId,
        queue_key: QueueKey,
        sender_pub: [u8; pm_proto::PUB_LEN],
    ) -> Result<Option<Event>> {
        if self.send_id_taken(&send_id, id) {
            return Ok(None);
        }
        let sender = random_auth()?;
        let accept = Handshake::Accept {
            sender_pub: sender.key().public(),
        };
        let wire = Zeroizing::new(self.client.encrypt(id, &accept.encode()?)?);
        if let Some(c) = self.contacts.get_mut(id) {
            c.send = Some(SendQueue {
                relay,
                send_id,
                auth: sender,
                key: queue_key,
            });
            c.stage = Stage::Accepting;
            // Pré-clés consommées et effacées par le client lors du déchiffrement de la demande.
            c.bundle = None;
            c.step = Some(Step {
                register: Some(sender_pub),
                wire,
            });
        }
        // L'étape est enregistrée avant que la demande soit acquittée (voir `advance`).
        link.checkpoint(self)?;
        Ok(self.advance(link, id))
    }

    /// Poursuit l'étape de poignée de main en attente de ce contact, s'il y en a une : enregistre la clé
    /// d'expéditeur du contact sur notre file (`KEY`, sans effet si elle l'est déjà), puis dépose le
    /// message déjà chiffré dans sa file. Relais injoignable : rien ne change, la relève suivante
    /// réessaiera. Rien d'autre que ces deux commandes prévues n'est émis.
    fn advance(&mut self, link: &mut dyn RelayLink, id: &ContactId) -> Option<Event> {
        let c = self.contacts.get(id)?;
        let stage = c.stage;
        let register = c.step.as_ref()?.register;
        if let Some(sender_pub) = register {
            self.register_sender(link, id, sender_pub).ok()?;
            self.contacts.get_mut(id)?.step.as_mut()?.register = None;
        }
        let c = self.contacts.get(id)?;
        let (send, step) = (c.send.as_ref()?, c.step.as_ref()?);
        let blob = seal_blob(&send.key, &send.send_id, &step.wire).ok()?;
        // Demande et acceptation : unique dépôt non signé de la file. « Prêt » : dépôt signé ordinaire.
        let signed = stage == Stage::Finishing;
        let command = Command::Send {
            send_id: send.send_id,
            blob,
        };
        let response = link.request(&send.relay, command, signed.then(|| send.auth.key()));
        let confirmed = match response {
            Ok(Response::Ok) => true,
            // Dépôt non signé refusé : la file a déjà reçu son unique dépôt non signé. C'est le nôtre,
            // dont la réponse s'était perdue ; ou bien l'invitation a servi à quelqu'un d'autre, et
            // l'attente restera sans suite (aucune clé n'est exposée, rien d'autre n'est envoyé).
            Ok(Response::Err(pm_proto::ErrorCode::Refused)) => !signed,
            _ => false,
        };
        if !confirmed {
            return None;
        }
        let c = self.contacts.get_mut(id)?;
        c.step = None;
        match stage {
            Stage::Requesting => {
                c.stage = Stage::AwaitingAccept;
                None
            }
            Stage::Accepting => {
                c.stage = Stage::AwaitingReady;
                Some(Event::ContactRequested {
                    contact: id.clone(),
                })
            }
            Stage::Finishing => {
                c.stage = Stage::Ready;
                self.open_timer(link, id);
                Some(Event::ContactConnected {
                    contact: id.clone(),
                })
            }
            _ => None,
        }
    }

    fn register_sender(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        sender_pub: [u8; pm_proto::PUB_LEN],
    ) -> Result<()> {
        let c = self.contacts.get(id).ok_or(Error::NotFound)?;
        expect_ok(link.request(
            &c.recv.relay,
            Command::Key {
                recv_id: c.recv.recv_id,
                sender_pub,
            },
            Some(c.recv.auth.key()),
        ))
    }

    /// Vrai si une autre conversation dépose déjà dans la file `send_id` (relecture indépendante, M2).
    fn send_id_taken(&self, send_id: &SendId, except: &ContactId) -> bool {
        self.contacts.iter().any(|(other, c)| {
            other != except && c.send.as_ref().is_some_and(|q| q.send_id == *send_id)
        })
    }

    fn set_stage(&mut self, id: &ContactId, stage: Stage) {
        if let Some(c) = self.contacts.get_mut(id) {
            c.stage = stage;
        }
    }

    fn known(&self, contact: &ContactId) -> Result<&Contact> {
        match self.contacts.get(contact) {
            Some(c) if !matches!(c.stage, Stage::Invited { .. }) => Ok(c),
            _ => Err(Error::NotFound),
        }
    }
}

pub(crate) fn random_auth() -> Result<AuthSeed> {
    AuthSeed::random()
}

pub(crate) fn create_queue(
    link: &mut dyn RelayLink,
    relay: &RelayAddress,
    lifetime: QueueLifetime,
) -> Result<RecvQueue> {
    let auth = random_auth()?;
    let response = link.request(
        relay,
        Command::New {
            recipient_pub: auth.key().public(),
            lifetime,
        },
        Some(auth.key()),
    )?;
    let Response::Ids { recv_id, send_id } = response else {
        return Err(Error::Relay);
    };
    Ok(RecvQueue {
        relay: relay.clone(),
        recv_id,
        send_id,
        auth,
        key: QueueKey::random()?,
    })
}

pub(crate) fn delete_queue(link: &mut dyn RelayLink, q: &RecvQueue) -> Result<()> {
    expect_ok(link.request(
        &q.relay,
        Command::Del { recv_id: q.recv_id },
        Some(q.auth.key()),
    ))
}

fn delete_wake(link: &mut dyn RelayLink, reg: &WakeRegistration) -> Result<()> {
    expect_ok(link.request(
        reg.address.relay(),
        Command::WakeDel {
            wake_id: reg.address.wake_id(),
        },
        Some(reg.owner.key()),
    ))
}

/// Acquitte un blob traité quand aucune relève de la même file ne suit : une relève qui ne sert qu'à
/// porter l'acquittement. Sa réponse est ignorée (un blob suivant sera rendu à nouveau plus tard).
pub(crate) fn acknowledge(
    link: &mut dyn RelayLink,
    queue: &RecvQueue,
    blob_id: pm_proto::BlobId,
) -> Result<()> {
    let command = Command::Recv {
        recv_id: queue.recv_id,
        ack: Some(blob_id),
    };
    match link.request(&queue.relay, command, Some(queue.auth.key()))? {
        Response::Msg { .. } | Response::Empty => Ok(()),
        _ => Err(Error::Relay),
    }
}

pub(crate) fn expect_ok(r: Result<Response>) -> Result<()> {
    match r? {
        Response::Ok => Ok(()),
        _ => Err(Error::Relay),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{MessageId, VERSION};

    fn upkeep_bytes(fill: impl FnOnce(&mut Writer)) -> zeroize::Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        for v in [1u64, 2, 3] {
            w.u64(v);
        }
        w.u8(0);
        fill(&mut w);
        w.finish().unwrap()
    }

    /// RT-19 : les messages repris sont relus à l'identique, et leur lecture est bornée (nombre,
    /// taille) : un coffre corrompu est refusé, jamais une allocation démesurée.
    #[test]
    fn unsent_messages_round_trip_and_their_reading_is_bounded() {
        let mut u = Upkeep::new(1);
        u.unsent = vec![Zeroizing::new(vec![1u8; 10]), Zeroizing::new(vec![2u8; 3])];
        let mut w = Writer::new();
        u.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        let back = Upkeep::read(&mut Reader::new(&bytes).unwrap()).unwrap();
        assert_eq!(back.unsent, u.unsent);

        let too_many = upkeep_bytes(|w| {
            w.len(MAX_UNSENT + 1).unwrap();
            for _ in 0..=MAX_UNSENT {
                w.bytes(&[1]).unwrap();
            }
        });
        let empty = upkeep_bytes(|w| {
            w.len(1).unwrap();
            w.bytes(&[]).unwrap();
        });
        let oversized = upkeep_bytes(|w| {
            w.len(1).unwrap();
            w.bytes(&vec![0u8; crate::queue::MAX_BLOB_PAYLOAD + 1])
                .unwrap();
        });
        for bad in [too_many, empty, oversized] {
            let r = Upkeep::read(&mut Reader::new(&bad).unwrap());
            assert!(matches!(r, Err(Error::Corrupted)));
        }
    }

    /// Lien qui enregistre toute commande : un message reçu ne doit en déclencher aucune.
    #[derive(Default)]
    struct Recorder(usize);

    impl RelayLink for Recorder {
        fn request(
            &mut self,
            _: &RelayAddress,
            _: Command,
            _: Option<&AuthKey>,
        ) -> Result<Response> {
            self.0 = self.0.saturating_add(1);
            Ok(Response::Ok)
        }
    }

    fn queue_ids(n: u8) -> (RecvId, SendId) {
        (RecvId::from_bytes([n; 32]), SendId::from_bytes([n; 32]))
    }

    /// Conversation établie dont les files portent les identifiants `n` (réception) et `n + 1` (envoi).
    fn ready_contact(n: u8) -> Contact {
        let relay = RelayAddress::new("relais.test:1").unwrap();
        let (recv_id, send_id) = queue_ids(n);
        let (_, their_send) = queue_ids(n.saturating_add(1));
        Contact {
            name: String::new(),
            bundle: None,
            stage: Stage::Ready,
            recv: RecvQueue {
                relay: relay.clone(),
                recv_id,
                send_id,
                auth: random_auth().unwrap(),
                key: QueueKey::random().unwrap(),
            },
            send: Some(SendQueue {
                relay,
                send_id: their_send,
                auth: random_auth().unwrap(),
                key: QueueKey::random().unwrap(),
            }),
            incoming: Vec::new(),
            ephemeral: 0,
            timer_open: false,
            last_seen: 0,
            warned: false,
            wake: None,
            wake_told: None,
            upkeep: Upkeep::new(0),
            step: None,
        }
    }

    /// Alice (messagerie) a une conversation établie avec Bob (client libsignal nu, qui peut donc
    /// chiffrer n'importe quel clair, comme un contact compromis).
    fn established() -> (Messenger, ContactId, Client, ContactId) {
        let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
        let mut bob = Client::new(&Identity::generate().unwrap()).unwrap();
        let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
        let bundle = alice.client.prekey_bundle().unwrap();
        bob.start_session(&a, &bundle).unwrap();
        let hello = AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Noise).unwrap();
        let w = bob.encrypt(&a, &hello.encode().unwrap()).unwrap();
        alice.client.decrypt(&b, &w).unwrap();
        alice.contacts.insert(b.clone(), ready_contact(1));
        (alice, b, bob, a)
    }

    /// Lien de relais complaisant sauf pour les dépôts, tous refusés ; compte les créations de file.
    #[derive(Default)]
    struct RefusingSends {
        news: usize,
        dels: usize,
        accept_sends: bool,
    }

    impl RelayLink for RefusingSends {
        fn request(
            &mut self,
            _: &RelayAddress,
            command: Command,
            _: Option<&AuthKey>,
        ) -> Result<Response> {
            Ok(match command {
                Command::New { .. } => {
                    self.news = self.news.saturating_add(1);
                    let (recv_id, send_id) =
                        queue_ids(u8::try_from(self.news).unwrap().saturating_add(100));
                    Response::Ids { recv_id, send_id }
                }
                Command::Send { .. } if !self.accept_sends => {
                    Response::Err(pm_proto::ErrorCode::Refused)
                }
                Command::Del { .. } => {
                    self.dels = self.dels.saturating_add(1);
                    Response::Ok
                }
                _ => Response::Ok,
            })
        }
    }

    /// Relecture indépendante, M3 : un contact dont la file refuse nos dépôts ne peut pas nous faire
    /// créer une file (preuve de travail comprise) à chaque `Renew` : la limite d'une demande par jour
    /// compte les tentatives, pas seulement les réussites.
    #[test]
    fn m3_renew_requests_are_rate_limited_even_when_they_fail() {
        let (mut alice, b, mut bob, a) = established();
        let mut link = RefusingSends::default();
        let mut events = Vec::new();
        for _ in 0..10 {
            let wire = bob
                .encrypt(&a, &Handshake::Renew.encode().unwrap())
                .unwrap();
            let _ = alice.process(&mut link, &b, &wire, 1_000, &mut events);
        }
        assert!(link.news <= 1, "{} files créées", link.news);
    }

    /// Lien dont l'enregistrement de l'état est compté, et peut échouer.
    #[derive(Default)]
    struct Saving {
        saved: usize,
        broken: bool,
    }

    impl RelayLink for Saving {
        fn request(
            &mut self,
            _: &RelayAddress,
            _: Command,
            _: Option<&AuthKey>,
        ) -> Result<Response> {
            Ok(Response::Ok)
        }

        fn checkpoint(&mut self, _: &Messenger) -> Result<()> {
            if self.broken {
                return Err(Error::Storage);
            }
            self.saved = self.saved.saturating_add(1);
            Ok(())
        }
    }

    /// Relecture indépendante, M1 : un `Move`, un « prêt » ou la fin d'une poignée de main changent
    /// l'état de la conversation. Cet état est enregistré avant que le blob soit acquitté ; si
    /// l'enregistrement échoue, l'erreur remonte et le blob n'est pas acquitté (il sera relu).
    #[test]
    fn m1_state_changing_messages_are_saved_before_they_are_acknowledged() {
        let moved = || Handshake::Move {
            relay: RelayAddress::new("ailleurs.test:1").unwrap(),
            send_id: queue_ids(50).1,
            queue_key: QueueKey::random().unwrap(),
            sender_seed: Zeroizing::new([3; 32]),
        };
        let text = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Text("x".into()),
        )
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
        let cases: [(Stage, Vec<u8>); 3] = [
            (Stage::Ready, moved().encode().unwrap().to_vec()),
            (
                Stage::AwaitingReady,
                Handshake::Ready.encode().unwrap().to_vec(),
            ),
            (Stage::AwaitingReady, text),
        ];
        for broken in [false, true] {
            for (stage, plain) in &cases {
                let (mut alice, b, mut bob, a) = established();
                alice.contacts.get_mut(&b).unwrap().stage = *stage;
                let wire = bob.encrypt(&a, plain).unwrap();
                let mut link = Saving {
                    broken,
                    ..Default::default()
                };
                let got = alice.process(&mut link, &b, &wire, 0, &mut Vec::new());
                if broken {
                    assert!(matches!(got, Err(Error::Storage)));
                } else {
                    assert!(got.is_ok());
                    assert!(link.saved >= 1, "état non enregistré");
                }
            }
        }
    }

    /// Relecture indépendante, M4 : tant que l'ancienne file est encore relevée (délai de grâce), un
    /// second remplacement volontaire ne la détruit pas — le contact y écrit peut-être encore.
    #[test]
    fn m4_a_second_replacement_during_grace_keeps_the_retiring_queue() {
        let (mut alice, b, _bob, _a) = established();
        let mut link = RefusingSends {
            accept_sends: true,
            ..Default::default()
        };
        let first = alice.contacts[&b].recv.recv_id;
        assert!(matches!(
            alice.replace_recv(&mut link, &b, Some(10)),
            Ok(true)
        ));
        let second = alice.contacts[&b].recv.recv_id;
        assert!(matches!(
            alice.replace_recv(&mut link, &b, Some(20)),
            Ok(false)
        ));
        let c = &alice.contacts[&b];
        assert!(c.recv.recv_id == second, "file courante inchangée");
        assert!(
            c.upkeep
                .retiring
                .as_ref()
                .is_some_and(|(q, _)| q.recv_id == first)
        );
        assert_eq!((link.news, link.dels), (1, 0));
    }

    /// Relecture indépendante, M5 : un message ordinaire du contact prouve qu'il a fini la poignée de
    /// main. Si son « prêt » s'est perdu (ou la confirmation du nôtre), la conversation s'établit quand
    /// même et le message n'est pas jeté.
    #[test]
    fn m5_an_application_message_completes_an_unfinished_handshake() {
        for stage in [Stage::AwaitingReady, Stage::Accepting, Stage::Finishing] {
            let (mut alice, b, mut bob, a) = established();
            alice.contacts.get_mut(&b).unwrap().stage = stage;
            let text = AppMessage::new(
                MessageId::random().unwrap(),
                None,
                0,
                Body::Text("x".into()),
            )
            .unwrap();
            let wire = bob.encrypt(&a, &text.encode().unwrap()).unwrap();
            let mut events = Vec::new();
            let got = alice.process(&mut Recorder::default(), &b, &wire, 0, &mut events);
            assert!(matches!(got, Ok(Some(Event::Message { .. }))));
            assert_eq!(events, vec![Event::ContactConnected { contact: b.clone() }]);
            assert!(alice.contacts[&b].stage == Stage::Ready);
        }
    }

    /// Relecture indépendante, M2 : un contact qui annonce pour sa nouvelle file l'identifiant de
    /// dépôt d'un autre contact est ignoré, et la table confiée au facteur ne contient jamais de
    /// doublon (le facteur refuserait la table entière).
    #[test]
    fn m2_duplicate_queue_identifiers_never_reach_the_courier_table() {
        let (mut alice, b, mut bob, a) = established();
        alice
            .contacts
            .insert(ContactId::random().unwrap(), ready_contact(7));
        let stolen = queue_ids(8).1;
        let moved = Handshake::Move {
            relay: RelayAddress::new("ailleurs.test:1").unwrap(),
            send_id: stolen,
            queue_key: QueueKey::random().unwrap(),
            sender_seed: Zeroizing::new([3; 32]),
        };
        let wire = bob.encrypt(&a, &moved.encode().unwrap()).unwrap();
        let mut events = Vec::new();
        let _ = alice.process(&mut Recorder::default(), &b, &wire, 0, &mut events);
        assert_ne!(alice.contacts[&b].send.as_ref().unwrap().send_id, stolen);
        // Même si un doublon existait (relais qui rend deux fois le même identifiant de lecture),
        // la table reste acceptable.
        let mut twin = ready_contact(1);
        twin.send = None;
        alice.contacts.insert(ContactId::random().unwrap(), twin);
        let table = alice.courier_table(crate::courier::Mode::Discreet);
        let bytes = pm_courier::Request::SetTable(table).encode().unwrap();
        assert!(pm_courier::Request::decode(&bytes).is_ok(), "table refusée");
    }

    /// Le facteur ne reçoit que relais, identifiants et graines d'authentification : aucune clé de file
    /// (il ne peut ni lire ni fabriquer un vrai message).
    #[test]
    fn courier_table_holds_seeds_but_no_queue_key() {
        let (alice, b, _bob, _a) = established();
        let table = alice.courier_table(crate::courier::Mode::Discreet);
        assert_eq!((table.recv.len(), table.send.len()), (1, 1));
        let bytes = pm_courier::Request::SetTable(table).encode().unwrap();
        let c = &alice.contacts[&b];
        let send = c.send.as_ref().unwrap();
        for key in [c.recv.key.expose(), send.key.expose()] {
            assert!(
                !bytes.windows(key.len()).any(|w| w == key),
                "clé de file transmise"
            );
        }
        for seed in [c.recv.auth.expose(), send.auth.expose()] {
            assert!(bytes.windows(seed.len()).any(|w| w == seed));
        }
    }

    /// Règle A3 : liste fermée de types, version stricte ; type inconnu, champ en trop ou mauvaise
    /// version = rejeté sans réponse (aucun événement, aucune commande vers le relais).
    #[test]
    fn unknown_or_malformed_messages_are_dropped_without_response() {
        let (mut alice, b, mut bob, a) = established();
        let valid = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Text("x".into()),
        )
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
        let mut variants: Vec<Vec<u8>> = Vec::new();
        for (i, v) in [
            (0usize, VERSION.wrapping_add(1)),
            (0, 0),
            (1, 0),
            (1, 2),
            (1, 11),
            (1, 0xff),
            (3, 1),
        ] {
            let mut m = valid.clone();
            if let Some(byte) = m.get_mut(i) {
                *byte = v;
            }
            variants.push(m);
        }
        // Champ en trop : octet non nul dans le bourrage, ou message plus long / plus court.
        let mut extra = valid.clone();
        if let Some(last) = extra.last_mut() {
            *last = 1;
        }
        variants.push(extra);
        let mut longer = valid.clone();
        longer.push(0);
        variants.push(longer);
        variants.push(
            valid
                .get(..valid.len().saturating_sub(1))
                .unwrap_or_default()
                .to_vec(),
        );
        variants.push(Vec::new());
        // Étapes de poignée de main hors de leur étape : ignorées.
        variants.push(Handshake::Ready.encode().unwrap().to_vec());
        variants.push(
            Handshake::Accept {
                sender_pub: [7; pm_proto::PUB_LEN],
            }
            .encode()
            .unwrap()
            .to_vec(),
        );
        variants.push(
            Handshake::Request {
                relay: RelayAddress::new("ailleurs.test:1").unwrap(),
                send_id: SendId::from_bytes([9; 32]),
                queue_key: QueueKey::random().unwrap(),
                sender_pub: [8; pm_proto::PUB_LEN],
            }
            .encode()
            .unwrap()
            .to_vec(),
        );

        let mut link = Recorder::default();
        for plain in &variants {
            let wire = bob.encrypt(&a, plain).unwrap();
            assert!(matches!(
                alice.process(&mut link, &b, &wire, 0, &mut Vec::new()),
                Ok(None)
            ));
        }
        assert_eq!(link.0, 0);
        // La conversation n'a pas changé d'état et reste utilisable.
        let wire = bob.encrypt(&a, &valid).unwrap();
        assert!(matches!(
            alice.process(&mut link, &b, &wire, 0, &mut Vec::new()),
            Ok(Some(Event::Message { .. }))
        ));
        assert_eq!(link.0, 0);
        assert!(
            alice
                .contacts
                .get(&b)
                .is_some_and(|c| c.stage == Stage::Ready)
        );
    }
}
