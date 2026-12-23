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
//!
//! # Organisation du module
//!
//! - ce fichier : types publics ([`RelayLink`], [`Event`], limites), structure [`Messenger`], constructeur,
//!   réglages, accesseurs et suppression d'un contact ;
//! - `state` : état d'un contact (`Contact`, `Stage`, `Step`, `Upkeep`, `Spare`, files) et son format
//!   d'instantané ;
//! - `persistence` : enregistrement et restauration de tout l'état (instantané) ;
//! - `handshake_flow` : invitation, acceptation, poignée de main et sa reprise ;
//! - `sending` : envois (messages, pièces jointes, bruit) et file des messages non envoyés ;
//! - `inbox` : relève des files, traitement des blobs reçus, acquittements, production des événements ;
//! - `queue_rotation` : file déplacée (`Move`), renouvellement (`Renew`), files de réserve, retrait des
//!   anciennes files ;
//! - `wake_ops` : réveils groupés (inscription, partage de l'adresse, entretien) ;
//! - `maintenance` : table du facteur, entretien périodique, expiration des contacts inactifs et des
//!   invitations, purge des pré-clés ;
//! - `direct` : mode direct entre deux téléphones (par contact, désactivé par défaut) ;
//! - `relay_ops` : commandes élémentaires envoyées aux relais (créer, supprimer, acquitter) ;
//! - `tests` : tests unitaires.

mod direct;
mod handshake_flow;
mod inbox;
mod introductions;
mod maintenance;
mod persistence;
mod queue_rotation;
mod relay_ops;
mod sending;
mod state;
#[cfg(test)]
mod tests;
mod wake_ops;

use std::collections::{HashMap, HashSet};

use pm_proto::{Command, QueueLifetime, RecvId, Response, SendId};

use crate::error::{Error, Result};
use crate::group::{GroupId, Groups};
use crate::message::{AppMessage, AttachmentKind, MAX_CHUNKS, MessageId};
use crate::secrets::{AuthKey, Identity};
use crate::session::{Client, ContactId};
use crate::wake::WakeRegistration;

pub(crate) use relay_ops::{acknowledge, create_queue, delete_queue, expect_ok, random_auth};
pub(crate) use sending::prepare_attachment;
use state::{Contact, Stage};
pub(crate) use state::{Incoming, RecvQueue, Spare};

pub use direct::{DirectState, MAX_DIRECT};
pub use introductions::{
    Introduction, MAX_INTRODUCTIONS, MAX_PROPOSALS_PER_CONTACT, ReceivedState,
};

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

    /// Appelé pendant une relève, après le traitement d'un blob et **avant** son acquittement, avec
    /// l'état de la messagerie et les événements produits jusque-là dans cette relève (relecture
    /// indépendante, M1). Une implémentation qui persiste doit enregistrer **ensemble** l'état et les
    /// événements (historique), puis vider `events` : ce qu'elle a pris ne sera pas rendu par
    /// [`Messenger::poll`]. Une erreur empêche l'acquittement : le blob sera relu. Par défaut : rien
    /// (les événements restent dans `events` et sont rendus par la relève).
    fn deliver(&mut self, state: &Messenger, events: &mut Vec<Event>) -> Result<()> {
        let _ = (state, events);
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

    /// Confie au facteur un blob pour la boîte que tient le téléphone d'un contact (mode direct). Jamais
    /// de connexion immédiate ; [`Error::Network`] si sa table ne contient pas (encore) cette boîte, ou si
    /// sa sortie est pleine.
    fn deposit_direct(&mut self, send_id: &SendId, blob: pm_proto::Blob) -> Result<()> {
        let _ = (send_id, blob);
        Err(Error::Network)
    }

    /// Adresse onion d'une boîte dont voici la graine. Par défaut : mode direct impossible.
    fn host_address(&mut self, onion: &[u8; 32]) -> Result<RelayAddress> {
        let _ = onion;
        Err(Error::InvalidParams)
    }

    /// Plus ancien blob déjà reçu dans une boîte tenue ici, après oubli du blob `ack`. **Jamais de
    /// réseau** ; [`Error::Network`] si le facteur ne connaît pas (encore) la boîte.
    fn collect(&mut self, recv_id: RecvId, ack: Option<pm_proto::BlobId>) -> Result<Response> {
        let _ = (recv_id, ack);
        Err(Error::Network)
    }

    /// Nombre de blobs qui attendent leur départ vers la file `send_id`.
    fn pending(&mut self, send_id: &SendId) -> Result<usize> {
        let _ = send_id;
        Ok(0)
    }

    /// Place pour des dépôts étalés dans ces boîtes de groupe (RT-24) : le nombre de blobs acceptés pour
    /// **chacune**. `None` : le lien dépose immédiatement, sans étaler (par défaut ; aucun lien de
    /// l'application, seulement les tests sans facteur). Une boîte absente de la table est une erreur.
    fn spread_room(&mut self, boxes: &[SendId]) -> Result<Option<usize>> {
        let _ = boxes;
        Ok(None)
    }

    /// Confie un blob à étaler pour une boîte de groupe. Par défaut : refusé.
    fn spread(&mut self, send_id: &SendId, blob: pm_proto::Blob) -> Result<()> {
        let _ = (send_id, blob);
        Err(Error::InvalidParams)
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
    /// Une présentation de contacts attend un geste de l'utilisateur : proposition reçue, invitation
    /// arrivée, ou accord des deux personnes présentées ([`Messenger::introductions`]).
    Introduction {
        /// Contact dont vient le message.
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
    /// Le mode direct a changé du fait du contact (proposition, accord, refus ou arrêt) :
    /// [`Messenger::direct_state`] et [`Messenger::direct_paused`].
    Direct {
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
    /// Photo ou message vocal de groupe, complet.
    GroupAttachment {
        /// Groupe.
        group: GroupId,
        /// Indice de feuille de l'expéditeur.
        sender: u32,
        /// Message d'en-tête : identifiant, réponse, expiration, genre, vue unique.
        header: AppMessage,
        /// Contenu.
        data: Vec<u8>,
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
    /// Vue unique (image ou message vocal seulement) : voir [`AttachmentInfo::once`](crate::message::AttachmentInfo::once).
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
pub(crate) fn valid_timer(seconds: u32) -> bool {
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
    /// Présentations de contacts en cours (B1).
    intros: introductions::Introductions,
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
            intros: introductions::Introductions::default(),
        })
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
    pub(crate) fn pick_relay(&self, avoid: &RelayAddress) -> Option<RelayAddress> {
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

    /// Vérifie qu'un contact existe et que la poignée de main est terminée.
    /// Vrai si la poignée de main avec ce contact est terminée (on peut lui écrire).
    pub fn is_connected(&self, contact: &ContactId) -> Result<bool> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        Ok(c.stage == Stage::Ready)
    }

    /// Rythme par conversation : met cette conversation en Rapide (`true` : dépôt immédiat, relève
    /// toutes les 30 s en moyenne, **aucun dépôt factice** — le relais voit l'heure de chaque message)
    /// ou la rend au rythme général (`false`, le défaut). Réglage local, enregistré dans le coffre,
    /// jamais transmis au contact ; il prend effet quand la table est confiée au facteur
    /// ([`Self::courier_table`]). Les groupes suivent toujours le rythme général.
    pub fn set_fast(&mut self, contact: &ContactId, fast: bool) -> Result<()> {
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.fast = fast;
        Ok(())
    }

    /// Vrai si cette conversation est réglée sur Rapide ([`Self::set_fast`]).
    pub fn is_fast(&self, contact: &ContactId) -> Result<bool> {
        Ok(self.contacts.get(contact).ok_or(Error::NotFound)?.fast)
    }

    pub(crate) fn check_ready(&self, contact: &ContactId) -> Result<()> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        Ok(())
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

    /// Durée des messages éphémères de la conversation (0 = désactivé).
    pub fn ephemeral(&self, contact: &ContactId) -> Result<u32> {
        Ok(self.contacts.get(contact).ok_or(Error::NotFound)?.ephemeral)
    }

    /// Supprime un contact : sa file de réception est détruite sur le relais, sa session et ses clés
    /// sont oubliées localement (même si le relais est injoignable ; l'erreur est alors renvoyée).
    pub fn delete_contact(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        let c = self.contacts.remove(contact).ok_or(Error::NotFound)?;
        self.groups.forget_contact(contact);
        self.intros.forget_contact(contact);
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
