//! Liaison UniFFI du cœur (tâche 19) : l'interface que l'application Android (Kotlin) appelle.
//! Elle ne fait que traduire : toute la logique et la cryptographie restent dans `pm-core`.
//!
//! Principes :
//! - **aucun secret ne traverse la liaison** dans le sens sortant : identifiants opaques (hex), textes,
//!   numéros de sécurité et contenus de messages seulement. Entrants : la phrase de passe et le secret
//!   d'appareil (tirés du keystore matériel par l'application), copiés dans des types effacés à la
//!   destruction ; l'application doit effacer ses propres copies ;
//! - **tout le trafic passe par Tor** (`pm-transport`) ; la seule autre liaison est le relais en
//!   mémoire de la fonctionnalité `in-process-relay`, réservée aux tests des liaisons et jamais
//!   compilée dans une application ;
//! - **l'état est enregistré dans le coffre chiffré après chaque opération** qui le modifie, et
//!   l'historique des conversations y est tenu (messages, modifications, suppressions, échéances) ;
//! - appels **bloquants**, à faire hors du fil d'interface ; un verrou interne sérialise les appels.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use pm_core::backup::{self, Backup, BackupPhrase};
use pm_core::group::{GROUP_ID_LEN, GroupId};
use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, AttachmentKind, Body, IntroId, MessageId};
use pm_core::messenger::{
    Event, Introduction, Messenger, OutgoingAttachment, ReceivedState, RelayAddress, RelayLink,
};
use pm_core::secrets::{DeviceSecret, KEY_LEN, Passphrase};
use pm_core::session::{CONTACT_ID_LEN, ContactId, Trust};
use pm_core::slots::{self, EPOCH_AT_PREF, EPOCH_PREF, Slot};
use pm_core::store::{Store, StoredGroupMessage, StoredMessage};
use pm_proto::{CoverRate, QueueLifetime};
use zeroize::Zeroizing;

mod courier;
use courier::MessengerLink;
pub use courier::{CourierChannel, CourierMode, CourierService, CourierTick};
mod quote;
pub use quote::{MAX_EXCERPT_CHARS, QuoteView, QuotedContent};
mod measure;
pub use measure::{PowMeasure, measure_pow};
mod voice;
pub use voice::{
    VoiceDetails, voice_decode, voice_inspect, voice_max_duration_ms, voice_pack,
    voice_padded_duration_ms, voice_sample_rate,
};
#[cfg(feature = "in-process-relay")]
mod in_process;
#[cfg(feature = "in-process-relay")]
pub use in_process::InProcessRelay;

uniffi::setup_scaffolding!();

/// Erreur rendue à l'application. Volontairement grossière : ni chemin, ni adresse, ni donnée reçue.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MessengerError {
    /// Phrase de passe ou secret d'appareil incorrect.
    #[error("identifiants invalides")]
    WrongCredentials,
    /// Coffre absent (ouverture) ou déjà présent (création).
    #[error("coffre absent ou déjà présent")]
    Vault,
    /// Contact, groupe ou message inconnu.
    #[error("introuvable")]
    NotFound,
    /// Entrée refusée (lien, adresse de relais, nom, texte, pièce jointe…).
    #[error("entrée invalide")]
    InvalidInput,
    /// Invitation expirée.
    #[error("invitation expirée")]
    Expired,
    /// L'identité du contact ne correspond pas à son invitation.
    #[error("identité non conforme à l'invitation")]
    IdentityMismatch,
    /// La clé du contact a changé : envoi bloqué jusqu'à validation explicite.
    #[error("clé du contact changée")]
    IdentityChanged,
    /// Contact pas encore connecté.
    #[error("contact pas encore connecté")]
    NotReady,
    /// Relais injoignable (réessayer plus tard ; rien n'est perdu).
    #[error("réseau indisponible")]
    Network,
    /// Le relais a refusé l'opération.
    #[error("refusé par le relais")]
    Relay,
    /// Réservé à l'administrateur du groupe.
    #[error("réservé à l'administrateur")]
    NotAdmin,
    /// Groupe complet.
    #[error("groupe complet")]
    GroupFull,
    /// Trop de photos ou de vocaux de groupe attendent encore leur départ.
    #[error("trop d'envois en attente")]
    TooManyPending,
    /// Coffre plein : sa taille est fixe. Effacer des messages ou des photos libère de la place.
    #[error("coffre plein")]
    StorageFull,
    /// Pas assez de place sur le téléphone pour créer les coffres et ce dont le facteur a besoin.
    #[error("stockage du téléphone insuffisant")]
    DeviceFull,
    /// Coffre ou état incohérent.
    #[error("données corrompues")]
    Corrupted,
    /// Autre erreur interne (stockage, cryptographie).
    #[error("erreur interne")]
    Internal,
}

impl From<pm_core::Error> for MessengerError {
    fn from(e: pm_core::Error) -> Self {
        use pm_core::Error as E;
        match e {
            E::WrongCredentials => Self::WrongCredentials,
            E::AlreadyExists => Self::Vault,
            E::NotFound | E::NoSession | E::NoPendingChange => Self::NotFound,
            E::InvalidParams | E::Malformed => Self::InvalidInput,
            E::Expired => Self::Expired,
            E::IdentityMismatch => Self::IdentityMismatch,
            E::IdentityChanged => Self::IdentityChanged,
            E::NotReady => Self::NotReady,
            E::Network => Self::Network,
            E::Relay => Self::Relay,
            E::NotAdmin => Self::NotAdmin,
            E::GroupFull => Self::GroupFull,
            E::TooManyPending => Self::TooManyPending,
            E::StorageFull => Self::StorageFull,
            E::Corrupted => Self::Corrupted,
            _ => Self::Internal,
        }
    }
}

/// Échec d'un appel vers l'application (canal du facteur fermé) : traité comme un réseau indisponible.
impl From<uniffi::UnexpectedUniFFICallbackError> for MessengerError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Network
    }
}

type Result<T> = std::result::Result<T, MessengerError>;

/// Durée de conservation des files nouvellement créées (expiration de l'identité sur les relais).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum QueueExpiry {
    /// Limite du relais.
    Relay,
    /// 7 jours sans relève.
    Week,
    /// 30 jours sans relève.
    Month,
}

/// Service de push qui réveille l'appareil (réveils groupés, désactivés par défaut).
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PushService {
    /// Point de terminaison UnifiedPush (`https://…`) donné par le distributeur choisi (Android).
    UnifiedPush {
        /// URL du point de terminaison.
        endpoint: String,
    },
}

impl std::fmt::Debug for PushService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Identifie l'appareil auprès du service de push : jamais affiché (règle 5).
        f.write_str("PushService(<masqué>)")
    }
}

/// Réveils factices envoyés par le relais de réveil pour masquer le rythme des vrais.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CoverWakes {
    /// Aucun.
    Off,
    /// 6 par jour en moyenne.
    Low,
    /// 24 par jour en moyenne.
    High,
}

/// Genre de pièce jointe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AttachmentType {
    /// Image JPEG ou PNG (métadonnées retirées avant l'envoi).
    Image,
    /// Fichier.
    File,
    /// Note vocale.
    Voice,
}

impl From<AttachmentType> for AttachmentKind {
    fn from(t: AttachmentType) -> Self {
        match t {
            AttachmentType::Image => Self::Image,
            AttachmentType::File => Self::File,
            AttachmentType::Voice => Self::Voice,
        }
    }
}

impl From<AttachmentKind> for AttachmentType {
    fn from(k: AttachmentKind) -> Self {
        match k {
            AttachmentKind::Image => Self::Image,
            AttachmentKind::File => Self::File,
            AttachmentKind::Voice => Self::Voice,
        }
    }
}

/// Contenu d'un message tel que l'application l'affiche.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Content {
    /// Texte.
    Text {
        /// Texte.
        text: String,
    },
    /// Pièce jointe.
    Attachment {
        /// Genre.
        kind: AttachmentType,
        /// Type MIME.
        mime: String,
        /// Nom proposé.
        name: Option<String>,
        /// Contenu. Toujours vide pour une vue unique : voir [`PrivateMessenger::open_once`].
        data: Vec<u8>,
        /// Vue unique : le destinataire ne l'ouvre qu'une fois, l'expéditeur n'en garde aucune copie.
        view_once: bool,
        /// Vue unique déjà ouverte (ou envoyée par nous) : plus aucun contenu dans le coffre.
        opened: bool,
        /// Vrai si le contenu n'a pas pu être gardé à l'arrivée : le coffre n'avait plus de place.
        missing: bool,
    },
    /// Changement de la durée des messages éphémères (0 = désactivés).
    EphemeralTimer {
        /// Durée en secondes.
        seconds: u32,
    },
}

/// Message de l'historique.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MessageView {
    /// Identifiant (hex).
    pub id: String,
    /// Envoyé par l'utilisateur.
    pub outgoing: bool,
    /// Instant local (secondes Unix).
    pub at: u64,
    /// Échéance d'effacement (secondes Unix), pour un message éphémère.
    pub expires_at: Option<u64>,
    /// Message auquel il répond (hex).
    pub reply_to: Option<String>,
    /// Citation à afficher, recalculée depuis l'historique (voir [`QuoteView`]) : `None` si ce n'est pas
    /// une réponse. Toujours `None` dans un événement.
    pub quote: Option<QuoteView>,
    /// Contenu.
    pub content: Content,
}

/// Message de l'historique d'un groupe.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupMessageView {
    /// Nom affiché par l'expéditeur quand le message est arrivé (choisi par lui, non vérifié) ; vide
    /// pour un message envoyé par l'utilisateur.
    pub sender: String,
    /// Message.
    pub message: MessageView,
}

/// Contact.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ContactView {
    /// Identifiant local (hex, jamais transmis).
    pub id: String,
    /// Nom local.
    pub name: String,
    /// Poignée de main terminée.
    pub connected: bool,
    /// Numéro de sécurité vérifié pour la clé actuelle.
    pub verified: bool,
    /// Alerte : la clé du contact a changé depuis la dernière vérification.
    pub identity_changed: bool,
    /// Durée des messages éphémères (0 = désactivés).
    pub ephemeral_secs: u32,
    /// Conversation réglée sur Rapide (rythme par conversation) : dépôt immédiat, aucun message factice.
    pub fast: bool,
    /// Contact né d'une présentation : nom de la personne qui l'a présenté (`None` : ajouté
    /// directement). L'application affiche « présenté par …, non vérifié en personne » tant que
    /// `verified` est faux ; ce champ ne vaut jamais vérification.
    pub introduced_by: Option<String>,
}

/// Étape d'une présentation de contacts, vue de cet appareil.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum IntroductionState {
    /// Lancée ici : on attend l'accord des deux personnes.
    Sent,
    /// Lancée ici : les deux ont accepté, il reste à transmettre l'invitation
    /// ([`PrivateMessenger::forward_introduction`]).
    ReadyToForward,
    /// Reçue : l'utilisateur doit accepter ou refuser.
    Proposed,
    /// Reçue et acceptée : l'invitation n'est pas encore arrivée.
    Waiting,
    /// Reçue : l'invitation est arrivée, il reste à l'utiliser
    /// ([`PrivateMessenger::finish_introduction`]).
    ReadyToFinish,
}

/// Présentation de contacts en cours.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct IntroductionView {
    /// Identifiant de la présentation (hex).
    pub id: String,
    /// Étape.
    pub state: IntroductionState,
    /// Présentation reçue : le contact qui présente. Présentation lancée ici : le premier contact.
    pub contact: String,
    /// Présentation lancée ici : le second contact.
    pub other: Option<String>,
    /// Présentation reçue : nom que le contact donne à la personne présentée (vide sinon).
    pub name: String,
}

/// Sauvegarde chiffrée qui vient d'être produite.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackupExport {
    /// Phrase de six mots, tirée au hasard : à montrer **une seule fois** à l'utilisateur, jamais
    /// enregistrée. Sans elle, le fichier est illisible.
    pub phrase: String,
    /// Fichier chiffré, à écrire là où l'utilisateur le choisit.
    pub file: Vec<u8>,
}

/// Conversation archivée (restaurée d'une sauvegarde) : lecture seule, sans clé ni file.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ArchiveView {
    /// Identifiant local (hex) ; sert à lire l'historique ([`PrivateMessenger::history`]).
    pub id: String,
    /// Nom que portait le contact au moment de la sauvegarde.
    pub name: String,
}

/// Taille maximale du contenu d'un QR transmis au cœur (= longueur maximale d'un lien d'invitation) ;
/// l'application vérifie la même borne avant l'appel.
pub const MAX_QR_BYTES: u32 = 4096;

/// QR scanné, classé sans aucun effet : seuls deux types sont reconnus, tout le reste est ignoré sans
/// détail. Rien n'est accepté ni vérifié avant une confirmation explicite de l'utilisateur.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ScannedQr {
    /// Invitation valide : à montrer pour confirmation avant [`PrivateMessenger::accept`].
    Invitation {
        /// Lien à passer à `accept` après confirmation.
        link: String,
        /// Empreinte de la clé d'identité du contact (à comparer avec celle affichée chez lui).
        fingerprint: String,
        /// Relais de la file du contact.
        relay: String,
        /// Expiration de l'invitation (secondes Unix).
        expires_at: u64,
    },
    /// QR de vérification (numéro de sécurité) : à comparer après confirmation (`verify_scanned`).
    Verification {
        /// Contenu à passer à `verify_scanned`.
        code: Vec<u8>,
    },
    /// Tout autre contenu (trop long, autre format, lien quelconque) : ignoré.
    Ignored,
}

/// Classe le contenu d'un QR (voir [`ScannedQr`]) ; fonction pure, sans état ni réseau.
pub fn classify_qr(data: &[u8]) -> ScannedQr {
    if data.is_empty() || data.len() > usize::try_from(MAX_QR_BYTES).unwrap_or(0) {
        return ScannedQr::Ignored;
    }
    if let Ok(text) = std::str::from_utf8(data)
        && text.starts_with(pm_core::invitation::LINK_PREFIX)
    {
        return match Invitation::from_link(text) {
            Ok(inv) => ScannedQr::Invitation {
                link: text.to_owned(),
                fingerprint: pm_core::bundle::display_fingerprint(inv.identity_fingerprint()),
                relay: inv.relay().as_str().to_owned(),
                expires_at: inv.expires_at(),
            },
            Err(_) => ScannedQr::Ignored,
        };
    }
    if pm_core::session::Client::is_verification_code(data) {
        return ScannedQr::Verification {
            code: data.to_vec(),
        };
    }
    ScannedQr::Ignored
}

/// Numéro de sécurité d'une conversation.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SafetyNumberView {
    /// 60 chiffres à comparer.
    pub digits: String,
    /// Contenu du QR de vérification.
    pub qr: Vec<u8>,
}

/// Membre d'un groupe.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MemberView {
    /// Indice de feuille MLS.
    pub index: u32,
    /// Nom choisi par le membre (non vérifié).
    pub name: String,
    /// Administrateur.
    pub admin: bool,
    /// L'utilisateur lui-même.
    pub me: bool,
}

/// Événement issu d'une relève.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MessengerEvent {
    /// Quelqu'un a accepté une invitation.
    ContactRequested {
        /// Contact.
        contact: String,
    },
    /// Contact connecté.
    ContactConnected {
        /// Contact.
        contact: String,
    },
    /// Clé du contact changée : alerte, envoi bloqué jusqu'à validation.
    IdentityChanged {
        /// Contact.
        contact: String,
    },
    /// Message reçu (déjà enregistré dans l'historique).
    Message {
        /// Contact.
        contact: String,
        /// Message.
        message: MessageView,
    },
    /// Message modifié par son auteur (historique mis à jour).
    MessageEdited {
        /// Contact.
        contact: String,
        /// Message modifié (hex).
        target: String,
    },
    /// Message supprimé pour tous par son auteur (effacé de l'historique).
    MessageDeleted {
        /// Contact.
        contact: String,
        /// Message effacé (hex).
        target: String,
    },
    /// Contact inactif : il sera détruit à `deletes_at` sans signe de vie.
    InactivityWarning {
        /// Contact.
        contact: String,
        /// Instant (secondes Unix).
        deletes_at: u64,
    },
    /// Contact détruit pour inactivité (historique effacé).
    ContactExpired {
        /// Contact.
        contact: String,
    },
    /// Notre file de réception pour ce contact n'existe plus sur le relais (relais redémarré, file
    /// expirée) : il ne peut plus nous écrire ; échanger une nouvelle invitation.
    QueueLost {
        /// Contact.
        contact: String,
    },
    /// Notre file de réception disparue a été remplacée et annoncée au contact (red team RT-13) : la
    /// conversation continue ; les messages déposés pendant la panne sont perdus.
    QueueRestored {
        /// Contact.
        contact: String,
    },
    /// Un contact a partagé sa clé de groupe.
    GroupKeyReceived {
        /// Contact.
        contact: String,
    },
    /// Ajouté à un groupe.
    GroupJoined {
        /// Groupe.
        group: String,
    },
    /// Message de groupe.
    GroupMessage {
        /// Groupe.
        group: String,
        /// Indice de l'expéditeur.
        sender: u32,
        /// Message.
        message: MessageView,
    },
    /// Membres modifiés.
    GroupMembersChanged {
        /// Groupe.
        group: String,
    },
    /// Retiré du groupe.
    GroupRemoved {
        /// Groupe.
        group: String,
    },
    /// Coffre presque plein : un texte reçu n'a pas été gardé, sa conversation y prend déjà plus que sa part.
    NotKept,
    /// Le relais de réveil a oublié l'inscription : réveils désactivés (à réactiver si souhaité).
    WakeLost,
    /// Une présentation de contacts attend un geste de l'utilisateur
    /// ([`PrivateMessenger::introductions`]).
    Introduction {
        /// Contact dont vient le message.
        contact: String,
    },
}

/// Messagerie d'un utilisateur : coffre chiffré, état, lien vers les relais.
#[derive(uniffi::Object)]
pub struct PrivateMessenger {
    inner: Mutex<Inner>,
}

/// Accès exclusif : à la fin, les dates des fichiers du coffre sont neutralisées (elles diraient sinon
/// lequel des deux emplacements vient de servir, même si l'application est tuée ensuite).
struct Held<'a>(MutexGuard<'a, Inner>);

impl std::ops::Deref for Held<'_> {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl std::ops::DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.0
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.store.settle();
    }
}

struct Inner {
    store: Store,
    /// Emplacement de ce coffre (0 ou 1).
    slot: Slot,
    messenger: Messenger,
    link: Box<dyn MessengerLink>,
    /// Rythme de la dernière table confiée au facteur (`None` : aucune depuis l'ouverture).
    mode: Option<CourierMode>,
    /// Vrai : la mémoire est en avance sur le coffre, à relire avant toute autre opération (RT-27).
    stale: bool,
}

impl std::fmt::Debug for PrivateMessenger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateMessenger(<masqué>)")
    }
}

/// Préfixe des réglages tenus par la bibliothèque elle-même : l'application ne peut ni les lire ni les
/// écrire par [`PrivateMessenger::set_preference`].
const RESERVED_PREF_PREFIX: &str = "vault.";
/// Capacité de chaque emplacement, en pages : 64 Mio (8 Mio pour les tests des liaisons).
const PAGES: u32 = if cfg!(feature = "in-process-relay") {
    2048
} else {
    slots::DEFAULT_PAGES
};
/// Place toujours gardée pour l'état et les textes : un huitième de la capacité, au-delà de
/// ce que des pièces jointes inachevées peuvent occuper (`MAX_INCOMING_BYTES`).
fn reserved_bytes() -> u64 {
    u64::from(PAGES / 8).saturating_mul(slots::PAGE)
}
/// L'époque avance au plus une fois par jour en l'absence d'effacement.
const EPOCH_PERIOD_SECS: u64 = 86_400;

fn read_counter(store: &Store, name: &str) -> Result<u64> {
    Ok(store.pref(name)?.and_then(|v| v.parse().ok()).unwrap_or(0))
}

/// Fait avancer l'époque du coffre au-delà de `floor` et de sa valeur actuelle.
fn bump_epoch(store: &Store, floor: u64, at: u64) -> Result<u64> {
    let next = read_counter(store, EPOCH_PREF)?
        .max(floor)
        .saturating_add(1);
    store.set_pref(EPOCH_PREF, Some(&next.to_string()))?;
    store.set_pref(EPOCH_AT_PREF, Some(&at.to_string()))?;
    Ok(next)
}

/// Vrai si la dernière avance (`last`) date d'une période ou plus, ou si l'horloge a reculé depuis
/// (sinon l'attente pourrait être indéfinie).
fn epoch_due(last: u64, at: u64) -> bool {
    last > at || at.saturating_sub(last) >= EPOCH_PERIOD_SECS
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn secrets(passphrase: &[u8], device_secret: &[u8]) -> Result<(Passphrase, DeviceSecret)> {
    let passphrase = Passphrase::new(passphrase).map_err(|_| MessengerError::InvalidInput)?;
    let mut raw: [u8; KEY_LEN] = device_secret
        .try_into()
        .map_err(|_| MessengerError::InvalidInput)?;
    // `from_bytes` efface `raw`.
    Ok((passphrase, DeviceSecret::from_bytes(&mut raw)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.len() != N.saturating_mul(2) {
        return Err(MessengerError::NotFound);
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let text = std::str::from_utf8(pair).map_err(|_| MessengerError::NotFound)?;
        *o = u8::from_str_radix(text, 16).map_err(|_| MessengerError::NotFound)?;
    }
    Ok(out)
}

fn contact_id(s: &str) -> Result<ContactId> {
    Ok(ContactId::from_bytes(unhex::<CONTACT_ID_LEN>(s)?))
}

fn group_id(s: &str) -> Result<GroupId> {
    Ok(GroupId::from_bytes(unhex::<GROUP_ID_LEN>(s)?))
}

fn intro_id(s: &str) -> Result<IntroId> {
    Ok(IntroId::from_bytes(unhex(s)?))
}

fn message_id(s: &str) -> Result<MessageId> {
    Ok(MessageId::from_bytes(unhex(s)?))
}

fn relay(s: &str) -> Result<RelayAddress> {
    RelayAddress::new(s).map_err(|_| MessengerError::InvalidInput)
}

/// Vue d'un message (le contenu affichable seulement) ; `None` pour les messages de service.
fn view(
    message: &AppMessage,
    outgoing: bool,
    at: u64,
    attachment: Option<&[u8]>,
) -> Option<MessageView> {
    let content = match message.body() {
        Body::Text(text) => Content::Text { text: text.clone() },
        Body::Attachment(info) => Content::Attachment {
            kind: info.kind().into(),
            mime: info.mime().to_owned(),
            name: info.name().map(str::to_owned),
            data: if info.view_once() {
                Vec::new()
            } else {
                attachment.map(<[u8]>::to_vec).unwrap_or_default()
            },
            view_once: info.view_once(),
            opened: info.view_once() && attachment.is_none(),
            missing: attachment.is_some_and(<[u8]>::is_empty),
        },
        Body::SetEphemeral { seconds } => Content::EphemeralTimer { seconds: *seconds },
        _ => return None,
    };
    Some(MessageView {
        id: hex(message.id().as_bytes()),
        outgoing,
        at,
        expires_at: message.expires_at(at),
        reply_to: message.reply_to().map(|r| hex(r.as_bytes())),
        quote: None,
        content,
    })
}

impl PrivateMessenger {
    /// Construit sur un lien quelconque (Tor pour l'application ; relais en mémoire pour les tests).
    fn with_link((store, slot): (Store, Slot), link: Box<dyn MessengerLink>) -> Result<Arc<Self>> {
        let messenger = Messenger::load(&store)?;
        // Purge à l'ouverture : un message échu pendant que l'application était fermée ne reste pas
        // dans le coffre jusqu'à la prochaine relève réussie (red team RT-03).
        store.purge_expired(now())?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner {
                store,
                slot,
                messenger,
                link,
                mode: None,
                stale: false,
            }),
        }))
    }

    fn lock(&self) -> Result<Held<'_>> {
        self.inner
            .lock()
            .map(Held)
            .map_err(|_| MessengerError::Internal)
    }

    /// Verrou, sur un état conforme au coffre : relu si un enregistrement avait échoué (RT-27).
    fn fresh(&self) -> Result<Held<'_>> {
        let mut held = self.lock()?;
        let inner = &mut *held;
        if inner.stale {
            inner.messenger = Messenger::load(&inner.store)?;
            inner.stale = false;
        }
        Ok(held)
    }

    /// Relève : chaque message entre dans l'historique avec l'état qui l'a déchiffré, ou pas du tout. Si
    /// le coffre refuse une écriture (stockage plein), l'état en mémoire est abandonné, comme par un
    /// arrêt brutal : le blob, non acquitté, sera déchiffré à nouveau. Le garder ferait prendre ce
    /// message pour un doublon, puis l'acquitter : il serait perdu (red team RT-27).
    fn receive(
        &self,
        poll: impl FnOnce(&mut Messenger, &mut Durable<'_>, u64) -> pm_core::Result<Vec<Event>>,
    ) -> Result<Vec<MessengerEvent>> {
        let mut inner = self.fresh()?;
        let i = &mut *inner;
        let at = now();
        let mut link = Durable::recording(i.link.as_mut(), &i.store, at);
        let result = poll(&mut i.messenger, &mut link, at);
        let (mut out, failed) = link.into_recorded();
        let broken =
            |e: &pm_core::Error| matches!(e, pm_core::Error::Storage | pm_core::Error::StorageFull);
        let mut unwritten = failed.is_some() || result.as_ref().is_err_and(broken);
        let done = match (failed, result) {
            (Some(e), _) | (None, Err(e)) => Err(e.into()),
            (None, Ok(events)) => i
                .record_all(events, at)
                .map(|e| out.extend(e))
                .inspect_err(|_| unwritten = true),
        };
        i.stale = true;
        if !unwritten {
            i.messenger.save(&i.store)?;
            i.stale = false;
        }
        i.store.purge_expired(now())?;
        match done {
            // Une partie de la relève est déjà enregistrée : elle est rendue, la suite reprendra.
            Err(e) if out.is_empty() => Err(e),
            _ => Ok(out),
        }
    }

    /// Exécute une opération puis enregistre l'état, qu'elle ait réussi ou non (une opération qui
    /// échoue peut avoir avancé l'état : file créée, ratchet, file d'attente hors ligne), et purge les
    /// messages échus même si l'opération a échoué (relais injoignable : red team RT-03).
    fn run<T>(&self, op: impl FnOnce(&mut Inner) -> Result<T>) -> Result<T> {
        let mut inner = self.fresh()?;
        let out = op(&mut inner);
        let inner = &mut *inner;
        inner.messenger.save(&inner.store)?;
        inner.store.purge_expired(now())?;
        out
    }

    fn create_vault(
        dir: &str,
        passphrase: &[u8],
        second: Option<&[u8]>,
        device_secret: &[u8],
    ) -> Result<(Store, Slot)> {
        let (p, d) = secrets(passphrase, device_secret)?;
        let second = second
            .map(|s| Passphrase::new(s).map_err(|_| MessengerError::InvalidInput))
            .transpose()?;
        Ok(slots::create(
            Path::new(dir),
            &p,
            second.as_ref(),
            &d,
            KdfParams::default(),
            PAGES,
        )?)
    }

    fn open_vault(dir: &str, passphrase: &[u8], device_secret: &[u8]) -> Result<(Store, Slot)> {
        let (p, d) = secrets(passphrase, device_secret)?;
        // Coffre absent : `Vault`, comme documenté (pas `NotFound`, réservé aux contacts et messages).
        let found = |e| match e {
            pm_core::Error::NotFound => MessengerError::Vault,
            e => e.into(),
        };
        slots::open(Path::new(dir), &p, &d).map_err(found)
    }

    /// Crée les deux emplacements et fait réserver sa place au facteur : tout l'espace dont un second coffre
    /// aurait besoin est pris maintenant, ou la création échoue ([`MessengerError::DeviceFull`]).
    fn create_with(
        dir: &str,
        passphrase: &[u8],
        second: Option<&[u8]>,
        device_secret: &[u8],
        courier: Arc<dyn CourierChannel>,
    ) -> Result<Arc<Self>> {
        let full = |e| match e {
            MessengerError::StorageFull => MessengerError::DeviceFull,
            e => e,
        };
        let made = Self::create_vault(dir, passphrase, second, device_secret).map_err(full)?;
        let mut link = Self::courier_link(&made.0, courier)?;
        link.reserve().map_err(|e| full(e.into()))?;
        Self::with_link(made, Box::new(link))
    }

    /// Lien vers le facteur, marqué par ce coffre.
    fn courier_link(
        store: &Store,
        courier: Arc<dyn CourierChannel>,
    ) -> Result<pm_core::courier::ChannelLink<courier::Foreign>> {
        Ok(pm_core::courier::ChannelLink::with_owner(
            courier::Foreign(courier),
            pm_courier::Seed::from_bytes(&*slots::secret_pref(store, slots::COURIER_PREF)?),
        ))
    }
}

/// Lien qui enregistre l'état dans le coffre avant chaque envoi chiffré : un arrêt brutal après le
/// dépôt ne peut pas faire réutiliser une clé de message au redémarrage (red team RT-11).
struct Durable<'a> {
    link: &'a mut dyn MessengerLink,
    store: &'a Store,
    /// Relève : instant de la relève et événements déjà enregistrés dans l'historique (M1).
    recording: Option<(u64, Vec<MessengerEvent>)>,
    /// Un enregistrement a échoué : plus rien n'est enregistré ni acquitté par cette relève (RT-27).
    failed: Option<pm_core::Error>,
}

impl<'a> Durable<'a> {
    fn new(link: &'a mut dyn MessengerLink, store: &'a Store) -> Self {
        Self {
            link,
            store,
            recording: None,
            failed: None,
        }
    }

    /// Lien d'une relève : l'historique et l'état sont enregistrés avant chaque acquittement.
    fn recording(link: &'a mut dyn MessengerLink, store: &'a Store, at: u64) -> Self {
        Self {
            link,
            store,
            recording: Some((at, Vec::new())),
            failed: None,
        }
    }

    /// Événements déjà enregistrés pendant la relève, et l'erreur d'enregistrement s'il y en a eu une.
    fn into_recorded(self) -> (Vec<MessengerEvent>, Option<pm_core::Error>) {
        let out = self.recording.map(|(_, out)| out).unwrap_or_default();
        (out, self.failed)
    }

    fn unwritten(&mut self, e: pm_core::Error) -> pm_core::Error {
        self.failed = Some(match e {
            pm_core::Error::StorageFull => pm_core::Error::StorageFull,
            _ => pm_core::Error::Storage,
        });
        e
    }
}

impl RelayLink for Durable<'_> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: pm_proto::Command,
        key: Option<&pm_proto::AuthKey>,
    ) -> pm_core::Result<pm_proto::Response> {
        self.link.request(relay, command, key)
    }

    fn checkpoint(&mut self, state: &Messenger) -> pm_core::Result<()> {
        state.save(self.store).map_err(|e| self.unwritten(e))
    }

    /// Relecture indépendante, M1 : les messages reçus entrent dans l'historique dans la même
    /// transaction que l'état qui a servi à les déchiffrer, avant que leur blob soit acquitté. Un arrêt
    /// brutal ne perd donc aucun message, et n'en double aucun : soit tout est écrit (le blob relu
    /// sera rejeté comme doublon), soit rien (il sera déchiffré à nouveau).
    fn deliver(&mut self, state: &Messenger, events: &mut Vec<Event>) -> pm_core::Result<()> {
        if self.failed.is_some() {
            return Err(pm_core::Error::Storage);
        }
        let Some((at, _)) = &self.recording else {
            return Ok(());
        };
        let (store, at) = (self.store, *at);
        let recorded = store.atomically(|| {
            let mut recorded = Vec::new();
            for e in events.iter().cloned() {
                // Toute erreur ici annule la transaction : rien n'est acquitté.
                if let Some(e) = record_event(store, state, e, at).map_err(|e| match e {
                    MessengerError::StorageFull => pm_core::Error::StorageFull,
                    _ => pm_core::Error::Storage,
                })? {
                    recorded.push(e);
                }
            }
            state.save(store)?;
            Ok(recorded)
        });
        let recorded = match recorded {
            Ok(r) => r,
            Err(e) => return Err(self.unwritten(e)),
        };
        events.clear();
        if let Some((_, out)) = self.recording.as_mut() {
            out.extend(recorded);
        }
        Ok(())
    }

    fn take_pending(&mut self, send_id: &pm_proto::SendId) -> pm_core::Result<Vec<pm_proto::Blob>> {
        self.link.take_pending(send_id)
    }

    fn spread_room(&mut self, boxes: &[pm_proto::SendId]) -> pm_core::Result<Option<usize>> {
        self.link.spread_room(boxes)
    }

    fn spread(&mut self, send_id: &pm_proto::SendId, blob: pm_proto::Blob) -> pm_core::Result<()> {
        self.link.spread(send_id, blob)
    }

    fn creates_spares(&self) -> bool {
        self.link.creates_spares()
    }

    fn spares(&mut self) -> pm_core::Result<Vec<pm_courier::SpareIds>> {
        self.link.spares()
    }

    fn retire(
        &mut self,
        relay: &RelayAddress,
        recv_id: pm_proto::RecvId,
        key: &pm_proto::AuthKey,
    ) -> pm_core::Result<bool> {
        self.link.retire(relay, recv_id, key)
    }
}

impl Inner {
    /// Traduit les événements d'une relève, tient l'historique à jour et purge les messages expirés.
    fn record_all(&mut self, events: Vec<Event>, at: u64) -> Result<Vec<MessengerEvent>> {
        let mut out = Vec::new();
        for e in events {
            if let Some(e) = self.record(e, at)? {
                out.push(e);
            }
        }
        self.store.purge_expired(at)?;
        Ok(out)
    }

    /// Envoie un message à un contact et l'ajoute à l'historique.
    fn send_and_record(&mut self, contact: &ContactId, message: &AppMessage) -> Result<()> {
        self.messenger.send(
            &mut Durable::new(self.link.as_mut(), &self.store),
            contact,
            message,
        )?;
        let at = now();
        self.store.save_message(&StoredMessage {
            contact: contact.clone(),
            outgoing: true,
            at,
            expires_at: message.expires_at(at),
            message: message.clone(),
            attachment: None,
        })?;
        Ok(())
    }

    /// Traduit un événement et tient l'historique à jour.
    fn record(&mut self, event: Event, at: u64) -> Result<Option<MessengerEvent>> {
        record_event(&self.store, &self.messenger, event, at)
    }
}

impl Inner {
    /// Refuse une pièce jointe qui entamerait la réserve du coffre, avant tout envoi.
    fn room_for(&self, len: usize) -> Result<()> {
        if !has_room(&self.store, len)? {
            return Err(MessengerError::StorageFull);
        }
        Ok(())
    }

    /// Messages encore présents d'une conversation, sans auteur (chaîne vide).
    fn conversation(&self, contact: &ContactId) -> Result<Vec<(String, MessageView)>> {
        Ok(self
            .store
            .messages(contact, now())?
            .iter()
            .filter_map(|m| view(&m.message, m.outgoing, m.at, m.attachment.as_deref()))
            .map(|m| (String::new(), m))
            .collect())
    }

    /// Messages encore présents d'un groupe, avec le nom affiché par leur auteur.
    fn group_conversation(&self, group: &GroupId) -> Result<Vec<(String, MessageView)>> {
        Ok(self
            .store
            .group_messages(group, now())?
            .into_iter()
            .filter_map(|m| {
                view(&m.message, m.outgoing, m.at, m.attachment.as_deref()).map(|v| (m.sender, v))
            })
            .collect())
    }

    fn quotable(&self, contact: &ContactId, target: &MessageId) -> Result<bool> {
        let shown = self.conversation(contact)?;
        Ok(quote::is_quotable(
            shown.iter().map(|(_, m)| m),
            &hex(target.as_bytes()),
        ))
    }

    fn quotable_in_group(&self, group: &GroupId, target: &MessageId) -> Result<bool> {
        let shown = self.group_conversation(group)?;
        Ok(quote::is_quotable(
            shown.iter().map(|(_, m)| m),
            &hex(target.as_bytes()),
        ))
    }
}

/// Ajoute à l'historique un message reçu dans un groupe. Un identifiant déjà présent (l'expéditeur choisit
/// le sien) est ignoré : personne ne peut faire réapparaître une vue unique déjà ouverte.
fn record_group(
    store: &Store,
    messenger: &Messenger,
    group: GroupId,
    sender: u32,
    message: AppMessage,
    attachment: Option<Vec<u8>>,
    at: u64,
) -> Result<Option<MessengerEvent>> {
    let Some(v) = view(&message, false, at, attachment.as_deref()) else {
        return Ok(None);
    };
    if store.has_group_message(&group, &message.id())? {
        return Ok(None);
    }
    // Un groupe a sa part ; tous ensemble, la moitié de ce qui est ainsi partagé.
    if !text_fits(store, message.encode()?.len(), || {
        Ok(store.received_group_text_bytes(Some(&group))? < share()
            && store.received_group_text_bytes(None)? < share().saturating_mul(4))
    })? {
        return Ok(Some(MessengerEvent::NotKept));
    }
    let name = messenger
        .group_members(&group)
        .ok()
        .and_then(|members| members.into_iter().find(|m| m.index == sender))
        .map(|m| m.name)
        .unwrap_or_default();
    let id = hex(group.as_bytes());
    store.save_group_message(&StoredGroupMessage {
        group,
        outgoing: false,
        sender: name,
        at,
        expires_at: message.expires_at(at),
        message,
        attachment,
    })?;
    Ok(Some(MessengerEvent::GroupMessage {
        group: id,
        sender,
        message: v,
    }))
}

/// Traduit un événement et tient l'historique à jour.
/// Contenu d'une pièce jointe reçue, ou rien (mention « non gardé ») si le ranger entamait la réserve :
/// un contact qui remplit le coffre de photos ne doit pas empêcher les messages des autres d'arriver.
fn kept(store: &Store, data: Vec<u8>) -> Result<Vec<u8>> {
    Ok(if has_room(store, data.len())? {
        data
    } else {
        drop(Zeroizing::new(data));
        Vec::new()
    })
}

/// Vrai si `len` octets de plus laissent la réserve entière.
fn has_room(store: &Store, len: usize) -> Result<bool> {
    let needed = u64::try_from(len)
        .unwrap_or(u64::MAX)
        .saturating_add(reserved_bytes());
    Ok(store.free_bytes()? >= needed)
}

/// Vrai si un texte reçu de `len` octets peut entrer dans l'historique. Tant qu'il reste plus de la moitié de la
/// réserve, toujours ; ensuite, seulement si sa conversation (`used`) n'y prend pas déjà plus d'un seizième de
/// la réserve : un contact ou un groupe ne peut pas la vider à lui seul et faire taire les autres (RT-36).
fn text_fits(store: &Store, len: usize, used: impl FnOnce() -> Result<bool>) -> Result<bool> {
    let needed = u64::try_from(len)
        .unwrap_or(u64::MAX)
        .saturating_add(reserved_bytes() / 2);
    Ok(store.free_bytes()? >= needed || used()?)
}

/// Part de la réserve garantie à une conversation.
fn share() -> u64 {
    reserved_bytes() / 16
}

fn record_event(
    store: &Store,
    messenger: &Messenger,
    event: Event,
    at: u64,
) -> Result<Option<MessengerEvent>> {
    Ok(Some(match event {
        Event::ContactRequested { contact } => MessengerEvent::ContactRequested {
            contact: hex(contact.as_bytes()),
        },
        Event::ContactConnected { contact } => {
            // Minuterie par défaut appliquée à la nouvelle conversation : visible dans l'historique
            // comme un réglage ordinaire (entrée locale, rien n'est envoyé ici).
            let seconds = messenger.ephemeral(&contact)?;
            if seconds != 0 {
                let note = AppMessage::new(
                    MessageId::random()?,
                    None,
                    0,
                    Body::SetEphemeral { seconds },
                )?;
                store.save_message(&StoredMessage {
                    contact: contact.clone(),
                    outgoing: true,
                    at,
                    expires_at: None,
                    message: note,
                    attachment: None,
                })?;
            }
            MessengerEvent::ContactConnected {
                contact: hex(contact.as_bytes()),
            }
        }
        Event::IdentityChanged { contact } => MessengerEvent::IdentityChanged {
            contact: hex(contact.as_bytes()),
        },
        Event::Message { contact, message } => {
            let id = hex(contact.as_bytes());
            // Une modification peut agrandir un message : même limite. Une suppression passe toujours.
            if !matches!(message.body(), Body::Delete { .. })
                && !text_fits(store, message.encode()?.len(), || {
                    Ok(store.received_text_bytes(&contact)? < share())
                })?
            {
                return Ok(Some(MessengerEvent::NotKept));
            }
            match message.body() {
                // Un contact ne modifie et n'efface que ses propres messages (`outgoing = false`).
                Body::Edit { target, text } => {
                    if !store.edit_message(&contact, target, false, text)? {
                        return Ok(None);
                    }
                    MessengerEvent::MessageEdited {
                        contact: id,
                        target: hex(target.as_bytes()),
                    }
                }
                Body::Delete { target } => {
                    if !store.delete_message(&contact, target, false)? {
                        return Ok(None);
                    }
                    MessengerEvent::MessageDeleted {
                        contact: id,
                        target: hex(target.as_bytes()),
                    }
                }
                _ => {
                    let Some(v) = view(&message, false, at, None) else {
                        return Ok(None);
                    };
                    store.save_message(&StoredMessage {
                        contact,
                        outgoing: false,
                        at,
                        expires_at: message.expires_at(at),
                        message,
                        attachment: None,
                    })?;
                    MessengerEvent::Message {
                        contact: id,
                        message: v,
                    }
                }
            }
        }
        Event::Attachment {
            contact,
            header,
            data,
        } => {
            let data = kept(store, data)?;
            let Some(v) = view(&header, false, at, Some(&data)) else {
                return Ok(None);
            };
            store.save_message(&StoredMessage {
                contact: contact.clone(),
                outgoing: false,
                at,
                expires_at: header.expires_at(at),
                message: header,
                attachment: Some(data),
            })?;
            MessengerEvent::Message {
                contact: hex(contact.as_bytes()),
                message: v,
            }
        }
        Event::InactivityWarning {
            contact,
            deletes_at,
        } => MessengerEvent::InactivityWarning {
            contact: hex(contact.as_bytes()),
            deletes_at,
        },
        Event::ContactExpired { contact } => {
            store.delete_conversation(&contact)?;
            bump_epoch(store, 0, now())?;
            MessengerEvent::ContactExpired {
                contact: hex(contact.as_bytes()),
            }
        }
        Event::QueueLost { contact } => MessengerEvent::QueueLost {
            contact: hex(contact.as_bytes()),
        },
        Event::QueueRestored { contact } => MessengerEvent::QueueRestored {
            contact: hex(contact.as_bytes()),
        },
        Event::KeyPackageReceived { contact } => MessengerEvent::GroupKeyReceived {
            contact: hex(contact.as_bytes()),
        },
        Event::GroupJoined { group } => MessengerEvent::GroupJoined {
            group: hex(group.as_bytes()),
        },
        Event::GroupMessage {
            group,
            sender,
            message,
        } => {
            // Historique du groupe : les textes, et ci-dessous les photos et vocaux ; rien d'autre.
            if !matches!(message.body(), Body::Text(_)) {
                return Ok(None);
            }
            return record_group(store, messenger, group, sender, message, None, at);
        }
        Event::GroupAttachment {
            group,
            sender,
            header,
            data,
        } => {
            return record_group(
                store,
                messenger,
                group,
                sender,
                header,
                Some(kept(store, data)?),
                at,
            );
        }
        Event::GroupMembersChanged { group } => MessengerEvent::GroupMembersChanged {
            group: hex(group.as_bytes()),
        },
        Event::GroupRemoved { group } => {
            // Retiré du groupe : son historique disparaît avec lui.
            store.delete_group_history(&group)?;
            MessengerEvent::GroupRemoved {
                group: hex(group.as_bytes()),
            }
        }
        Event::WakeLost => MessengerEvent::WakeLost,
        Event::Introduction { contact } => MessengerEvent::Introduction {
            contact: hex(contact.as_bytes()),
        },
        // Variantes futures du cœur : ignorées tant que la liaison ne les connaît pas.
        #[allow(unreachable_patterns)]
        _ => return Ok(None),
    }))
}

#[uniffi::export]
impl PrivateMessenger {
    /// Crée un coffre neuf dans `vault_dir` (dossier existant, vide). `device_secret` : 32 octets
    /// protégés par le keystore matériel. Tout le réseau passe par le facteur (`courier`, service lié du
    /// processus `:facteur`) : ce processus n'ouvre aucune connexion.
    #[uniffi::constructor]
    pub fn create(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        courier: Arc<dyn CourierChannel>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        Self::create_with(&vault_dir, &passphrase, None, &device_secret, courier)
    }

    /// [`PrivateMessenger::create`], avec un **second coffre** indépendant (autre identité, autres
    /// contacts) ouvert par `second`, une autre phrase de passe. Rend le premier. C'est le seul moment où
    /// un second coffre peut être créé. Rien, dans les fichiers ni dans l'un des coffres, ne dit qu'il
    /// existe.
    #[uniffi::constructor]
    pub fn create_two(
        vault_dir: String,
        passphrase: Vec<u8>,
        second: Vec<u8>,
        device_secret: Vec<u8>,
        courier: Arc<dyn CourierChannel>,
    ) -> Result<Arc<Self>> {
        let (passphrase, second, device_secret) = (
            Zeroizing::new(passphrase),
            Zeroizing::new(second),
            Zeroizing::new(device_secret),
        );
        Self::create_with(
            &vault_dir,
            &passphrase,
            Some(&second),
            &device_secret,
            courier,
        )
    }

    /// Époque de ce coffre, scellée par lui, à garder par l'appareil dans l'entrée [`Self::slot`]. Illisible
    /// sans ce coffre : l'appareil ne sait pas si l'autre entrée sert.
    pub fn epoch_entry(&self) -> Result<Vec<u8>> {
        let inner = self.lock()?;
        let epoch = read_counter(&inner.store, EPOCH_PREF)?;
        Ok(slots::seal_epoch(&inner.store, epoch)?)
    }

    /// Époque d'une entrée rendue par [`Self::epoch_entry`] de ce coffre ; `None` pour toute autre.
    pub fn read_epoch_entry(&self, entry: Vec<u8>) -> Result<Option<u64>> {
        Ok(slots::unseal_epoch(&self.lock()?.store, &entry)?)
    }

    /// Vrai si l'appareil a déjà dû retenir une époque de ce coffre (faux à sa toute première ouverture).
    pub fn epoch_noted(&self) -> Result<bool> {
        Ok(self.lock()?.store.pref(EPOCH_AT_PREF)?.is_some())
    }

    /// Efface, sur cet appareil seulement, l'historique d'une conversation (la conversation reste) : seul
    /// moyen de rendre de la place à un coffre de taille fixe sans supprimer le contact.
    pub fn clear_history(&self, contact: String) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| {
            i.messenger.ephemeral(&c)?;
            i.store.delete_conversation(&c)?;
            bump_epoch(&i.store, 0, now())?;
            Ok(())
        })
    }

    /// [`PrivateMessenger::clear_history`] pour un groupe.
    pub fn clear_group_history(&self, group: String) -> Result<()> {
        let g = group_id(&group)?;
        self.run(|i| {
            i.messenger.group_members(&g)?;
            i.store.delete_group_history(&g)?;
            bump_epoch(&i.store, 0, now())?;
            Ok(())
        })
    }

    /// Emplacement de ce coffre (0 ou 1) : choisit la mémoire d'époque de l'appareil à comparer.
    pub fn slot(&self) -> Result<u8> {
        Ok(match self.lock()?.slot {
            Slot::A => 0,
            Slot::B => 1,
        })
    }

    /// Ouvre un coffre existant (réseau par le facteur, comme [`PrivateMessenger::create`]).
    #[uniffi::constructor]
    pub fn open(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        courier: Arc<dyn CourierChannel>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        let made = Self::open_vault(&vault_dir, &passphrase, &device_secret)?;
        let link = Self::courier_link(&made.0, courier)?;
        Self::with_link(made, Box::new(link))
    }

    /// Confie au facteur la table des files et le rythme (au déverrouillage, après chaque changement de
    /// contact ou de file, et quand l'utilisateur change de rythme). Le facteur ne reçoit que relais,
    /// identifiants et graines d'authentification.
    pub fn sync_courier(&self, mode: CourierMode) -> Result<()> {
        let mut inner = self.lock()?;
        inner.mode = Some(mode);
        let table = inner.messenger.courier_table(mode.into());
        Ok(inner.link.set_table(table)?)
    }

    /// Entretien des files (signe de vie quotidien, rotation automatique, destruction des anciennes
    /// files) : au déverrouillage puis périodiquement tant que l'application est ouverte.
    pub fn maintain(&self) -> Result<()> {
        self.run(|i| {
            let at = now();
            i.messenger
                .maintain(&mut Durable::new(i.link.as_mut(), &i.store), at);
            Ok(())
        })
    }

    /// « Renouveler toutes mes files » (après saisie ou perte du téléphone) : nouvelles files pour
    /// chaque conversation, annoncées chiffrées aux contacts, qui changent aussi les leurs ; les
    /// anciennes sont abandonnées. Les boîtes de groupe sont remplacées de la même façon (annonce
    /// chiffrée dans le groupe). Renvoie le nombre de files remplacées (conversations et groupes).
    pub fn renew_all_queues(&self) -> Result<u32> {
        self.run(|i| {
            let at = now();
            let n = i
                .messenger
                .renew_all_queues(&mut Durable::new(i.link.as_mut(), &i.store), at)?;
            bump_epoch(&i.store, 0, at)?;
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        })
    }

    /// Rotation automatique des files : période moyenne en jours (1, 7, 30, 90 ou 365) ou `None`
    /// (désactivée). Avec le facteur, chaque file de réserve est créée à un instant aléatoire propre.
    pub fn set_rotation(&self, days: Option<u32>) -> Result<()> {
        self.run(|i| Ok(i.messenger.set_rotation(days)?))
    }

    /// Relais de l'utilisateur (adresses).
    pub fn relays(&self) -> Result<Vec<String>> {
        Ok(self
            .lock()?
            .messenger
            .relays()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect())
    }

    /// Remplace la liste des relais de l'utilisateur (au plus 16, sans doublon) : les deux sens de
    /// chaque conversation, et les files de réserve, sont placés sur des relais différents si possible.
    pub fn set_relays(&self, relays: Vec<String>) -> Result<()> {
        let list = relays
            .iter()
            .map(|r| relay(r))
            .collect::<Result<Vec<_>>>()?;
        self.run(|i| Ok(i.messenger.set_relays(list)?))
    }

    /// Vrai s'il faut avertir : un seul relais, ou une conversation dont les deux sens passent par le
    /// même relais (ce relais peut relier les deux côtés par leurs coupures réseau).
    pub fn relay_warning(&self) -> Result<bool> {
        Ok(self.lock()?.messenger.relay_warning())
    }

    /// Pauses leurres par file et par jour (0 : désactivées, le défaut ; au plus 3).
    pub fn set_decoy_pauses(&self, per_day: u8) -> Result<()> {
        self.run(|i| Ok(i.messenger.set_decoy_pauses(per_day)?))
    }

    /// Pauses leurres par file et par jour.
    pub fn decoy_pauses(&self) -> Result<u8> {
        Ok(self.lock()?.messenger.decoy_pauses())
    }

    /// Période moyenne de rotation automatique des files, en jours (`None` : désactivée).
    pub fn rotation(&self) -> Result<Option<u32>> {
        Ok(self.lock()?.messenger.rotation())
    }

    /// Publie une invitation (file créée sur `relay`) ; renvoie le lien à usage unique (aussi contenu du
    /// QR code). Valable 7 jours.
    pub fn invite(&self, relay_address: String) -> Result<String> {
        let relay = relay(&relay_address)?;
        self.run(|i| {
            let inv = i.messenger.create_invitation(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &relay,
                now(),
            )?;
            Ok(inv.to_link())
        })
    }

    /// Accepte une invitation (lien ou QR) ; la file de réponse est créée sur `my_relay`. Renvoie le
    /// contact.
    pub fn accept(&self, link: String, my_relay: String, name: String) -> Result<String> {
        let invitation = Invitation::from_link(&link).map_err(|e| match e {
            pm_core::Error::IdentityMismatch => MessengerError::IdentityMismatch,
            _ => MessengerError::InvalidInput,
        })?;
        let relay = relay(&my_relay)?;
        self.run(|i| {
            let c = i.messenger.accept_invitation(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &invitation,
                &relay,
                &name,
                now(),
            )?;
            Ok(hex(c.as_bytes()))
        })
    }

    /// Relève toutes les files ; tient l'historique à jour et renvoie les événements.
    pub fn poll(&self) -> Result<Vec<MessengerEvent>> {
        self.receive(|m, link, at| m.poll(link, at))
    }

    /// Un réveil (push UnifiedPush) est arrivé : **relève normale, rien d'autre** (règle A4).
    /// Aucun paramètre : la charge utile du push n'est jamais transmise au cœur.
    pub fn handle_wake(&self) -> Result<Vec<MessengerEvent>> {
        self.receive(|m, link, at| m.handle_wake(link, at))
    }

    /// Active (ou renouvelle, avec une nouvelle adresse) les réveils groupés : inscription via Tor sur
    /// `wake_relay`, qui doit être distinct de `default_relay` et de tous les relais de messages
    /// (`InvalidInput` sinon), puis envoi de l'adresse aux contacts.
    pub fn enable_wake(
        &self,
        wake_relay: String,
        service: PushService,
        cover: CoverWakes,
        default_relay: String,
    ) -> Result<()> {
        let wake = relay(&wake_relay)?;
        let default = relay(&default_relay)?;
        let target = match service {
            PushService::UnifiedPush { endpoint } => pm_core::wake::unified_push_target(&endpoint)
                .map_err(|_| pm_proto::ProtoError::Malformed),
        }
        .map_err(|_| MessengerError::InvalidInput)?;
        let cover = match cover {
            CoverWakes::Off => CoverRate::Off,
            CoverWakes::Low => CoverRate::Low,
            CoverWakes::High => CoverRate::High,
        };
        self.run(|i| {
            i.messenger
                .enable_wake(
                    &mut Durable::new(i.link.as_mut(), &i.store),
                    &wake,
                    target,
                    cover,
                    &[default],
                    now(),
                )
                .map_err(|e| match e {
                    pm_core::Error::InvalidParams => MessengerError::InvalidInput,
                    e => e.into(),
                })
        })
    }

    /// Désactive les réveils groupés (inscription supprimée, contacts prévenus).
    pub fn disable_wake(&self) -> Result<()> {
        self.run(|i| {
            i.messenger
                .disable_wake(&mut Durable::new(i.link.as_mut(), &i.store));
            Ok(())
        })
    }

    /// Relais de réveil utilisé (`None` : réveils désactivés, le défaut).
    pub fn wake_relay(&self) -> Result<Option<String>> {
        let inner = self.lock()?;
        Ok(inner
            .messenger
            .wake_address()
            .map(|a| a.relay().as_str().to_owned()))
    }

    /// Envoie un texte (durée éphémère de la conversation appliquée), éventuellement en réponse à un
    /// message de **cette** conversation. Si ce message n'existe plus, ou est à vue unique, le texte part
    /// sans référence. Renvoie son identifiant.
    pub fn send_text(
        &self,
        contact: String,
        text: String,
        reply_to: Option<String>,
    ) -> Result<String> {
        let c = contact_id(&contact)?;
        let reply = reply_to.as_deref().map(message_id).transpose()?;
        self.run(|i| {
            let reply = match reply {
                Some(r) if i.quotable(&c, &r)? => Some(r),
                _ => None,
            };
            let m = i.messenger.compose(&c, Body::Text(text), reply)?;
            i.send_and_record(&c, &m)?;
            Ok(hex(m.id().as_bytes()))
        })
    }

    /// Modifie un de ses messages, chez soi et chez le contact.
    pub fn edit_text(&self, contact: String, target: String, text: String) -> Result<()> {
        let c = contact_id(&contact)?;
        let t = message_id(&target)?;
        self.run(|i| {
            let m = i.messenger.compose(
                &c,
                Body::Edit {
                    target: t,
                    text: text.clone(),
                },
                None,
            )?;
            i.messenger
                .send(&mut Durable::new(i.link.as_mut(), &i.store), &c, &m)?;
            i.store.edit_message(&c, &t, true, &text)?;
            Ok(())
        })
    }

    /// Supprime un de ses messages pour tous.
    pub fn delete_for_everyone(&self, contact: String, target: String) -> Result<()> {
        let c = contact_id(&contact)?;
        let t = message_id(&target)?;
        self.run(|i| {
            let m = i.messenger.compose(&c, Body::Delete { target: t }, None)?;
            i.messenger
                .send(&mut Durable::new(i.link.as_mut(), &i.store), &c, &m)?;
            i.store.delete_message(&c, &t, true)?;
            Ok(())
        })
    }

    /// Envoie une pièce jointe (métadonnées d'image retirées). Renvoie son identifiant.
    pub fn send_attachment(
        &self,
        contact: String,
        kind: AttachmentType,
        mime: String,
        name: Option<String>,
        data: Vec<u8>,
        view_once: bool,
    ) -> Result<String> {
        let c = contact_id(&contact)?;
        self.run(|i| {
            i.room_for(data.len())?;
            let out = OutgoingAttachment {
                kind: kind.into(),
                mime: &mime,
                name: name.as_deref(),
                data: &data,
                reply_to: None,
                view_once,
            };
            let sent = i.messenger.send_attachment(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &c,
                &out,
            )?;
            let id = hex(sent.header.id().as_bytes());
            let at = now();
            // Historique de l'expéditeur : le contenu envoyé, sauf pour une vue unique (aucune copie).
            i.store.save_message(&StoredMessage {
                contact: c.clone(),
                outgoing: true,
                at,
                expires_at: sent.header.expires_at(at),
                attachment: (!view_once).then_some(sent.data),
                message: sent.header,
            })?;
            Ok(id)
        })
    }

    /// Ouvre une pièce jointe reçue à vue unique : rend son contenu **une seule fois**. Il est effacé du
    /// coffre avant d'être rendu ; un second appel donne [`MessengerError::NotFound`].
    pub fn open_once(&self, contact: String, message: String) -> Result<Vec<u8>> {
        let c = contact_id(&contact)?;
        let m = message_id(&message)?;
        let inner = self.lock()?;
        inner
            .store
            .take_attachment(&c, &m, now())?
            .ok_or(MessengerError::NotFound)
    }

    /// Durée éphémère appliquée à toute nouvelle conversation, en secondes (0 = aucune).
    pub fn default_ephemeral(&self) -> Result<u32> {
        Ok(self.lock()?.messenger.default_ephemeral())
    }

    /// Règle la durée éphémère des nouvelles conversations (0, ou 5 minutes à 4 semaines). Les
    /// conversations existantes ne changent pas.
    pub fn set_default_ephemeral(&self, seconds: u32) -> Result<()> {
        self.run(|i| Ok(i.messenger.set_default_ephemeral(seconds)?))
    }

    /// Envoie un message factice (bruit de trafic) à un contact choisi au hasard. Faux si aucun contact.
    pub fn send_noise(&self) -> Result<bool> {
        self.run(|i| {
            Ok(i.messenger
                .send_noise(&mut Durable::new(i.link.as_mut(), &i.store))?)
        })
    }

    /// Contacts.
    pub fn contacts(&self) -> Result<Vec<ContactView>> {
        let mut inner = self.lock()?;
        let ids = inner.messenger.contacts();
        let mut out = Vec::new();
        for c in ids {
            let connected = inner.messenger.is_connected(&c)?;
            let name = inner.messenger.name(&c)?.to_owned();
            let ephemeral_secs = inner.messenger.ephemeral(&c)?;
            let fast = inner.messenger.is_fast(&c)?;
            let introduced_by = inner.messenger.introduced_by(&c)?.map(str::to_owned);
            let client = inner.messenger.client_mut();
            let (verified, identity_changed) = if connected {
                (
                    client.trust(&c)? == Trust::Verified,
                    client.identity_changed(&c)?,
                )
            } else {
                (false, false)
            };
            out.push(ContactView {
                id: hex(c.as_bytes()),
                name,
                connected,
                verified,
                identity_changed,
                ephemeral_secs,
                fast,
                introduced_by,
            });
        }
        Ok(out)
    }

    /// Nombre d'invitations publiées sans réponse.
    pub fn pending_invitations(&self) -> Result<u32> {
        let inner = self.lock()?;
        u32::try_from(inner.messenger.pending_invitations()).map_err(|_| MessengerError::Internal)
    }

    /// Renomme un contact (nom local seulement).
    pub fn rename(&self, contact: String, name: String) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| Ok(i.messenger.set_name(&c, &name)?))
    }

    /// Supprime un contact : clés, files et historique détruits.
    pub fn delete_contact(&self, contact: String) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| {
            // L'historique est détruit même si le relais est injoignable (la destruction de la file
            // échoue alors, mais le contact est déjà oublié localement) : red team RT-03.
            let deleted = i
                .messenger
                .delete_contact(&mut Durable::new(i.link.as_mut(), &i.store), &c);
            i.store.delete_conversation(&c)?;
            bump_epoch(&i.store, 0, now())?;
            deleted.map_err(Into::into)
        })
    }

    /// Historique d'une conversation (messages échus exclus).
    pub fn history(&self, contact: String) -> Result<Vec<MessageView>> {
        let c = contact_id(&contact)?;
        let inner = self.lock()?;
        let mut shown = inner.conversation(&c)?;
        quote::resolve(&mut shown);
        Ok(shown.into_iter().map(|(_, m)| m).collect())
    }

    /// Numéro de sécurité de la conversation.
    pub fn safety_number(&self, contact: String) -> Result<SafetyNumberView> {
        let c = contact_id(&contact)?;
        let mut inner = self.lock()?;
        let n = inner.messenger.client_mut().safety_number(&c)?;
        Ok(SafetyNumberView {
            digits: n.displayable().to_owned(),
            qr: n.scannable().to_vec(),
        })
    }

    /// Classe un QR scanné (invitation, vérification, ou ignoré) sans rien déclencher : voir
    /// [`ScannedQr`].
    pub fn scan_qr(&self, data: Vec<u8>) -> ScannedQr {
        classify_qr(&data)
    }

    /// Empreinte de notre clé d'identité, affichée avec nos invitations pour comparaison.
    pub fn own_fingerprint(&self) -> Result<String> {
        let mut inner = self.lock()?;
        let fp = inner.messenger.client_mut().own_fingerprint()?;
        Ok(pm_core::bundle::display_fingerprint(&fp))
    }

    /// Compare le QR de vérification scanné chez le contact ; vrai (et contact vérifié) s'il correspond.
    pub fn verify_scanned(&self, contact: String, scanned: Vec<u8>) -> Result<bool> {
        let c = contact_id(&contact)?;
        self.run(|i| Ok(i.messenger.client_mut().verify_scanned(&c, &scanned)?))
    }

    /// Accepte explicitement la nouvelle clé d'un contact (débloque l'envoi).
    pub fn accept_identity_change(&self, contact: String) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| Ok(i.messenger.client_mut().accept_identity_change(&c)?))
    }

    /// Règle les messages éphémères de la conversation (0 = désactivés), chez soi et chez le contact.
    pub fn set_ephemeral(&self, contact: String, seconds: u32) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| {
            let m = i.messenger.set_ephemeral(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &c,
                seconds,
            )?;
            let at = now();
            i.store.save_message(&StoredMessage {
                contact: c.clone(),
                outgoing: true,
                at,
                expires_at: None,
                message: m,
                attachment: None,
            })?;
            Ok(())
        })
    }

    /// Rythme par conversation : met cette conversation en Rapide (`true`) ou la rend au rythme général
    /// (`false`). Réglage local enregistré dans le coffre, jamais transmis au contact ; l'application
    /// confie ensuite la table au facteur ([`Self::sync_courier`]) pour qu'il prenne effet. En Rapide,
    /// le relais voit l'heure de chaque message de cette conversation : l'application le fait confirmer.
    pub fn set_contact_fast(&self, contact: String, fast: bool) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| Ok(i.messenger.set_fast(&c, fast)?))
    }

    /// Produit une sauvegarde chiffrée **manuelle** de l'historique durable des conversations 1-à-1
    /// (texte, et pièces jointes si `with_attachments`). Jamais de clé, de message éphémère, de pièce
    /// jointe à vue unique ni d'historique de groupe. La phrase est tirée au hasard à chaque export.
    /// `InvalidInput` si la sauvegarde dépasse la taille maximale (exporter alors sans pièces jointes).
    pub fn export_backup(&self, with_attachments: bool) -> Result<BackupExport> {
        let inner = self.lock()?;
        let mut conversations = Vec::new();
        for c in inner.messenger.contacts() {
            let name = inner.messenger.name(&c)?.to_owned();
            conversations.push((c, name));
        }
        let content = backup::collect(&inner.store, &conversations, with_attachments, now())?;
        let phrase = BackupPhrase::generate()?;
        let file = content.seal(&phrase, backup::export_params()?)?;
        Ok(BackupExport {
            phrase: phrase.expose().to_owned(),
            file,
        })
    }

    /// Restaure une sauvegarde sous forme de conversations archivées, en lecture seule : aucun contact,
    /// aucune clé, aucune file n'est créé. Renvoie le nombre de conversations restaurées.
    /// `WrongCredentials` si la phrase ne convient pas (ou si le fichier a été altéré) ; `InvalidInput`
    /// si ce n'est pas une sauvegarde ou si la phrase n'est pas faite de six mots de la liste.
    pub fn import_backup(&self, file: Vec<u8>, phrase: String) -> Result<u32> {
        let phrase = Zeroizing::new(phrase);
        let phrase = BackupPhrase::parse(&phrase)?;
        let content = Backup::open(&file, &phrase).map_err(|e| match e {
            pm_core::Error::Decryption => MessengerError::WrongCredentials,
            e => e.into(),
        })?;
        let inner = self.lock()?;
        let restored = backup::restore(&inner.store, &content)?;
        u32::try_from(restored).map_err(|_| MessengerError::Internal)
    }

    /// Conversations archivées.
    pub fn archives(&self) -> Result<Vec<ArchiveView>> {
        let inner = self.lock()?;
        Ok(inner
            .store
            .archives()?
            .into_iter()
            .map(|(id, name)| ArchiveView {
                id: hex(id.as_bytes()),
                name,
            })
            .collect())
    }

    /// Efface définitivement une conversation archivée.
    pub fn delete_archive(&self, archive: String) -> Result<()> {
        let id = contact_id(&archive)?;
        let inner = self.lock()?;
        Ok(inner.store.delete_archive(&id)?)
    }

    /// Présentations de contacts en cours (lancées ici, puis reçues).
    pub fn introductions(&self) -> Result<Vec<IntroductionView>> {
        let inner = self.lock()?;
        Ok(inner
            .messenger
            .introductions(now())
            .into_iter()
            .map(|i| match i {
                Introduction::Made {
                    id,
                    first,
                    second,
                    ready,
                } => IntroductionView {
                    id: hex(id.as_bytes()),
                    state: if ready {
                        IntroductionState::ReadyToForward
                    } else {
                        IntroductionState::Sent
                    },
                    contact: hex(first.as_bytes()),
                    other: Some(hex(second.as_bytes())),
                    name: String::new(),
                },
                Introduction::Received {
                    id,
                    from,
                    name,
                    state,
                } => IntroductionView {
                    id: hex(id.as_bytes()),
                    state: match state {
                        ReceivedState::Proposed => IntroductionState::Proposed,
                        ReceivedState::Waiting => IntroductionState::Waiting,
                        ReceivedState::Ready => IntroductionState::ReadyToFinish,
                    },
                    contact: hex(from.as_bytes()),
                    other: None,
                    name,
                },
            })
            .collect())
    }

    /// Propose à deux contacts connectés d'entrer en contact (geste de l'utilisateur). Chacun reçoit
    /// le nom local de l'autre ; `first` créera l'invitation s'il accepte. Renvoie l'identifiant de
    /// la présentation. Limite à connaître : celui qui présente pourrait s'interposer ; seule la
    /// vérification par QR entre les deux personnes l'exclut.
    pub fn introduce(&self, first: String, second: String) -> Result<String> {
        let (a, b) = (contact_id(&first)?, contact_id(&second)?);
        self.run(|i| {
            let id = i.messenger.introduce(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &a,
                &b,
                now(),
            )?;
            Ok(hex(id.as_bytes()))
        })
    }

    /// Accepte une présentation reçue (geste de l'utilisateur) ; `my_relay` héberge l'invitation ou
    /// la file de réponse.
    pub fn accept_introduction(&self, id: String, my_relay: String) -> Result<()> {
        let (id, relay) = (intro_id(&id)?, relay(&my_relay)?);
        self.run(|i| {
            Ok(i.messenger.accept_introduction(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &id,
                &relay,
                now(),
            )?)
        })
    }

    /// Refuse une présentation reçue, ou annule une présentation lancée : effacement local, rien
    /// n'est envoyé.
    pub fn decline_introduction(&self, id: String) -> Result<()> {
        let id = intro_id(&id)?;
        self.run(|i| Ok(i.messenger.decline_introduction(&id)?))
    }

    /// Transmet l'invitation au second contact (geste de l'utilisateur), quand les deux ont accepté.
    pub fn forward_introduction(&self, id: String) -> Result<()> {
        let id = intro_id(&id)?;
        self.run(|i| {
            Ok(i.messenger
                .forward_introduction(&mut Durable::new(i.link.as_mut(), &i.store), &id)?)
        })
    }

    /// Utilise l'invitation transmise (geste de l'utilisateur) : renvoie le nouveau contact, marqué
    /// « présenté par » et non vérifié.
    pub fn finish_introduction(&self, id: String) -> Result<String> {
        let id = intro_id(&id)?;
        self.run(|i| {
            let c = i.messenger.finish_introduction(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &id,
                now(),
            )?;
            Ok(hex(c.as_bytes()))
        })
    }

    /// Expiration des contacts inactifs, en jours (`None` = désactivée).
    pub fn set_inactivity_limit(&self, days: Option<u32>) -> Result<()> {
        self.run(|i| Ok(i.messenger.set_inactivity_limit(days)?))
    }

    /// Réglage actuel de l'expiration des contacts inactifs.
    pub fn inactivity_limit(&self) -> Result<Option<u32>> {
        Ok(self.lock()?.messenger.inactivity_limit())
    }

    /// Garde un contact inactif (relance son décompte).
    pub fn postpone_expiry(&self, contact: String) -> Result<()> {
        let c = contact_id(&contact)?;
        self.run(|i| Ok(i.messenger.postpone_expiry(&c, now())?))
    }

    /// Durée de conservation des files créées ensuite.
    pub fn set_queue_expiry(&self, expiry: QueueExpiry) -> Result<()> {
        self.run(|i| {
            i.messenger.set_queue_lifetime(match expiry {
                QueueExpiry::Relay => QueueLifetime::Relay,
                QueueExpiry::Week => QueueLifetime::Week,
                QueueExpiry::Month => QueueLifetime::Month,
            });
            Ok(())
        })
    }

    /// Partage sa clé de groupe avec un contact (consentement à être ajouté) ; boîte de groupe sur
    /// `relay`, `display_name` visible des membres.
    pub fn share_group_key(
        &self,
        contact: String,
        relay_address: String,
        display_name: String,
    ) -> Result<()> {
        let c = contact_id(&contact)?;
        let r = relay(&relay_address)?;
        self.run(|i| {
            Ok(i.messenger.share_key_package(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &c,
                &r,
                &display_name,
            )?)
        })
    }

    /// Crée un groupe (on en est l'administrateur). Renvoie son identifiant.
    pub fn create_group(&self, relay_address: String, display_name: String) -> Result<String> {
        let r = relay(&relay_address)?;
        self.run(|i| {
            let g = i.messenger.create_group(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &r,
                &display_name,
            )?;
            Ok(hex(g.as_bytes()))
        })
    }

    /// Ajoute un contact qui a partagé sa clé de groupe.
    pub fn add_member(&self, group: String, contact: String) -> Result<()> {
        let g = group_id(&group)?;
        let c = contact_id(&contact)?;
        self.run(|i| {
            Ok(i.messenger
                .add_member(&mut Durable::new(i.link.as_mut(), &i.store), &g, &c)?)
        })
    }

    /// Retire un membre (rotation des clés).
    pub fn remove_member(&self, group: String, index: u32) -> Result<()> {
        let g = group_id(&group)?;
        self.run(|i| {
            Ok(i.messenger.remove_member(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &g,
                index,
            )?)
        })
    }

    /// Envoie un texte au groupe, éventuellement en réponse à un message de **ce** groupe (même règle
    /// que [`PrivateMessenger::send_text`]). Renvoie son identifiant.
    pub fn send_group_text(
        &self,
        group: String,
        text: String,
        reply_to: Option<String>,
    ) -> Result<String> {
        let g = group_id(&group)?;
        let reply = reply_to.as_deref().map(message_id).transpose()?;
        self.run(|i| {
            let reply = match reply {
                Some(r) if i.quotable_in_group(&g, &r)? => Some(r),
                _ => None,
            };
            let m = i.messenger.compose_group(&g, Body::Text(text), reply)?;
            i.messenger
                .send_group(&mut Durable::new(i.link.as_mut(), &i.store), &g, &m)?;
            let id = hex(m.id().as_bytes());
            let at = now();
            i.store.save_group_message(&StoredGroupMessage {
                group: g.clone(),
                outgoing: true,
                sender: String::new(),
                at,
                expires_at: m.expires_at(at),
                message: m,
                attachment: None,
            })?;
            Ok(id)
        })
    }

    /// Envoie une photo (JPEG ou PNG, métadonnées retirées) ou un message vocal au groupe. Rien ne part
    /// tout de suite : le facteur étale les dépôts sur une heure environ, même application verrouillée
    /// (RT-24). [`MessengerError::InvalidInput`] pour un fichier, ou un contenu de plus de
    /// `pm_core::group::MAX_GROUP_MEDIA_LEN` octets ; [`MessengerError::TooManyPending`] si trop de médias attendent
    /// encore. Renvoie l'identifiant du message.
    pub fn send_group_attachment(
        &self,
        group: String,
        kind: AttachmentType,
        data: Vec<u8>,
        view_once: bool,
    ) -> Result<String> {
        let g = group_id(&group)?;
        self.run(|i| {
            i.room_for(data.len())?;
            // Les boîtes des membres sont confiées au facteur juste avant l'envoi, pour trois jours.
            i.messenger.open_group_spread(&g, now())?;
            if let Some(mode) = i.mode {
                i.link.set_table(i.messenger.courier_table(mode.into()))?;
            }
            let out = OutgoingAttachment {
                kind: kind.into(),
                mime: "",
                name: None,
                data: &data,
                reply_to: None,
                view_once,
            };
            let sent = i.messenger.send_group_attachment(
                &mut Durable::new(i.link.as_mut(), &i.store),
                &g,
                &out,
            )?;
            let id = hex(sent.header.id().as_bytes());
            let at = now();
            i.store.save_group_message(&StoredGroupMessage {
                group: g.clone(),
                outgoing: true,
                sender: String::new(),
                at,
                expires_at: sent.header.expires_at(at),
                attachment: (!view_once).then_some(sent.data),
                message: sent.header,
            })?;
            Ok(id)
        })
    }

    /// Ouvre une photo ou un vocal à vue unique reçu dans un groupe : même règle que
    /// [`PrivateMessenger::open_once`].
    pub fn open_group_once(&self, group: String, message: String) -> Result<Vec<u8>> {
        let g = group_id(&group)?;
        let m = message_id(&message)?;
        let inner = self.lock()?;
        inner
            .store
            .take_group_attachment(&g, &m, now())?
            .ok_or(MessengerError::NotFound)
    }

    /// Durée éphémère de ce que l'utilisateur envoie dans ce groupe, en secondes (0 = aucune).
    pub fn group_ephemeral(&self, group: String) -> Result<u32> {
        Ok(self.lock()?.messenger.group_ephemeral(&group_id(&group)?)?)
    }

    /// Règle cette durée (0, ou 5 minutes à 4 semaines). Local : les autres membres gardent la leur.
    pub fn set_group_ephemeral(&self, group: String, seconds: u32) -> Result<()> {
        let g = group_id(&group)?;
        self.run(|i| Ok(i.messenger.set_group_ephemeral(&g, seconds)?))
    }

    /// Quitte un groupe (état local et boîte détruits).
    pub fn leave_group(&self, group: String) -> Result<()> {
        let g = group_id(&group)?;
        self.run(|i| {
            // L'état local du groupe est détruit même si le relais est injoignable : son historique
            // disparaît alors aussi, et l'erreur est tout de même rendue.
            let left = i
                .messenger
                .leave_group(&mut Durable::new(i.link.as_mut(), &i.store), &g);
            if !matches!(left, Err(pm_core::Error::NotFound)) {
                i.store.delete_group_history(&g)?;
                bump_epoch(&i.store, 0, now())?;
            }
            left.map_err(Into::into)
        })
    }

    /// Historique d'un groupe (textes, photos et vocaux ; messages échus exclus), dans l'ordre.
    pub fn group_history(&self, group: String) -> Result<Vec<GroupMessageView>> {
        let g = group_id(&group)?;
        let inner = self.lock()?;
        let mut shown = inner.group_conversation(&g)?;
        quote::resolve(&mut shown);
        Ok(shown
            .into_iter()
            .map(|(sender, message)| GroupMessageView { sender, message })
            .collect())
    }

    /// Contacts qui ont partagé leur clé de groupe : eux seuls peuvent être ajoutés à un groupe.
    pub fn group_candidates(&self) -> Result<Vec<String>> {
        let inner = self.lock()?;
        Ok(inner
            .messenger
            .contacts()
            .into_iter()
            .filter(|c| inner.messenger.group_key_received(c))
            .map(|c| hex(c.as_bytes()))
            .collect())
    }

    /// Préférence de l'application (relais choisi, délai de verrouillage…), chiffrée dans le coffre.
    /// Nom : 1 à 64 octets ; valeur : au plus 1024 octets ; `None` efface.
    pub fn set_preference(&self, name: String, value: Option<String>) -> Result<()> {
        if name.starts_with(RESERVED_PREF_PREFIX) {
            return Err(MessengerError::InvalidInput);
        }
        let inner = self.lock()?;
        Ok(inner.store.set_pref(&name, value.as_deref())?)
    }

    /// Préférence de l'application.
    pub fn preference(&self, name: String) -> Result<Option<String>> {
        if name.starts_with(RESERVED_PREF_PREFIX) {
            return Err(MessengerError::InvalidInput);
        }
        let inner = self.lock()?;
        Ok(inner.store.pref(&name)?)
    }

    /// Époque du coffre (B6, RT-14) : avance à chaque effacement volontaire (contact supprimé ou
    /// expiré, groupe quitté, « renouveler toutes mes files ») et au plus une fois par jour.
    /// L'application en garde une copie hors du coffre : un coffre dont l'époque est plus ancienne
    /// que cette copie est une ancienne copie remise en place.
    pub fn vault_epoch(&self) -> Result<u64> {
        let inner = self.lock()?;
        read_counter(&inner.store, EPOCH_PREF)
    }

    /// Avance quotidienne : si la dernière avance date d'un jour ou plus, l'époque avance (ce qui borne
    /// l'âge d'une ancienne copie acceptée). Renvoie l'époque courante.
    pub fn touch_vault_epoch(&self) -> Result<u64> {
        let inner = self.lock()?;
        let at = now();
        let last = read_counter(&inner.store, EPOCH_AT_PREF)?;
        if epoch_due(last, at) {
            return bump_epoch(&inner.store, 0, at);
        }
        read_counter(&inner.store, EPOCH_PREF)
    }

    /// Fait avancer l'époque au-delà de `floor` (l'époque retenue par l'appareil) : appelé quand
    /// l'utilisateur, averti qu'il ouvre une ancienne copie, choisit de continuer avec elle.
    pub fn advance_vault_epoch(&self, floor: u64) -> Result<u64> {
        let inner = self.lock()?;
        bump_epoch(&inner.store, floor, now())
    }

    /// Groupes.
    pub fn groups(&self) -> Result<Vec<String>> {
        let inner = self.lock()?;
        Ok(inner
            .messenger
            .groups()
            .iter()
            .map(|g| hex(g.as_bytes()))
            .collect())
    }

    /// Membres d'un groupe.
    pub fn group_members(&self, group: String) -> Result<Vec<MemberView>> {
        let g = group_id(&group)?;
        let inner = self.lock()?;
        Ok(inner
            .messenger
            .group_members(&g)?
            .into_iter()
            .map(|m| MemberView {
                index: m.index,
                name: m.name,
                admin: m.admin,
                me: m.me,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_roundtrip_and_garbage_is_refused() {
        let c = ContactId::random().unwrap();
        assert_eq!(contact_id(&hex(c.as_bytes())).unwrap(), c);
        assert!(contact_id("").is_err());
        assert!(contact_id("zz").is_err());
        assert!(contact_id(&"g".repeat(32)).is_err());
        assert!(contact_id(&"0".repeat(31)).is_err());
        assert!(contact_id("é1234567890123456789012345678901").is_err());
        assert!(group_id(&"ab".repeat(16)).is_ok());
    }

    #[test]
    fn secrets_are_checked() {
        assert!(secrets(b"p", &[0; 31]).is_err());
        assert!(secrets(b"p", &[0; 33]).is_err());
        assert!(secrets(b"p", &[0; 32]).is_ok());
    }

    #[test]
    fn the_vault_epoch_is_due_after_a_full_period_or_a_clock_set_back() {
        let last = 1_000_000;
        assert!(!epoch_due(last, last), "à l'instant de la dernière avance");
        assert!(!epoch_due(last, last + EPOCH_PERIOD_SECS - 1));
        assert!(epoch_due(last, last + EPOCH_PERIOD_SECS));
        assert!(epoch_due(last, last - 1), "horloge reculée");
    }

    #[test]
    fn errors_never_carry_details() {
        let e: MessengerError = pm_core::Error::Io(std::io::ErrorKind::PermissionDenied).into();
        assert_eq!(e.to_string(), "erreur interne");
    }

    /// Un contact supprimé pour inactivité : ses messages sont effacés, ceux des autres restent, l'époque
    /// du coffre avance et l'application est prévenue.
    #[test]
    fn an_expired_contact_loses_its_history_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let pass = Passphrase::new(b"p").unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), &pass, &device, kdf).unwrap();
        let messenger = Messenger::new(&store.identity().unwrap()).unwrap();
        let (gone, kept) = (ContactId::random().unwrap(), ContactId::random().unwrap());
        for contact in [&gone, &kept] {
            let body = Body::Text("x".into());
            store
                .save_message(&StoredMessage {
                    contact: contact.clone(),
                    outgoing: false,
                    at: 1,
                    expires_at: None,
                    message: AppMessage::new(MessageId::random().unwrap(), None, 0, body).unwrap(),
                    attachment: None,
                })
                .unwrap();
        }
        let epoch = read_counter(&store, EPOCH_PREF).unwrap();
        let event = Event::ContactExpired {
            contact: gone.clone(),
        };
        let shown = record_event(&store, &messenger, event, 2).unwrap();
        assert!(matches!(
            shown,
            Some(MessengerEvent::ContactExpired { contact }) if contact == hex(gone.as_bytes())
        ));
        assert!(store.messages(&gone, 2).unwrap().is_empty());
        assert_eq!(store.messages(&kept, 2).unwrap().len(), 1);
        assert!(read_counter(&store, EPOCH_PREF).unwrap() > epoch);
    }

    /// Un message échu n'est plus cité ni citable, même si la purge n'est pas encore passée ; la réponse,
    /// elle, reste.
    #[cfg(feature = "in-process-relay")]
    #[test]
    fn the_quote_of_an_expired_message_is_gone_before_the_purge() {
        let dir = tempfile::tempdir().unwrap();
        let messenger = PrivateMessenger::create_in_process(
            dir.path().to_str().unwrap().to_owned(),
            b"p".to_vec(),
            vec![1; 32],
            InProcessRelay::new().unwrap(),
        )
        .unwrap();
        let inner = messenger.lock().unwrap();
        let contact = ContactId::random().unwrap();
        let (gone, alive) = (MessageId::random().unwrap(), MessageId::random().unwrap());
        let at = now().saturating_sub(400);
        let save = |id: MessageId, reply: Option<MessageId>, secs: u32, text: &str| {
            let message = AppMessage::new(id, reply, secs, Body::Text(text.into())).unwrap();
            inner
                .store
                .save_message(&StoredMessage {
                    contact: contact.clone(),
                    outgoing: false,
                    at,
                    expires_at: message.expires_at(at),
                    message,
                    attachment: None,
                })
                .unwrap();
        };
        save(gone, None, 300, "secret éphémère");
        save(alive, None, 100_000, "encore là");
        save(MessageId::random().unwrap(), Some(gone), 0, "réponse 1");
        save(MessageId::random().unwrap(), Some(alive), 0, "réponse 2");
        assert!(!inner.quotable(&contact, &gone).unwrap());
        assert!(inner.quotable(&contact, &alive).unwrap());
        drop(inner);
        let history = messenger.history(hex(contact.as_bytes())).unwrap();
        assert_eq!(history.len(), 3, "le message échu n'est plus rendu");
        assert!(!format!("{history:?}").contains("secret"));
        let quotes: Vec<_> = history
            .iter()
            .filter_map(|m| m.quote.as_ref().map(|q| q.content.clone()))
            .collect();
        assert_eq!(
            quotes,
            [
                QuotedContent::Unavailable,
                QuotedContent::Text {
                    excerpt: "encore là".into()
                }
            ]
        );
    }
}
