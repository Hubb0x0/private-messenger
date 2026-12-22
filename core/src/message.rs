//! Message applicatif : sérialisation stricte, versionnée et de taille fixe.
//!
//! Chaque message encodé fait exactement [`APP_MESSAGE_LEN`] octets, quel que soit son contenu : une fois
//! chiffré, sa taille ne révèle rien. Disposition (entiers big-endian) :
//!
//! | octets | champ |
//! |---|---|
//! | 0 | version (= 1) |
//! | 1 | type : 1 texte, 2 pièce jointe (en-tête), 3 modification, 4 suppression, 5 accusé, 6 éphémère, 7 factice, 11 bloc de pièce jointe, 12 clé de groupe, 13 adresse de réveil, 14 retrait de l'adresse de réveil (8 à 10 : poignée de main) |
//! | 2 | drapeaux : bit 0 = `reply_to` présent ; autres bits nuls |
//! | 3 | réservé (zéro) |
//! | 4..20 | identifiant du message |
//! | 20..36 | `reply_to` (zéros si absent) |
//! | 36..40 | expiration en secondes (0 ou 300 à 2 419 200) |
//! | 40..42 | longueur de la charge utile |
//! | 42.. | charge utile, puis zéros jusqu'à la fin |
//!
//! Charge utile selon le type : texte = UTF-8 non vide ; modification = cible (16 o) + texte UTF-8 non vide ;
//! suppression / accusé = cible (16 o) ; éphémère = durée u32 (0 = désactivé) ; factice = vide ;
//! pièce jointe = genre (u8 : 1 image, 2 fichier, 3 note vocale) ‖ taille u32 ‖ longueur du type MIME (u8)
//! ‖ type MIME ‖ longueur du nom (u8, 0 = aucun) ‖ nom UTF-8 ; bloc = pièce jointe (16 o) ‖ indice u16 ‖
//! données (1 à [`CHUNK_LEN`] octets) ; adresse de réveil = identifiant (32 o) ‖ longueur de l'adresse du
//! relais de réveil (u8) ‖ adresse ; retrait de l'adresse de réveil = vide. Une pièce jointe est envoyée comme un en-tête suivi de ses blocs,
//! chacun étant un message ordinaire de taille fixe (PROTOCOL §7).

use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::messenger::RelayAddress;
use crate::wake::WakeAddress;

/// Taille fixe d'un message applicatif encodé (octets).
pub const APP_MESSAGE_LEN: usize = 8192;
/// Version du format.
pub const VERSION: u8 = 1;
/// Durée d'expiration minimale (5 minutes).
pub const MIN_EXPIRY_SECS: u32 = 300;
/// Durée d'expiration maximale (4 semaines).
pub const MAX_EXPIRY_SECS: u32 = 4 * 7 * 24 * 3600;

const ID_LEN: usize = 16;
const HEADER_LEN: usize = 42;
const MAX_PAYLOAD_LEN: usize = APP_MESSAGE_LEN - HEADER_LEN;
/// Longueur maximale d'un texte (octets UTF-8), identique pour un texte et une modification.
pub const MAX_TEXT_LEN: usize = MAX_PAYLOAD_LEN - ID_LEN;

const KIND_TEXT: u8 = 1;
const KIND_EDIT: u8 = 3;
const KIND_DELETE: u8 = 4;
const KIND_RECEIPT: u8 = 5;
const KIND_EPHEMERAL: u8 = 6;
const KIND_NOISE: u8 = 7;
const KIND_ATTACHMENT: u8 = 2;
/// 8 à 10 sont pris par la poignée de main (`handshake`), qui partage le même canal chiffré.
const KIND_CHUNK: u8 = 11;
const KIND_GROUP_KEY: u8 = 12;
const KIND_WAKE_ADDRESS: u8 = 13;
const KIND_WAKE_CLEAR: u8 = 14;
// 15 et 16 appartiennent à la poignée de main (`handshake.rs`) : les deux familles ne se recouvrent pas.
const KIND_PROPOSE_EPHEMERAL: u8 = 17;
/// Boîte de groupe déplacée (valable uniquement dans un groupe).
const KIND_GROUP_BOX: u8 = 18;
/// Présentation de contacts (B1) : proposition, réponse, transmission.
const KIND_INTRO_PROPOSE: u8 = 19;
const KIND_INTRO_REPLY: u8 = 20;
const KIND_INTRO_FORWARD: u8 = 21;

/// Longueur maximale, en octets, du nom donné à la personne présentée (celle d'un nom de contact).
pub const MAX_INTRO_NAME_LEN: usize = 256;

/// Bit « vue unique » de l'octet de genre d'une pièce jointe.
const ONCE_BIT: u8 = 0x80;

/// Données d'un bloc de pièce jointe (octets).
pub const CHUNK_LEN: usize = MAX_PAYLOAD_LEN - ID_LEN - 2;
/// Taille maximale d'une pièce jointe (1 Mio).
pub const MAX_ATTACHMENT_LEN: u32 = 1 << 20;
/// Nombre maximal de blocs d'une pièce jointe.
pub const MAX_CHUNKS: u16 = 129;
/// Longueur maximale du type MIME.
pub const MAX_MIME_LEN: usize = 64;
/// Longueur maximale du nom de fichier (octets UTF-8).
pub const MAX_NAME_LEN: usize = 128;

/// Genre de pièce jointe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentKind {
    /// Image (JPEG ou PNG, métadonnées retirées avant l'envoi).
    Image,
    /// Fichier quelconque.
    File,
    /// Note vocale.
    Voice,
}

impl AttachmentKind {
    fn code(self) -> u8 {
        match self {
            Self::Image => 1,
            Self::File => 2,
            Self::Voice => 3,
        }
    }

    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Self::Image),
            2 => Ok(Self::File),
            3 => Ok(Self::Voice),
            _ => Err(Error::Malformed),
        }
    }
}

/// En-tête d'une pièce jointe, validé à la construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentInfo {
    kind: AttachmentKind,
    size: u32,
    mime: String,
    name: Option<String>,
    view_once: bool,
}

impl AttachmentInfo {
    /// Construit un en-tête : taille 1 à [`MAX_ATTACHMENT_LEN`] ; type MIME `type/sous-type` en ASCII
    /// (lettres, chiffres, `+ - . _`), au plus [`MAX_MIME_LEN`] octets ; nom facultatif, non vide, d'au
    /// plus [`MAX_NAME_LEN`] octets, sans caractère de contrôle ni séparateur de chemin.
    pub fn new(kind: AttachmentKind, size: u32, mime: &str, name: Option<&str>) -> Result<Self> {
        if size == 0 || size > MAX_ATTACHMENT_LEN {
            return Err(Error::Malformed);
        }
        check_mime(mime)?;
        if let Some(n) = name {
            check_name(n)?;
        }
        Ok(Self {
            kind,
            size,
            mime: mime.to_owned(),
            name: name.map(str::to_owned),
            view_once: false,
        })
    }

    /// Marque la pièce jointe « à vue unique » : le destinataire ne peut l'ouvrir qu'une fois et
    /// l'expéditeur n'en garde aucune copie. Réservé aux images et aux messages vocaux (un fichier
    /// s'exporte, ce qui n'aurait aucun sens) : [`Error::Malformed`] sinon.
    pub fn once(mut self) -> Result<Self> {
        if self.kind == AttachmentKind::File {
            return Err(Error::Malformed);
        }
        self.view_once = true;
        Ok(self)
    }

    /// Vrai pour une pièce jointe à vue unique.
    pub fn view_once(&self) -> bool {
        self.view_once
    }

    /// Genre.
    pub fn kind(&self) -> AttachmentKind {
        self.kind
    }

    /// Taille en octets.
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Type MIME déclaré par l'expéditeur (indicatif : le contenu fait foi).
    pub fn mime(&self) -> &str {
        &self.mime
    }

    /// Nom de fichier proposé par l'expéditeur.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Nombre de blocs : ⌈taille / [`CHUNK_LEN`]⌉.
    pub fn chunks(&self) -> u16 {
        let size = usize::try_from(self.size).unwrap_or(usize::MAX);
        let n = size.div_ceil(CHUNK_LEN);
        u16::try_from(n).unwrap_or(u16::MAX)
    }
}

fn check_mime(m: &str) -> Result<()> {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_');
    let (top, sub) = m.split_once('/').ok_or(Error::Malformed)?;
    if m.len() > MAX_MIME_LEN
        || top.is_empty()
        || sub.is_empty()
        || !top.chars().all(ok_char)
        || !sub.chars().all(ok_char)
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn check_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > MAX_NAME_LEN
        || n.chars().any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(Error::Malformed);
    }
    Ok(())
}
const FLAG_REPLY: u8 = 0b1;

/// Identifiant aléatoire d'un message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageId([u8; ID_LEN]);

impl MessageId {
    /// Tire un identifiant aléatoire.
    pub fn random() -> Result<Self> {
        let mut b = [0u8; ID_LEN];
        OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Crypto)?;
        Ok(Self(b))
    }

    /// Construit un identifiant à partir de ses octets.
    pub fn from_bytes(b: [u8; ID_LEN]) -> Self {
        Self(b)
    }

    /// Octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

/// Identifiant aléatoire d'une présentation de contacts (B1), commun aux trois participants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntroId([u8; ID_LEN]);

impl IntroId {
    /// Tire un identifiant aléatoire.
    pub fn random() -> Result<Self> {
        let mut b = [0u8; ID_LEN];
        OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Crypto)?;
        Ok(Self(b))
    }

    /// Construit un identifiant à partir de ses octets.
    pub fn from_bytes(b: [u8; ID_LEN]) -> Self {
        Self(b)
    }

    /// Octets de l'identifiant.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

/// Corps d'un message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Texte.
    Text(String),
    /// Remplace le texte d'un message envoyé précédemment.
    Edit {
        /// Message modifié.
        target: MessageId,
        /// Nouveau texte.
        text: String,
    },
    /// Suppression d'un message pour tous les participants.
    Delete {
        /// Message supprimé.
        target: MessageId,
    },
    /// Accusé de réception (désactivé par défaut côté application).
    Receipt {
        /// Message reçu.
        target: MessageId,
    },
    /// Réglage des messages éphémères de la conversation (0 = désactivé).
    SetEphemeral {
        /// Durée en secondes.
        seconds: u32,
    },
    /// Durée par défaut de l'expéditeur, proposée une seule fois à l'établissement de la conversation
    /// (0 = aucune). Le destinataire retient la plus courte durée non nulle ; n'entraîne aucun envoi.
    ProposeEphemeral {
        /// Durée en secondes.
        seconds: u32,
    },
    /// Message factice (bruit de trafic), jeté à la réception.
    Noise,
    /// En-tête d'une pièce jointe (son identifiant est celui de ce message).
    Attachment(AttachmentInfo),
    /// Bloc d'une pièce jointe.
    Chunk {
        /// Pièce jointe (identifiant du message d'en-tête).
        attachment: MessageId,
        /// Indice du bloc (0 à [`MAX_CHUNKS`] − 1).
        index: u16,
        /// Données (1 à [`CHUNK_LEN`] octets).
        data: Vec<u8>,
    },
    /// Clé de groupe (`KeyPackage` MLS sérialisé, 1 à [`MAX_PAYLOAD_LEN`] octets) partagée par
    /// l'utilisateur avec ce contact pour qu'il puisse l'ajouter à un groupe (tâche 18).
    GroupKey(Vec<u8>),
    /// Boîte de groupe déplacée (« renouveler toutes mes files ») : le membre `leaf` annonce aux autres
    /// membres la nouvelle boîte où déposer ses messages (carte de membre, PROTOCOL §8). N'a de sens que
    /// dans un groupe, et seulement venant de ce membre ; ignorée partout ailleurs.
    GroupBox {
        /// Indice de feuille MLS du membre dont la boîte change.
        leaf: u32,
        /// Numéro de l'annonce, croissant pour un même membre (à partir de 1) : une annonce plus
        /// ancienne livrée en retard est ignorée (relecture indépendante, G6).
        seq: u32,
        /// Carte de membre encodée.
        card: Vec<u8>,
    },
    /// Adresse de réveil de l'expéditeur (réveils groupés, PROTOCOL §11) : conservée, rien d'autre.
    WakeAddress(WakeAddress),
    /// L'expéditeur a désactivé ses réveils : l'adresse conservée est oubliée.
    WakeClear,
    /// Présentation (B1, PROTOCOL §6.1) : l'expéditeur propose au destinataire d'entrer en contact avec
    /// une autre personne de ses contacts. Conservée et montrée à l'utilisateur, rien d'autre.
    IntroPropose {
        /// Présentation.
        intro: IntroId,
        /// Nom que l'expéditeur donne à l'autre personne (1 à [`MAX_INTRO_NAME_LEN`] octets).
        name: String,
        /// Vrai : le destinataire est celui qui créera l'invitation s'il accepte.
        host: bool,
    },
    /// Présentation : le destinataire d'une proposition l'a acceptée. `invitation` est l'invitation
    /// encodée (côté qui la crée) ou vide (autre côté) ; au plus
    /// [`MAX_INVITATION_LEN`](crate::invitation::MAX_INVITATION_LEN) octets.
    IntroReply {
        /// Présentation.
        intro: IntroId,
        /// Invitation encodée, ou vide.
        invitation: Vec<u8>,
    },
    /// Présentation : celui qui présente transmet l'invitation créée par l'autre personne (1 à
    /// [`MAX_INVITATION_LEN`](crate::invitation::MAX_INVITATION_LEN) octets).
    IntroForward {
        /// Présentation.
        intro: IntroId,
        /// Invitation encodée.
        invitation: Vec<u8>,
    },
}

/// Message applicatif validé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppMessage {
    id: MessageId,
    reply_to: Option<MessageId>,
    expire_secs: u32,
    body: Body,
}

impl AppMessage {
    /// Construit un message en vérifiant toutes les contraintes du format.
    pub fn new(
        id: MessageId,
        reply_to: Option<MessageId>,
        expire_secs: u32,
        body: Body,
    ) -> Result<Self> {
        check_expiry(expire_secs)?;
        match &body {
            Body::Text(t) | Body::Edit { text: t, .. } => check_text(t)?,
            Body::SetEphemeral { seconds } => check_expiry(*seconds)?,
            Body::ProposeEphemeral { seconds } => {
                check_expiry(*seconds)?;
                if expire_secs != 0 || reply_to.is_some() {
                    return Err(Error::Malformed);
                }
            }
            Body::Chunk { index, data, .. } => {
                if *index >= MAX_CHUNKS || data.is_empty() || data.len() > CHUNK_LEN {
                    return Err(Error::Malformed);
                }
            }
            Body::GroupKey(k) => {
                if k.is_empty() || k.len() > MAX_PAYLOAD_LEN {
                    return Err(Error::Malformed);
                }
            }
            Body::GroupBox { card, .. } => {
                if expire_secs != 0
                    || reply_to.is_some()
                    || crate::group::MemberCard::parse(card).is_err()
                {
                    return Err(Error::Malformed);
                }
            }
            // Étapes de protocole, jamais éphémères (l'expiration ne concerne que les contenus).
            Body::WakeAddress(_) | Body::WakeClear => {
                if expire_secs != 0 || reply_to.is_some() {
                    return Err(Error::Malformed);
                }
            }
            // Présentations : étapes de protocole, jamais éphémères ni en réponse à un message.
            Body::IntroPropose { name, .. } => {
                if expire_secs != 0
                    || reply_to.is_some()
                    || name.is_empty()
                    || name.len() > MAX_INTRO_NAME_LEN
                {
                    return Err(Error::Malformed);
                }
            }
            Body::IntroReply { invitation, .. } => {
                if expire_secs != 0
                    || reply_to.is_some()
                    || invitation.len() > crate::invitation::MAX_INVITATION_LEN
                {
                    return Err(Error::Malformed);
                }
            }
            Body::IntroForward { invitation, .. } => {
                if expire_secs != 0
                    || reply_to.is_some()
                    || invitation.is_empty()
                    || invitation.len() > crate::invitation::MAX_INVITATION_LEN
                {
                    return Err(Error::Malformed);
                }
            }
            Body::Delete { .. } | Body::Receipt { .. } | Body::Noise | Body::Attachment(_) => {}
        }
        Ok(Self {
            id,
            reply_to,
            expire_secs,
            body,
        })
    }

    /// Identifiant du message.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Message auquel celui-ci répond.
    pub fn reply_to(&self) -> Option<MessageId> {
        self.reply_to
    }

    /// Durée d'expiration (0 = aucune).
    pub fn expire_secs(&self) -> u32 {
        self.expire_secs
    }

    /// Corps du message.
    pub fn body(&self) -> &Body {
        &self.body
    }

    /// Échéance d'effacement local du message, décomptée à partir de `now` (instant d'envoi chez
    /// l'expéditeur, de réception chez le destinataire) : `None` si le message n'expire pas.
    /// Saturée à `u64::MAX`.
    pub fn expires_at(&self, now: u64) -> Option<u64> {
        (self.expire_secs != 0).then(|| now.saturating_add(u64::from(self.expire_secs)))
    }

    /// Vrai pour les messages qui portent un contenu de conversation (texte, modification, pièce
    /// jointe et ses blocs) : ce sont eux que le réglage éphémère de la conversation gouverne.
    pub fn is_content(&self) -> bool {
        matches!(
            self.body,
            Body::Text(_) | Body::Edit { .. } | Body::Attachment(_) | Body::Chunk { .. }
        )
    }

    /// Encode le message en exactement [`APP_MESSAGE_LEN`] octets (effacés à la destruction).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut payload = Zeroizing::new(Vec::new());
        let kind = match &self.body {
            Body::Text(t) => {
                payload.extend_from_slice(t.as_bytes());
                KIND_TEXT
            }
            Body::Edit { target, text } => {
                payload.extend_from_slice(&target.0);
                payload.extend_from_slice(text.as_bytes());
                KIND_EDIT
            }
            Body::Delete { target } => {
                payload.extend_from_slice(&target.0);
                KIND_DELETE
            }
            Body::Receipt { target } => {
                payload.extend_from_slice(&target.0);
                KIND_RECEIPT
            }
            Body::SetEphemeral { seconds } => {
                payload.extend_from_slice(&seconds.to_be_bytes());
                KIND_EPHEMERAL
            }
            Body::ProposeEphemeral { seconds } => {
                payload.extend_from_slice(&seconds.to_be_bytes());
                KIND_PROPOSE_EPHEMERAL
            }
            Body::Noise => KIND_NOISE,
            Body::Attachment(info) => {
                payload.push(info.kind.code() | if info.view_once { ONCE_BIT } else { 0 });
                payload.extend_from_slice(&info.size.to_be_bytes());
                push_short(&mut payload, info.mime.as_bytes())?;
                push_short(&mut payload, info.name.as_deref().unwrap_or("").as_bytes())?;
                KIND_ATTACHMENT
            }
            Body::Chunk {
                attachment,
                index,
                data,
            } => {
                payload.extend_from_slice(&attachment.0);
                payload.extend_from_slice(&index.to_be_bytes());
                payload.extend_from_slice(data);
                KIND_CHUNK
            }
            Body::GroupKey(k) => {
                payload.extend_from_slice(k);
                KIND_GROUP_KEY
            }
            Body::GroupBox { leaf, seq, card } => {
                payload.extend_from_slice(&leaf.to_be_bytes());
                payload.extend_from_slice(&seq.to_be_bytes());
                payload.extend_from_slice(card);
                KIND_GROUP_BOX
            }
            Body::WakeAddress(a) => {
                payload.extend_from_slice(a.wake_id().as_bytes());
                push_short(&mut payload, a.relay().as_str().as_bytes())?;
                KIND_WAKE_ADDRESS
            }
            Body::WakeClear => KIND_WAKE_CLEAR,
            Body::IntroPropose { intro, name, host } => {
                payload.extend_from_slice(&intro.0);
                payload.push(u8::from(*host));
                payload.extend_from_slice(name.as_bytes());
                KIND_INTRO_PROPOSE
            }
            Body::IntroReply { intro, invitation } => {
                payload.extend_from_slice(&intro.0);
                payload.extend_from_slice(invitation);
                KIND_INTRO_REPLY
            }
            Body::IntroForward { intro, invitation } => {
                payload.extend_from_slice(&intro.0);
                payload.extend_from_slice(invitation);
                KIND_INTRO_FORWARD
            }
        };
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::Malformed);
        }
        let payload_len = u16::try_from(payload.len()).map_err(|_| Error::Malformed)?;

        let mut out = Zeroizing::new(Vec::with_capacity(APP_MESSAGE_LEN));
        out.push(VERSION);
        out.push(kind);
        out.push(if self.reply_to.is_some() {
            FLAG_REPLY
        } else {
            0
        });
        out.push(0);
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&self.reply_to.map(|r| r.0).unwrap_or([0; ID_LEN]));
        out.extend_from_slice(&self.expire_secs.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&payload);
        out.resize(APP_MESSAGE_LEN, 0);
        Ok(out)
    }

    /// Décode strictement un message : toute violation du format donne [`Error::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; APP_MESSAGE_LEN] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let (header, rest) = bytes.split_at(HEADER_LEN);
        let mut r = Reader(header);
        let version = r.u8()?;
        let kind = r.u8()?;
        let flags = r.u8()?;
        let reserved = r.u8()?;
        let id = MessageId(r.array()?);
        let reply_raw: [u8; ID_LEN] = r.array()?;
        let expire_secs = u32::from_be_bytes(r.array()?);
        let payload_len = usize::from(u16::from_be_bytes(r.array()?));

        if version != VERSION || reserved != 0 || flags & !FLAG_REPLY != 0 {
            return Err(Error::Malformed);
        }
        let reply_to = if flags & FLAG_REPLY != 0 {
            Some(MessageId(reply_raw))
        } else if reply_raw == [0; ID_LEN] {
            None
        } else {
            return Err(Error::Malformed);
        };
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(Error::Malformed);
        }
        let (payload, padding) = rest.split_at_checked(payload_len).ok_or(Error::Malformed)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(Error::Malformed);
        }

        let body = match kind {
            KIND_TEXT => Body::Text(text(payload)?),
            KIND_EDIT => {
                let (target, t) = payload.split_at_checked(ID_LEN).ok_or(Error::Malformed)?;
                Body::Edit {
                    target: MessageId(target.try_into().map_err(|_| Error::Malformed)?),
                    text: text(t)?,
                }
            }
            KIND_DELETE => Body::Delete {
                target: MessageId(payload.try_into().map_err(|_| Error::Malformed)?),
            },
            KIND_RECEIPT => Body::Receipt {
                target: MessageId(payload.try_into().map_err(|_| Error::Malformed)?),
            },
            KIND_EPHEMERAL => Body::SetEphemeral {
                seconds: u32::from_be_bytes(payload.try_into().map_err(|_| Error::Malformed)?),
            },
            KIND_PROPOSE_EPHEMERAL => Body::ProposeEphemeral {
                seconds: u32::from_be_bytes(payload.try_into().map_err(|_| Error::Malformed)?),
            },
            KIND_NOISE if payload.is_empty() => Body::Noise,
            KIND_ATTACHMENT => {
                let mut r = Reader(payload);
                let code = r.u8()?;
                let kind = AttachmentKind::from_code(code & !ONCE_BIT)?;
                let size = u32::from_be_bytes(r.array()?);
                let mime = std::str::from_utf8(r.short()?).map_err(|_| Error::Malformed)?;
                let name = std::str::from_utf8(r.short()?).map_err(|_| Error::Malformed)?;
                if !r.0.is_empty() {
                    return Err(Error::Malformed);
                }
                let name = if name.is_empty() { None } else { Some(name) };
                let info = AttachmentInfo::new(kind, size, mime, name)?;
                Body::Attachment(if code & ONCE_BIT == 0 {
                    info
                } else {
                    info.once()?
                })
            }
            KIND_CHUNK => {
                let mut r = Reader(payload);
                Body::Chunk {
                    attachment: MessageId(r.array()?),
                    index: u16::from_be_bytes(r.array()?),
                    data: r.0.to_vec(),
                }
            }
            KIND_GROUP_KEY => Body::GroupKey(payload.to_vec()),
            KIND_GROUP_BOX => {
                let mut r = Reader(payload);
                Body::GroupBox {
                    leaf: u32::from_be_bytes(r.array()?),
                    seq: u32::from_be_bytes(r.array()?),
                    card: r.0.to_vec(),
                }
            }
            KIND_WAKE_ADDRESS => {
                let mut r = Reader(payload);
                let wake_id = pm_proto::WakeId::from_bytes(r.array()?);
                let relay = std::str::from_utf8(r.short()?).map_err(|_| Error::Malformed)?;
                if !r.0.is_empty() {
                    return Err(Error::Malformed);
                }
                Body::WakeAddress(WakeAddress::new(RelayAddress::new(relay)?, wake_id))
            }
            KIND_WAKE_CLEAR if payload.is_empty() => Body::WakeClear,
            KIND_INTRO_PROPOSE => {
                let mut r = Reader(payload);
                let intro = IntroId(r.array()?);
                let host = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Malformed),
                };
                let name = std::str::from_utf8(r.0).map_err(|_| Error::Malformed)?;
                Body::IntroPropose {
                    intro,
                    name: name.to_owned(),
                    host,
                }
            }
            KIND_INTRO_REPLY => {
                let mut r = Reader(payload);
                Body::IntroReply {
                    intro: IntroId(r.array()?),
                    invitation: r.0.to_vec(),
                }
            }
            KIND_INTRO_FORWARD => {
                let mut r = Reader(payload);
                Body::IntroForward {
                    intro: IntroId(r.array()?),
                    invitation: r.0.to_vec(),
                }
            }
            _ => return Err(Error::Malformed),
        };
        Self::new(id, reply_to, expire_secs, body).map_err(|_| Error::Malformed)
    }
}

/// Lecteur séquentiel borné (aucune indexation directe).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    /// Champ préfixé par sa longueur (u8).
    fn short(&mut self) -> Result<&'a [u8]> {
        let n = usize::from(self.u8()?);
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_at_checked(N).ok_or(Error::Malformed)?;
        self.0 = rest;
        head.try_into().map_err(|_| Error::Malformed)
    }
}

fn push_short(out: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    out.push(u8::try_from(field.len()).map_err(|_| Error::Malformed)?);
    out.extend_from_slice(field);
    Ok(())
}

fn text(bytes: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
    check_text(s)?;
    Ok(s.to_owned())
}

fn check_text(t: &str) -> Result<()> {
    if t.is_empty() || t.len() > MAX_TEXT_LEN {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn check_expiry(secs: u32) -> Result<()> {
    if secs == 0 || (MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}
