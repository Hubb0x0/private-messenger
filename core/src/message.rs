//! Message applicatif : sérialisation stricte, versionnée et de taille fixe.
//!
//! Chaque message encodé fait exactement [`APP_MESSAGE_LEN`] octets, quel que soit son contenu : une fois
//! chiffré, sa taille ne révèle rien. Disposition (entiers big-endian) :
//!
//! | octets | champ |
//! |---|---|
//! | 0 | version (= 1) |
//! | 1 | type : 1 texte, 2 pièce jointe (réservé), 3 modification, 4 suppression, 5 accusé, 6 éphémère, 7 factice |
//! | 2 | drapeaux : bit 0 = `reply_to` présent ; autres bits nuls |
//! | 3 | réservé (zéro) |
//! | 4..20 | identifiant du message |
//! | 20..36 | `reply_to` (zéros si absent) |
//! | 36..40 | expiration en secondes (0 ou 300 à 2 419 200) |
//! | 40..42 | longueur de la charge utile |
//! | 42.. | charge utile, puis zéros jusqu'à la fin |
//!
//! Charge utile selon le type : texte = UTF-8 non vide ; modification = cible (16 o) + texte UTF-8 non vide ;
//! suppression / accusé = cible (16 o) ; éphémère = durée u32 (0 = désactivé) ; factice = vide.

use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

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
    /// Message factice (bruit de trafic), jeté à la réception.
    Noise,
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
            Body::Delete { .. } | Body::Receipt { .. } | Body::Noise => {}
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
            Body::Noise => KIND_NOISE,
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
            KIND_NOISE if payload.is_empty() => Body::Noise,
            // 2 (pièce jointe) : réservé, refusé tant que la tâche 15 ne l'a pas implémenté.
            _ => return Err(Error::Malformed),
        };
        Self::new(id, reply_to, expire_secs, body).map_err(|_| Error::Malformed)
    }
}

/// Lecteur séquentiel borné (aucune indexation directe).
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_at_checked(N).ok_or(Error::Malformed)?;
        self.0 = rest;
        head.try_into().map_err(|_| Error::Malformed)
    }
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
