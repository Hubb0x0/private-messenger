//! Sauvegarde chiffrée **manuelle** (B4, option A) : l'historique des conversations et les noms des
//! contacts, **aucune clé** (ni identité, ni session, ni file, ni adresse de relais). Restaurer une
//! sauvegarde rend l'historique lisible ; il faut réinviter chaque contact.
//!
//! Aucune cryptographie maison : la clé du fichier est dérivée d'une phrase **générée** (six mots de
//! la liste EFF, environ 77 bits) par Argon2id (`argon2`), et le contenu est chiffré par
//! XChaCha20-Poly1305 (`chacha20poly1305`), les deux de RustCrypto et déjà utilisés par le coffre et
//! les blobs. Le fichier quitte le téléphone : il n'est protégé ni par le keystore matériel ni par la
//! phrase du coffre, d'où une phrase tirée au hasard plutôt que choisie.
//!
//! Format du fichier (entiers big-endian) :
//! `"PMBK" | version u8 (= 1) | mémoire Argon2id u32 (Kio) | itérations u32 | voies u8 | sel 16 |
//! nonce 24 | chiffré`. L'en-tête jusqu'au sel est authentifié (données associées). Le clair est
//! `longueur u32 | contenu | zéros`, complété à une taille par paliers (64 Kio, puis doublement) pour
//! que le fichier ne révèle pas le volume exact. Lecture stricte et bornée ; fuzzée
//! (`core/fuzz/fuzz_targets/backup.rs`).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{KdfParams, SALT_LEN};
use crate::message::{APP_MESSAGE_LEN, AppMessage, Body};
use crate::session::ContactId;
use crate::store::{Store, StoredMessage};

/// Nombre de mots de la phrase de sauvegarde.
pub const PHRASE_WORDS: usize = 6;
/// Liste EFF « large » (7 776 mots, 2016, CC BY 3.0 US), un mot par ligne.
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");
const WORDLIST_LEN: u16 = 7776;

const MAGIC: &[u8; 4] = b"PMBK";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 1 + SALT_LEN;
const LEN_PREFIX: usize = 4;
/// Plus petit palier de taille du clair complété.
const MIN_PADDED_LEN: usize = 64 * 1024;
/// Taille maximale du clair complété (et donc, à l'en-tête près, du fichier).
pub const MAX_PADDED_LEN: usize = 32 * 1024 * 1024;
/// Mémoire Argon2id maximale acceptée à la lecture (un fichier hostile ne fait pas allouer plus).
const MAX_M_COST_KIB: u32 = 256 * 1024;
/// Nombre maximal de conversations dans une sauvegarde.
pub const MAX_CONVERSATIONS: usize = 1024;
/// Longueur maximale d'un nom de conversation (celle d'un nom de contact).
pub const MAX_NAME_LEN: usize = 256;
/// Taille maximale d'une pièce jointe (celle que le coffre accepte).
pub const MAX_ATTACHMENT_LEN: usize = 1 << 20;

/// Paramètres Argon2id d'un export : 128 Mio, 3 itérations, 1 voie. Plus forts que ceux du coffre : le
/// fichier peut être attaqué hors ligne, sans le keystore matériel.
pub fn export_params() -> Result<KdfParams> {
    KdfParams::new(128 * 1024, 3, 1)
}

/// Phrase de sauvegarde : six mots de la liste EFF, séparés par une espace. Effacée à la destruction.
pub struct BackupPhrase(Zeroizing<String>);

impl std::fmt::Debug for BackupPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupPhrase(<masquée>)")
    }
}

impl BackupPhrase {
    /// Tire six mots au hasard, uniformément (tirage avec rejet sur l'aléa du système).
    pub fn generate() -> Result<Self> {
        let mut phrase = Zeroizing::new(String::new());
        for i in 0..PHRASE_WORDS {
            if i > 0 {
                phrase.push(' ');
            }
            phrase.push_str(random_word()?);
        }
        Ok(Self(phrase))
    }

    /// Relit une phrase saisie : casse et espaces superflus ignorés ; exactement six mots de la liste.
    pub fn parse(typed: &str) -> Result<Self> {
        let lowered = Zeroizing::new(typed.to_lowercase());
        let mut phrase = Zeroizing::new(String::new());
        let mut count = 0usize;
        for word in lowered.split_whitespace() {
            if !WORDLIST.lines().any(|w| w == word) {
                return Err(Error::InvalidParams);
            }
            if count > 0 {
                phrase.push(' ');
            }
            phrase.push_str(word);
            count = count.saturating_add(1);
        }
        if count != PHRASE_WORDS {
            return Err(Error::InvalidParams);
        }
        Ok(Self(phrase))
    }

    /// Les six mots, à afficher une seule fois à l'utilisateur.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

fn random_word() -> Result<&'static str> {
    loop {
        let mut b = [0u8; 2];
        OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Crypto)?;
        if let Some(word) = word_of(u16::from_be_bytes(b)) {
            return Ok(word);
        }
    }
}

/// Mot désigné par un tirage de deux octets ; `None` : tirage à refaire. Au-delà du plus grand multiple
/// de 7 776 sous 65 536, la valeur est rejetée (aucun mot n'est plus probable qu'un autre).
fn word_of(v: u16) -> Option<&'static str> {
    let limit = (u16::MAX / WORDLIST_LEN).saturating_mul(WORDLIST_LEN);
    if v >= limit {
        return None;
    }
    WORDLIST
        .lines()
        .nth(usize::from(v.checked_rem(WORDLIST_LEN)?))
}

/// Message d'une conversation sauvegardée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Vrai si le message a été envoyé par l'utilisateur.
    pub outgoing: bool,
    /// Instant local (secondes Unix) de l'envoi ou de la réception.
    pub at: u64,
    /// Message.
    pub message: AppMessage,
    /// Contenu d'une pièce jointe.
    pub attachment: Option<Vec<u8>>,
}

/// Conversation sauvegardée : un nom et son historique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    /// Nom local du contact.
    pub name: String,
    /// Messages, dans l'ordre de l'historique.
    pub messages: Vec<Entry>,
}

/// Contenu d'une sauvegarde.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    /// Instant de l'export (secondes Unix).
    pub created_at: u64,
    /// Conversations.
    pub conversations: Vec<Conversation>,
}

impl Backup {
    /// Encode le contenu (clair, avant chiffrement). [`Error::InvalidParams`] si une borne est dépassée.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(&self.created_at.to_be_bytes());
        let n = u16::try_from(self.conversations.len()).map_err(|_| Error::InvalidParams)?;
        if self.conversations.len() > MAX_CONVERSATIONS {
            return Err(Error::InvalidParams);
        }
        out.extend_from_slice(&n.to_be_bytes());
        for c in &self.conversations {
            if c.name.len() > MAX_NAME_LEN {
                return Err(Error::InvalidParams);
            }
            let len = u16::try_from(c.name.len()).map_err(|_| Error::InvalidParams)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(c.name.as_bytes());
            let n = u32::try_from(c.messages.len()).map_err(|_| Error::InvalidParams)?;
            out.extend_from_slice(&n.to_be_bytes());
            for m in &c.messages {
                out.push(u8::from(m.outgoing));
                out.extend_from_slice(&m.at.to_be_bytes());
                // Message de taille fixe, sans ses zéros de fin (rétablis à la lecture).
                let encoded = m.message.encode()?;
                let used = encoded
                    .iter()
                    .rposition(|&b| b != 0)
                    .map_or(0, |last| last.saturating_add(1));
                let trimmed = encoded.get(..used).ok_or(Error::Malformed)?;
                let len = u16::try_from(trimmed.len()).map_err(|_| Error::Malformed)?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(trimmed);
                match &m.attachment {
                    None => out.push(0),
                    Some(data) => {
                        if data.len() > MAX_ATTACHMENT_LEN {
                            return Err(Error::InvalidParams);
                        }
                        out.push(1);
                        let len = u32::try_from(data.len()).map_err(|_| Error::InvalidParams)?;
                        out.extend_from_slice(&len.to_be_bytes());
                        out.extend_from_slice(data);
                    }
                }
                if out.len() > MAX_PADDED_LEN.saturating_sub(LEN_PREFIX) {
                    return Err(Error::InvalidParams);
                }
            }
        }
        Ok(out)
    }

    /// Décode un contenu produit par [`Backup::encode`] : lecture stricte et bornée (aucun octet en
    /// trop, drapeaux 0 ou 1, noms en UTF-8, messages valides et sous forme canonique).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let created_at = u64::from_be_bytes(r.array()?);
        let n = usize::from(u16::from_be_bytes(r.array()?));
        if n > MAX_CONVERSATIONS {
            return Err(Error::Malformed);
        }
        let mut conversations = Vec::new();
        for _ in 0..n {
            let len = usize::from(u16::from_be_bytes(r.array()?));
            if len > MAX_NAME_LEN {
                return Err(Error::Malformed);
            }
            let name = std::str::from_utf8(r.take(len)?).map_err(|_| Error::Malformed)?;
            let count = u32::from_be_bytes(r.array()?);
            let mut messages = Vec::new();
            for _ in 0..count {
                let outgoing = r.flag()?;
                let at = u64::from_be_bytes(r.array()?);
                let len = usize::from(u16::from_be_bytes(r.array()?));
                let trimmed = r.take(len)?;
                // Forme canonique : pas de zéro de fin, taille au plus celle d'un message.
                if len > APP_MESSAGE_LEN || trimmed.last() == Some(&0) {
                    return Err(Error::Malformed);
                }
                let mut padded = Zeroizing::new(vec![0u8; APP_MESSAGE_LEN]);
                padded
                    .get_mut(..len)
                    .ok_or(Error::Malformed)?
                    .copy_from_slice(trimmed);
                let message = AppMessage::decode(&padded).map_err(|_| Error::Malformed)?;
                let attachment = if r.flag()? {
                    let len = usize::try_from(u32::from_be_bytes(r.array()?))
                        .map_err(|_| Error::Malformed)?;
                    if len > MAX_ATTACHMENT_LEN {
                        return Err(Error::Malformed);
                    }
                    Some(r.take(len)?.to_vec())
                } else {
                    None
                };
                messages.push(Entry {
                    outgoing,
                    at,
                    message,
                    attachment,
                });
            }
            conversations.push(Conversation {
                name: name.to_owned(),
                messages,
            });
        }
        if !r.0.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            created_at,
            conversations,
        })
    }

    /// Chiffre la sauvegarde pour la phrase donnée. [`Error::InvalidParams`] si elle dépasse
    /// [`MAX_PADDED_LEN`] (à exporter alors sans pièces jointes).
    pub fn seal(&self, phrase: &BackupPhrase, params: KdfParams) -> Result<Vec<u8>> {
        let body = self.encode()?;
        let needed = body.len().saturating_add(LEN_PREFIX);
        let mut padded_len = MIN_PADDED_LEN;
        while padded_len < needed {
            padded_len = padded_len.saturating_mul(2);
        }
        if padded_len > MAX_PADDED_LEN {
            return Err(Error::InvalidParams);
        }
        let mut plain = Zeroizing::new(vec![0u8; padded_len]);
        let len = u32::try_from(body.len()).map_err(|_| Error::InvalidParams)?;
        plain
            .get_mut(..LEN_PREFIX)
            .ok_or(Error::Malformed)?
            .copy_from_slice(&len.to_be_bytes());
        plain
            .get_mut(LEN_PREFIX..needed)
            .ok_or(Error::Malformed)?
            .copy_from_slice(&body);

        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.try_fill_bytes(&mut salt).map_err(|_| Error::Crypto)?;
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let mut out = Vec::with_capacity(
            HEADER_LEN
                .saturating_add(NONCE_LEN)
                .saturating_add(padded_len)
                .saturating_add(TAG_LEN),
        );
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&params.m_cost_kib().to_be_bytes());
        out.extend_from_slice(&params.t_cost().to_be_bytes());
        out.push(params.p_cost());
        out.extend_from_slice(&salt);
        let key = derive_key(phrase, &salt, params)?;
        let sealed = XChaCha20Poly1305::new((&*key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &out,
                },
            )
            .map_err(|_| Error::Crypto)?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Ouvre un fichier de sauvegarde. Mauvaise phrase ou fichier altéré : [`Error::Decryption`] ;
    /// fichier qui n'est pas une sauvegarde, version inconnue, taille ou paramètres hors bornes :
    /// [`Error::Malformed`].
    pub fn open(file: &[u8], phrase: &BackupPhrase) -> Result<Self> {
        let max_file = HEADER_LEN
            .saturating_add(NONCE_LEN)
            .saturating_add(MAX_PADDED_LEN)
            .saturating_add(TAG_LEN);
        if file.len() > max_file {
            return Err(Error::Malformed);
        }
        let (header, rest) = file.split_at_checked(HEADER_LEN).ok_or(Error::Malformed)?;
        let mut r = Reader(header);
        if r.take(MAGIC.len())? != MAGIC || r.array::<1>()? != [VERSION] {
            return Err(Error::Malformed);
        }
        let m_cost = u32::from_be_bytes(r.array()?);
        let t_cost = u32::from_be_bytes(r.array()?);
        let [p_cost] = r.array::<1>()?;
        let salt: [u8; SALT_LEN] = r.array()?;
        if m_cost > MAX_M_COST_KIB {
            return Err(Error::Malformed);
        }
        let params = KdfParams::new(m_cost, t_cost, p_cost).map_err(|_| Error::Malformed)?;
        let (nonce, sealed) = rest.split_at_checked(NONCE_LEN).ok_or(Error::Malformed)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Malformed)?;
        // Taille du clair : un des paliers, rien d'autre.
        let padded_len = sealed.len().checked_sub(TAG_LEN).ok_or(Error::Malformed)?;
        if !(MIN_PADDED_LEN..=MAX_PADDED_LEN).contains(&padded_len) || !padded_len.is_power_of_two()
        {
            return Err(Error::Malformed);
        }
        let key = derive_key(phrase, &salt, params)?;
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new((&*key).into())
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: sealed,
                        aad: header,
                    },
                )
                .map_err(|_| Error::Decryption)?,
        );
        let mut r = Reader(&plain);
        let len = usize::try_from(u32::from_be_bytes(r.array()?)).map_err(|_| Error::Malformed)?;
        let body = r.take(len)?;
        if r.0.iter().any(|&b| b != 0) {
            return Err(Error::Malformed);
        }
        Self::decode(body)
    }
}

/// Vrai si un message a sa place dans une sauvegarde : un texte ou une pièce jointe **durable**. Les
/// messages éphémères et les pièces jointes à vue unique n'y entrent jamais (un fichier exporté ne doit
/// pas leur survivre), pas plus que les messages de service.
fn is_archivable(message: &AppMessage) -> bool {
    if message.expire_secs() != 0 {
        return false;
    }
    match message.body() {
        Body::Text(_) => true,
        Body::Attachment(info) => !info.view_once(),
        _ => false,
    }
}

/// Rassemble le contenu d'une sauvegarde : l'historique durable des conversations données (identifiant
/// et nom local), avec ou sans le contenu des pièces jointes. Aucune clé n'est lue.
pub fn collect(
    store: &Store,
    conversations: &[(ContactId, String)],
    with_attachments: bool,
    now: u64,
) -> Result<Backup> {
    let mut out = Vec::new();
    for (contact, name) in conversations {
        let messages: Vec<Entry> = store
            .messages(contact, now)?
            .into_iter()
            .filter(|m| m.expires_at.is_none() && is_archivable(&m.message))
            .map(|m| Entry {
                outgoing: m.outgoing,
                at: m.at,
                message: m.message,
                attachment: m.attachment.filter(|_| with_attachments),
            })
            .collect();
        if !messages.is_empty() {
            out.push(Conversation {
                name: name.clone(),
                messages,
            });
        }
    }
    Ok(Backup {
        created_at: now,
        conversations: out,
    })
}

/// Restaure une sauvegarde dans le coffre, sous forme de **conversations archivées** en lecture seule
/// (voir [`Store::archives`]) : aucune clé, aucun contact, aucune file n'est créé. Tout ou rien.
/// Renvoie le nombre de conversations restaurées.
pub fn restore(store: &Store, backup: &Backup) -> Result<usize> {
    store.atomically(|| {
        let mut restored = 0usize;
        for c in &backup.conversations {
            let entries: Vec<&Entry> = c
                .messages
                .iter()
                .filter(|m| is_archivable(&m.message))
                .collect();
            if entries.is_empty() {
                continue;
            }
            let id = ContactId::random()?;
            store.save_archive(&id, &c.name)?;
            for m in entries {
                store.save_message(&StoredMessage {
                    contact: id.clone(),
                    outgoing: m.outgoing,
                    at: m.at,
                    expires_at: None,
                    message: m.message.clone(),
                    attachment: m.attachment.clone(),
                })?;
            }
            restored = restored.saturating_add(1);
        }
        Ok(restored)
    })
}

fn derive_key(
    phrase: &BackupPhrase,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let argon_params = Params::new(
        params.m_cost_kib(),
        params.t_cost(),
        u32::from(params.p_cost()),
        Some(KEY_LEN),
    )
    .map_err(|_| Error::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(phrase.expose().as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

/// Lecteur séquentiel borné (aucune indexation directe).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }

    fn flag(&mut self) -> Result<bool> {
        match self.array::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Error::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Tirage uniforme (mutants survivants) : 8 tours complets de la liste sont acceptés, le reste est
    /// rejeté.
    #[test]
    fn every_word_is_drawn_from_exactly_eight_values() {
        let mut hits = std::collections::BTreeMap::new();
        let words: Vec<&str> = WORDLIST.lines().collect();
        // Un tour sur la première, la dernière et une valeur intérieure, à chaque multiple.
        for turn in 0u16..8 {
            for offset in [0u16, 1, 4_321, 7_775] {
                let v = turn.saturating_mul(7_776).saturating_add(offset);
                let word = word_of(v).unwrap();
                assert_eq!(Some(&word), words.get(usize::from(offset)));
                let n: &mut u32 = hits.entry(word).or_default();
                *n = n.saturating_add(1);
            }
        }
        assert!(hits.values().all(|n| *n == 8));
        // 8 × 7 776 = 62 208 : première valeur rejetée.
        for v in [62_208u16, 62_209, 65_535] {
            assert_eq!(word_of(v), None, "{v}");
        }
    }
}
