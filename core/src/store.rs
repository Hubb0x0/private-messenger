//! Coffre local chiffré : en-tête de paramètres + base SQLCipher.
//!
//! Disposition d'un coffre (un dossier) :
//! - `vault.params` : en-tête **non secret** de 32 octets (paramètres Argon2id et sel) ;
//! - `vault.db` : base SQLCipher chiffrée avec la clé brute issue de [`derive_storage_key`].
//!
//! Format de `vault.params` (entiers big-endian) :
//!
//! | octets | champ |
//! |---|---|
//! | 0..4 | magie `PMVP` |
//! | 4 | version (= 1) |
//! | 5 | parallélisme Argon2id |
//! | 6..8 | réservé (zéros) |
//! | 8..12 | mémoire Argon2id (Kio) |
//! | 12..16 | itérations Argon2id |
//! | 16..32 | sel |

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use rand::TryRngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, ErrorCode, OptionalExtension};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::group::GroupId;
use crate::keys::{KdfParams, SALT_LEN, derive_storage_key};
use crate::message::{AppMessage, Body, MessageId};
use crate::session::{CONTACT_ID_LEN, ContactId};

// Le schéma fixe la taille des identifiants stockés.
const _: () = assert!(CONTACT_ID_LEN == 16);
use crate::secrets::{DeviceSecret, Identity, Passphrase, StorageKey};

/// Nom du fichier d'en-tête du coffre.
pub const PARAMS_FILE: &str = "vault.params";
/// Nom du fichier de base chiffrée.
pub const DB_FILE: &str = "vault.db";

const MAGIC: &[u8; 4] = b"PMVP";
const PARAMS_VERSION: u8 = 1;
const PARAMS_LEN: usize = 32;
const SCHEMA_VERSION: i64 = 7;
/// Longueur maximale d'un nom de préférence.
pub const MAX_PREF_NAME_LEN: usize = 64;
/// Longueur maximale d'une valeur de préférence.
pub const MAX_PREF_VALUE_LEN: usize = 1024;
const PRAGMA_KEY_CAPACITY: usize = 96;

/// En-tête du coffre : paramètres de dérivation et sel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultParams {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
}

impl VaultParams {
    /// Construit un en-tête.
    pub fn new(kdf: KdfParams, salt: [u8; SALT_LEN]) -> Self {
        Self { kdf, salt }
    }

    /// Sérialise l'en-tête (32 octets).
    pub fn to_bytes(&self) -> [u8; PARAMS_LEN] {
        let mut out = [0u8; PARAMS_LEN];
        let (magic, rest) = out.split_at_mut(4);
        magic.copy_from_slice(MAGIC);
        let (head, rest) = rest.split_at_mut(4);
        head.copy_from_slice(&[PARAMS_VERSION, self.kdf.p_cost(), 0, 0]);
        let (m, rest) = rest.split_at_mut(4);
        m.copy_from_slice(&self.kdf.m_cost_kib().to_be_bytes());
        let (t, salt) = rest.split_at_mut(4);
        t.copy_from_slice(&self.kdf.t_cost().to_be_bytes());
        salt.copy_from_slice(&self.salt);
        out
    }

    /// Analyse stricte : longueur exacte, magie, version, octets réservés nuls, paramètres bornés.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; PARAMS_LEN] = bytes.try_into().map_err(|_| Error::InvalidParams)?;
        let (magic, rest) = bytes.split_at(4);
        let (head, rest) = rest.split_at(4);
        let (m, rest) = rest.split_at(4);
        let (t, salt) = rest.split_at(4);
        let [version, p_cost, r0, r1] =
            <[u8; 4]>::try_from(head).map_err(|_| Error::InvalidParams)?;
        if magic != MAGIC || version != PARAMS_VERSION || r0 != 0 || r1 != 0 {
            return Err(Error::InvalidParams);
        }
        let m = u32::from_be_bytes(m.try_into().map_err(|_| Error::InvalidParams)?);
        let t = u32::from_be_bytes(t.try_into().map_err(|_| Error::InvalidParams)?);
        let salt: [u8; SALT_LEN] = salt.try_into().map_err(|_| Error::InvalidParams)?;
        Ok(Self {
            kdf: KdfParams::new(m, t, p_cost)?,
            salt,
        })
    }
}

/// Message de l'historique local d'une conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    /// Contact de la conversation.
    pub contact: ContactId,
    /// Vrai si le message a été envoyé par l'utilisateur.
    pub outgoing: bool,
    /// Instant local (secondes Unix) de l'envoi ou de la réception.
    pub at: u64,
    /// Échéance d'effacement (voir [`AppMessage::expires_at`]) ; `None` pour un message durable.
    pub expires_at: Option<u64>,
    /// Message.
    pub message: AppMessage,
    /// Contenu d'une pièce jointe reçue ou envoyée.
    pub attachment: Option<Vec<u8>>,
}

/// Message de l'historique d'un groupe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredGroupMessage {
    /// Groupe.
    pub group: GroupId,
    /// Vrai si le message a été envoyé par l'utilisateur.
    pub outgoing: bool,
    /// Nom affiché par l'expéditeur au moment de la réception (choisi par lui, non vérifié) ; vide pour
    /// un message envoyé par l'utilisateur.
    pub sender: String,
    /// Instant local (secondes Unix) de l'envoi ou de la réception.
    pub at: u64,
    /// Échéance d'effacement ; `None` pour un message durable.
    pub expires_at: Option<u64>,
    /// Message.
    pub message: AppMessage,
    /// Contenu d'une photo ou d'un vocal.
    pub attachment: Option<Vec<u8>>,
}

/// Longueur maximale conservée du nom d'un expéditeur de groupe (octets).
const MAX_SENDER_NAME: usize = 256;

/// Ligne d'un message avec sa pièce jointe : rang, message encodé, contenu.
type AttachmentRow = (i64, Zeroizing<Vec<u8>>, Option<Vec<u8>>);

/// Taille maximale d'une pièce jointe conservée (garde-fou de lecture).
const MAX_STORED_ATTACHMENT: usize = 1 << 20;
/// Nombre maximal de conversations archivées (restaurées d'une sauvegarde).
pub const MAX_ARCHIVES: usize = 1024;
const _: () = assert!(crate::message::MAX_ATTACHMENT_LEN == 1 << 20);

/// Coffre local ouvert.
pub struct Store {
    conn: Connection,
    /// Coffre à deux emplacements : son dossier, dont les dates sont neutralisées. Déclaré après `conn` :
    /// libéré après la fermeture de la base.
    dir: Option<Dates>,
}

/// Neutralise les dates du dossier quand le coffre se ferme.
struct Dates(std::path::PathBuf);

impl Drop for Dates {
    fn drop(&mut self) {
        crate::slots::times(&self.0);
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(<ouvert>)")
    }
}

impl Store {
    /// Crée un nouveau coffre dans `dir` (qui doit exister) et y génère l'identité de l'utilisateur.
    pub fn create(
        dir: &Path,
        passphrase: &Passphrase,
        device: &DeviceSecret,
        kdf: KdfParams,
    ) -> Result<Self> {
        let db_path = dir.join(DB_FILE);
        if db_path.exists() {
            return Err(Error::AlreadyExists);
        }
        let mut salt = [0u8; SALT_LEN];
        OsRng.try_fill_bytes(&mut salt).map_err(|_| Error::Crypto)?;
        let params = VaultParams::new(kdf, salt);
        let params_path = dir.join(PARAMS_FILE);
        write_new_private_file(&params_path, &params.to_bytes())?;

        let result = (|| {
            let key = derive_storage_key(passphrase, &params.salt, device, kdf)?;
            let conn = open_encrypted(&db_path, &key)?;
            restrict_permissions(&db_path)?;
            let store = Self { conn, dir: None };
            store.initialize()?;
            Ok(store)
        })();
        if result.is_err() {
            // Pas de coffre à moitié créé.
            let _ = std::fs::remove_file(&db_path);
            let _ = std::fs::remove_file(&params_path);
        }
        result
    }

    /// Ouvre un coffre existant. Toute erreur de phrase de passe ou de secret d'appareil donne
    /// [`Error::WrongCredentials`].
    pub fn open(dir: &Path, passphrase: &Passphrase, device: &DeviceSecret) -> Result<Self> {
        let db_path = dir.join(DB_FILE);
        let raw = read_bounded(&dir.join(PARAMS_FILE), PARAMS_LEN)?;
        let params = VaultParams::parse(&raw)?;
        if !db_path.exists() {
            return Err(Error::NotFound);
        }
        let key = derive_storage_key(passphrase, &params.salt, device, params.kdf)?;
        let conn = open_encrypted(&db_path, &key)?;
        let store = Self { conn, dir: None };
        store.upgraded()
    }

    /// Ouvre la base d'un emplacement (`crate::slots`), limitée à `pages` pages.
    pub(crate) fn at(path: &Path, key: &StorageKey, pages: u32, dir: &Path) -> Result<Self> {
        let conn = open_encrypted(path, key)?;
        conn.execute_batch(&format!("PRAGMA max_page_count = {pages};"))?;
        Ok(Self {
            conn,
            dir: Some(Dates(dir.to_path_buf())),
        })
    }

    /// Schéma et identité d'un coffre neuf.
    pub(crate) fn initialize(&self) -> Result<()> {
        self.init_schema()?;
        self.generate_identity()
    }

    /// Étend le fichier à exactement `pages` pages, toutes chiffrées, puis les rend libres : le fichier ne
    /// change plus de taille ensuite (jamais de `VACUUM`).
    pub(crate) fn reserve(&self, pages: u32) -> Result<()> {
        let full = |r: rusqlite::Result<usize>| match r {
            Ok(_) => Ok(false),
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::DiskFull => Ok(true),
            Err(_) => Err(Error::Storage),
        };
        self.conn.execute_batch(
            "PRAGMA synchronous = OFF; CREATE TABLE IF NOT EXISTS filler (b BLOB);",
        )?;
        for size in [1 << 20, 64 << 10, 4000_i64] {
            while !full(
                self.conn
                    .execute("INSERT INTO filler VALUES (zeroblob(?1))", [size]),
            )? {}
        }
        // Une table vide occupe exactement une page : les dernières pages sont prises une à une.
        let mut extra = 0u32;
        while self.page_count()? < pages {
            if full(
                self.conn
                    .execute(&format!("CREATE TABLE filler_{extra} (b)"), []),
            )? {
                break;
            }
            extra = extra.saturating_add(1);
        }
        let mut drops = String::from("BEGIN; DROP TABLE filler;");
        for i in 0..extra {
            drops.push_str(&format!("DROP TABLE filler_{i};"));
        }
        drops.push_str("COMMIT; PRAGMA synchronous = FULL;");
        self.conn.execute_batch(&drops)?;
        if self.page_count()? != pages {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn page_count(&self) -> Result<u32> {
        Ok(self.conn.query_row("PRAGMA page_count", [], |r| r.get(0))?)
    }

    /// Place encore libre dans un coffre de taille fixe (octets) ; sans limite pour l'ancienne disposition.
    pub fn free_bytes(&self) -> Result<u64> {
        if self.dir.is_none() {
            return Ok(u64::MAX);
        }
        let free: u32 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        Ok(u64::from(free).saturating_mul(crate::slots::PAGE))
    }

    /// Place prise par les textes reçus d'un contact (majorée : lignes et pages entamées).
    pub fn received_text_bytes(&self, contact: &ContactId) -> Result<u64> {
        self.text_bytes("messages WHERE contact = ?1", [&contact.as_bytes()[..]])
    }

    /// [`Store::received_text_bytes`] pour un groupe, ou pour tous.
    pub fn received_group_text_bytes(&self, group: Option<&GroupId>) -> Result<u64> {
        match group {
            Some(g) => self.text_bytes("group_messages WHERE grp = ?1", [&g.as_bytes()[..]]),
            None => self.text_bytes("group_messages WHERE 1", []),
        }
    }

    fn text_bytes(&self, what: &str, params: impl rusqlite::Params) -> Result<u64> {
        let sql = format!(
            "SELECT coalesce(sum(length(body) + min(length(body), 4096) + 128), 0)
             FROM {what} AND outgoing = 0"
        );
        let n: i64 = self.conn.query_row(&sql, params, |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Neutralise les dates des fichiers après des écritures (coffre à deux emplacements).
    pub fn settle(&self) {
        if let Some(d) = &self.dir {
            crate::slots::times(&d.0);
        }
    }

    /// Applique les changements de schéma.
    pub(crate) fn upgraded(self) -> Result<Self> {
        let store = self;
        let mut version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version == 2 {
            store.migrate_to_v3()?;
            version = 3;
        }
        if version == 3 {
            store.migrate_to_v4()?;
            version = 4;
        }
        if version == 4 {
            store.migrate_to_v5()?;
            version = 5;
        }
        if version == 5 {
            store.migrate_to_v6()?;
            version = 6;
        }
        if version == 6 {
            store.migrate_to_v7()?;
            version = 7;
        }
        if version != SCHEMA_VERSION {
            return Err(Error::Corrupted);
        }
        Ok(store)
    }

    /// Identité de l'utilisateur (ses octets ne sortent jamais du crate).
    pub fn identity(&self) -> Result<Identity> {
        let blob: Option<Zeroizing<Vec<u8>>> = self
            .conn
            .query_row("SELECT key_pair FROM identity WHERE id = 1", [], |r| {
                r.get::<_, Vec<u8>>(0).map(Zeroizing::new)
            })
            .optional()?;
        let blob = blob.ok_or(Error::Corrupted)?;
        Identity::from_serialized(&blob)
    }

    /// Ajoute un message à l'historique (ordre d'insertion conservé).
    pub fn save_message(&self, m: &StoredMessage) -> Result<()> {
        if m.attachment
            .as_ref()
            .is_some_and(|a| a.len() > MAX_STORED_ATTACHMENT)
        {
            return Err(Error::InvalidParams);
        }
        let body = m.message.encode()?;
        self.conn.execute(
            "INSERT INTO messages (contact, id, outgoing, at, expires_at, body, attachment)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                &m.contact.as_bytes()[..],
                &m.message.id().as_bytes()[..],
                m.outgoing,
                to_sql_time(m.at),
                m.expires_at.map(to_sql_time),
                &body[..],
                m.attachment.as_deref(),
            ],
        )?;
        Ok(())
    }

    /// Historique d'une conversation, dans l'ordre d'insertion. Un message échu à `now` n'est jamais
    /// rendu, même s'il n'a pas encore été purgé.
    pub fn messages(&self, contact: &ContactId, now: u64) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT outgoing, at, expires_at, body, attachment FROM messages
             WHERE contact = ?1 AND (expires_at IS NULL OR expires_at > ?2)
             ORDER BY seq",
        )?;
        let rows = stmt.query_map(
            rusqlite::params![&contact.as_bytes()[..], to_sql_time(now)],
            |r| {
                Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    Zeroizing::new(r.get::<_, Vec<u8>>(3)?),
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (outgoing, at, expires_at, body, attachment) = row?;
            if attachment
                .as_ref()
                .is_some_and(|a| a.len() > MAX_STORED_ATTACHMENT)
            {
                return Err(Error::Corrupted);
            }
            out.push(StoredMessage {
                contact: contact.clone(),
                outgoing,
                at: from_sql_time(at)?,
                expires_at: expires_at.map(from_sql_time).transpose()?,
                message: AppMessage::decode(&body).map_err(|_| Error::Corrupted)?,
                attachment,
            });
        }
        Ok(out)
    }

    /// Remplace le texte d'un message de l'historique (modification). Seuls les messages texte de la
    /// conversation **et du même auteur** (`outgoing`) sont modifiables : un contact ne peut modifier que
    /// ses propres messages. Le message garde son identifiant, sa réponse et son échéance. Renvoie vrai si
    /// un message a été modifié.
    pub fn edit_message(
        &self,
        contact: &ContactId,
        target: &MessageId,
        outgoing: bool,
        text: &str,
    ) -> Result<bool> {
        let row: Option<(i64, Zeroizing<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT seq, body FROM messages WHERE contact = ?1 AND id = ?2 AND outgoing = ?3",
                rusqlite::params![&contact.as_bytes()[..], &target.as_bytes()[..], outgoing],
                |r| Ok((r.get(0)?, Zeroizing::new(r.get::<_, Vec<u8>>(1)?))),
            )
            .optional()?;
        let Some((seq, body)) = row else {
            return Ok(false);
        };
        let old = AppMessage::decode(&body).map_err(|_| Error::Corrupted)?;
        if !matches!(old.body(), Body::Text(_)) {
            return Ok(false);
        }
        let new = AppMessage::new(
            old.id(),
            old.reply_to(),
            old.expire_secs(),
            Body::Text(text.to_owned()),
        )?;
        self.conn.execute(
            "UPDATE messages SET body = ?1 WHERE seq = ?2",
            rusqlite::params![&new.encode()?[..], seq],
        )?;
        Ok(true)
    }

    /// Efface définitivement un message (et sa pièce jointe) de l'historique : suppression pour tous.
    /// Même règle d'auteur que [`Store::edit_message`]. Renvoie vrai si un message a été effacé.
    pub fn delete_message(
        &self,
        contact: &ContactId,
        target: &MessageId,
        outgoing: bool,
    ) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM messages WHERE contact = ?1 AND id = ?2 AND outgoing = ?3",
            rusqlite::params![&contact.as_bytes()[..], &target.as_bytes()[..], outgoing],
        )?;
        Ok(n > 0)
    }

    /// Rend **une seule fois** le contenu d'une pièce jointe reçue à vue unique, et l'efface du coffre
    /// (`secure_delete`) dans la même transaction, avant de le rendre : `None` si le message n'existe pas,
    /// n'est pas une pièce jointe reçue à vue unique, est échu à `now`, ou a déjà été ouvert. Le message
    /// reste dans l'historique, sans contenu.
    pub fn take_attachment(
        &self,
        contact: &ContactId,
        target: &MessageId,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.take_once("messages", "contact", contact.as_bytes(), target, now)
    }

    /// [`Store::take_attachment`] pour une photo ou un vocal reçu dans un groupe.
    pub fn take_group_attachment(
        &self,
        group: &GroupId,
        target: &MessageId,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.take_once("group_messages", "grp", group.as_bytes(), target, now)
    }

    /// `table` et `owner` : noms fixes du schéma, jamais une valeur reçue.
    fn take_once(
        &self,
        table: &'static str,
        owner: &'static str,
        key: &[u8; 16],
        target: &MessageId,
        now: u64,
    ) -> Result<Option<Vec<u8>>> {
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<AttachmentRow> = tx
            .query_row(
                &format!(
                    "SELECT seq, body, attachment FROM {table}
                 WHERE {owner} = ?1 AND id = ?2 AND outgoing = 0
                   AND (expires_at IS NULL OR expires_at > ?3)"
                ),
                rusqlite::params![&key[..], &target.as_bytes()[..], to_sql_time(now)],
                |r| {
                    Ok((
                        r.get(0)?,
                        Zeroizing::new(r.get::<_, Vec<u8>>(1)?),
                        r.get(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((seq, body, Some(data))) = row else {
            return Ok(None);
        };
        let message = AppMessage::decode(&body).map_err(|_| Error::Corrupted)?;
        if !matches!(message.body(), Body::Attachment(info) if info.view_once()) {
            return Ok(None);
        }
        tx.execute(
            &format!("UPDATE {table} SET attachment = NULL WHERE seq = ?1"),
            [seq],
        )?;
        tx.commit()?;
        Ok(Some(data))
    }

    /// Efface définitivement (`secure_delete`) les messages et pièces jointes échus à `now`. Renvoie le
    /// nombre de messages effacés.
    pub fn purge_expired(&self, now: u64) -> Result<usize> {
        let direct = self.conn.execute(
            "DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            [to_sql_time(now)],
        )?;
        let groups = self.conn.execute(
            "DELETE FROM group_messages WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            [to_sql_time(now)],
        )?;
        Ok(direct.saturating_add(groups))
    }

    /// Efface tout l'historique d'une conversation. Renvoie le nombre de messages effacés.
    pub fn delete_conversation(&self, contact: &ContactId) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM messages WHERE contact = ?1",
            [&contact.as_bytes()[..]],
        )?)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE identity (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 key_pair BLOB NOT NULL
             );
             CREATE TABLE messages (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 contact BLOB NOT NULL CHECK (length(contact) = 16),
                 id BLOB NOT NULL CHECK (length(id) = 16),
                 outgoing INTEGER NOT NULL,
                 at INTEGER NOT NULL,
                 expires_at INTEGER,
                 body BLOB NOT NULL,
                 attachment BLOB
             );
             CREATE INDEX messages_contact ON messages (contact, seq);
             CREATE INDEX messages_expiry ON messages (expires_at) WHERE expires_at IS NOT NULL;
             PRAGMA user_version = 2;
             COMMIT;",
        )?;
        self.migrate_to_v3()?;
        self.migrate_to_v4()?;
        self.migrate_to_v5()?;
        self.migrate_to_v6()?;
        self.migrate_to_v7()
    }

    /// Version 7 : durée éphémère et contenu des photos et vocaux dans l'historique des groupes.
    fn migrate_to_v7(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             ALTER TABLE group_messages ADD COLUMN expires_at INTEGER;
             ALTER TABLE group_messages ADD COLUMN attachment BLOB;
             CREATE INDEX group_messages_expiry ON group_messages (expires_at)
                 WHERE expires_at IS NOT NULL;
             PRAGMA user_version = 7;
             COMMIT;",
        )?;
        Ok(())
    }

    /// Version 6 (B4) : conversations archivées, restaurées d'une sauvegarde. Leur historique est dans
    /// `messages`, sous l'identifiant de l'archive ; elles n'ont ni clé ni file.
    fn migrate_to_v6(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE archives (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
                 name TEXT NOT NULL CHECK (length(name) <= 256)
             );
             PRAGMA user_version = 6;
             COMMIT;",
        )?;
        Ok(())
    }

    /// Enregistre une conversation archivée (au plus [`MAX_ARCHIVES`]).
    pub fn save_archive(&self, id: &ContactId, name: &str) -> Result<()> {
        if name.len() > MAX_SENDER_NAME {
            return Err(Error::InvalidParams);
        }
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM archives", [], |r| r.get(0))?;
        if usize::try_from(count).map_err(|_| Error::Corrupted)? >= MAX_ARCHIVES {
            return Err(Error::InvalidParams);
        }
        self.conn.execute(
            "INSERT INTO archives (id, name) VALUES (?1, ?2)",
            rusqlite::params![&id.as_bytes()[..], name],
        )?;
        Ok(())
    }

    /// Conversations archivées (identifiant, nom), dans l'ordre de restauration.
    pub fn archives(&self) -> Result<Vec<(ContactId, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name FROM archives ORDER BY seq")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name) = row?;
            let id: [u8; 16] = id.try_into().map_err(|_| Error::Corrupted)?;
            out.push((ContactId::from_bytes(id), name));
        }
        Ok(out)
    }

    /// Efface définitivement une conversation archivée et son historique. [`Error::NotFound`] si
    /// l'identifiant n'est pas celui d'une archive (un contact ne s'efface pas par ce chemin).
    pub fn delete_archive(&self, id: &ContactId) -> Result<()> {
        self.atomically(|| {
            let n = self
                .conn
                .execute("DELETE FROM archives WHERE id = ?1", [&id.as_bytes()[..]])?;
            if n == 0 {
                return Err(Error::NotFound);
            }
            self.delete_conversation(id)?;
            Ok(())
        })
    }

    /// Version 5 (partie 4) : historique des groupes. Le nom de l'expéditeur est celui qu'il affichait
    /// au moment de la réception (un indice de membre peut être réattribué après un retrait).
    fn migrate_to_v5(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE group_messages (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 grp BLOB NOT NULL CHECK (length(grp) = 16),
                 id BLOB NOT NULL CHECK (length(id) = 16),
                 outgoing INTEGER NOT NULL,
                 sender TEXT NOT NULL CHECK (length(sender) <= 256),
                 at INTEGER NOT NULL,
                 body BLOB NOT NULL
             );
             CREATE INDEX group_messages_grp ON group_messages (grp, seq);
             PRAGMA user_version = 5;
             COMMIT;",
        )?;
        Ok(())
    }

    /// Ajoute un message à l'historique d'un groupe (ordre d'insertion conservé).
    pub fn save_group_message(&self, m: &StoredGroupMessage) -> Result<()> {
        let too_large = |a: &Vec<u8>| a.len() > MAX_STORED_ATTACHMENT;
        if m.sender.len() > MAX_SENDER_NAME || m.attachment.as_ref().is_some_and(too_large) {
            return Err(Error::InvalidParams);
        }
        let body = m.message.encode()?;
        self.conn.execute(
            "INSERT INTO group_messages (grp, id, outgoing, sender, at, body, expires_at, attachment)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                &m.group.as_bytes()[..],
                &m.message.id().as_bytes()[..],
                m.outgoing,
                &m.sender,
                to_sql_time(m.at),
                &body[..],
                m.expires_at.map(to_sql_time),
                m.attachment.as_deref(),
            ],
        )?;
        Ok(())
    }

    /// Vrai si l'historique du groupe contient déjà un message de cet identifiant (l'expéditeur choisit le
    /// sien : un second message du même nom n'entre pas).
    pub fn has_group_message(&self, group: &GroupId, id: &MessageId) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM group_messages WHERE grp = ?1 AND id = ?2)",
            rusqlite::params![&group.as_bytes()[..], &id.as_bytes()[..]],
            |r| r.get(0),
        )?)
    }

    /// Historique d'un groupe, dans l'ordre d'insertion. Un message échu à `now` n'est jamais rendu,
    /// même s'il n'a pas encore été purgé.
    pub fn group_messages(&self, group: &GroupId, now: u64) -> Result<Vec<StoredGroupMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT outgoing, sender, at, body, expires_at, attachment FROM group_messages
             WHERE grp = ?1 AND (expires_at IS NULL OR expires_at > ?2) ORDER BY seq",
        )?;
        let key = rusqlite::params![&group.as_bytes()[..], to_sql_time(now)];
        let rows = stmt.query_map(key, |r| {
            Ok((
                r.get::<_, bool>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                Zeroizing::new(r.get::<_, Vec<u8>>(3)?),
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (outgoing, sender, at, body, expires_at, attachment) = row?;
            out.push(StoredGroupMessage {
                group: group.clone(),
                outgoing,
                sender,
                at: from_sql_time(at)?,
                expires_at: expires_at.map(from_sql_time).transpose()?,
                message: AppMessage::decode(&body).map_err(|_| Error::Corrupted)?,
                attachment,
            });
        }
        Ok(out)
    }

    /// Efface définitivement (`secure_delete`) tout l'historique d'un groupe. Renvoie le nombre de
    /// messages effacés.
    pub fn delete_group_history(&self, group: &GroupId) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM group_messages WHERE grp = ?1",
            [&group.as_bytes()[..]],
        )?)
    }

    /// Version 4 (tâche 20) : préférences de l'application (relais choisi, verrouillage…), chiffrées
    /// avec le reste du coffre plutôt qu'en clair dans les préférences du système.
    fn migrate_to_v4(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE prefs (
                 name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
                 value TEXT NOT NULL CHECK (length(value) <= 1024)
             );
             PRAGMA user_version = 4;
             COMMIT;",
        )?;
        Ok(())
    }

    /// Enregistre une préférence de l'application (`None` l'efface).
    pub fn set_pref(&self, name: &str, value: Option<&str>) -> Result<()> {
        if name.is_empty()
            || name.len() > MAX_PREF_NAME_LEN
            || value.is_some_and(|v| v.len() > MAX_PREF_VALUE_LEN)
        {
            return Err(Error::InvalidParams);
        }
        // Un réglage à nom fixe garde sa ligne : la supprimer changerait son rang ([`FIXED_PREFS`]).
        let fixed = self.dir.is_some() && crate::slots::FIXED_PREFS.contains(&name);
        match value.or(fixed.then_some("")) {
            Some(v) => self.conn.execute(
                "INSERT INTO prefs (name, value) VALUES (?1, ?2)
                 ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                [name, v],
            )?,
            None => self
                .conn
                .execute("DELETE FROM prefs WHERE name = ?1", [name])?,
        };
        Ok(())
    }

    /// Préférence de l'application ; vide vaut absente.
    pub fn pref(&self, name: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM prefs WHERE name = ?1", [name], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .filter(|v| !v.is_empty()))
    }

    /// Version 3 (tâche 19) : instantané de l'état de la messagerie.
    fn migrate_to_v3(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 snapshot BLOB NOT NULL
             );
             PRAGMA user_version = 3;
             COMMIT;",
        )?;
        Ok(())
    }

    /// Exécute `f` dans une seule transaction : tout est écrit, ou rien (relecture indépendante, M1 :
    /// un message reçu entre dans l'historique en même temps que l'état qui a servi à le déchiffrer).
    /// Ne pas imbriquer, et ne pas appeler [`Store::take_attachment`] dans `f`.
    pub fn atomically<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = self.conn.unchecked_transaction()?;
        let out = f()?;
        tx.commit()?;
        Ok(out)
    }

    /// Remplace l'instantané de l'état (écriture atomique ; l'ancien est écrasé, `secure_delete`).
    pub(crate) fn save_state(&self, snapshot: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO state (id, snapshot) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET snapshot = excluded.snapshot",
            [snapshot],
        )?;
        Ok(())
    }

    /// Instantané de l'état, s'il y en a un.
    pub(crate) fn load_state(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .conn
            .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| {
                r.get::<_, Vec<u8>>(0).map(Zeroizing::new)
            })
            .optional()?)
    }

    fn generate_identity(&self) -> Result<()> {
        let identity = Identity::generate()?;
        self.conn.execute(
            "INSERT INTO identity (id, key_pair) VALUES (1, ?1)",
            [identity.serialized()],
        )?;
        Ok(())
    }
}

/// Ouvre (ou crée) la base SQLCipher avec la clé brute, puis vérifie que la clé est la bonne.
fn open_encrypted(path: &Path, key: &StorageKey) -> Result<Connection> {
    let conn = Connection::open(path)?;
    // SQLCipher journalise par défaut ses erreurs sur stderr (ou logcat / console système) : désactivé
    // (règle 5, aucun journal en production). Réglage global au processus, appliqué avant toute clé.
    conn.execute_batch("PRAGMA cipher_log_level = NONE;")?;
    // Capacité fixée à l'avance (15 + 64 + 3 = 82 octets) : aucune réallocation, donc aucune copie de la
    // clé laissée non effacée dans la mémoire libérée.
    let mut pragma = Zeroizing::new(String::with_capacity(PRAGMA_KEY_CAPACITY));
    pragma.push_str("PRAGMA key = \"x'");
    for b in key.expose() {
        push_hex(&mut pragma, *b);
    }
    pragma.push_str("'\";");
    debug_assert!(pragma.len() <= PRAGMA_KEY_CAPACITY);
    conn.execute_batch(&pragma)?;
    conn.execute_batch(
        "PRAGMA cipher_memory_security = ON;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;",
    )?;
    // Une mauvaise clé n'est détectée qu'à la première lecture.
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(conn),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::NotADatabase => {
            Err(Error::WrongCredentials)
        }
        Err(_) => Err(Error::Storage),
    }
}

/// Instants stockés en entier signé SQLite : saturés à `i64::MAX` (au-delà de toute échéance réelle).
fn to_sql_time(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

fn from_sql_time(t: i64) -> Result<u64> {
    u64::try_from(t).map_err(|_| Error::Corrupted)
}

fn push_hex(s: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for nibble in [b >> 4, b & 0x0f] {
        if let Some(c) = HEX.get(usize::from(nibble)) {
            s.push(char::from(*c));
        }
    }
}

/// Lit un fichier en refusant tout contenu plus grand que `max` (fichier local mais non fiable).
pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let limit = u64::try_from(max)
        .map_err(|_| Error::InvalidParams)?
        .saturating_add(1);
    let mut buf = Vec::with_capacity(max);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(Error::InvalidParams);
    }
    Ok(buf)
}

pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pragma_key_never_reallocates() {
        let mut s = String::with_capacity(PRAGMA_KEY_CAPACITY);
        s.push_str("PRAGMA key = \"x'");
        for b in [0xffu8; crate::secrets::KEY_LEN] {
            push_hex(&mut s, b);
        }
        s.push_str("'\";");
        assert!(s.len() <= PRAGMA_KEY_CAPACITY);
        assert_eq!(s.capacity(), PRAGMA_KEY_CAPACITY);
    }

    #[test]
    fn a_version_2_vault_is_migrated_and_keeps_its_identity() {
        let dir = tempfile::tempdir().unwrap();
        let pass = Passphrase::new(b"p").unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), &pass, &device, kdf).unwrap();
        let id = store.identity().unwrap().public_key().unwrap();
        store.save_state(b"ancien").unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE state; DROP TABLE prefs; DROP TABLE group_messages; DROP TABLE archives;
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        drop(store);
        let store = Store::open(dir.path(), &pass, &device).unwrap();
        assert_eq!(store.identity().unwrap().public_key().unwrap(), id);
        assert!(store.load_state().unwrap().is_none());
        store.save_state(b"neuf").unwrap();
        assert_eq!(&store.load_state().unwrap().unwrap()[..], b"neuf");
        store.save_state(b"remplace").unwrap();
        assert_eq!(&store.load_state().unwrap().unwrap()[..], b"remplace");
        assert!(
            store.pref("relais").unwrap().is_none(),
            "v4 aussi appliquée"
        );
    }

    #[test]
    fn a_version_5_vault_gains_the_archives_and_keeps_everything_else() {
        let dir = tempfile::tempdir().unwrap();
        let pass = Passphrase::new(b"p").unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), &pass, &device, kdf).unwrap();
        let id = store.identity().unwrap().public_key().unwrap();
        store.save_state(b"etat").unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE archives; DROP INDEX group_messages_expiry;
                 ALTER TABLE group_messages DROP COLUMN expires_at;
                 ALTER TABLE group_messages DROP COLUMN attachment; PRAGMA user_version = 5;",
            )
            .unwrap();
        drop(store);
        let store = Store::open(dir.path(), &pass, &device).unwrap();
        assert_eq!(store.identity().unwrap().public_key().unwrap(), id);
        assert_eq!(&store.load_state().unwrap().unwrap()[..], b"etat");
        assert!(store.archives().unwrap().is_empty());
        let archive = ContactId::from_bytes([3; 16]);
        store.save_archive(&archive, "Alice").unwrap();
        // Identifiant déjà pris, ou nom trop long : refusés.
        assert!(store.save_archive(&archive, "Bis").is_err());
        let long = "x".repeat(MAX_SENDER_NAME + 1);
        assert!(
            store
                .save_archive(&ContactId::from_bytes([4; 16]), &long)
                .is_err()
        );
        assert_eq!(
            store.archives().unwrap(),
            vec![(archive, "Alice".to_owned())]
        );
        // La longueur maximale exacte est acceptée.
        store
            .save_archive(
                &ContactId::from_bytes([4; 16]),
                long.get(1..).unwrap_or_default(),
            )
            .unwrap();
    }

    fn group_text(id: u8, text: &str) -> AppMessage {
        AppMessage::new(
            MessageId::from_bytes([id; 16]),
            None,
            0,
            Body::Text(text.into()),
        )
        .unwrap()
    }

    #[test]
    fn a_version_4_vault_gains_the_group_history_and_keeps_everything_else() {
        let dir = tempfile::tempdir().unwrap();
        let pass = Passphrase::new(b"p").unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), &pass, &device, kdf).unwrap();
        let id = store.identity().unwrap().public_key().unwrap();
        store.save_state(b"etat").unwrap();
        store.set_pref("relais", Some("a.onion:5223")).unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE group_messages; DROP TABLE archives; PRAGMA user_version = 4;",
            )
            .unwrap();
        drop(store);
        let store = Store::open(dir.path(), &pass, &device).unwrap();
        assert_eq!(store.identity().unwrap().public_key().unwrap(), id);
        assert_eq!(&store.load_state().unwrap().unwrap()[..], b"etat");
        assert_eq!(
            store.pref("relais").unwrap().as_deref(),
            Some("a.onion:5223")
        );
        let group = GroupId::from_bytes([7; 16]);
        assert!(store.group_messages(&group, 0).unwrap().is_empty());
        // Une version inconnue (plus récente) reste refusée.
        store
            .conn
            .execute_batch("PRAGMA user_version = 8;")
            .unwrap();
        drop(store);
        assert!(matches!(
            Store::open(dir.path(), &pass, &device),
            Err(Error::Corrupted)
        ));
    }

    #[test]
    fn group_history_is_kept_per_group_in_order_and_erased_with_the_group() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(
            dir.path(),
            &Passphrase::new(b"p").unwrap(),
            &DeviceSecret::from_bytes(&mut [1; 32]),
            KdfParams::new(256, 1, 1).unwrap(),
        )
        .unwrap();
        let (g1, g2) = (GroupId::from_bytes([1; 16]), GroupId::from_bytes([2; 16]));
        let entry = |group: &GroupId, id: u8, outgoing: bool, sender: &str, text: &str| {
            StoredGroupMessage {
                group: group.clone(),
                outgoing,
                sender: sender.into(),
                at: 1_800_000_000 + u64::from(id),
                expires_at: None,
                message: group_text(id, text),
                attachment: None,
            }
        };
        let first = entry(&g1, 1, false, "Bob", "un");
        let second = entry(&g1, 2, true, "", "deux");
        let other = entry(&g2, 3, false, "Carol", "ailleurs");
        for m in [&first, &second, &other] {
            store.save_group_message(m).unwrap();
        }
        assert_eq!(store.group_messages(&g1, 0).unwrap(), vec![first, second]);
        assert_eq!(store.group_messages(&g2, 0).unwrap(), vec![other.clone()]);
        // Nom trop long : refusé, rien n'est écrit.
        let long = entry(&g1, 4, false, &"n".repeat(MAX_SENDER_NAME + 1), "x");
        assert!(matches!(
            store.save_group_message(&long),
            Err(Error::InvalidParams)
        ));
        // … et accepté à la longueur maximale exacte.
        let longest = entry(&g1, 5, false, &"n".repeat(MAX_SENDER_NAME), "y");
        store.save_group_message(&longest).unwrap();
        assert_eq!(store.delete_group_history(&g1).unwrap(), 3);
        assert!(store.group_messages(&g1, 0).unwrap().is_empty());
        assert_eq!(store.group_messages(&g2, 0).unwrap(), vec![other]);
    }

    /// Version 6 → 7 : l'historique des groupes est gardé, et accepte échéances et contenus.
    #[test]
    fn a_version_6_vault_keeps_its_group_history_and_gains_media() {
        let dir = tempfile::tempdir().unwrap();
        let pass = Passphrase::new(b"p").unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), &pass, &device, kdf).unwrap();
        let group = GroupId::from_bytes([1; 16]);
        let mut old = StoredGroupMessage {
            group: group.clone(),
            outgoing: false,
            sender: "Bob".into(),
            at: 100,
            expires_at: None,
            message: group_text(1, "avant"),
            attachment: None,
        };
        store.save_group_message(&old).unwrap();
        store
            .conn
            .execute_batch(
                "DROP INDEX group_messages_expiry;
                 ALTER TABLE group_messages DROP COLUMN expires_at;
                 ALTER TABLE group_messages DROP COLUMN attachment; PRAGMA user_version = 6;",
            )
            .unwrap();
        drop(store);
        let store = Store::open(dir.path(), &pass, &device).unwrap();
        assert_eq!(store.group_messages(&group, 0).unwrap(), vec![old.clone()]);

        // Échéance : cachée à la seconde dite, puis effacée du coffre avec les autres.
        old.message = group_text(2, "bref");
        old.expires_at = Some(400);
        old.attachment = Some(vec![1, 2, 3]);
        store.save_group_message(&old).unwrap();
        assert_eq!(store.group_messages(&group, 399).unwrap().len(), 2);
        assert_eq!(store.group_messages(&group, 400).unwrap().len(), 1);
        assert_eq!(store.purge_expired(399).unwrap(), 0);
        assert!(store.has_group_message(&group, &old.message.id()).unwrap());
        assert_eq!(store.purge_expired(400).unwrap(), 1);
        assert!(!store.has_group_message(&group, &old.message.id()).unwrap());
        let elsewhere = GroupId::from_bytes([2; 16]);
        assert!(
            !store
                .has_group_message(&elsewhere, &MessageId::from_bytes([1; 16]))
                .unwrap()
        );

        // Contenu : la taille maximale exacte passe, un octet de plus est refusé.
        old.expires_at = None;
        old.attachment = Some(vec![0; MAX_STORED_ATTACHMENT + 1]);
        assert!(store.save_group_message(&old).is_err());
        old.attachment = Some(vec![0; MAX_STORED_ATTACHMENT]);
        store.save_group_message(&old).unwrap();
    }

    /// Vue unique dans un groupe : rendue une fois, puis effacée ; jamais pour ce qui n'en est pas une.
    #[test]
    fn a_group_view_once_is_taken_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(
            dir.path(),
            &Passphrase::new(b"p").unwrap(),
            &DeviceSecret::from_bytes(&mut [1; 32]),
            KdfParams::new(256, 1, 1).unwrap(),
        )
        .unwrap();
        let group = GroupId::from_bytes([1; 16]);
        let save = |id: u8, once: bool, outgoing: bool, expires_at: Option<u64>| {
            use crate::message::{AttachmentInfo, AttachmentKind};
            let info = AttachmentInfo::new(AttachmentKind::Image, 3, "image/png", None).unwrap();
            let info = if once { info.once().unwrap() } else { info };
            let id = MessageId::from_bytes([id; 16]);
            store
                .save_group_message(&StoredGroupMessage {
                    group: group.clone(),
                    outgoing,
                    sender: String::new(),
                    at: 100,
                    expires_at,
                    message: AppMessage::new(id, None, 0, Body::Attachment(info)).unwrap(),
                    attachment: Some(vec![1, 2, 3]),
                })
                .unwrap();
            id
        };
        let take = |id: &MessageId, now| store.take_group_attachment(&group, id, now).unwrap();
        let once = save(1, true, false, None);
        assert_eq!(take(&once, 0), Some(vec![1, 2, 3]));
        assert_eq!(take(&once, 0), None, "déjà ouverte");
        let kept = store.group_messages(&group, 0).unwrap();
        assert!(kept.iter().all(|m| m.attachment.is_none()) && kept.len() == 1);
        assert_eq!(take(&save(2, false, false, None), 0), None, "photo durable");
        assert_eq!(
            take(&save(3, true, true, None), 0),
            None,
            "envoyée par nous"
        );
        let short = save(4, true, false, Some(400));
        assert_eq!(take(&short, 400), None, "échue");
        assert_eq!(take(&short, 399), Some(vec![1, 2, 3]));
    }

    #[test]
    fn preferences_are_bounded_and_can_be_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(
            dir.path(),
            &Passphrase::new(b"p").unwrap(),
            &DeviceSecret::from_bytes(&mut [1; 32]),
            KdfParams::new(256, 1, 1).unwrap(),
        )
        .unwrap();
        store.set_pref("relais", Some("a.onion:5223")).unwrap();
        store.set_pref("relais", Some("b.onion:5223")).unwrap();
        assert_eq!(
            store.pref("relais").unwrap().as_deref(),
            Some("b.onion:5223")
        );
        store.set_pref("relais", None).unwrap();
        assert!(store.pref("relais").unwrap().is_none());
        assert!(store.set_pref("", Some("x")).is_err());
        assert!(store.set_pref(&"n".repeat(65), Some("x")).is_err());
        assert!(store.set_pref("n", Some(&"v".repeat(1025))).is_err());
    }

    #[test]
    fn sqlcipher_logging_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let device = DeviceSecret::from_bytes(&mut [1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store =
            Store::create(dir.path(), &Passphrase::new(b"x").unwrap(), &device, kdf).unwrap();
        let level: String = store
            .conn
            .query_row("PRAGMA cipher_log_level", [], |r| r.get(0))
            .unwrap();
        assert_eq!(level, "NONE");
    }
}
