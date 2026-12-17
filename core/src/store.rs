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

use libsignal_protocol::IdentityKeyPair;
use rand::SeedableRng;
use rand::TryRngCore;
use rand::rngs::{OsRng, StdRng};
use rusqlite::{Connection, ErrorCode, OptionalExtension};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{DeviceSecret, KdfParams, SALT_LEN, StorageKey, derive_storage_key};

/// Nom du fichier d'en-tête du coffre.
pub const PARAMS_FILE: &str = "vault.params";
/// Nom du fichier de base chiffrée.
pub const DB_FILE: &str = "vault.db";

const MAGIC: &[u8; 4] = b"PMVP";
const PARAMS_VERSION: u8 = 1;
const PARAMS_LEN: usize = 32;
const SCHEMA_VERSION: i64 = 1;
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

/// Coffre local ouvert.
pub struct Store {
    conn: Connection,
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
        passphrase: &[u8],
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
            let store = Self { conn };
            store.init_schema()?;
            store.generate_identity()?;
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
    pub fn open(dir: &Path, passphrase: &[u8], device: &DeviceSecret) -> Result<Self> {
        let db_path = dir.join(DB_FILE);
        let raw = read_bounded(&dir.join(PARAMS_FILE), PARAMS_LEN)?;
        let params = VaultParams::parse(&raw)?;
        if !db_path.exists() {
            return Err(Error::NotFound);
        }
        let key = derive_storage_key(passphrase, &params.salt, device, params.kdf)?;
        let conn = open_encrypted(&db_path, &key)?;
        let store = Self { conn };
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(Error::Corrupted);
        }
        Ok(store)
    }

    /// Paire de clés d'identité libsignal de l'utilisateur.
    pub fn identity_key_pair(&self) -> Result<IdentityKeyPair> {
        let blob: Option<Zeroizing<Vec<u8>>> = self
            .conn
            .query_row("SELECT key_pair FROM identity WHERE id = 1", [], |r| {
                r.get::<_, Vec<u8>>(0).map(Zeroizing::new)
            })
            .optional()?;
        let blob = blob.ok_or(Error::Corrupted)?;
        IdentityKeyPair::try_from(blob.as_slice()).map_err(|_| Error::Corrupted)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN;
             CREATE TABLE identity (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 key_pair BLOB NOT NULL
             );
             PRAGMA user_version = 1;
             COMMIT;",
        )?;
        Ok(())
    }

    fn generate_identity(&self) -> Result<()> {
        let mut rng = StdRng::try_from_os_rng().map_err(|_| Error::Crypto)?;
        let pair = IdentityKeyPair::generate(&mut rng);
        let serialized = Zeroizing::new(pair.serialize().into_vec());
        self.conn.execute(
            "INSERT INTO identity (id, key_pair) VALUES (1, ?1)",
            [serialized.as_slice()],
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

fn push_hex(s: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for nibble in [b >> 4, b & 0x0f] {
        if let Some(c) = HEX.get(usize::from(nibble)) {
            s.push(char::from(*c));
        }
    }
}

/// Lit un fichier en refusant tout contenu plus grand que `max` (fichier local mais non fiable).
fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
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

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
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
        for b in [0xffu8; crate::keys::KEY_LEN] {
            push_hex(&mut s, b);
        }
        s.push_str("'\";");
        assert!(s.len() <= PRAGMA_KEY_CAPACITY);
        assert_eq!(s.capacity(), PRAGMA_KEY_CAPACITY);
    }

    #[test]
    fn sqlcipher_logging_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let device = crate::keys::DeviceSecret::from_bytes([1; 32]);
        let kdf = KdfParams::new(256, 1, 1).unwrap();
        let store = Store::create(dir.path(), b"x", &device, kdf).unwrap();
        let level: String = store
            .conn
            .query_row("PRAGMA cipher_log_level", [], |r| r.get(0))
            .unwrap();
        assert_eq!(level, "NONE");
    }
}
