//! Signature hors ligne des releases et journal de transparence en ajout seul (tâche 24, règles D13
//! et D14). Outil pour les mainteneurs, distributeurs et témoins ; il n'est jamais livré dans les
//! applications, qui n'ont aucun canal de mise à jour propre (règle D13).
//!
//! - Une release est décrite par son manifeste `SHA256SUMS` (produit par
//!   `scripts/reproducible-build.sh`).
//! - Le journal (`transparency/releases.log`) est une suite de lignes signées (Ed25519, clé de release
//!   gardée hors ligne), chaînées par SHA-256 : chaque ligne contient l'empreinte de la précédente.
//!   Retirer, modifier, réordonner ou insérer une entrée casse la chaîne ou une signature.
//! - Un témoin qui garde une copie du journal vérifie que chaque nouvelle copie la prolonge
//!   ([`Log::extends`]) : une histoire réécrite par l'éditeur, même avec sa clé, est visible.
//!
//! Aucune cryptographie maison : signatures `ed25519-dalek` (vérification stricte), hachage `sha2`.

pub mod cli;

use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Préfixe de chaque ligne du journal ; sert aussi de séparation de domaine des signatures.
pub const LOG_MAGIC: &str = "pm-release-log v1";
/// Taille maximale d'un manifeste `SHA256SUMS`.
pub const MAX_MANIFEST_LEN: usize = 16 * 1024;
/// Nombre maximal d'artefacts dans un manifeste.
pub const MAX_ARTIFACTS: usize = 64;
/// Taille maximale du journal.
pub const MAX_LOG_LEN: usize = 4 * 1024 * 1024;
const MAX_NAME_LEN: usize = 128;
const MAX_VERSION_LEN: usize = 32;
const SIG_HEX: usize = 128;

/// Erreurs : jamais de détail sur le contenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Texte mal formé ou non canonique.
    Format,
    /// Signature invalide (ou d'une autre clé).
    BadSignature,
    /// Chaînage rompu (entrée retirée, insérée, réordonnée ou modifiée).
    BrokenChain,
    /// Version déjà publiée dans le journal.
    DuplicateVersion,
    /// Version absente du journal.
    NotInLog,
    /// Le manifeste ne correspond pas à celui inscrit au journal.
    ManifestMismatch,
    /// La clé de signature ne correspond pas à la clé du journal.
    WrongKey,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Format => "format invalide",
            Self::BadSignature => "signature invalide",
            Self::BrokenChain => "chaînage du journal rompu",
            Self::DuplicateVersion => "version déjà publiée",
            Self::NotInLog => "version absente du journal",
            Self::ManifestMismatch => "manifeste différent de celui du journal",
            Self::WrongKey => "clé différente de celle du journal",
        })
    }
}

impl std::error::Error for Error {}

/// Résultat de ce crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Clé de signature des releases (règle A1 : ni `Debug`, ni `Display`, ni `Clone`, effacée à la
/// destruction). Elle ne doit exister que sur une machine hors ligne (règle D14).
pub struct ReleaseSigningKey(SigningKey);

impl ZeroizeOnDrop for ReleaseSigningKey {}

impl ReleaseSigningKey {
    /// Construit la clé à partir d'une graine ; la graine de l'appelant est effacée.
    pub fn from_seed(seed: &mut [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(seed);
        seed.zeroize();
        Self(key)
    }

    /// Nouvelle clé tirée de l'aléa du système.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::fill(&mut seed);
        Self::from_seed(&mut seed)
    }

    /// Clé publique correspondante.
    pub fn verifying_key(&self) -> ReleaseVerifyingKey {
        ReleaseVerifyingKey(self.0.verifying_key())
    }

    /// Graine, pour l'écrire dans le fichier de clé hors ligne (effacée par l'appelant).
    pub fn to_seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }
}

/// Clé publique des releases (publiée dans le dépôt : `transparency/release-key.pub`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseVerifyingKey(VerifyingKey);

impl ReleaseVerifyingKey {
    /// Forme texte : 64 chiffres hexadécimaux minuscules.
    pub fn to_hex(&self) -> String {
        to_hex(self.0.as_bytes())
    }

    /// Lecture stricte de la forme texte (rejette aussi les points faibles de la courbe).
    pub fn from_hex(text: &str) -> Result<Self> {
        let bytes: [u8; 32] = from_hex(text)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Format)?;
        if key.is_weak() {
            return Err(Error::Format);
        }
        Ok(Self(key))
    }
}

/// Manifeste `SHA256SUMS` validé : lignes `<sha256>  <nom>\n`, noms uniques et sûrs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    entries: Vec<([u8; 32], String)>,
}

impl Manifest {
    /// Lecture stricte (format de `sha256sum`, hexadécimal minuscule, deux espaces, `\n` final).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_LEN {
            return Err(Error::Format);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Format)?;
        let body = text.strip_suffix('\n').ok_or(Error::Format)?;
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        for line in body.split('\n') {
            let (hash, name) = line.split_once("  ").ok_or(Error::Format)?;
            if !valid_name(name) || !names.insert(name) || entries.len() >= MAX_ARTIFACTS {
                return Err(Error::Format);
            }
            entries.push((from_hex(hash)?, name.to_owned()));
        }
        Ok(Self { entries })
    }

    /// Artefacts : empreinte SHA-256 et nom de fichier.
    pub fn entries(&self) -> &[([u8; 32], String)] {
        &self.entries
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= MAX_VERSION_LEN
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

/// Empreinte SHA-256.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Une entrée du journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Numéro d'ordre, à partir de 0.
    pub seq: u64,
    /// Version publiée.
    pub version: String,
    /// Empreinte SHA-256 du manifeste `SHA256SUMS`.
    pub manifest: [u8; 32],
    /// Empreinte SHA-256 de la ligne précédente (zéros pour la première).
    pub prev: [u8; 32],
}

impl Entry {
    /// Texte signé : la ligne sans la signature.
    fn signed_text(&self) -> String {
        format!(
            "{LOG_MAGIC} {} {} {} {}",
            self.seq,
            self.version,
            to_hex(&self.manifest),
            to_hex(&self.prev)
        )
    }
}

/// Journal vérifié : chaque ligne est signée par la clé et chaînée à la précédente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    key: ReleaseVerifyingKey,
    entries: Vec<Entry>,
    /// Empreinte de chaque ligne (la dernière est la tête du journal).
    line_hashes: Vec<[u8; 32]>,
}

impl Log {
    /// Lit et vérifie tout le journal (vide accepté) : format canonique, signatures, chaînage,
    /// numéros consécutifs, versions uniques.
    pub fn parse(text: &str, key: &ReleaseVerifyingKey) -> Result<Self> {
        if text.len() > MAX_LOG_LEN {
            return Err(Error::Format);
        }
        let mut log = Self {
            key: *key,
            entries: Vec::new(),
            line_hashes: Vec::new(),
        };
        if text.is_empty() {
            return Ok(log);
        }
        let body = text.strip_suffix('\n').ok_or(Error::Format)?;
        for line in body.split('\n') {
            let (entry, signature) = parse_line(line)?;
            if entry.seq != u64::try_from(log.entries.len()).map_err(|_| Error::Format)?
                || entry.prev != log.head()
            {
                return Err(Error::BrokenChain);
            }
            if log.entries.iter().any(|e| e.version == entry.version) {
                return Err(Error::DuplicateVersion);
            }
            key.0
                .verify_strict(entry.signed_text().as_bytes(), &signature)
                .map_err(|_| Error::BadSignature)?;
            log.line_hashes.push(sha256(line.as_bytes()));
            log.entries.push(entry);
        }
        Ok(log)
    }

    /// Nombre d'entrées.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Vrai si le journal est vide.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entrées, dans l'ordre.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Empreinte de la dernière ligne (zéros pour un journal vide) : ce que les témoins comparent.
    pub fn head(&self) -> [u8; 32] {
        self.line_hashes.last().copied().unwrap_or([0; 32])
    }

    /// Ligne (avec `\n`) à ajouter au journal pour publier `version` décrite par `manifest`.
    /// Refuse une version déjà publiée, un manifeste invalide et une autre clé que celle du journal.
    pub fn append(
        &self,
        key: &ReleaseSigningKey,
        version: &str,
        manifest: &[u8],
    ) -> Result<String> {
        if key.verifying_key() != self.key {
            return Err(Error::WrongKey);
        }
        if !valid_version(version) {
            return Err(Error::Format);
        }
        Manifest::parse(manifest)?;
        if self.entries.iter().any(|e| e.version == version) {
            return Err(Error::DuplicateVersion);
        }
        let entry = Entry {
            seq: u64::try_from(self.entries.len()).map_err(|_| Error::Format)?,
            version: version.to_owned(),
            manifest: sha256(manifest),
            prev: self.head(),
        };
        let signed = entry.signed_text();
        let signature = key.0.sign(signed.as_bytes());
        Ok(format!("{signed} {}\n", to_hex(&signature.to_bytes())))
    }

    /// Vérifie qu'une release est inscrite au journal avec exactement ce manifeste.
    pub fn verify_release(&self, version: &str, manifest: &[u8]) -> Result<Manifest> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.version == version)
            .ok_or(Error::NotInLog)?;
        let parsed = Manifest::parse(manifest)?;
        if entry.manifest != sha256(manifest) {
            return Err(Error::ManifestMismatch);
        }
        Ok(parsed)
    }

    /// Vrai si ce journal prolonge `older` (même clé, `older` en est un préfixe exact) : ce qu'un
    /// témoin vérifie à chaque nouvelle copie. Faux si l'histoire a été réécrite.
    pub fn extends(&self, older: &Self) -> bool {
        self.key == older.key
            && older.line_hashes.len() <= self.line_hashes.len()
            && self.line_hashes.get(..older.line_hashes.len()) == Some(older.line_hashes.as_slice())
    }
}

fn parse_line(line: &str) -> Result<(Entry, Signature)> {
    let rest = line
        .strip_prefix(LOG_MAGIC)
        .and_then(|r| r.strip_prefix(' '))
        .ok_or(Error::Format)?;
    let fields: Vec<&str> = rest.split(' ').collect();
    let [seq, version, manifest, prev, signature] = fields.as_slice() else {
        return Err(Error::Format);
    };
    // Numéro canonique : chiffres seuls, sans zéro initial.
    if seq.is_empty()
        || !seq.bytes().all(|b| b.is_ascii_digit())
        || (seq.len() > 1 && seq.starts_with('0'))
        || !valid_version(version)
        || signature.len() != SIG_HEX
    {
        return Err(Error::Format);
    }
    let entry = Entry {
        seq: seq.parse().map_err(|_| Error::Format)?,
        version: (*version).to_owned(),
        manifest: from_hex(manifest)?,
        prev: from_hex(prev)?,
    };
    let sig: [u8; 64] = from_hex(signature)?;
    Ok((entry, Signature::from_bytes(&sig)))
}

/// Encodage hexadécimal minuscule (affichage, pas de cryptographie).
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            out.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// Décodage hexadécimal strict : minuscules seulement, longueur exacte.
pub fn from_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N.checked_mul(2).ok_or(Error::Format)? {
        return Err(Error::Format);
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let [hi, lo] = pair else {
            return Err(Error::Format);
        };
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Ok(out)
}

fn nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(Error::Format),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn hex_is_strict() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex::<3>("00abff").unwrap(), [0x00, 0xab, 0xff]);
        for bad in ["00ABff", "00abf", "00abfff", "00abfg", "+0abff"] {
            assert!(from_hex::<3>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hash_constants_match_their_hex_length() {
        assert_eq!(to_hex(&[0; 32]).len(), 64);
        assert_eq!(to_hex(&[0; 64]).len(), SIG_HEX);
    }
}
