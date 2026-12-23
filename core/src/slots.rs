//! Coffre à **deux emplacements** (module « coffre leurre », `docs/THREAT_MODEL.md`).
//!
//! Toutes les installations ont la même forme, qu'un second coffre existe ou non :
//! - `vault.slots` : en-tête non secret (paramètres Argon2id, **deux** sels) ;
//! - `a.db`, `b.db` : deux fichiers de même taille, fixée à la création. L'un porte le premier coffre
//!   (tiré au sort), l'autre un second coffre. Si l'utilisateur n'en demande pas, le second est créé
//!   **exactement de la même façon**, avec une phrase de passe aléatoire aussitôt oubliée : rien, ni dans
//!   les fichiers ni dans leurs dates de création, ne distingue les deux cas.
//!
//! Aucun drapeau, dans aucun coffre, ne dit qu'un autre existe ni lequel est « le vrai » : les deux sont
//! symétriques. Le second coffre ne peut être créé qu'avec le premier ; plus tard, l'application ne
//! pourrait pas savoir si l'autre emplacement est libre, et pourrait écraser un coffre.
//!
//! L'ouverture dérive toujours les deux clés et essaie toujours les deux emplacements.
//!
//! | octets de `vault.slots` | champ |
//! |---|---|
//! | 0..4 | magie `PMVS` |
//! | 4 | version (= 1) |
//! | 5 | parallélisme Argon2id |
//! | 6..8 | réservé (zéros) |
//! | 8..12 | mémoire Argon2id (Kio) |
//! | 12..16 | itérations Argon2id |
//! | 16..48 | les deux sels |

use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{KdfParams, SALT_LEN, derive_storage_key};
use crate::messenger::Messenger;
use crate::secrets::{DeviceSecret, KEY_LEN, Passphrase, StorageKey};
use crate::store::{DB_FILE, PARAMS_FILE, Store, read_bounded, write_new_private_file};

/// Nom de l'en-tête.
pub const HEADER_FILE: &str = "vault.slots";
/// Noms des deux emplacements.
pub const SLOT_FILES: [&str; 2] = ["a.db", "b.db"];
/// Taille d'une page de la base (octets).
pub const PAGE: u64 = 4096;
/// Capacité de l'application, en pages, pour chaque emplacement : 64 Mio.
pub const DEFAULT_PAGES: u32 = 16_384;
/// Préférence réservée : marque du coffre auprès du facteur.
pub const COURIER_PREF: &str = "vault.courier";
/// Préférence réservée : clé des entrées d'époque de ce coffre.
pub const EPOCH_KEY_PREF: &str = "vault.epoch_key";
/// Préférence réservée : époque du coffre.
pub const EPOCH_PREF: &str = "vault.epoch";
/// Préférence réservée : instant de la dernière avance de l'époque.
pub const EPOCH_AT_PREF: &str = "vault.epoch_at";
/// Tous les réglages à nom fixe, de la bibliothèque et de l'application, écrits vides dans les deux coffres
/// dès la création et jamais supprimés : l'ordre des lignes dirait sinon dans lequel le relais a été choisi à la
/// création du compte, donc lequel a été saisi en premier (relecture, RT-36). Une valeur vide se lit comme
/// absente. La liste de `AppModel.kt` est comparée à celle-ci par un test.
pub const FIXED_PREFS: [&str; 18] = [
    EPOCH_AT_PREF,
    "relay",
    "local_threats_read",
    "group_alias",
    "lock_secs",
    "noise",
    "notify_fast",
    "voice_off",
    "queue_expiry",
    "courier_mode",
    "wake_relay",
    "wake_cover",
    "wake_distributor",
    "wake_token",
    "wake_endpoint",
    COURIER_PREF,
    EPOCH_KEY_PREF,
    EPOCH_PREF,
];
/// Les époques commencent au-delà de cette valeur, au hasard.
pub const EPOCH_START: u64 = 1 << 32;
/// Taille d'une entrée d'époque scellée.
pub const EPOCH_ENTRY: usize = 48;
const EPOCH_DOMAIN: &[u8] = b"pm-core/epoch/v1";

const MAGIC: &[u8; 4] = b"PMVS";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 48;
/// Capacité minimale (schéma et marge) et maximale (4 Gio).
const PAGES_MIN: u32 = 64;
const PAGES_MAX: u32 = 1 << 20;

/// Emplacement d'un coffre ouvert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// `a.db`.
    A,
    /// `b.db`.
    B,
}

impl Slot {
    /// Rang de l'emplacement (0 ou 1).
    pub fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    /// L'autre emplacement.
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::A => "a.db",
            Self::B => "b.db",
        }
    }

    fn random() -> Result<Self> {
        let mut b = [0u8; 1];
        fill(&mut b)?;
        Ok(if b[0] & 1 == 0 { Self::A } else { Self::B })
    }
}

/// En-tête : paramètres communs et sel de chaque emplacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    kdf: KdfParams,
    salts: [[u8; SALT_LEN]; 2],
}

impl Header {
    /// Construit un en-tête.
    pub fn new(kdf: KdfParams, salts: [[u8; SALT_LEN]; 2]) -> Self {
        Self { kdf, salts }
    }

    /// Sérialise l'en-tête (48 octets).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, self.kdf.p_cost(), 0, 0]);
        out.extend_from_slice(&self.kdf.m_cost_kib().to_be_bytes());
        out.extend_from_slice(&self.kdf.t_cost().to_be_bytes());
        for s in &self.salts {
            out.extend_from_slice(s);
        }
        out
    }

    /// Analyse stricte : longueur exacte, magie, version, octets réservés nuls, paramètres bornés.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| Error::InvalidParams)?;
        let (magic, rest) = bytes.split_at(4);
        let (head, rest) = rest.split_at(4);
        let (m, rest) = rest.split_at(4);
        let (t, salts) = rest.split_at(4);
        let (a, b) = salts.split_at(SALT_LEN);
        let word = |b: &[u8]| <[u8; 4]>::try_from(b).map_err(|_| Error::InvalidParams);
        let salt = |b: &[u8]| <[u8; SALT_LEN]>::try_from(b).map_err(|_| Error::InvalidParams);
        let [version, p_cost, r0, r1] = word(head)?;
        if magic != MAGIC || version != VERSION || r0 != 0 || r1 != 0 {
            return Err(Error::InvalidParams);
        }
        Ok(Self {
            kdf: KdfParams::new(
                u32::from_be_bytes(word(m)?),
                u32::from_be_bytes(word(t)?),
                p_cost,
            )?,
            salts: [salt(a)?, salt(b)?],
        })
    }

    fn salt(&self, slot: Slot) -> &[u8; SALT_LEN] {
        let [a, b] = &self.salts;
        match slot {
            Slot::A => a,
            Slot::B => b,
        }
    }

    fn key(&self, slot: Slot, p: &Passphrase, device: &DeviceSecret) -> Result<StorageKey> {
        derive_storage_key(p, self.salt(slot), device, self.kdf)
    }
}

/// Vrai si `dir` contient un coffre à deux emplacements.
pub fn exists(dir: &Path) -> bool {
    dir.join(HEADER_FILE).is_file()
}

/// Crée les deux emplacements dans `dir` : le premier coffre dans l'un, tiré au sort, le second (s'il est
/// demandé) ou un coffre que personne ne peut ouvrir dans l'autre. Rend le premier coffre, ouvert. Les deux phrases de
/// passe doivent être différentes ([`Error::InvalidParams`]).
pub fn create(
    dir: &Path,
    first: &Passphrase,
    second: Option<&Passphrase>,
    device: &DeviceSecret,
    kdf: KdfParams,
    pages: u32,
) -> Result<(Store, Slot)> {
    if second.is_some_and(|s| s.expose() == first.expose())
        || !(PAGES_MIN..=PAGES_MAX).contains(&pages)
    {
        return Err(Error::InvalidParams);
    }
    if [HEADER_FILE, PARAMS_FILE, DB_FILE]
        .iter()
        .chain(&SLOT_FILES)
        .any(|f| dir.join(f).exists())
    {
        return Err(Error::AlreadyExists);
    }
    let mut salts = [[0u8; SALT_LEN]; 2];
    for s in &mut salts {
        fill(s)?;
    }
    let header = Header::new(kdf, salts);
    let slot = Slot::random()?;
    let result = (|| {
        let forgotten = unknown()?;
        let other = second.unwrap_or(&forgotten);
        // Toujours `a.db` puis `b.db` : l'ordre de création (dates de naissance, numéros de fichiers) dirait
        // sinon lequel des deux coffres a été saisi en second, donc qu'il y en a deux.
        let mut mine = None;
        for s in [Slot::A, Slot::B] {
            let p = if s == slot { first } else { other };
            let store = fresh(dir, &header, s, p, device, pages)?;
            if s == slot {
                mine = Some(store);
            }
        }
        let store = mine.ok_or(Error::Storage)?;
        // Écrit en dernier : sans en-tête, il n'y a pas de coffre.
        write_new_private_file(&dir.join(HEADER_FILE), &header.to_bytes())?;
        Ok(store)
    })();
    match result {
        Ok(store) => {
            store.settle();
            Ok((store, slot))
        }
        Err(e) => {
            for f in SLOT_FILES.iter().chain(&[HEADER_FILE]) {
                let _ = std::fs::remove_file(dir.join(f));
            }
            Err(e)
        }
    }
}

/// Ouvre le coffre dont `passphrase` est la phrase de passe. Même travail dans tous les cas : deux
/// dérivations, deux essais. Toute erreur de phrase ou de secret donne [`Error::WrongCredentials`], sans
/// dire si un second coffre existe.
pub fn open(dir: &Path, passphrase: &Passphrase, device: &DeviceSecret) -> Result<(Store, Slot)> {
    let header = Header::parse(&read_bounded(&dir.join(HEADER_FILE), HEADER_LEN)?)?;
    let keys = [
        header.key(Slot::A, passphrase, device)?,
        header.key(Slot::B, passphrase, device)?,
    ];
    let [a, b] = [Slot::A, Slot::B]
        .iter()
        .zip(&keys)
        .map(|(s, k)| (*s, attempt(dir, *s, k)))
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| Error::Corrupted)?;
    sweep(dir);
    times(dir);
    let (store, slot) = match (a, b) {
        ((s, Ok(store)), _) | (_, (s, Ok(store))) => (store, s),
        // Un emplacement abîmé ne doit pas se signaler autrement qu'une mauvaise phrase.
        ((_, Err(_)), (_, Err(_))) => return Err(Error::WrongCredentials),
    };
    let store = store.upgraded()?;
    store.settle();
    Ok((store, slot))
}

fn attempt(dir: &Path, slot: Slot, key: &StorageKey) -> Result<Store> {
    let path = dir.join(slot.file());
    // `Connection::open` créerait un fichier absent.
    let len = std::fs::metadata(&path)?.len();
    let pages = u32::try_from(len.checked_div(PAGE).unwrap_or(0)).map_err(|_| Error::Corrupted)?;
    Store::at(&path, key, pages, dir)
}

fn fresh(
    dir: &Path,
    header: &Header,
    slot: Slot,
    p: &Passphrase,
    device: &DeviceSecret,
    pages: u32,
) -> Result<Store> {
    let key = header.key(slot, p, device)?;
    let store = Store::at(&dir.join(slot.file()), &key, pages, dir)?;
    store.initialize()?;
    prepare(&store)?;
    store.reserve(pages)?;
    Ok(store)
}

/// Valeurs tirées au sort propres à chaque coffre, écrites dans les deux dès la création : marque auprès du
/// facteur, clé de la mémoire d'époque de l'appareil, et première époque (le nombre ne dit pas depuis combien de temps
/// le coffre sert, ni qu'il ne sert pas).
fn prepare(store: &Store) -> Result<()> {
    for name in FIXED_PREFS {
        store.set_pref(name, Some(""))?;
    }
    // Première écriture de l'état au même moment dans les deux coffres.
    Messenger::load(store)?.save(store)?;
    for name in [COURIER_PREF, EPOCH_KEY_PREF] {
        let b = random_bytes::<KEY_LEN>()?;
        let text: Zeroizing<String> =
            Zeroizing::new(b.iter().map(|b| format!("{b:02x}")).collect());
        store.set_pref(name, Some(&text))?;
    }
    let start = u64::from(u32::from_be_bytes(*random_bytes::<4>()?)).saturating_add(EPOCH_START);
    store.set_pref(EPOCH_PREF, Some(&start.to_string()))
}

/// Valeur de 256 bits écrite par [`create`] sous `name`.
pub fn secret_pref(store: &Store, name: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let text = Zeroizing::new(store.pref(name)?.ok_or(Error::Corrupted)?);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    if text.len() != KEY_LEN.saturating_mul(2) {
        return Err(Error::Corrupted);
    }
    for (o, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| Error::Corrupted)?;
        *o = u8::from_str_radix(pair, 16).map_err(|_| Error::Corrupted)?;
    }
    Ok(out)
}

/// Époque du coffre, scellée par sa propre clé pour la mémoire de l'appareil ([`EPOCH_ENTRY`] octets). Sans
/// ce coffre ouvert, elle ne se distingue pas d'octets aléatoires.
pub fn seal_epoch(store: &Store, epoch: u64) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>()?;
    let sealed = XChaCha20Poly1305::new((&*secret_pref(store, EPOCH_KEY_PREF)?).into())
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: &epoch.to_be_bytes(),
                aad: EPOCH_DOMAIN,
            },
        )
        .map_err(|_| Error::Crypto)?;
    Ok([&nonce[..], &sealed].concat())
}

/// Époque scellée par **ce** coffre ; `None` pour toute autre entrée.
pub fn unseal_epoch(store: &Store, entry: &[u8]) -> Result<Option<u64>> {
    let key = secret_pref(store, EPOCH_KEY_PREF)?;
    let Some((nonce, sealed)) = entry.split_first_chunk::<24>() else {
        return Ok(None);
    };
    let plain = XChaCha20Poly1305::new((&*key).into()).decrypt(
        &XNonce::from(*nonce),
        Payload {
            msg: sealed,
            aad: EPOCH_DOMAIN,
        },
    );
    Ok(plain
        .ok()
        .and_then(|p| <[u8; 8]>::try_from(p).ok())
        .map(u64::from_be_bytes))
}

/// Phrase de passe aléatoire (256 bits), jamais rendue ni conservée.
fn unknown() -> Result<Passphrase> {
    let mut b = Zeroizing::new([0u8; 32]);
    fill(b.as_mut())?;
    Passphrase::new(b.as_ref())
}

/// Octets aléatoires du système (marques et époques des coffres), effacés à la destruction.
fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    fill(b.as_mut())?;
    Ok(b)
}

fn fill(b: &mut [u8]) -> Result<()> {
    OsRng.try_fill_bytes(b).map_err(|_| Error::Crypto)
}

/// Efface les journaux laissés par une écriture tuée avant sa synchronisation (premier octet nul, ou fichier vide).
/// SQLite ne les rejoue ni ne les efface tant que **ce** coffre n'écrit pas : leur nom dirait que l'autre
/// emplacement sert (relecture, RT-36). Un journal « chaud », nécessaire à la réparation, n'est jamais touché ; SQLite l'a
/// déjà rejoué pendant les deux essais. Suppose qu'aucune autre connexion n'écrit dans ces fichiers :
/// l'application ouvre et ferme ses coffres sur un seul fil.
fn sweep(dir: &Path) {
    for f in SLOT_FILES {
        let path = dir.join(format!("{f}-journal"));
        let cold = std::fs::File::open(&path).is_ok_and(|mut j| {
            let mut first = [0u8; 1];
            matches!(j.read(&mut first), Ok(0)) || first == [0]
        });
        if cold {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Met à zéro la date de modification des trois fichiers, toujours ensemble : la date ne dit pas lequel a
/// servi. Sans effet sur le coffre en cas d'échec.
pub(crate) fn times(dir: &Path) {
    for f in SLOT_FILES.iter().chain(&[HEADER_FILE]) {
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(dir.join(f)) {
            let _ = file.set_modified(SystemTime::UNIX_EPOCH);
        }
    }
}
