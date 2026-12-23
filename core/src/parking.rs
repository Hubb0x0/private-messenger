//! Mise de côté de l'état du facteur quand un autre coffre s'ouvre (module « coffre leurre »).
//!
//! Le facteur ne sert qu'un coffre à la fois : quand un coffre s'ouvre, tout ce qu'il détenait pour
//! l'autre (table des files, blobs) est chiffré avec la marque de cet autre, puis oublié. Seul l'autre
//! coffre, rouvert avec sa phrase de passe, redonne sa marque.
//!
//! Deux fichiers, `a.box` et `b.box`, existent chez tout le monde, de même taille fixe, remplis d'octets
//! aléatoires à la création. Une boîte est une suite de morceaux de taille fixe, chacun scellé par
//! XChaCha20-Poly1305 avec un nonce aléatoire : `nonce (24) || chiffré (64 Kio) || sceau (16)`. Seuls les
//! morceaux utiles sont réécrits ; sans la marque, un morceau scellé ne se distingue pas d'octets
//! aléatoires. Le premier morceau, écrit en dernier, porte la longueur et un tirage qui lie les autres.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pm_courier::Seed;
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::store::write_new_private_file;

/// Noms des deux boîtes.
pub const BOX_FILES: [&str; 2] = ["a.box", "b.box"];
/// Morceaux d'une boîte : assez pour l'état le plus gros du facteur (6 144 blobs et la table).
pub const BOX_CHUNKS: u32 = 1_216;

const PLAIN: usize = 64 * 1024;
const NONCE: usize = 24;
const SEALED: usize = NONCE + PLAIN + 16;
const LINK: usize = 16;
const HEAD: usize = 4 + LINK;
const DOMAIN: &[u8] = b"pm-core/parking/v1";

/// Les deux boîtes d'un appareil.
#[derive(Debug)]
pub struct Boxes {
    dir: PathBuf,
    chunks: u32,
}

fn fill(b: &mut [u8]) -> Result<()> {
    OsRng.try_fill_bytes(b).map_err(|_| Error::Crypto)
}

fn aad(index: u32, link: &[u8]) -> Vec<u8> {
    [DOMAIN, &index.to_be_bytes(), link].concat()
}

fn position(index: u32) -> Result<u64> {
    let len = u64::try_from(SEALED).map_err(|_| Error::Corrupted)?;
    Ok(u64::from(index).saturating_mul(len))
}

/// Dates neutralisées, toujours ensemble.
fn times(dir: &Path) {
    for f in BOX_FILES {
        if let Ok(file) = OpenOptions::new().write(true).open(dir.join(f)) {
            let _ = file.set_modified(SystemTime::UNIX_EPOCH);
        }
    }
}

impl Boxes {
    /// Boîtes de `dir`, créées si elles manquent (fichier absent ou création interrompue).
    pub fn open(dir: &Path) -> Result<Self> {
        Self::with_chunks(dir, BOX_CHUNKS)
    }

    /// [`Boxes::open`] avec une autre taille (tests).
    pub fn with_chunks(dir: &Path, chunks: u32) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let new = Self {
            dir: dir.to_path_buf(),
            chunks,
        };
        for f in BOX_FILES {
            let path = dir.join(f);
            if std::fs::metadata(&path).is_ok_and(|m| position(chunks).is_ok_and(|p| p == m.len()))
            {
                continue;
            }
            let _ = std::fs::remove_file(&path);
            write_new_private_file(&path, &[])?;
            let mut file = OpenOptions::new().append(true).open(&path)?;
            let mut noise = vec![0u8; SEALED];
            for _ in 0..chunks {
                fill(&mut noise)?;
                file.write_all(&noise)?;
            }
            file.sync_all()?;
        }
        new.times();
        Ok(new)
    }

    fn times(&self) {
        times(&self.dir);
    }

    fn file(&self, name: &str) -> Result<File> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.dir.join(name))?)
    }

    /// Premier morceau : longueur de l'état, tirage, début de l'état.
    fn head(&self, name: &str, owner: &Seed) -> Option<(File, Zeroizing<Vec<u8>>)> {
        let mut file = self.file(name).ok()?;
        let plain = read_chunk(&mut file, owner, 0, &[]).ok()?;
        Some((file, plain))
    }

    fn write(&self, name: &str, owner: &Seed, state: &[u8]) -> Result<()> {
        let mut link = [0u8; LINK];
        fill(&mut link)?;
        let len = u32::try_from(state.len()).map_err(|_| Error::InvalidParams)?;
        let mut all = Zeroizing::new(Vec::with_capacity(state.len().saturating_add(HEAD)));
        all.extend_from_slice(&len.to_be_bytes());
        all.extend_from_slice(&link);
        all.extend_from_slice(state);
        let parts: Vec<(u32, &[u8])> = (0u32..).zip(all.chunks(PLAIN)).collect();
        if u32::try_from(parts.len()).map_or(true, |n| n > self.chunks) {
            return Err(Error::InvalidParams);
        }
        let mut file = self.file(name)?;
        for (i, part) in parts.iter().skip(1) {
            write_chunk(&mut file, owner, *i, &link, part)?;
        }
        file.sync_all()?;
        if let Some((i, part)) = parts.first() {
            write_chunk(&mut file, owner, *i, &[], part)?;
        }
        file.sync_all()?;
        Ok(())
    }

    fn read(&self, owner: &Seed) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some((mut file, head)) = BOX_FILES.iter().find_map(|f| self.head(f, owner)) else {
            return Ok(None);
        };
        let (len, rest) = head.split_at_checked(4).ok_or(Error::Corrupted)?;
        let (link, first) = rest.split_at_checked(LINK).ok_or(Error::Corrupted)?;
        let len = u32::from_be_bytes(len.try_into().map_err(|_| Error::Corrupted)?);
        let len = usize::try_from(len).map_err(|_| Error::Corrupted)?;
        let max = PLAIN.saturating_mul(usize::try_from(self.chunks).unwrap_or(0));
        if len > max {
            return Err(Error::Corrupted);
        }
        // Capacité fixée d'avance : aucune copie de l'état laissée dans la mémoire libérée.
        let mut out = Zeroizing::new(Vec::with_capacity(len.saturating_add(PLAIN)));
        out.extend_from_slice(first);
        for i in 1..self.chunks {
            if out.len() >= len {
                break;
            }
            out.extend_from_slice(&read_chunk(&mut file, owner, i, link)?);
        }
        if out.len() < len {
            return Err(Error::Corrupted);
        }
        out.truncate(len);
        Ok(Some(out))
    }

    fn erase(&self, owner: &Seed) -> Result<()> {
        for name in BOX_FILES {
            let Some((mut file, head)) = self.head(name, owner) else {
                continue;
            };
            let len = head
                .first_chunk::<4>()
                .map_or(0, |b| u32::from_be_bytes(*b));
            let used = usize::try_from(len)
                .unwrap_or(usize::MAX)
                .saturating_add(HEAD)
                .div_ceil(PLAIN);
            let used = u32::try_from(used).unwrap_or(u32::MAX).min(self.chunks);
            let mut noise = vec![0u8; SEALED];
            for i in 0..used {
                fill(&mut noise)?;
                file.seek(SeekFrom::Start(position(i)?))?;
                file.write_all(&noise)?;
            }
            file.sync_all()?;
        }
        Ok(())
    }

    fn choose(&self, owner: &Seed, next: &Seed) -> Result<&'static str> {
        let [a, b] = BOX_FILES;
        let holds = |name: &str, who: &Seed| self.head(name, who).is_some();
        // Sa boîte s'il en a déjà une ; sinon jamais celle du coffre qui s'ouvre ; sinon au hasard.
        if holds(a, owner) || holds(b, next) {
            return Ok(a);
        }
        if holds(b, owner) || holds(a, next) {
            return Ok(b);
        }
        let mut r = [0u8; 1];
        fill(&mut r)?;
        Ok(if r[0] & 1 == 0 { a } else { b })
    }
}

fn write_chunk(file: &mut File, key: &Seed, i: u32, link: &[u8], part: &[u8]) -> Result<()> {
    let mut nonce = [0u8; NONCE];
    fill(&mut nonce)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(PLAIN));
    plain.extend_from_slice(part);
    plain.resize(PLAIN, 0);
    let sealed = XChaCha20Poly1305::new(key.bytes().into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &aad(i, link),
            },
        )
        .map_err(|_| Error::Crypto)?;
    file.seek(SeekFrom::Start(position(i)?))?;
    file.write_all(&[&nonce[..], &sealed].concat())?;
    Ok(())
}

fn read_chunk(file: &mut File, key: &Seed, i: u32, link: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw = vec![0u8; SEALED];
    file.seek(SeekFrom::Start(position(i)?))?;
    file.read_exact(&mut raw)?;
    let (nonce, sealed) = raw.split_first_chunk::<NONCE>().ok_or(Error::Corrupted)?;
    XChaCha20Poly1305::new(key.bytes().into())
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: sealed,
                aad: &aad(i, link),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupted)
}

/// Boîtes créées au premier usage : leur création (deux fichiers de 76 Mio) ne doit pas retarder le
/// démarrage du service.
#[derive(Debug)]
pub struct LazyBoxes {
    dir: PathBuf,
    boxes: Option<Boxes>,
}

impl LazyBoxes {
    /// Boîtes de `dir`, pas encore ouvertes.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            boxes: None,
        }
    }

    fn get(&mut self) -> Option<&mut Boxes> {
        if self.boxes.is_none() {
            self.boxes = Boxes::open(&self.dir).ok();
        }
        self.boxes.as_mut()
    }
}

impl pm_courier::Parking for LazyBoxes {
    fn park(&mut self, owner: &Seed, next: &Seed, state: &[u8]) -> bool {
        self.get().is_some_and(|b| b.park(owner, next, state))
    }

    fn ready(&mut self) -> bool {
        self.get().is_some()
    }

    fn unpark(&mut self, owner: &Seed) -> Option<Zeroizing<Vec<u8>>> {
        self.get()?.unpark(owner)
    }

    fn forget(&mut self, owner: &Seed) {
        if let Some(b) = self.get() {
            b.forget(owner);
        }
    }

    fn settle(&mut self) {
        // Pas encore ouvertes : seules leurs dates comptent, pas leur contenu.
        match &self.boxes {
            Some(b) => b.times(),
            None => times(&self.dir),
        }
    }
}

impl pm_courier::Parking for Boxes {
    fn park(&mut self, owner: &Seed, next: &Seed, state: &[u8]) -> bool {
        let done = self
            .choose(owner, next)
            .and_then(|name| self.write(name, owner, state));
        self.times();
        done.is_ok()
    }

    fn ready(&mut self) -> bool {
        true
    }

    fn unpark(&mut self, owner: &Seed) -> Option<Zeroizing<Vec<u8>>> {
        self.read(owner).ok().flatten()
    }

    fn forget(&mut self, owner: &Seed) {
        let _ = self.erase(owner);
        self.times();
    }

    fn settle(&mut self) {
        self.times();
    }
}
