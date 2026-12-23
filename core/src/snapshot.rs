//! Instantané de l'état de la messagerie, écrit **uniquement** dans le coffre local chiffré (SQLCipher).
//!
//! L'instantané contient des secrets (sessions, pré-clés, graines de files, état MLS) : il est construit
//! dans un tampon `Zeroizing` et n'est jamais exposé hors du crate (règle A1). La lecture est stricte et
//! bornée même si la source est le coffre authentifié : toute incohérence donne [`Error::Corrupted`]
//! (aucune panique), et la cible de fuzzing `snapshot` l'exerce.
//!
//! Encodage : entiers big-endian, octets préfixés par leur longueur (`u32`), options préfixées par
//! `0`/`1`. En-tête `PMST` ‖ version ‖ SHA-256 du corps : l'empreinte est vérifiée avant toute lecture.
//! Le coffre est déjà authentifié par SQLCipher (HMAC par page) ; l'empreinte protège en plus contre un
//! instantané mal écrit, car le magasin MLS en mémoire d'OpenMLS panique sur une valeur invalide
//! (DECISIONS.md, tâche 19).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const MAGIC: &[u8; 4] = b"PMST";
const DIGEST_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + DIGEST_LEN;
/// Version du format d'instantané (2 : réveils groupés ; 3 : clés d'envoi des boîtes de groupe par
/// époque, red team RT-12 ; 4 : facteur ; 5 : messages repris après un changement de file, RT-19 ;
/// 6 : files de réserve, liste de relais, pauses leurres, RT-17 ; 7 : durée éphémère par défaut et
/// proposition encore ouverte par contact ; 8 : étape de poignée de main en attente de confirmation ;
/// 9 : boîtes de groupe déplacées ; 10 : rythme Rapide par conversation ; 14 : médias de groupe gardés
/// jusqu'à ce que le facteur les ait pris, RT-38 ; 15 : files remplacées pas encore reprises, RT-40).
pub(crate) const VERSION: u8 = 15;
/// Plus ancienne version encore lue : les coffres déjà créés s'ouvrent, puis passent à [`VERSION`] au
/// premier enregistrement.
const OLDEST_VERSION: u8 = 13;
/// Version à partir de laquelle les médias de groupe gardés sont écrits.
pub(crate) const KEPT_MEDIA_VERSION: u8 = 14;
/// Version à partir de laquelle les files remplacées pas encore reprises sont écrites.
pub(crate) const REPLACED_VERSION: u8 = 15;
/// Taille maximale d'un instantané (garde-fou contre un coffre corrompu).
pub const MAX_SNAPSHOT_LEN: usize = 256 * 1024 * 1024;

/// Écriture d'un instantané.
pub(crate) struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    pub(crate) fn new() -> Self {
        let mut w = Self(Zeroizing::new(Vec::new()));
        w.raw(MAGIC);
        w.u8(VERSION);
        w.raw(&[0; DIGEST_LEN]);
        w
    }

    pub(crate) fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.raw(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.raw(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.raw(&v.to_be_bytes());
    }

    /// Nombre d'éléments ou longueur (refusé au-delà de `u32`).
    pub(crate) fn len(&mut self, n: usize) -> Result<()> {
        self.u32(u32::try_from(n).map_err(|_| Error::InvalidParams)?);
        Ok(())
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> Result<()> {
        self.len(b.len())?;
        self.raw(b);
        Ok(())
    }

    pub(crate) fn str(&mut self, s: &str) -> Result<()> {
        self.bytes(s.as_bytes())
    }

    pub(crate) fn finish(mut self) -> Result<Zeroizing<Vec<u8>>> {
        if self.0.len() > MAX_SNAPSHOT_LEN {
            return Err(Error::InvalidParams);
        }
        let (header, body) = self.0.split_at_mut(HEADER_LEN);
        let digest = Sha256::digest(&*body);
        header
            .get_mut(HEADER_LEN.saturating_sub(DIGEST_LEN)..)
            .ok_or(Error::InvalidParams)?
            .copy_from_slice(digest.as_slice());
        Ok(self.0)
    }
}

/// Lecture stricte d'un instantané.
pub(crate) struct Reader<'a>(&'a [u8], u8);

impl<'a> Reader<'a> {
    /// Vérifie l'en-tête.
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_LEN {
            return Err(Error::Corrupted);
        }
        let mut r = Self(bytes, VERSION);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(Error::Corrupted);
        }
        r.1 = r.u8()?;
        if !(OLDEST_VERSION..=VERSION).contains(&r.1) {
            return Err(Error::Corrupted);
        }
        let digest = r.take(DIGEST_LEN)?;
        if Sha256::digest(r.0).as_slice() != digest {
            return Err(Error::Corrupted);
        }
        Ok(r)
    }

    /// Version du format lu.
    pub(crate) fn version(&self) -> u8 {
        self.1
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Corrupted)?;
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Corrupted)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Corrupted),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Nombre d'éléments : jamais plus que d'octets restants (chaque élément en occupe au moins un), ce
    /// qui borne toute boucle de lecture sans préallocation.
    pub(crate) fn count(&mut self) -> Result<usize> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Corrupted)?;
        if n > self.0.len() {
            return Err(Error::Corrupted);
        }
        Ok(n)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Corrupted)?;
        self.take(n)
    }

    pub(crate) fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| Error::Corrupted)
    }

    /// Fin attendue : aucun octet en trop.
    pub(crate) fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Corrupted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_roundtrip_and_truncation_is_detected() {
        let mut w = Writer::new();
        w.u8(7);
        w.bool(true);
        w.u16(513);
        w.u32(70_000);
        w.u64(u64::MAX);
        w.bytes(b"abc").unwrap();
        w.str("é").unwrap();
        w.len(0).unwrap();
        let bytes = w.finish().unwrap();
        let mut r = Reader::new(&bytes).unwrap();
        assert_eq!(r.u8().unwrap(), 7);
        assert!(r.bool().unwrap());
        assert_eq!(r.u16().unwrap(), 513);
        assert_eq!(r.u32().unwrap(), 70_000);
        assert_eq!(r.u64().unwrap(), u64::MAX);
        assert_eq!(r.bytes().unwrap(), b"abc");
        assert_eq!(r.str().unwrap(), "é");
        assert_eq!(r.count().unwrap(), 0);
        r.end().unwrap();

        // Troncature avec empreinte recalculée : c'est la lecture elle-même qui doit la détecter.
        for cut in HEADER_LEN..bytes.len() {
            let parsed = Reader::new(&sealed(&bytes[HEADER_LEN..cut])).and_then(|mut r| {
                r.u8()?;
                r.bool()?;
                r.u16()?;
                r.u32()?;
                r.u64()?;
                r.bytes()?;
                r.str()?;
                r.count()?;
                r.end()
            });
            assert!(parsed.is_err(), "troncature à {cut} non détectée");
            assert!(Reader::new(&bytes[..cut]).is_err(), "empreinte");
        }
    }

    fn sealed(body: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(body);
        w.finish().unwrap()
    }

    #[test]
    fn bad_header_digest_booleans_and_counts_are_rejected() {
        assert!(Reader::new(b"PMST").is_err());
        let mut other = sealed(b"").to_vec();
        other[0] = b'X';
        assert!(Reader::new(&other).is_err());
        let mut version = sealed(b"").to_vec();
        version[4] = VERSION.wrapping_add(1);
        assert!(Reader::new(&version).is_err());
        // Corps modifié sans recalcul de l'empreinte.
        let mut altered = sealed(b"\x00").to_vec();
        *altered.last_mut().unwrap() = 1;
        assert!(Reader::new(&altered).is_err());
        let two = sealed(b"\x02");
        assert!(Reader::new(&two).unwrap().bool().is_err());
        // 1000 éléments annoncés pour 0 octet restant.
        let many = sealed(b"\x00\x00\x03\xe8");
        assert!(Reader::new(&many).unwrap().count().is_err());
        let extra = sealed(b"\x00");
        assert!(Reader::new(&extra).unwrap().end().is_err());
    }
}
