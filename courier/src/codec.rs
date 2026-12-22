//! Lecture et écriture strictes des formats du facteur : tailles bornées, aucun octet en trop toléré.

use pm_proto::{
    BLOB_ID_LEN, BLOB_LEN, BLOCK_LEN, Blob, BlobId, QUEUE_ID_LEN, RecvId, RelayAddress,
    SMALL_BLOCK_LEN, SendId,
};

/// Format invalide (volontairement sans détail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("format invalide")
    }
}

impl std::error::Error for Malformed {}

/// Résultat d'un décodage.
pub type Decoded<T> = Result<T, Malformed>;

/// Écriture dans un tampon (effacé par l'appelant s'il contient des secrets).
#[derive(Default)]
pub(crate) struct Writer {
    pub(crate) buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn u16(&mut self, v: usize) -> Decoded<()> {
        let v = u16::try_from(v).map_err(|_| Malformed)?;
        self.buf.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Bloc du protocole relais (petit ou grand), précédé d'un octet de taille.
    pub(crate) fn block(&mut self, b: &[u8]) -> Decoded<()> {
        self.u8(match b.len() {
            SMALL_BLOCK_LEN => 0,
            BLOCK_LEN => 1,
            _ => return Err(Malformed),
        });
        self.raw(b);
        Ok(())
    }

    pub(crate) fn relay(&mut self, r: &RelayAddress) -> Decoded<()> {
        let s = r.as_str().as_bytes();
        self.u8(u8::try_from(s.len()).map_err(|_| Malformed)?);
        self.raw(s);
        Ok(())
    }
}

/// Lecture stricte : toute lecture hors du tampon échoue ; [`Reader::finish`] refuse un reste.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self { rest: b }
    }

    pub(crate) fn take(&mut self, n: usize) -> Decoded<&'a [u8]> {
        if self.rest.len() < n {
            return Err(Malformed);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Bloc du protocole relais écrit par [`Writer::block`].
    pub(crate) fn block(&mut self) -> Decoded<&'a [u8]> {
        match self.u8()? {
            0 => self.take(SMALL_BLOCK_LEN),
            1 => self.take(BLOCK_LEN),
            _ => Err(Malformed),
        }
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Decoded<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    pub(crate) fn u8(&mut self) -> Decoded<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub(crate) fn u16(&mut self) -> Decoded<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Compteur borné par `max`.
    pub(crate) fn count(&mut self, max: usize) -> Decoded<usize> {
        let n = usize::from(u16::from_be_bytes(self.array()?));
        if n > max {
            return Err(Malformed);
        }
        Ok(n)
    }

    pub(crate) fn u64(&mut self) -> Decoded<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn relay(&mut self) -> Decoded<RelayAddress> {
        let n = usize::from(self.u8()?);
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| Malformed)?;
        RelayAddress::new(s).map_err(|_| Malformed)
    }

    pub(crate) fn recv_id(&mut self) -> Decoded<RecvId> {
        Ok(RecvId::from_bytes(self.array::<QUEUE_ID_LEN>()?))
    }

    pub(crate) fn send_id(&mut self) -> Decoded<SendId> {
        Ok(SendId::from_bytes(self.array::<QUEUE_ID_LEN>()?))
    }

    pub(crate) fn blob_id(&mut self) -> Decoded<BlobId> {
        Ok(BlobId::from_bytes(self.array::<BLOB_ID_LEN>()?))
    }

    pub(crate) fn blob(&mut self) -> Decoded<Blob> {
        Blob::from_bytes(self.take(BLOB_LEN)?).map_err(|_| Malformed)
    }

    pub(crate) fn finish(self) -> Decoded<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}
