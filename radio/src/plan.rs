//! Ce que le processus principal confie au processus `:radio`, et ce qu'il en reçoit.
//!
//! ```text
//! plan  : version u8 (= 1) | annonceur u8 (0 ou 1) | n u8 (1..=16) | n × (fenêtre u64 | annonce 15 |
//!         masque u8 | secret 32) | blobs
//! blobs : n u8 (≤ 24) | n × blob
//! ```
//! Les fenêtres se suivent. Rien d'autre n'est transmis : ni nom, ni clé de session, ni clé de file.

use pm_proto::{BLOB_LEN, Blob};
use zeroize::Zeroizing;

use crate::{RadioError, Slot};

/// Blobs au plus par échange et par sens.
pub const MAX_BLOBS: usize = 24;
/// Fenêtres au plus dans un plan.
pub const MAX_SLOTS: usize = 16;
const VERSION: u8 = 1;
const SLOT_LEN: usize = 8 + 15 + 1 + 32;

/// Une activation : un seul contact, quelques minutes.
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    /// Vrai : ce téléphone émet et l'autre cherche. Faux : l'inverse. Un seul des deux émet.
    pub advertiser: bool,
    /// Fenêtres consécutives : la durée de l'activation, et un peu avant et après pour les horloges.
    pub slots: Vec<Slot>,
    /// Copies des messages chiffrés qui attendent.
    pub blobs: Vec<Blob>,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Plan(<masqué>)")
    }
}

impl Plan {
    /// Encode ; refuse ce que [`Self::decode`] refuserait.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, RadioError> {
        self.check()?;
        let n = u8::try_from(self.slots.len()).map_err(|_| RadioError::Malformed)?;
        let blobs = encode_blobs(&self.blobs)?;
        let size = SLOT_LEN
            .saturating_mul(self.slots.len())
            .saturating_add(blobs.len())
            .saturating_add(3);
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(&[VERSION, u8::from(self.advertiser), n]);
        for s in &self.slots {
            out.extend_from_slice(&s.window.to_be_bytes());
            out.extend_from_slice(&s.id);
            out.push(s.mask);
            out.extend_from_slice(s.psk.as_slice());
        }
        out.extend_from_slice(&blobs);
        Ok(out)
    }

    /// Décode strictement.
    pub fn decode(bytes: &[u8]) -> Result<Self, RadioError> {
        let ([VERSION, role, n], rest) = bytes
            .split_first_chunk::<3>()
            .ok_or(RadioError::Malformed)?
        else {
            return Err(RadioError::Malformed);
        };
        let advertiser = match role {
            0 => false,
            1 => true,
            _ => return Err(RadioError::Malformed),
        };
        let mut rest = rest;
        let mut slots = Vec::new();
        for _ in 0..*n {
            let (window, r) = rest.split_first_chunk::<8>().ok_or(RadioError::Malformed)?;
            let (id, r) = r.split_first_chunk::<15>().ok_or(RadioError::Malformed)?;
            let (mask, r) = r.split_first().ok_or(RadioError::Malformed)?;
            let (psk, r) = r.split_first_chunk::<32>().ok_or(RadioError::Malformed)?;
            slots.push(Slot {
                window: u64::from_be_bytes(*window),
                id: *id,
                mask: *mask,
                psk: Zeroizing::new(*psk),
            });
            rest = r;
        }
        let plan = Self {
            advertiser,
            slots,
            blobs: decode_blobs(rest)?,
        };
        plan.check()?;
        Ok(plan)
    }

    fn check(&self) -> Result<(), RadioError> {
        let follow = self
            .slots
            .iter()
            .zip(self.slots.iter().skip(1))
            .all(|(a, b)| a.window.checked_add(1) == Some(b.window));
        if self.slots.is_empty() || self.slots.len() > MAX_SLOTS || !follow {
            return Err(RadioError::Malformed);
        }
        Ok(())
    }
}

/// Encode une liste de blobs.
pub fn encode_blobs(blobs: &[Blob]) -> Result<Vec<u8>, RadioError> {
    if blobs.len() > MAX_BLOBS {
        return Err(RadioError::Malformed);
    }
    let mut out = vec![u8::try_from(blobs.len()).map_err(|_| RadioError::Malformed)?];
    for b in blobs {
        out.extend_from_slice(b.as_bytes());
    }
    Ok(out)
}

/// Décode strictement une liste de blobs.
pub fn decode_blobs(bytes: &[u8]) -> Result<Vec<Blob>, RadioError> {
    let (n, rest) = bytes.split_first().ok_or(RadioError::Malformed)?;
    let n = usize::from(*n);
    if n > MAX_BLOBS || Some(rest.len()) != n.checked_mul(BLOB_LEN) {
        return Err(RadioError::Malformed);
    }
    rest.chunks(BLOB_LEN)
        .map(|b| Blob::from_bytes(b).map_err(|_| RadioError::Malformed))
        .collect()
}
