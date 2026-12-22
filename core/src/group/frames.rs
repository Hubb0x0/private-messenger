//! Blocs de taille fixe : découpage d'un message MLS, lecture stricte d'un bloc et réassemblage.

use rand::TryRngCore;
use rand::rngs::OsRng;

use crate::error::{Error, Result};
use crate::snapshot::{Reader as SnapReader, Writer};

use super::{
    FRAME_CAPACITY, FRAME_DATA, FRAME_HEADER, FRAME_NOISE, MAX_FRAMES, MAX_PARTIALS, Reader,
};

/// Bloc reçu dans une boîte de groupe.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    /// Bloc factice (rafale arrondie).
    Noise,
    /// Bloc de données d'un message MLS.
    Data {
        id: [u8; 16],
        index: usize,
        count: usize,
        data: &'a [u8],
    },
}

/// Découpe un message MLS en blocs, complétés par des blocs factices jusqu'à une puissance de deux.
pub(crate) fn split_frames(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.is_empty() {
        return Err(Error::InvalidParams);
    }
    let parts: Vec<&[u8]> = bytes.chunks(FRAME_CAPACITY).collect();
    if parts.len() > MAX_FRAMES {
        return Err(Error::GroupFull);
    }
    let count = u8::try_from(parts.len()).map_err(|_| Error::InvalidParams)?;
    let mut id = [0u8; 16];
    OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Crypto)?;
    let mut frames = Vec::new();
    for (index, data) in parts.into_iter().enumerate() {
        let mut f = Vec::with_capacity(FRAME_HEADER.saturating_add(data.len()));
        f.push(FRAME_DATA);
        f.extend_from_slice(&id);
        f.push(u8::try_from(index).map_err(|_| Error::InvalidParams)?);
        f.push(count);
        f.extend_from_slice(data);
        frames.push(f);
    }
    let target = frames
        .len()
        .checked_next_power_of_two()
        .unwrap_or(MAX_FRAMES);
    while frames.len() < target {
        frames.push(noise_frame());
    }
    Ok(frames)
}

/// Bloc factice : une fois scellé, rien ne le distingue d'un autre pour le relais.
pub(crate) fn noise_frame() -> Vec<u8> {
    vec![FRAME_NOISE]
}

/// Lecture stricte d'un bloc.
pub(crate) fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    let mut r = Reader(bytes);
    match r.u8()? {
        FRAME_NOISE if r.0.is_empty() => Ok(Frame::Noise),
        FRAME_DATA => {
            let id = r.array()?;
            let index = usize::from(r.u8()?);
            let count = usize::from(r.u8()?);
            let data = r.0;
            if count == 0
                || count > MAX_FRAMES
                || index >= count
                || data.is_empty()
                || data.len() > FRAME_CAPACITY
            {
                return Err(Error::Malformed);
            }
            Ok(Frame::Data {
                id,
                index,
                count,
                data,
            })
        }
        _ => Err(Error::Malformed),
    }
}

/// Message MLS en cours de réassemblage.
struct Partial {
    id: [u8; 16],
    parts: Vec<Option<Vec<u8>>>,
}

/// Réassemblage borné des blocs d'une boîte (plusieurs expéditeurs entrelacés).
#[derive(Default)]
pub(crate) struct Reassembly(Vec<Partial>);

impl Reassembly {
    /// Ajoute un bloc ; renvoie le message complet quand tous ses blocs sont arrivés.
    pub(crate) fn push(&mut self, frame: Frame<'_>) -> Option<Vec<u8>> {
        let Frame::Data {
            id,
            index,
            count,
            data,
        } = frame
        else {
            return None;
        };
        let pos = match self.0.iter().position(|p| p.id == id) {
            Some(pos) => pos,
            None => {
                if self.0.len() >= MAX_PARTIALS {
                    self.0.remove(0);
                }
                self.0.push(Partial {
                    id,
                    parts: vec![None; count],
                });
                self.0.len().checked_sub(1)?
            }
        };
        let partial = self.0.get_mut(pos)?;
        if partial.parts.len() != count {
            // Incohérence : le message est abandonné.
            self.0.remove(pos);
            return None;
        }
        *partial.parts.get_mut(index)? = Some(data.to_vec());
        if partial.parts.iter().any(Option::is_none) {
            return None;
        }
        let done = self.0.remove(pos);
        Some(done.parts.into_iter().flatten().flatten().collect())
    }
}

impl Reassembly {
    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        w.len(self.0.len())?;
        for p in &self.0 {
            w.raw(&p.id);
            w.len(p.parts.len())?;
            for part in &p.parts {
                match part {
                    None => w.u8(0),
                    Some(b) => {
                        w.u8(1);
                        w.bytes(b)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn read(r: &mut SnapReader<'_>) -> Result<Self> {
        let n = r.count()?;
        if n > MAX_PARTIALS {
            return Err(Error::Corrupted);
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let id = r.array()?;
            let count = r.count()?;
            if count == 0 || count > MAX_FRAMES {
                return Err(Error::Corrupted);
            }
            let mut parts = Vec::new();
            for _ in 0..count {
                parts.push(match r.u8()? {
                    0 => None,
                    1 => {
                        let b = r.bytes()?;
                        if b.is_empty() || b.len() > FRAME_CAPACITY {
                            return Err(Error::Corrupted);
                        }
                        Some(b.to_vec())
                    }
                    _ => return Err(Error::Corrupted),
                });
            }
            out.push(Partial { id, parts });
        }
        Ok(Self(out))
    }
}

/// Lecteur public des blocs d'une boîte de groupe : la même lecture stricte et le même réassemblage
/// borné que la relève, exposés pour le fuzzing et les auditeurs (voir docs/FEATURES.md). Ne fait
/// rien d'autre que décoder.
#[derive(Default)]
pub struct FrameReader(Reassembly);

impl FrameReader {
    /// Lit un bloc déchiffré ; renvoie le message MLS complet quand tous ses blocs sont arrivés.
    pub fn feed(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.push(parse_frame(frame)?))
    }
}

/// Découpe publique d'un message MLS en blocs (pendant de [`FrameReader`], pour le fuzzing).
pub fn frames_of(message: &[u8]) -> Result<Vec<Vec<u8>>> {
    split_frames(message)
}
