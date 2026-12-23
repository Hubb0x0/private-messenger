//! Conversation entre deux téléphones reliés : poignée de main Noise, puis séries de trames de taille fixe.
//!
//! Tout ce qui passe a la même taille, qu'il y ait des messages ou non : chacun envoie une série de
//! [`ROUND`] trames, à tour de rôle ; une série de plus si l'un des deux a encore des blobs. Aucune
//! commande : une trame ne porte qu'un blob, ou rien.

use pm_proto::{BLOB_LEN, Blob};
use snow::{HandshakeState, TransportState};

use crate::plan::MAX_BLOBS;
use crate::{RadioError, Slot};

const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
const TAG_LEN: usize = 16;
/// Longueur de chacun des deux messages de la poignée de main.
pub const HANDSHAKE_LEN: usize = 32 + TAG_LEN;
/// Trames par série.
pub const ROUND: usize = 8;
const MAX_ROUNDS: usize = MAX_BLOBS / ROUND;
const PLAIN_LEN: usize = 1 + BLOB_LEN;
const FRAME_LEN: usize = PLAIN_LEN + TAG_LEN;
/// Longueur d'une série.
pub const ROUND_LEN: usize = ROUND * FRAME_LEN;
/// Bits du premier octet d'une trame.
const HAS_BLOB: u8 = 1;
const MORE: u8 = 2;

/// Ce que l'appelant doit faire maintenant.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    /// Envoyer ces octets, puis rappeler [`Exchange::step`] sans données.
    Write(Vec<u8>),
    /// Lire exactement ce nombre d'octets, puis les donner à [`Exchange::step`].
    Read(usize),
    /// Terminé : fermer la liaison et éteindre la radio.
    Done,
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write(b) => write!(f, "Write({} octets)", b.len()),
            Self::Read(n) => write!(f, "Read({n})"),
            Self::Done => f.write_str("Done"),
        }
    }
}

enum Stage {
    /// Notre message de poignée de main part à la prochaine étape.
    Hello(Box<HandshakeState>),
    /// Message de l'autre attendu (`false` : pas encore demandé à l'appelant).
    Wait(Box<HandshakeState>, bool),
    /// Notre série part à la prochaine étape.
    Send(Box<TransportState>),
    /// Série de l'autre attendue.
    Receive(Box<TransportState>, bool),
    End,
    /// Refusé : aucune étape ne suit.
    Failed,
}

/// Un échange, d'un côté.
pub struct Exchange {
    stage: Stage,
    initiator: bool,
    out: std::vec::IntoIter<Blob>,
    received: Vec<Blob>,
    /// L'un des deux a annoncé d'autres blobs après la série en cours.
    more: bool,
    rounds: usize,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Exchange(<masqué>)")
    }
}

impl Exchange {
    /// Prépare un échange. `initiator` : celui qui a trouvé l'annonce et se connecte.
    pub fn new(slot: &Slot, initiator: bool, blobs: Vec<Blob>) -> Result<Self, RadioError> {
        if blobs.len() > MAX_BLOBS {
            return Err(RadioError::Malformed);
        }
        let params = NOISE.parse().map_err(|_| RadioError::Malformed)?;
        let builder = snow::Builder::new(params)
            .psk(0, &slot.psk)
            .map_err(|_| RadioError::Malformed)?;
        let state = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        };
        let state = Box::new(state.map_err(|_| RadioError::Malformed)?);
        Ok(Self {
            stage: if initiator {
                Stage::Hello(state)
            } else {
                Stage::Wait(state, false)
            },
            initiator,
            out: blobs.into_iter(),
            received: Vec::new(),
            more: false,
            rounds: 0,
        })
    }

    /// Avance d'une étape. `input` : les octets demandés par [`Action::Read`], vide sinon. Toute erreur est
    /// définitive ; les blobs déjà reçus restent valables ([`Self::take_received`]).
    pub fn step(&mut self, input: &[u8]) -> Result<Action, RadioError> {
        match std::mem::replace(&mut self.stage, Stage::Failed) {
            Stage::Hello(mut noise) => {
                let mut buf = vec![0u8; HANDSHAKE_LEN];
                let n = noise
                    .write_message(&[], &mut buf)
                    .map_err(|_| RadioError::Refused)?;
                buf.truncate(n);
                self.stage = if self.initiator {
                    Stage::Wait(noise, false)
                } else {
                    // Celui qui répond attend une trame de l'autre avant d'envoyer quoi que ce soit : une
                    // poignée de main rejouée n'obtient rien.
                    Stage::Receive(transport(*noise)?, false)
                };
                Ok(Action::Write(buf))
            }
            Stage::Wait(noise, false) => {
                self.stage = Stage::Wait(noise, true);
                Ok(Action::Read(HANDSHAKE_LEN))
            }
            Stage::Wait(mut noise, true) => {
                let mut empty = [0u8; TAG_LEN];
                match noise.read_message(input, &mut empty) {
                    Ok(0) => {}
                    _ => return Err(RadioError::Refused),
                }
                self.stage = if self.initiator {
                    Stage::Send(transport(*noise)?)
                } else {
                    Stage::Hello(noise)
                };
                self.step(&[])
            }
            Stage::Send(mut link) => {
                let series = self.series(&mut link)?;
                self.stage = if self.initiator {
                    Stage::Receive(link, false)
                } else {
                    self.after_round(link)?
                };
                Ok(Action::Write(series))
            }
            Stage::Receive(link, false) => {
                self.stage = Stage::Receive(link, true);
                Ok(Action::Read(ROUND_LEN))
            }
            Stage::Receive(mut link, true) => {
                self.accept(&mut link, input)?;
                self.stage = if self.initiator {
                    self.after_round(link)?
                } else {
                    Stage::Send(link)
                };
                self.step(&[])
            }
            Stage::End => {
                self.stage = Stage::End;
                Ok(Action::Done)
            }
            Stage::Failed => Err(RadioError::Refused),
        }
    }

    /// Blobs reçus jusqu'ici, dans l'ordre.
    pub fn take_received(&mut self) -> Vec<Blob> {
        std::mem::take(&mut self.received)
    }

    /// Une série complète, dans les deux sens, vient de passer.
    fn after_round(&mut self, link: Box<TransportState>) -> Result<Stage, RadioError> {
        self.rounds = self.rounds.saturating_add(1);
        if !std::mem::take(&mut self.more) {
            return Ok(Stage::End);
        }
        if self.rounds >= MAX_ROUNDS {
            return Err(RadioError::Refused);
        }
        Ok(if self.initiator {
            Stage::Send(link)
        } else {
            Stage::Receive(link, false)
        })
    }

    fn series(&mut self, link: &mut TransportState) -> Result<Vec<u8>, RadioError> {
        let blobs: Vec<Blob> = self.out.by_ref().take(ROUND).collect();
        let more = self.out.len() > 0;
        self.more |= more;
        let mut series = Vec::with_capacity(ROUND_LEN);
        let mut sealed = vec![0u8; FRAME_LEN];
        let mut blobs = blobs.iter();
        for _ in 0..ROUND {
            let blob = blobs.next();
            let mut plain = Vec::with_capacity(PLAIN_LEN);
            plain.push(if blob.is_some() { HAS_BLOB } else { 0 } | if more { MORE } else { 0 });
            plain.extend_from_slice(blob.map_or(&[], |b| b.as_bytes().as_slice()));
            plain.resize(PLAIN_LEN, 0);
            let n = link
                .write_message(&plain, &mut sealed)
                .map_err(|_| RadioError::Refused)?;
            series.extend_from_slice(sealed.get(..n).ok_or(RadioError::Malformed)?);
        }
        Ok(series)
    }

    fn accept(&mut self, link: &mut TransportState, series: &[u8]) -> Result<(), RadioError> {
        if series.len() != ROUND_LEN {
            return Err(RadioError::Malformed);
        }
        let mut plain = vec![0u8; FRAME_LEN];
        for frame in series.chunks(FRAME_LEN) {
            let n = link
                .read_message(frame, &mut plain)
                .map_err(|_| RadioError::Refused)?;
            let (flags, blob) = plain
                .get(..n)
                .and_then(<[u8]>::split_first)
                .ok_or(RadioError::Malformed)?;
            if *flags > HAS_BLOB | MORE {
                return Err(RadioError::Malformed);
            }
            self.more |= flags & MORE != 0;
            if flags & HAS_BLOB != 0 {
                let blob = Blob::from_bytes(blob).map_err(|_| RadioError::Malformed)?;
                self.received.push(blob);
            }
        }
        Ok(())
    }
}

fn transport(noise: HandshakeState) -> Result<Box<TransportState>, RadioError> {
    noise
        .into_transport_mode()
        .map(Box::new)
        .map_err(|_| RadioError::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un appareil qui annonce sans fin d'autres messages est coupé après [`MAX_ROUNDS`] séries : il ne
    /// garde pas la radio allumée et ne fait pas grossir la mémoire. (Un tel appareil ne peut pas être
    /// construit par l'interface publique, d'où ce test interne.)
    #[test]
    fn a_peer_that_never_stops_is_cut_off() -> Result<(), RadioError> {
        let slot = crate::slot(&crate::first_key(&[1; 32], &[2; 32])?, 7)?;
        let blob = Blob::from_bytes(&[5; BLOB_LEN]).map_err(|_| RadioError::Malformed)?;
        let mut greedy = Exchange::new(&slot, true, Vec::new())?;
        greedy.out = vec![blob; 10 * MAX_BLOBS].into_iter();
        let mut honest = Exchange::new(&slot, false, Vec::new())?;
        let mut wires = (Vec::new(), Vec::new());
        let mut wants = (0, 0);
        for _ in 0..200 {
            // Le bavard s'arrête aussi de lui-même (même code), mais jamais avant l'autre.
            let _ = advance(&mut greedy, &mut wants.0, &mut wires.0, &mut wires.1);
            if let Err(e) = advance(&mut honest, &mut wants.1, &mut wires.1, &mut wires.0) {
                assert_eq!(e, RadioError::Refused);
                assert_eq!(honest.take_received().len(), MAX_BLOBS);
                return Ok(());
            }
        }
        Err(RadioError::Malformed)
    }

    /// Une étape, si les octets attendus sont là.
    fn advance(
        side: &mut Exchange,
        want: &mut usize,
        from: &mut Vec<u8>,
        to: &mut Vec<u8>,
    ) -> Result<(), RadioError> {
        if from.len() < *want {
            return Ok(());
        }
        let input: Vec<u8> = from.drain(..std::mem::take(want)).collect();
        match side.step(&input)? {
            Action::Write(w) => to.extend(w),
            Action::Read(n) => *want = n,
            Action::Done => {}
        }
        Ok(())
    }
}
