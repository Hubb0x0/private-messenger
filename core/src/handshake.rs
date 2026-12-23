//! Messages de contrôle de la poignée de main entre deux contacts (PROTOCOL.md §4.2).
//!
//! Ils voyagent chiffrés par libsignal, comme les messages applicatifs, et ont la même taille fixe
//! ([`APP_MESSAGE_LEN`]) : le relais ne peut pas les distinguer d'un message ordinaire. Leurs types
//! (8 à 10, 15, 16, 24, 25) ne sont jamais acceptés par [`crate::message::AppMessage::decode`], et inversement.
//!
//! | octets | champ |
//! |---|---|
//! | 0 | version (= 1) |
//! | 1 | type : 8 demande, 9 acceptation, 10 prêt, 15 file déplacée, 16 renouvellement, 24 Bluetooth, 25 fin du Bluetooth |
//! | 2..4 | réservé (zéros) |
//! | 4.. | charge utile, puis zéros jusqu'à la fin |
//!
//! Charges utiles : demande = longueur u8 + adresse du relais de réponse + `send_id` (32 o) + clé de
//! file (32 o) + clé publique d'envoi (32 o) ; acceptation = clé publique d'envoi (32 o) ; prêt = vide ;
//! file déplacée = longueur u8 + adresse du relais + `send_id` (32 o) + clé de file (32 o) + graine
//! d'envoi (32 o) (red team RT-13 : notre file de réception a disparu, elle est remplacée) ;
//! renouvellement = vide (« remplace la file où je t'écris » : le contact répond par une file déplacée,
//! au plus une fois par jour et par contact ; bouton « renouveler toutes mes files » et rotation
//! périodique) ; Bluetooth = moitié de secret (32 o) + jour u64 (partie 2, module 5) ; fin du Bluetooth =
//! vide. Ces deux types portent, comme file déplacée, un numéro d'annonce.

use pm_proto::secrets::AUTH_SEED_LEN;
use pm_proto::{PUB_LEN, QUEUE_ID_LEN, SendId};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::message::{APP_MESSAGE_LEN, VERSION};
use crate::messenger::RelayAddress;
use crate::secrets::{QUEUE_KEY_LEN, QueueKey};

const KIND_REQUEST: u8 = 8;
const KIND_ACCEPT: u8 = 9;
const KIND_READY: u8 = 10;
const KIND_MOVE: u8 = 15;
const KIND_RENEW: u8 = 16;
const KIND_RADIO: u8 = 24;
const KIND_RADIO_STOP: u8 = 25;
const HEADER_LEN: usize = 4;

/// Indique si un message déchiffré est un message de poignée de main (d'après son type).
pub fn is_handshake(plain: &[u8]) -> bool {
    matches!(
        plain.get(1),
        Some(&(KIND_REQUEST..=KIND_READY | KIND_MOVE | KIND_RENEW | KIND_RADIO | KIND_RADIO_STOP))
    )
}

/// Message de poignée de main.
#[derive(Clone, PartialEq, Eq)]
pub enum Handshake {
    /// Envoyé par celui qui accepte une invitation, dans la file d'invitation.
    Request {
        /// Relais de la file de réponse.
        relay: RelayAddress,
        /// Identifiant de dépôt de la file de réponse.
        send_id: SendId,
        /// Clé de la file de réponse.
        queue_key: QueueKey,
        /// Clé publique d'envoi à enregistrer sur la file d'invitation.
        sender_pub: [u8; PUB_LEN],
    },
    /// Réponse de l'invitant, dans la file de réponse.
    Accept {
        /// Clé publique d'envoi à enregistrer sur la file de réponse.
        sender_pub: [u8; PUB_LEN],
    },
    /// Confirmation finale : les deux files sont sécurisées.
    Ready,
    /// Notre file de réception a disparu (relais redémarré) : voici sa remplaçante, avec la graine
    /// d'envoi dont la clé publique y est déjà enregistrée. Envoyé par la file du contact, seulement
    /// une fois la conversation établie (red team RT-13).
    Move {
        /// Relais de la nouvelle file.
        relay: RelayAddress,
        /// Identifiant de dépôt de la nouvelle file.
        send_id: SendId,
        /// Clé de la nouvelle file.
        queue_key: QueueKey,
        /// Graine d'envoi (clé publique déjà enregistrée par `KEY`).
        sender_seed: Zeroizing<[u8; AUTH_SEED_LEN]>,
        /// Numéro de l'annonce, croissant pour un même contact (à partir de 1). Une annonce dont le
        /// numéro n'est pas supérieur à celui de la dernière suivie est ignorée : un relais qui livre
        /// une ancienne annonce en retard ne ramène pas le contact à une file détruite (relecture
        /// indépendante, G6).
        seq: u16,
    },
    /// « Renouveler toutes mes files » (après saisie ou perte du téléphone) : demande au contact de
    /// remplacer à son tour sa file de réception pour nous, ce qui rend inutile la graine d'envoi que
    /// le facteur saisi détenait pour elle. Sans contenu ; servie au plus une fois par jour.
    Renew,
    /// Échange par Bluetooth sans Internet : une moitié du secret propre à cette paire de contacts. Une
    /// proposition, ou l'accord donné à celle du contact.
    Radio {
        /// Moitié du secret.
        seed: Zeroizing<[u8; 32]>,
        /// Jour de création (secondes Unix divisées par 86 400).
        day: u64,
        /// Numéro d'annonce, croissant (partagé avec [`Handshake::RadioStop`]).
        seq: u16,
    },
    /// Accord Bluetooth retiré, ou proposition refusée.
    RadioStop {
        /// Numéro d'annonce.
        seq: u16,
    },
}

impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Handshake::Request { .. } => "Handshake::Request(<masqué>)",
            Handshake::Accept { .. } => "Handshake::Accept(<masqué>)",
            Handshake::Ready => "Handshake::Ready",
            Handshake::Move { .. } => "Handshake::Move(<masqué>)",
            Handshake::Renew => "Handshake::Renew",
            Handshake::Radio { .. } => "Handshake::Radio(<masqué>)",
            Handshake::RadioStop { .. } => "Handshake::RadioStop",
        })
    }
}

impl Handshake {
    /// Encode en exactement [`APP_MESSAGE_LEN`] octets.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::with_capacity(APP_MESSAGE_LEN));
        out.push(VERSION);
        match self {
            Handshake::Request {
                relay,
                send_id,
                queue_key,
                sender_pub,
            } => {
                out.extend_from_slice(&[KIND_REQUEST, 0, 0]);
                push_queue(&mut out, relay, send_id, queue_key)?;
                out.extend_from_slice(sender_pub);
            }
            Handshake::Move {
                relay,
                send_id,
                queue_key,
                sender_seed,
                seq,
            } => {
                let [hi, lo] = seq.to_be_bytes();
                out.extend_from_slice(&[KIND_MOVE, hi, lo]);
                push_queue(&mut out, relay, send_id, queue_key)?;
                out.extend_from_slice(sender_seed.as_slice());
            }
            Handshake::Accept { sender_pub } => {
                out.extend_from_slice(&[KIND_ACCEPT, 0, 0]);
                out.extend_from_slice(sender_pub);
            }
            Handshake::Ready => out.extend_from_slice(&[KIND_READY, 0, 0]),
            Handshake::Renew => out.extend_from_slice(&[KIND_RENEW, 0, 0]),
            Handshake::Radio { seed, day, seq } => {
                let [hi, lo] = seq.to_be_bytes();
                out.extend_from_slice(&[KIND_RADIO, hi, lo]);
                out.extend_from_slice(seed.as_slice());
                out.extend_from_slice(&day.to_be_bytes());
            }
            Handshake::RadioStop { seq } => {
                let [hi, lo] = seq.to_be_bytes();
                out.extend_from_slice(&[KIND_RADIO_STOP, hi, lo]);
            }
        }
        out.resize(APP_MESSAGE_LEN, 0);
        Ok(out)
    }

    /// Décode strictement (taille exacte, version, réservés et bourrage nuls).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != APP_MESSAGE_LEN {
            return Err(Error::Malformed);
        }
        let (header, mut rest) = bytes.split_at_checked(HEADER_LEN).ok_or(Error::Malformed)?;
        let [version, kind, r0, r1] = header else {
            return Err(Error::Malformed);
        };
        // Les deux octets suivant le type sont nuls, sauf pour les annonces numérotées (≥ 1).
        let seq = u16::from_be_bytes([*r0, *r1]);
        let numbered = matches!(*kind, KIND_MOVE | KIND_RADIO | KIND_RADIO_STOP);
        if *version != VERSION || (seq == 0) == numbered {
            return Err(Error::Malformed);
        }
        let msg = match Some(kind) {
            Some(&KIND_REQUEST) => {
                let (relay, send_id, queue_key, r) = read_queue(rest)?;
                let (sender_pub, r) = r.split_first_chunk::<PUB_LEN>().ok_or(Error::Malformed)?;
                rest = r;
                Handshake::Request {
                    relay,
                    send_id,
                    queue_key,
                    sender_pub: *sender_pub,
                }
            }
            Some(&KIND_MOVE) => {
                let (relay, send_id, queue_key, r) = read_queue(rest)?;
                let (seed, r) = r
                    .split_first_chunk::<AUTH_SEED_LEN>()
                    .ok_or(Error::Malformed)?;
                rest = r;
                Handshake::Move {
                    relay,
                    send_id,
                    queue_key,
                    sender_seed: Zeroizing::new(*seed),
                    seq,
                }
            }
            Some(&KIND_ACCEPT) => {
                let (sender_pub, r) = rest
                    .split_first_chunk::<PUB_LEN>()
                    .ok_or(Error::Malformed)?;
                rest = r;
                Handshake::Accept {
                    sender_pub: *sender_pub,
                }
            }
            Some(&KIND_READY) => Handshake::Ready,
            Some(&KIND_RENEW) => Handshake::Renew,
            Some(&KIND_RADIO) => {
                let (seed, r) = rest.split_first_chunk::<32>().ok_or(Error::Malformed)?;
                let (day, r) = r.split_first_chunk::<8>().ok_or(Error::Malformed)?;
                rest = r;
                Handshake::Radio {
                    seed: Zeroizing::new(*seed),
                    day: u64::from_be_bytes(*day),
                    seq,
                }
            }
            Some(&KIND_RADIO_STOP) => Handshake::RadioStop { seq },
            _ => return Err(Error::Malformed),
        };
        if rest.iter().any(|&b| b != 0) {
            return Err(Error::Malformed);
        }
        Ok(msg)
    }
}

/// Écrit l'adresse d'une file : longueur u8 + relais + `send_id` + clé de file.
fn push_queue(
    out: &mut Vec<u8>,
    relay: &RelayAddress,
    send_id: &SendId,
    queue_key: &QueueKey,
) -> Result<()> {
    let r = relay.as_str().as_bytes();
    out.push(u8::try_from(r.len()).map_err(|_| Error::Malformed)?);
    out.extend_from_slice(r);
    out.extend_from_slice(send_id.as_bytes());
    out.extend_from_slice(queue_key.expose());
    Ok(())
}

/// Lit l'adresse d'une file écrite par [`push_queue`] ; renvoie aussi la suite.
fn read_queue(bytes: &[u8]) -> Result<(RelayAddress, SendId, QueueKey, &[u8])> {
    let (&rlen, r) = bytes.split_first().ok_or(Error::Malformed)?;
    let (relay, r) = r
        .split_at_checked(usize::from(rlen))
        .ok_or(Error::Malformed)?;
    let relay = std::str::from_utf8(relay).map_err(|_| Error::Malformed)?;
    let relay = RelayAddress::new(relay)?;
    let (send_id, r) = r
        .split_first_chunk::<QUEUE_ID_LEN>()
        .ok_or(Error::Malformed)?;
    let (key, r) = r
        .split_first_chunk::<QUEUE_KEY_LEN>()
        .ok_or(Error::Malformed)?;
    Ok((
        relay,
        SendId::from_bytes(*send_id),
        QueueKey::from_bytes(key),
        r,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{AppMessage, Body, MessageId};

    fn samples() -> Vec<Handshake> {
        vec![
            Handshake::Request {
                relay: RelayAddress::new("abc.onion:5223").unwrap(),
                send_id: SendId::from_bytes([7; 32]),
                queue_key: QueueKey::random().unwrap(),
                sender_pub: [9; 32],
            },
            Handshake::Accept {
                sender_pub: [3; 32],
            },
            Handshake::Ready,
            Handshake::Move {
                relay: RelayAddress::new("def.onion:5223").unwrap(),
                send_id: SendId::from_bytes([5; 32]),
                queue_key: QueueKey::random().unwrap(),
                sender_seed: Zeroizing::new([6; 32]),
                seq: 0x0102,
            },
            Handshake::Renew,
            Handshake::Radio {
                seed: Zeroizing::new([8; 32]),
                day: 20_444,
                seq: 0x0102,
            },
            Handshake::RadioStop { seq: 0x0102 },
        ]
    }

    fn numbered(h: &Handshake) -> bool {
        matches!(
            h,
            Handshake::Move { .. } | Handshake::Radio { .. } | Handshake::RadioStop { .. }
        )
    }

    /// G6 : le numéro d'annonce de `Move` voyage dans les deux octets qui suivent le type ; il vaut au
    /// moins 1, et ces octets restent nuls pour tous les autres messages.
    #[test]
    fn only_a_move_carries_a_sequence_number_and_never_zero() {
        for h in samples() {
            let mut e = h.encode().unwrap().to_vec();
            let is_move = numbered(&h);
            assert_eq!((e[2], e[3]) != (0, 0), is_move);
            if is_move {
                assert_eq!((e[2], e[3]), (1, 2));
                e[2] = 0;
                e[3] = 0;
                assert!(Handshake::decode(&e).is_err(), "numéro nul refusé");
            } else {
                e[3] = 1;
                assert!(
                    Handshake::decode(&e).is_err(),
                    "octet réservé non nul refusé"
                );
            }
        }
    }

    #[test]
    fn roundtrip_fixed_size() {
        for h in samples() {
            let e = h.encode().unwrap();
            assert_eq!(e.len(), APP_MESSAGE_LEN);
            assert!(is_handshake(&e));
            assert_eq!(Handshake::decode(&e).unwrap(), h);
            assert!(AppMessage::decode(&e).is_err());
        }
    }

    #[test]
    fn strict_decoding() {
        for h in samples() {
            let e = h.encode().unwrap();
            let mut bad = e.to_vec();
            bad[0] = 2;
            assert!(Handshake::decode(&bad).is_err());
            // Octets réservés : nuls, sauf pour `Move` dont ils portent le numéro d'annonce (G6 ; voir
            // `only_a_move_carries_a_sequence_number_and_never_zero`).
            if !numbered(&h) {
                let mut bad = e.to_vec();
                bad[2] = 1;
                assert!(Handshake::decode(&bad).is_err());
            }
            let mut bad = e.to_vec();
            bad[APP_MESSAGE_LEN - 1] = 1;
            assert!(Handshake::decode(&bad).is_err());
            assert!(Handshake::decode(&e[..APP_MESSAGE_LEN - 1]).is_err());
        }
        let app = AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Noise)
            .unwrap()
            .encode()
            .unwrap();
        assert!(!is_handshake(&app));
        assert!(Handshake::decode(&app).is_err());
    }

    #[test]
    fn debug_masks_secrets() {
        for h in samples() {
            let s = format!("{h:?}");
            assert!(!s.contains("onion") && !s.contains('6') && !s.contains('5'));
        }
    }

    /// Une annonce de file tronquée (graine incomplète) ou suivie d'octets non nuls est refusée.
    #[test]
    fn move_is_strict() {
        let e = samples()[3].encode().unwrap();
        let len = 4 + 1 + "def.onion:5223".len() + 32 + 32 + 32;
        let mut bad = e.to_vec();
        bad[len] = 1;
        assert!(Handshake::decode(&bad).is_err());
        let mut short = e.to_vec();
        short[4] = 200; // longueur du relais au-delà des données
        assert!(Handshake::decode(&short).is_err());
    }
}
