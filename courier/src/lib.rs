//! Facteur : le service d'arrière-plan qui dépose et relève aux créneaux, **sans jamais ouvrir le
//! coffre**.
//!
//! Il ne détient que le strict nécessaire (table des files : relais, identifiant, graine
//! d'authentification), des blobs déjà chiffrés de bout en bout à déposer, et les blobs relevés, gardés
//! chiffrés jusqu'au déverrouillage. Il n'a ni clé d'identité, ni session libsignal, ni état MLS, ni clé
//! de file, ni clé du coffre : cette crate ne dépend d'aucune de ces bibliothèques. Il n'écrit aucun
//! journal ni horodatage. Le réseau lui est fourni ([`Network`]) : en production, le seul client Tor de
//! l'appareil vit dans son processus.

mod codec;
pub mod courier;
pub mod ipc;
pub mod table;

pub use codec::{Decoded, Malformed};
pub use courier::{Arrival, Collected, Courier, Network, Prepared, Tick, Unreachable};
pub use ipc::{Reply, Request, SpareIds};
pub use table::{HostEntry, Mode, Pace, RecvEntry, Seed, SendEntry, SpareEntry, Table};
