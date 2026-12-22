//! Cœur de la messagerie privée.
//!
//! Identités, stockage local chiffré et persistance de l'état, sessions (libsignal), invitations, files de
//! réception, pièces jointes, messages éphémères, expiration et groupes (OpenMLS). Voir
//! `docs/FEATURES.md` et `docs/PROTOCOL.md`.

pub mod backup;
pub mod bundle;
pub mod error;
pub mod keys;
pub mod store;

pub use error::{Error, Result};
mod contact_keys;
pub mod courier;
pub mod group;
pub mod handshake;
pub mod invitation;
pub mod media;
pub mod message;
pub mod messenger;
pub mod mls_storage;
pub mod noise;
pub mod parking;
mod prekeys;
pub mod queue;
pub mod secrets;
pub mod session;
pub mod slots;
mod snapshot;
pub mod voice;
pub mod wake;
