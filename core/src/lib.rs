//! Cœur de la messagerie privée.
//!
//! Identités, stockage local chiffré, et à venir : sessions (libsignal), groupes (OpenMLS), files de
//! réception et expiration. Voir `docs/FEATURES.md` et `docs/PROTOCOL.md`.

pub mod error;
pub mod keys;
pub mod store;

pub use error::{Error, Result};
pub mod message;
pub mod session;
