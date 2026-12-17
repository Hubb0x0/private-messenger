//! Relais de la messagerie privée : files anonymes de blobs chiffrés de taille fixe.
//!
//! Le relais ne voit que des blobs opaques, ne journalise rien et ne conserve aucune adresse IP.
//! Voir `docs/PROTOCOL.md` §3.

pub mod config;
pub mod server;
pub mod state;
