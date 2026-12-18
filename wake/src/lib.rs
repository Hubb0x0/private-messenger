//! Relais de réveil `pm-wake` (PROTOCOL.md §11, option c des notifications).
//!
//! Distinct du relais de messages : il ne gère aucune file de messages, et le relais de messages ne gère
//! aucun réveil. Il reçoit, via Tor, des demandes de réveil sans contenu et les transforme, après un délai
//! aléatoire et un regroupement, en pushs vides vers le distributeur UnifiedPush de l'appareil (Android).
//! Aucune journalisation.

pub mod config;
pub mod push;
pub mod server;
pub mod state;
