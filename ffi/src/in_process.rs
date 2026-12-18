//! Relais **en mémoire** pour tester les liaisons (Kotlin, Swift) sans réseau : fonctionnalité Cargo
//! `in-process-relay`, désactivée par défaut et jamais activée dans une application (aucune connexion
//! réseau : le relais vit dans le processus de test). Voir docs/FEATURES.md.

use std::sync::{Arc, Mutex};

use pm_core::messenger::{RelayAddress, RelayLink};
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

use crate::{MessengerError, PrivateMessenger, Result, now};
use zeroize::Zeroizing;

/// Relais partagé par les messageries d'un même test.
#[derive(uniffi::Object)]
pub struct InProcessRelay(Arc<Mutex<RelayState>>);

impl std::fmt::Debug for InProcessRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InProcessRelay")
    }
}

#[uniffi::export]
impl InProcessRelay {
    /// Relais neuf (preuve de travail réduite pour les tests).
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>> {
        let state = RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .map_err(|_| MessengerError::Internal)?;
        Ok(Arc::new(Self(Arc::new(Mutex::new(state)))))
    }
}

struct Link(Arc<Mutex<RelayState>>);

impl RelayLink for Link {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let mut state = self.0.lock().map_err(|_| pm_core::Error::Network)?;
        let nonce = state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed
                .solve_pow(&nonce, state.pow_bits())
                .ok_or(pm_core::Error::Crypto)?;
        }
        Ok(state.handle(&signed, &nonce, now() / 3600))
    }
}

#[uniffi::export]
impl PrivateMessenger {
    /// Crée un coffre relié au relais en mémoire (tests des liaisons uniquement).
    #[uniffi::constructor]
    pub fn create_in_process(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        relay: Arc<InProcessRelay>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        let store = Self::create_vault(&vault_dir, &passphrase, &device_secret)?;
        Self::with_link(store, Box::new(Link(Arc::clone(&relay.0))), vault_dir)
    }

    /// Rouvre un coffre relié au relais en mémoire (tests des liaisons uniquement).
    #[uniffi::constructor]
    pub fn open_in_process(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        relay: Arc<InProcessRelay>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        let store = Self::open_vault(&vault_dir, &passphrase, &device_secret)?;
        Self::with_link(store, Box::new(Link(Arc::clone(&relay.0))), vault_dir)
    }
}
