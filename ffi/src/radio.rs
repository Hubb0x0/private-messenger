//! Liaison de l'échange par Bluetooth sans Internet (partie 2, module 5), côté processus `:radio`.
//!
//! Ce processus ne reçoit qu'un plan pour **une** activation (`PrivateMessenger::radio_plan`) : des
//! identifiants à émettre ou à chercher pendant quelques minutes, un secret de liaison par fenêtre, et des
//! copies de blobs chiffrés. Ni nom, ni phrase de passe, ni clé de session ou de file. Il n'ouvre aucune
//! connexion Internet et n'écrit rien.

use std::sync::{Arc, Mutex};

use pm_radio::{ACTIVE_SECS, Action, Exchange, Plan, WINDOW_SECS, encode_blobs};

use crate::{MessengerError, Result};

/// Durée maximale d'une activation, en secondes (arrêt automatique).
#[uniffi::export]
pub fn radio_active_seconds() -> u32 {
    u32::try_from(ACTIVE_SECS).unwrap_or(0)
}

/// Une activation de la radio.
#[derive(uniffi::Object)]
pub struct RadioSession {
    plan: Plan,
}

/// Ce qui est émis en ce moment.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RadioAdvert {
    /// Fenêtre, à redonner à [`RadioSession::exchange`].
    pub slot: u32,
    /// Les 16 octets de l'annonce (un UUID de service Bluetooth), seule donnée émise par l'application.
    pub bytes: Vec<u8>,
    /// Secondes avant de changer d'identifiant.
    pub seconds_left: u32,
}

impl std::fmt::Debug for RadioAdvert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RadioAdvert(<masqué>)")
    }
}

/// Annonce du contact, reconnue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RadioFound {
    /// Fenêtre, à redonner à [`RadioSession::exchange`].
    pub slot: u32,
    /// Port Bluetooth (PSM) où se connecter.
    pub port: u8,
}

#[uniffi::export]
impl RadioSession {
    /// Lit un plan ; refuse tout ce qui n'en est pas exactement un.
    #[uniffi::constructor]
    pub fn new(plan: Vec<u8>) -> Result<Arc<Self>> {
        let plan = zeroize::Zeroizing::new(plan);
        let plan = Plan::decode(&plan).map_err(|_| MessengerError::InvalidInput)?;
        Ok(Arc::new(Self { plan }))
    }

    /// Vrai : ce téléphone émet et attend. Faux : il cherche et se connecte.
    pub fn advertises(&self) -> bool {
        self.plan.advertiser
    }

    /// Annonce à émettre à l'instant `now` (secondes Unix) avec ce port. `None` : hors de la durée prévue,
    /// ou ce téléphone n'est pas celui qui émet.
    pub fn advert(&self, now: u64, port: u8) -> Option<RadioAdvert> {
        let window = now.checked_div(WINDOW_SECS)?;
        let found = self.plan.slots.iter().zip(0u32..);
        let (slot, index) = found.into_iter().find(|(s, _)| s.window == window)?;
        let end = window.checked_add(1)?.checked_mul(WINDOW_SECS)?;
        self.plan.advertiser.then(|| RadioAdvert {
            slot: index,
            bytes: slot.advert(port).to_vec(),
            seconds_left: u32::try_from(end.saturating_sub(now)).unwrap_or(0),
        })
    }

    /// Identifiants à chercher : seuls leurs quinze premiers octets comptent.
    pub fn wanted(&self) -> Vec<Vec<u8>> {
        if self.plan.advertiser {
            return Vec::new();
        }
        self.plan
            .slots
            .iter()
            .map(|s| s.advert(0).to_vec())
            .collect()
    }

    /// Reconnaît l'annonce du contact. `None` : ce n'est pas lui.
    pub fn recognise(&self, advert: Vec<u8>) -> Option<RadioFound> {
        if self.plan.advertiser {
            return None;
        }
        self.plan
            .slots
            .iter()
            .zip(0u32..)
            .find_map(|(s, slot)| s.port(&advert).map(|port| RadioFound { slot, port }))
    }

    /// Prépare l'échange, une fois les téléphones reliés.
    pub fn exchange(&self, slot: u32) -> Result<Arc<RadioExchange>> {
        let slot = usize::try_from(slot)
            .ok()
            .and_then(|i| self.plan.slots.get(i))
            .ok_or(MessengerError::InvalidInput)?;
        let inner = Exchange::new(slot, !self.plan.advertiser, self.plan.blobs.clone())
            .map_err(|_| MessengerError::InvalidInput)?;
        Ok(Arc::new(RadioExchange {
            inner: Mutex::new(inner),
        }))
    }
}

/// Ce que l'application doit faire sur la liaison Bluetooth.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RadioStep {
    /// Envoyer ces octets, puis rappeler sans données.
    Write {
        /// Octets.
        bytes: Vec<u8>,
    },
    /// Lire exactement ce nombre d'octets et les donner à l'appel suivant.
    Read {
        /// Nombre d'octets.
        len: u32,
    },
    /// Terminé : fermer et éteindre.
    Done,
}

impl std::fmt::Debug for RadioStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Write { .. } => "Write(<masqué>)",
            Self::Read { .. } => "Read",
            Self::Done => "Done",
        })
    }
}

/// Un échange en cours.
#[derive(uniffi::Object)]
pub struct RadioExchange {
    inner: Mutex<Exchange>,
}

#[uniffi::export]
impl RadioExchange {
    /// Avance d'une étape. Toute erreur est définitive : fermer la liaison. `Network` : ce n'est pas le
    /// contact, ou les données ont été modifiées.
    pub fn step(&self, input: Vec<u8>) -> Result<RadioStep> {
        let mut inner = self.inner.lock().map_err(|_| MessengerError::Internal)?;
        Ok(
            match inner.step(&input).map_err(|_| MessengerError::Network)? {
                Action::Write(bytes) => RadioStep::Write { bytes },
                Action::Read(len) => RadioStep::Read {
                    len: u32::try_from(len).map_err(|_| MessengerError::Internal)?,
                },
                Action::Done => RadioStep::Done,
            },
        )
    }

    /// Blobs reçus depuis le dernier appel, à rendre au processus principal
    /// (`PrivateMessenger::radio_receive`).
    pub fn take_received(&self) -> Result<Vec<u8>> {
        let mut inner = self.inner.lock().map_err(|_| MessengerError::Internal)?;
        encode_blobs(&inner.take_received()).map_err(|_| MessengerError::Internal)
    }
}
