//! Configuration du relais de réveil (fichier TOML, champs inconnus refusés).

use serde::Deserialize;

use crate::state::{MAX_REGISTRATION_TTL_HOURS, WakeLimits};

/// Taille maximale du fichier de configuration (octets).
pub const MAX_CONFIG_LEN: usize = 64 * 1024;
/// Taille maximale du fichier de clé APNs (octets).
pub const MAX_KEY_FILE_LEN: usize = 4 * 1024;

/// Clé APNs (facultative) : sans elle, les inscriptions iOS sont refusées.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApnsConfig {
    /// Identifiant d'équipe Apple (10 caractères).
    pub team_id: String,
    /// Identifiant de la clé (10 caractères).
    pub key_id: String,
    /// Identifiant de l'application iOS (en-tête `apns-topic`).
    pub topic: String,
    /// Chemin du fichier `.p8` (lu au démarrage ; jamais affiché).
    pub key_file: String,
}

/// Configuration du relais de réveil.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Adresse d'écoute (locale : le service onion Tor y redirige).
    pub listen: String,
    /// Nombre maximal d'inscriptions.
    pub max_registrations: usize,
    /// Délai minimal avant un push (secondes).
    pub min_delay_secs: u64,
    /// Délai maximal avant un push (secondes, ≤ 900).
    pub max_delay_secs: u64,
    /// Pushs maximum par inscription et par heure (1 à 60).
    pub max_pushes_per_hour: usize,
    /// Effacement d'une inscription sans signe de son propriétaire après ce nombre de jours (1 à 90).
    pub registration_ttl_days: u64,
    /// Fermeture d'une connexion inactive après ce délai (secondes).
    pub idle_timeout_secs: u64,
    /// Nombre maximal de connexions simultanées.
    pub max_connections: usize,
    /// Difficulté de la preuve de travail (0 à 28 bits ; 0 réservé aux tests).
    pub pow_bits: u8,
    /// Clé APNs (iOS).
    pub apns: Option<ApnsConfig>,
}

impl Default for Config {
    fn default() -> Self {
        let l = WakeLimits::default();
        Self {
            listen: "127.0.0.1:5224".to_owned(),
            max_registrations: l.max_registrations,
            min_delay_secs: l.min_delay_secs,
            max_delay_secs: l.max_delay_secs,
            max_pushes_per_hour: l.max_pushes_per_hour,
            registration_ttl_days: l.registration_ttl_hours / 24,
            idle_timeout_secs: 120,
            max_connections: 1024,
            pow_bits: l.pow_bits,
            apns: None,
        }
    }
}

/// Configuration invalide (sans détail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidConfig;

impl std::fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("configuration invalide")
    }
}

impl std::error::Error for InvalidConfig {}

impl Config {
    /// Analyse et valide une configuration TOML.
    pub fn parse(text: &str) -> Result<Self, InvalidConfig> {
        if text.len() > MAX_CONFIG_LEN {
            return Err(InvalidConfig);
        }
        let c: Config = toml::from_str(text).map_err(|_| InvalidConfig)?;
        c.limits()?;
        if c.idle_timeout_secs == 0 || c.idle_timeout_secs > 3600 || c.max_connections == 0 {
            return Err(InvalidConfig);
        }
        Ok(c)
    }

    /// Limites dérivées de la configuration.
    pub fn limits(&self) -> Result<WakeLimits, InvalidConfig> {
        let ttl = self
            .registration_ttl_days
            .checked_mul(24)
            .filter(|h| (1..=MAX_REGISTRATION_TTL_HOURS).contains(h))
            .ok_or(InvalidConfig)?;
        let l = WakeLimits {
            max_registrations: self.max_registrations,
            min_delay_secs: self.min_delay_secs,
            max_delay_secs: self.max_delay_secs,
            max_pushes_per_hour: self.max_pushes_per_hour,
            registration_ttl_hours: ttl,
            pow_bits: self.pow_bits,
            apns: self.apns.is_some(),
        };
        crate::state::WakeState::with_seed(l.clone(), [0; 32]).map_err(|_| InvalidConfig)?;
        Ok(l)
    }
}
