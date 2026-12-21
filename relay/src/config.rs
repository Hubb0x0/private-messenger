//! Configuration du relais (fichier TOML, champs inconnus refusés).

use serde::Deserialize;

use crate::state::{Limits, MAX_BLOB_TTL_HOURS};

/// Taille maximale du fichier de configuration (octets).
pub const MAX_CONFIG_LEN: usize = 64 * 1024;

/// Configuration du relais.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Adresse d'écoute (par défaut locale : le service onion Tor y redirige).
    pub listen: String,
    /// Nombre maximal de files.
    pub max_queues: usize,
    /// Nombre maximal de blobs en attente par file.
    pub max_blobs_per_queue: usize,
    /// Nombre maximal de blobs en attente au total.
    pub max_total_blobs: usize,
    /// Durée de vie d'un blob non récupéré (heures, 1 à 336).
    pub blob_ttl_hours: u64,
    /// Destruction des files inactives après ce nombre de jours (0 = jamais).
    pub queue_inactivity_days: u64,
    /// Fermeture d'une connexion inactive après ce délai (secondes).
    pub idle_timeout_secs: u64,
    /// Nombre maximal de connexions simultanées (au-delà, la plus ancienne connexion muette cède).
    pub max_connections: usize,
    /// Difficulté de la preuve de travail anti-spam (0 à 28 bits ; 0 = désactivée, réservé aux tests).
    pub pow_bits: u8,
}

impl Default for Config {
    fn default() -> Self {
        let l = Limits::default();
        Self {
            listen: "127.0.0.1:5223".to_owned(),
            max_queues: l.max_queues,
            max_blobs_per_queue: l.max_blobs_per_queue,
            max_total_blobs: l.max_total_blobs,
            blob_ttl_hours: MAX_BLOB_TTL_HOURS,
            queue_inactivity_days: 90,
            idle_timeout_secs: 120,
            max_connections: 16_384,
            pow_bits: l.pow_bits,
        }
    }
}

/// Configuration invalide (sans détail : la sortie du relais ne doit rien révéler).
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
    pub fn limits(&self) -> Result<Limits, InvalidConfig> {
        let inactivity = match self.queue_inactivity_days {
            0 => None,
            d => Some(d.checked_mul(24).ok_or(InvalidConfig)?),
        };
        let l = Limits {
            max_queues: self.max_queues,
            max_blobs_per_queue: self.max_blobs_per_queue,
            max_total_blobs: self.max_total_blobs,
            blob_ttl_hours: self.blob_ttl_hours,
            queue_inactivity_hours: inactivity,
            pow_bits: self.pow_bits,
        };
        crate::state::RelayState::new(l.clone()).map_err(|_| InvalidConfig)?;
        Ok(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_partial_files_are_valid() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        let c = Config::parse("max_queues = 10\nqueue_inactivity_days = 0\n").unwrap();
        assert_eq!(c.max_queues, 10);
        assert_eq!(c.limits().unwrap().queue_inactivity_hours, None);
        assert_eq!(Config::default().pow_bits, 20);
        assert_eq!(
            Config::parse("pow_bits = 0")
                .unwrap()
                .limits()
                .unwrap()
                .pow_bits,
            0
        );
    }

    #[test]
    fn invalid_files_are_rejected() {
        for bad in [
            "champ_inconnu = 1",
            "blob_ttl_hours = 400",
            "blob_ttl_hours = 0",
            "max_queues = 0",
            "idle_timeout_secs = 0",
            "max_queues = \"beaucoup\"",
            "= = =",
            "queue_inactivity_days = 18446744073709551615",
            "pow_bits = 29",
            "pow_bits = -1",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        assert!(Config::parse(&"#".repeat(MAX_CONFIG_LEN + 1)).is_err());
    }
}
