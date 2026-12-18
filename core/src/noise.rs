//! Bruit de trafic optionnel (tâche 13, PROTOCOL §5.1).
//!
//! Un message factice est un message applicatif `Body::Noise` chiffré par la session libsignal du contact
//! et déposé dans sa file comme n'importe quel message : même commande, même taille de bloc, même file.
//! Ni le relais ni un observateur du réseau ne peuvent le distinguer d'un vrai message ; le destinataire le
//! jette sans produire d'événement. Ce module ne fait que tirer les délais : l'application planifie
//! `Messenger::send_noise` selon le niveau choisi par l'utilisateur (impact sur la batterie).

use std::time::Duration;

use rand::Rng;

/// Délai minimal entre deux messages factices.
pub const MIN_DELAY: Duration = Duration::from_secs(1);

/// Un délai ne dépasse jamais ce multiple de l'intervalle moyen.
pub const MAX_DELAY_FACTOR: u32 = 10;

/// Niveau de bruit de trafic choisi par l'utilisateur. Désactivé par défaut.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoiseLevel {
    /// Aucun message factice.
    #[default]
    Off,
    /// Un message factice toutes les 30 minutes en moyenne (impact batterie faible).
    Low,
    /// Toutes les 5 minutes en moyenne.
    Normal,
    /// Toutes les minutes en moyenne (impact batterie élevé).
    High,
}

impl NoiseLevel {
    /// Intervalle moyen entre deux messages factices ; `None` si désactivé.
    pub fn mean_interval(self) -> Option<Duration> {
        match self {
            Self::Off => None,
            Self::Low => Some(Duration::from_secs(30 * 60)),
            Self::Normal => Some(Duration::from_secs(5 * 60)),
            Self::High => Some(Duration::from_secs(60)),
        }
    }

    /// Délai avant le prochain message factice : loi exponentielle (processus de Poisson, donc sans
    /// régularité exploitable) de moyenne [`Self::mean_interval`], bornée à
    /// [`MIN_DELAY`, `MAX_DELAY_FACTOR` × moyenne]. `None` si désactivé.
    pub fn next_delay<R: Rng + ?Sized>(self, rng: &mut R) -> Option<Duration> {
        let mean = self.mean_interval()?;
        let max = mean.saturating_mul(MAX_DELAY_FACTOR);
        // u ∈ ]0, 1] : ln(u) est fini.
        let u = 1.0 - rng.random::<f64>();
        let secs = -u.ln() * mean.as_secs_f64();
        let delay = Duration::try_from_secs_f64(secs).unwrap_or(max);
        Some(delay.clamp(MIN_DELAY, max))
    }
}
