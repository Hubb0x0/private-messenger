//! État du relais de réveil : inscriptions, délai aléatoire, regroupement, plafond, réveils factices.
//!
//! Tout est en mémoire. Le temps est passé en secondes Unix par l'appelant (testable sans horloge).
//! Le relais ne garde, par inscription, que la clé publique du propriétaire, la cible de push, la classe
//! de réveils factices, l'heure (arrondie) du dernier signe du propriétaire et l'échéancier en cours.
//! Aucune trace des demandes de réveil passées n'est conservée au-delà d'une heure (plafond).

use std::collections::{HashMap, VecDeque};

use pm_proto::{
    AuthKey, Command, CoverRate, ErrorCode, PUB_LEN, PushTarget, Response, SessionNonce,
    SignedCommand, WakeId,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Délai maximal autorisé avant un push (secondes).
pub const MAX_DELAY_SECS: u64 = 15 * 60;
/// Durée de vie maximale d'une inscription sans signe du propriétaire (heures).
pub const MAX_REGISTRATION_TTL_HOURS: u64 = 90 * 24;
/// Fenêtre du plafond de pushs (secondes).
pub const RATE_WINDOW_SECS: u64 = 3600;
const DAY_SECS: u64 = 24 * 3600;

/// Limites du relais de réveil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeLimits {
    /// Nombre maximal d'inscriptions.
    pub max_registrations: usize,
    /// Délai minimal avant un push (secondes).
    pub min_delay_secs: u64,
    /// Délai maximal avant un push (secondes, ≤ [`MAX_DELAY_SECS`]) : tiré uniformément entre les deux.
    pub max_delay_secs: u64,
    /// Nombre maximal de pushs par inscription et par heure (vrais et factices confondus).
    pub max_pushes_per_hour: usize,
    /// Effacement d'une inscription sans signe du propriétaire après ce délai (heures).
    pub registration_ttl_hours: u64,
    /// Difficulté de la preuve de travail (inscription et demande de réveil).
    pub pow_bits: u8,
    /// Vrai si le relais sait joindre APNs (clé d'Apple configurée) ; sinon les cibles APNs sont refusées.
    pub apns: bool,
}

impl Default for WakeLimits {
    fn default() -> Self {
        Self {
            max_registrations: 100_000,
            min_delay_secs: 5,
            max_delay_secs: 60,
            max_pushes_per_hour: 12,
            registration_ttl_hours: 30 * 24,
            pow_bits: pm_proto::pow::DEFAULT_POW_BITS,
            apns: false,
        }
    }
}

impl WakeLimits {
    fn validate(&self) -> Result<(), InvalidLimits> {
        let ok = self.max_registrations > 0
            && self.min_delay_secs <= self.max_delay_secs
            && self.max_delay_secs <= MAX_DELAY_SECS
            && (1..=60).contains(&self.max_pushes_per_hour)
            && (1..=MAX_REGISTRATION_TTL_HOURS).contains(&self.registration_ttl_hours)
            && self.pow_bits <= pm_proto::pow::MAX_POW_BITS;
        if ok { Ok(()) } else { Err(InvalidLimits) }
    }
}

/// Limites invalides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLimits;

impl std::fmt::Display for InvalidLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("limites invalides")
    }
}

impl std::error::Error for InvalidLimits {}

struct Registration {
    owner_pub: [u8; PUB_LEN],
    target: PushTarget,
    cover: CoverRate,
    /// Dernier signe du propriétaire (heure arrondie).
    last_touch_hour: u64,
    /// Push prévu (réveil demandé ou factice, regroupés).
    due: Option<u64>,
    /// Prochain réveil factice.
    next_cover: Option<u64>,
    /// Instants des pushs de la dernière heure (plafond).
    sent: VecDeque<u64>,
}

/// Push à envoyer maintenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuePush {
    /// Inscription concernée (pour l'oublier si le service de push la déclare caduque).
    pub wake_id: WakeId,
    /// Service de push à contacter.
    pub target: PushTarget,
}

/// État complet du relais de réveil (en mémoire uniquement).
pub struct WakeState {
    limits: WakeLimits,
    regs: HashMap<WakeId, Registration>,
    rng: StdRng,
    /// Clé factice : une signature est vérifiée même pour une inscription inexistante (pas d'oracle
    /// d'existence par le temps de réponse).
    dummy_pub: [u8; PUB_LEN],
}

const REFUSED: Response = Response::Err(ErrorCode::Refused);
const QUOTA: Response = Response::Err(ErrorCode::Quota);

impl WakeState {
    /// Crée un état vide (aléa du système).
    pub fn new(limits: WakeLimits) -> Result<Self, InvalidLimits> {
        let rng = StdRng::try_from_os_rng().map_err(|_| InvalidLimits)?;
        Self::with_rng(limits, rng)
    }

    /// Crée un état vide avec un aléa déterministe (tests uniquement : délais reproductibles).
    pub fn with_seed(limits: WakeLimits, seed: [u8; 32]) -> Result<Self, InvalidLimits> {
        Self::with_rng(limits, StdRng::from_seed(seed))
    }

    fn with_rng(limits: WakeLimits, mut rng: StdRng) -> Result<Self, InvalidLimits> {
        limits.validate()?;
        let dummy_pub = AuthKey::from_seed(&mut rng.random()).public();
        Ok(Self {
            limits,
            regs: HashMap::new(),
            rng,
            dummy_pub,
        })
    }

    /// Nombre d'inscriptions.
    pub fn registration_count(&self) -> usize {
        self.regs.len()
    }

    /// Difficulté de preuve de travail annoncée aux clients.
    pub fn pow_bits(&self) -> u8 {
        self.limits.pow_bits
    }

    /// Tire un nonce de session.
    pub fn session_nonce(&mut self) -> SessionNonce {
        SessionNonce::from_bytes(self.rng.random())
    }

    /// Traite une commande ; `now` en secondes Unix.
    pub fn handle(&mut self, cmd: &SignedCommand, nonce: &SessionNonce, now: u64) -> Response {
        if cmd.needs_pow() && !cmd.check_pow(nonce, self.limits.pow_bits) {
            return REFUSED;
        }
        match cmd.command() {
            Command::WakeRegister {
                owner_pub,
                target,
                cover,
            } => {
                if !cmd.verify(owner_pub, nonce) {
                    return REFUSED;
                }
                let target_ok = match target {
                    PushTarget::Apns { .. } => self.limits.apns,
                    PushTarget::UnifiedPush { p256dh, .. } => crate::push::valid_p256dh(p256dh),
                };
                if !target_ok {
                    return REFUSED;
                }
                if self.regs.len() >= self.limits.max_registrations {
                    return QUOTA;
                }
                let wake_id = self.fresh_id();
                let next_cover = self.cover_after(*cover, now);
                self.regs.insert(
                    wake_id,
                    Registration {
                        owner_pub: *owner_pub,
                        target: target.clone(),
                        cover: *cover,
                        last_touch_hour: now / 3600,
                        due: None,
                        next_cover,
                        sent: VecDeque::new(),
                    },
                );
                Response::WakeId { wake_id }
            }
            Command::Wake { wake_id } => {
                // Toujours « OK » : la réponse ne dit pas si l'inscription existe (un ancien contact ne
                // doit pas apprendre qu'elle a été supprimée ou remplacée).
                let delay = self.delay();
                if let Some(r) = self.regs.get_mut(wake_id) {
                    // Regroupement : un push déjà prévu couvre ce réveil.
                    if r.due.is_none() {
                        r.due = Some(now.saturating_add(delay));
                    }
                }
                Response::Ok
            }
            Command::WakeTouch { wake_id } => match self.owned(wake_id, cmd, nonce) {
                Some(r) => {
                    r.last_touch_hour = now / 3600;
                    Response::Ok
                }
                None => REFUSED,
            },
            Command::WakeDel { wake_id } => {
                if self.owned(wake_id, cmd, nonce).is_none() {
                    return REFUSED;
                }
                self.regs.remove(wake_id);
                Response::Ok
            }
            // Le relais de réveil ne gère aucune file de messages.
            Command::New { .. }
            | Command::Key { .. }
            | Command::Send { .. }
            | Command::Recv { .. }
            | Command::Ack { .. }
            | Command::Del { .. } => REFUSED,
        }
    }

    /// Pushs à envoyer à l'instant `now` (vrais et factices, indiscernables) ; met à jour l'échéancier.
    pub fn due(&mut self, now: u64) -> Vec<DuePush> {
        let mut out = Vec::new();
        let max = self.limits.max_pushes_per_hour;
        let ids: Vec<WakeId> = self.regs.keys().copied().collect();
        for id in ids {
            // Un réveil factice passe par le même délai que les vrais : même distribution vue du service
            // de push.
            let delay = self.delay();
            let Some(cover_rate) = self.regs.get(&id).map(|r| r.cover) else {
                continue;
            };
            let next_cover = self.cover_after(cover_rate, now);
            let Some(r) = self.regs.get_mut(&id) else {
                continue;
            };
            if r.next_cover.is_some_and(|t| t <= now) {
                if r.due.is_none() {
                    r.due = Some(now.saturating_add(delay));
                }
                r.next_cover = next_cover;
            }
            let Some(due) = r.due else { continue };
            if due > now {
                continue;
            }
            while r
                .sent
                .front()
                .is_some_and(|&t| now.saturating_sub(t) >= RATE_WINDOW_SECS)
            {
                r.sent.pop_front();
            }
            if r.sent.len() >= max {
                // Plafond atteint : reporté à la sortie du plus ancien push de la fenêtre (regroupé).
                r.due = r.sent.front().map(|&t| t.saturating_add(RATE_WINDOW_SECS));
                continue;
            }
            r.sent.push_back(now);
            r.due = None;
            out.push(DuePush {
                wake_id: id,
                target: r.target.clone(),
            });
        }
        out
    }

    /// Prochain instant où [`Self::due`] aura quelque chose à faire.
    pub fn next_deadline(&self) -> Option<u64> {
        self.regs
            .values()
            .flat_map(|r| [r.due, r.next_cover])
            .flatten()
            .min()
    }

    /// Oublie une inscription dont le service de push a déclaré la cible caduque.
    pub fn forget(&mut self, wake_id: &WakeId) {
        self.regs.remove(wake_id);
    }

    /// Efface les inscriptions sans signe du propriétaire depuis trop longtemps.
    pub fn sweep(&mut self, now: u64) {
        let hour = now / 3600;
        let ttl = self.limits.registration_ttl_hours;
        self.regs
            .retain(|_, r| hour.saturating_sub(r.last_touch_hour) < ttl);
    }

    fn delay(&mut self) -> u64 {
        self.rng
            .random_range(self.limits.min_delay_secs..=self.limits.max_delay_secs)
    }

    /// Prochain réveil factice : intervalle uniforme sur [0, 2 × moyenne] (moyenne = 1 jour / taux).
    fn cover_after(&mut self, cover: CoverRate, now: u64) -> Option<u64> {
        let per_day = u64::from(cover.per_day());
        let mean = DAY_SECS.checked_div(per_day)?;
        let gap = self.rng.random_range(0..=mean.saturating_mul(2));
        Some(now.saturating_add(gap))
    }

    fn owned(
        &mut self,
        wake_id: &WakeId,
        cmd: &SignedCommand,
        nonce: &SessionNonce,
    ) -> Option<&mut Registration> {
        match self.regs.get_mut(wake_id) {
            Some(r) if cmd.verify(&r.owner_pub, nonce) => Some(r),
            Some(_) => None,
            None => {
                let _ = cmd.verify(&self.dummy_pub, nonce);
                None
            }
        }
    }

    fn fresh_id(&mut self) -> WakeId {
        loop {
            let id = WakeId::from_bytes(self.rng.random());
            if !self.regs.contains_key(&id) {
                return id;
            }
        }
    }
}
