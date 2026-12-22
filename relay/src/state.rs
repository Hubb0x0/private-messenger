//! État du relais : files en mémoire, authentification, quotas et expiration.

use std::collections::{HashMap, VecDeque};

use pm_proto::{
    AuthKey, Blob, BlobId, Command, ErrorCode, PUB_LEN, RecvId, Response, SendId, SessionNonce,
    SignedCommand,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Durée de vie maximale d'un blob non récupéré, quelle que soit la configuration (14 jours).
pub const MAX_BLOB_TTL_HOURS: u64 = 14 * 24;

/// Limites du relais.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Nombre maximal de files.
    pub max_queues: usize,
    /// Nombre maximal de blobs en attente par file.
    pub max_blobs_per_queue: usize,
    /// Nombre maximal de blobs en attente au total.
    pub max_total_blobs: usize,
    /// Durée de vie d'un blob non récupéré (heures, 1 à 336).
    pub blob_ttl_hours: u64,
    /// Destruction d'une file sans activité du destinataire après ce délai (heures) ; `None` = jamais.
    pub queue_inactivity_hours: Option<u64>,
    /// Difficulté de la preuve de travail exigée pour `NEW` et le dépôt non signé (0 à 28 ; 0 = aucune).
    pub pow_bits: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_queues: 100_000,
            max_blobs_per_queue: 256,
            max_total_blobs: 50_000,
            blob_ttl_hours: MAX_BLOB_TTL_HOURS,
            queue_inactivity_hours: Some(90 * 24),
            pow_bits: pm_proto::pow::DEFAULT_POW_BITS,
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<(), InvalidLimits> {
        let ok = self.max_queues > 0
            && self.max_blobs_per_queue > 0
            && self.max_total_blobs > 0
            && (1..=MAX_BLOB_TTL_HOURS).contains(&self.blob_ttl_hours)
            && self.queue_inactivity_hours.is_none_or(|h| h > 0)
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

struct StoredBlob {
    id: BlobId,
    blob: Blob,
    /// Heure (arrondie) de dépôt : seule information temporelle conservée.
    hour: u64,
}

struct Queue {
    recipient_pub: [u8; PUB_LEN],
    sender_pub: Option<[u8; PUB_LEN]>,
    send_id: SendId,
    unsigned_used: bool,
    blobs: VecDeque<StoredBlob>,
    /// Dépôts acceptés pendant l'heure `sends_hour` (quota horaire, RT-06).
    sends_in_hour: usize,
    sends_hour: u64,
    /// Dernière activité du **destinataire** (heure arrondie).
    last_activity_hour: u64,
    /// Inactivité maximale : la plus courte de la classe demandée et de la limite du relais.
    max_idle_hours: Option<u64>,
}

/// État complet du relais (en mémoire uniquement).
pub struct RelayState {
    limits: Limits,
    queues: HashMap<RecvId, Queue>,
    by_send: HashMap<SendId, RecvId>,
    total_blobs: usize,
    rng: StdRng,
    /// Clé factice : une vérification de signature est faite même pour une file inexistante, afin que
    /// le temps de réponse ne révèle pas l'existence d'une file.
    dummy_pub: [u8; PUB_LEN],
}

/// Dépôts acceptés au plus par file et par heure (red team RT-06, décision du propriétaire). Laisse
/// passer une pièce jointe de 256 blocs en une heure.
pub const MAX_SENDS_PER_QUEUE_HOUR: usize = 256;
/// Au-dessus de [`FAIR_SHARE_FILL_PCT`] % de remplissage, une file qui contient déjà ce nombre de blobs
/// reçoit « quota » (partage équitable, RT-06) : rien n'est supprimé, l'expéditeur réessaie plus tard.
pub const FAIR_SHARE_BLOBS: usize = 16;
/// Remplissage (en %) au-delà duquel le partage équitable s'applique et la difficulté atteint son
/// plafond (base + 2 bits).
pub const FAIR_SHARE_FILL_PCT: usize = 80;
/// Remplissage (en %) au-delà duquel la difficulté passe à base + 1 bit.
pub const POW_STEP_FILL_PCT: usize = 50;

const REFUSED: Response = Response::Err(ErrorCode::Refused);
const QUOTA: Response = Response::Err(ErrorCode::Quota);

impl RelayState {
    /// Crée un état vide.
    pub fn new(limits: Limits) -> Result<Self, InvalidLimits> {
        limits.validate()?;
        let mut rng = StdRng::try_from_os_rng().map_err(|_| InvalidLimits)?;
        let dummy_pub = AuthKey::from_seed(&mut rng.random()).public();
        Ok(Self {
            limits,
            queues: HashMap::new(),
            by_send: HashMap::new(),
            total_blobs: 0,
            rng,
            dummy_pub,
        })
    }

    /// Nombre de files.
    pub fn queue_count(&self) -> usize {
        self.queues.len()
    }

    /// Nombre de blobs en attente.
    pub fn total_blobs(&self) -> usize {
        self.total_blobs
    }

    /// Difficulté de preuve de travail exigée maintenant, annoncée aux clients (red team RT-06) : la
    /// difficulté configurée sous 50 % de remplissage, +1 bit de 50 à 80 %, +2 bits au-delà (plafond,
    /// sans dépasser [`pm_proto::pow::MAX_POW_BITS`]). Une difficulté configurée à 0 reste à 0.
    pub fn pow_bits(&self) -> u8 {
        let base = self.limits.pow_bits;
        if base == 0 {
            return 0;
        }
        let fill = self.fill_pct();
        let extra = if fill >= FAIR_SHARE_FILL_PCT {
            2
        } else if fill >= POW_STEP_FILL_PCT {
            1
        } else {
            0
        };
        base.saturating_add(extra).min(pm_proto::pow::MAX_POW_BITS)
    }

    /// Remplissage du relais en pourcentage : le plus élevé des blobs et des files.
    fn fill_pct(&self) -> usize {
        let pct = |n: usize, max: usize| n.saturating_mul(100).checked_div(max).unwrap_or(100);
        pct(self.total_blobs, self.limits.max_total_blobs)
            .max(pct(self.queues.len(), self.limits.max_queues))
    }

    /// Tire un nonce de session.
    pub fn session_nonce(&mut self) -> SessionNonce {
        SessionNonce::from_bytes(self.rng.random())
    }

    /// File visée par une commande de son destinataire ou de son expéditeur, si elle existe. Les deux
    /// identifiants d'une file donnent la même réponse : elle ne compte qu'une fois (RT-21).
    pub(crate) fn queue_of(&self, command: &Command) -> Option<RecvId> {
        match command {
            Command::Send { send_id, .. } => self.by_send.get(send_id).copied(),
            Command::Key { recv_id, .. }
            | Command::Recv { recv_id, .. }
            | Command::Del { recv_id } => Some(*recv_id),
            _ => None,
        }
    }

    /// Traite une commande et renvoie la réponse. `hour` = heure courante arrondie.
    pub fn handle(&mut self, cmd: &SignedCommand, nonce: &SessionNonce, hour: u64) -> Response {
        // Preuve de travail vérifiée en premier, avant toute recherche de file : son absence donne la
        // même réponse qu'une file inexistante (aucun oracle d'existence).
        if cmd.needs_pow() && !cmd.check_pow(nonce, self.pow_bits()) {
            // Preuve valable pour la difficulté de base mais plus pour l'actuelle (le relais s'est
            // rempli depuis l'annonce) : « quota », à réessayer sur une nouvelle connexion. Ne révèle
            // que le remplissage, déjà annoncé à chaque connexion.
            return if cmd.check_pow(nonce, self.limits.pow_bits) {
                QUOTA
            } else {
                REFUSED
            };
        }
        match cmd.command() {
            Command::New {
                recipient_pub,
                lifetime,
            } => {
                if !cmd.verify(recipient_pub, nonce) {
                    return REFUSED;
                }
                if self.queues.len() >= self.limits.max_queues {
                    return QUOTA;
                }
                let (recv_id, send_id) = self.fresh_ids();
                self.queues.insert(
                    recv_id,
                    Queue {
                        recipient_pub: *recipient_pub,
                        sender_pub: None,
                        send_id,
                        unsigned_used: false,
                        blobs: VecDeque::new(),
                        sends_in_hour: 0,
                        sends_hour: hour,
                        last_activity_hour: hour,
                        max_idle_hours: match (lifetime.hours(), self.limits.queue_inactivity_hours)
                        {
                            (Some(asked), Some(relay)) => Some(asked.min(relay)),
                            (asked, relay) => asked.or(relay),
                        },
                    },
                );
                self.by_send.insert(send_id, recv_id);
                Response::Ids { recv_id, send_id }
            }
            Command::Key {
                recv_id,
                sender_pub,
            } => match self.recipient_queue(recv_id, cmd, nonce, hour) {
                // Enregistre ou remplace la clé d'envoi : seul le destinataire (signature) le peut.
                // Le remplacement sert aux boîtes de groupe, dont la clé change à chaque époque MLS
                // (red team RT-12 : un membre retiré ne peut plus y déposer).
                Some(q) => {
                    q.sender_pub = Some(*sender_pub);
                    Response::Ok
                }
                None => REFUSED,
            },
            Command::Send { send_id, blob } => self.send(*send_id, blob, cmd, nonce, hour),
            Command::Recv { recv_id, ack } => {
                let Some(q) = self.recipient_queue(recv_id, cmd, nonce, hour) else {
                    return REFUSED;
                };
                // Acquittement du blob reçu à la relève précédente. Un identifiant inconnu (déjà
                // acquitté, expiré) est ignoré : la relève garde la même réponse et la même forme.
                let mut acked = 0usize;
                if let Some(pos) = ack.and_then(|a| q.blobs.iter().position(|b| b.id == a)) {
                    q.blobs.remove(pos);
                    acked = 1;
                }
                let response = match q.blobs.front() {
                    Some(b) => Response::Msg {
                        blob_id: b.id,
                        blob: b.blob.clone(),
                    },
                    None => Response::Empty,
                };
                self.total_blobs = self.total_blobs.saturating_sub(acked);
                response
            }
            Command::Del { recv_id } => {
                if self.recipient_queue(recv_id, cmd, nonce, hour).is_none() {
                    return REFUSED;
                }
                self.remove_queue(recv_id);
                Response::Ok
            }
            // Le relais de messages ne gère pas les réveils : ils vivent sur un relais distinct
            // (`pm-wake`), et ce relais-ci n'ouvre jamais de connexion sortante.
            Command::WakeRegister { .. }
            | Command::Wake { .. }
            | Command::WakeTouch { .. }
            | Command::WakeDel { .. } => REFUSED,
        }
    }

    /// Supprime les blobs expirés et les files inactives.
    pub fn sweep(&mut self, hour: u64) {
        let ttl = self.limits.blob_ttl_hours;
        let mut removed = 0usize;
        for q in self.queues.values_mut() {
            let before = q.blobs.len();
            q.blobs.retain(|b| hour.saturating_sub(b.hour) < ttl);
            removed = removed.saturating_add(before.saturating_sub(q.blobs.len()));
        }
        self.total_blobs = self.total_blobs.saturating_sub(removed);
        let expired: Vec<RecvId> = self
            .queues
            .iter()
            .filter(|(_, q)| {
                q.max_idle_hours
                    .is_some_and(|max| hour.saturating_sub(q.last_activity_hour) >= max)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.remove_queue(&id);
        }
    }

    fn send(
        &mut self,
        send_id: SendId,
        blob: &Blob,
        cmd: &SignedCommand,
        nonce: &SessionNonce,
        hour: u64,
    ) -> Response {
        let recv_id = self.by_send.get(&send_id).copied();
        let dummy_pub = self.dummy_pub;
        let near_full = self.fill_pct() >= FAIR_SHARE_FILL_PCT;
        let Some(q) = recv_id.and_then(|r| self.queues.get_mut(&r)) else {
            let _ = cmd.verify(&dummy_pub, nonce);
            return REFUSED;
        };
        // Exactement une vérification de signature dans chaque cas (file inexistante, sans clé
        // d'expéditeur, avec clé) : le temps de réponse ne dit pas si une invitation est encore
        // inutilisée (red team RT-02).
        let allowed = match q.sender_pub {
            Some(pk) => cmd.verify(&pk, nonce),
            None => {
                let _ = cmd.verify(&dummy_pub, nonce);
                cmd.is_unsigned() && !q.unsigned_used
            }
        };
        if !allowed {
            return REFUSED;
        }
        if q.sends_hour != hour {
            q.sends_hour = hour;
            q.sends_in_hour = 0;
        }
        // Quotas (RT-06) : par file, global, par heure, et partage équitable près du plein. Aucun ne
        // supprime de blob : l'expéditeur réessaie plus tard.
        if q.blobs.len() >= self.limits.max_blobs_per_queue
            || self.total_blobs >= self.limits.max_total_blobs
            || q.sends_in_hour >= MAX_SENDS_PER_QUEUE_HOUR
            || (near_full && q.blobs.len() >= FAIR_SHARE_BLOBS)
        {
            return QUOTA;
        }
        q.sends_in_hour = q.sends_in_hour.saturating_add(1);
        if q.sender_pub.is_none() {
            q.unsigned_used = true;
        }
        // L'identifiant nul est réservé (« aucun acquittement ») : jamais attribué.
        let id = loop {
            let id = BlobId::from_bytes(self.rng.random());
            if !id.is_zero() {
                break id;
            }
        };
        q.blobs.push_back(StoredBlob {
            id,
            blob: blob.clone(),
            hour,
        });
        self.total_blobs = self.total_blobs.saturating_add(1);
        Response::Ok
    }

    /// File authentifiée par la signature du destinataire ; met à jour son activité.
    fn recipient_queue(
        &mut self,
        recv_id: &RecvId,
        cmd: &SignedCommand,
        nonce: &SessionNonce,
        hour: u64,
    ) -> Option<&mut Queue> {
        match self.queues.get_mut(recv_id) {
            Some(q) if cmd.verify(&q.recipient_pub, nonce) => {
                q.last_activity_hour = hour;
                Some(q)
            }
            Some(_) => None,
            None => {
                let _ = cmd.verify(&self.dummy_pub, nonce);
                None
            }
        }
    }

    fn fresh_ids(&mut self) -> (RecvId, SendId) {
        loop {
            let r = RecvId::from_bytes(self.rng.random());
            let s = SendId::from_bytes(self.rng.random());
            if !self.queues.contains_key(&r) && !self.by_send.contains_key(&s) {
                return (r, s);
            }
        }
    }

    fn remove_queue(&mut self, recv_id: &RecvId) {
        if let Some(q) = self.queues.remove(recv_id) {
            self.by_send.remove(&q.send_id);
            self.total_blobs = self.total_blobs.saturating_sub(q.blobs.len());
        }
    }
}
