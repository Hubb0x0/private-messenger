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

    /// Difficulté de preuve de travail annoncée aux clients.
    pub fn pow_bits(&self) -> u8 {
        self.limits.pow_bits
    }

    /// Tire un nonce de session.
    pub fn session_nonce(&mut self) -> SessionNonce {
        SessionNonce::from_bytes(self.rng.random())
    }

    /// Traite une commande et renvoie la réponse. `hour` = heure courante arrondie.
    pub fn handle(&mut self, cmd: &SignedCommand, nonce: &SessionNonce, hour: u64) -> Response {
        // Preuve de travail vérifiée en premier, avant toute recherche de file : son absence donne la
        // même réponse qu'une file inexistante (aucun oracle d'existence).
        if cmd.needs_pow() && !cmd.check_pow(nonce, self.limits.pow_bits) {
            return REFUSED;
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
            Command::Recv { recv_id } => match self.recipient_queue(recv_id, cmd, nonce, hour) {
                Some(q) => match q.blobs.front() {
                    Some(b) => Response::Msg {
                        blob_id: b.id,
                        blob: b.blob.clone(),
                    },
                    None => Response::Empty,
                },
                None => REFUSED,
            },
            Command::Ack { recv_id, blob_id } => {
                let Some(q) = self.recipient_queue(recv_id, cmd, nonce, hour) else {
                    return REFUSED;
                };
                match q.blobs.iter().position(|b| b.id == *blob_id) {
                    Some(pos) => {
                        q.blobs.remove(pos);
                        self.total_blobs = self.total_blobs.saturating_sub(1);
                        Response::Ok
                    }
                    None => REFUSED,
                }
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
        if q.blobs.len() >= self.limits.max_blobs_per_queue
            || self.total_blobs >= self.limits.max_total_blobs
        {
            return QUOTA;
        }
        if q.sender_pub.is_none() {
            q.unsigned_used = true;
        }
        let id = BlobId::from_bytes(self.rng.random());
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
