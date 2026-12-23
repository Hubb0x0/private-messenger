//! Machine à états du facteur : sortie scellée, entrée brute, rythme propre à chaque file.
//!
//! Chaque file (dans chaque sens) a ses créneaux, tirés selon une loi exponentielle de moyenne fixée par
//! le [`Mode`] : sans mémoire, ce rythme ne dépend ni de l'activité réelle, ni de l'avant-plan, ni d'un
//! redémarrage (les prochains créneaux sont retirés au chargement : aucun horodatage n'est jamais
//! enregistré). À chaque créneau de dépôt, le plus ancien blob en attente part ; s'il n'y en a pas, un
//! blob aléatoire de même taille part à sa place (indiscernable sans la clé de la file, que le facteur
//! n'a pas ; le destinataire le jette). À chaque créneau de relève, le facteur relève et acquitte au plus
//! [`DRAIN_PER_SLOT`] blobs, gardés tels quels, chiffrés, jusqu'au déverrouillage.
//!
//! Renouvellement (red team RT-17) : chaque file de réserve demandée par le principal est créée (NEW
//! puis KEY, signés par sa graine) à un instant exponentiel qui lui est propre, puis relevée comme les
//! autres ; une file retirée est vidée puis détruite à un instant aléatoire. Pauses leurres (option) :
//! chaque file s'interrompt seule, à des instants aléatoires, de 1 h à 8 h, pour que les vraies coupures
//! (tunnel, batterie) se fondent parmi elles.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use pm_proto::secrets::AuthKey;
use pm_proto::{
    BLOB_LEN, Blob, BlobId, Command, PUB_LEN, RecvId, RelayAddress, Response, SendId, SessionNonce,
    SignedCommand,
};
use rand::{Rng, RngCore};
use zeroize::Zeroizing;

use crate::codec::{Decoded, Malformed, Reader, Writer};
use crate::ipc::{MAX_TAKEN, Reply, Request, SpareIds};
use crate::table::{MAX_QUEUES, Mode, SPREAD_MEAN_MS, Seed, Table};

/// Blobs relevés gardés au plus par file (au-delà, la file n'est plus relevée jusqu'au déverrouillage).
pub const MAX_INBOX_PER_QUEUE: usize = 512;
/// Blobs relevés gardés au plus en tout (≈ 50 Mio).
pub const MAX_INBOX_TOTAL: usize = 4096;
/// Blobs en attente de dépôt au plus par file.
pub const MAX_PENDING_PER_QUEUE: usize = 512;
/// Blobs en attente de dépôt au plus en tout.
pub const MAX_PENDING_TOTAL: usize = 2048;
/// Nombre d'échanges `RECV` d'un créneau de relève : toujours exactement celui-ci, que la file soit
/// vide ou non (un blob au plus par échange). Un observateur réseau ne distingue donc pas une relève
/// qui trouve quelque chose d'une relève vide (red team RT-18).
pub const EXCHANGES_PER_SLOT: u8 = 2;
/// Nombre d'échanges du premier créneau de relève d'une file après un arrêt du facteur lui-même
/// (redémarrage, ou créneau exécuté avec plus de [`LATE_MS`] de retard) : rattrapage de l'arriéré. Ce
/// nombre est fixe, il ne dépend pas du contenu de la file ; l'arrêt est déjà visible du réseau.
pub const CATCH_UP_EXCHANGES: u8 = 8;
/// Retard d'un créneau au-delà duquel le facteur considère qu'il a été arrêté.
pub const LATE_MS: u64 = 3_600_000;
/// Écart maximal entre deux créneaux, en multiples de la moyenne (borne la queue de la loi).
const MAX_GAP_FACTOR: f64 = 20.0;
/// Version du format d'état enregistré (7 : marque du coffre servi).
const STATE_VERSION: u8 = 7;
/// Délai moyen avant de vider puis détruire une file retirée, en millisecondes (3 h).
pub const RETIRE_MEAN_MS: u64 = 3 * 3_600_000;
/// Délai moyen avant une nouvelle tentative (création de réserve, destruction), en millisecondes.
const RETRY_MEAN_MS: u64 = 1_800_000;
/// Délai moyen avant de réessayer un dépôt Rapide qui a échoué (RT-33) : doublé à chaque échec de suite,
/// jusqu'à [`FAST_RETRY_MAX_MS`].
pub const FAST_RETRY_MEAN_MS: u64 = 5_000;
/// Délai moyen maximal entre deux essais d'un dépôt Rapide.
pub const FAST_RETRY_MAX_MS: u64 = 120_000;
/// Délai moyen de création d'une réserve urgente (relecture indépendante, M7) : dix minutes, tiré
/// séparément pour chaque réserve. Assez court pour « renouveler toutes mes files » après une saisie,
/// assez étalé pour qu'un relais ne regroupe pas les files d'un utilisateur par leur heure de création.
pub const URGENT_SPARE_MEAN_MS: u64 = 600_000;
/// Échanges enchaînés au plus pour vider une file retirée avant sa destruction (au-delà : nouvel essai).
const RETIRE_DRAIN_ROUNDS: usize = 64;
/// Durée minimale et maximale d'une pause leurre, en millisecondes.
const PAUSE_MIN_MS: u64 = 3_600_000;
const PAUSE_MAX_MS: u64 = 8 * 3_600_000;
const DAY_MS: u64 = 86_400_000;
/// Blobs étalés au plus dans la sortie, toutes boîtes de groupe confondues : la moitié de la sortie reste
/// toujours libre pour les conversations.
pub const MAX_SPREAD_TOTAL: usize = MAX_PENDING_TOTAL / 2;
/// Dépôts étalés au plus entre deux enregistrements de l'état (un média de groupe en attente pèse
/// plusieurs mégaoctets). Après un arrêt brutal, au plus autant de blobs repartent en double : les
/// membres les écartent comme rejeux.
const SPREAD_SAVE_EVERY: u8 = 8;
/// Refus de suite au bout desquels les blobs d'une file étalée sont abandonnés (une journée environ,
/// au rythme de [`RETRY_MEAN_MS`]) : le membre a quitté le groupe sans prévenir.
pub const MAX_SPREAD_REFUSALS: u8 = 48;

/// Relais injoignable (sans détail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreachable;

/// Session préparée par le réseau pour une commande signée ailleurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// Ticket à rendre à [`Network::submit`].
    pub ticket: u64,
    /// Nonce de la session.
    pub nonce: SessionNonce,
    /// Difficulté de preuve de travail exigée.
    pub pow_bits: u8,
}

/// Réseau du facteur (en production : le lien Tor de `pm-transport`, le seul client Tor de l'appareil).
pub trait Network {
    /// Envoie une commande signée avec `key` (preuve de travail calculée si le relais l'exige).
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response, Unreachable>;
    /// Ouvre la session qui portera `command`.
    fn prepare(&mut self, relay: &RelayAddress, command: &Command)
    -> Result<Prepared, Unreachable>;
    /// Envoie la commande signée sur la session préparée.
    fn submit(&mut self, ticket: u64, signed: &SignedCommand) -> Result<Response, Unreachable>;
    /// Lance le démarrage du réseau s'il n'est pas prêt, sans attendre. Par défaut : rien.
    fn warm_up(&mut self) {}
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    Recv(RecvId),
    Send(SendId),
    /// Création d'une file de réserve (clé publique du destinataire).
    Spare([u8; PUB_LEN]),
    /// Vidage puis destruction d'une file retirée.
    Retire(RecvId),
}

/// Réserve en cours de création ou créée.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Created {
    recv_id: RecvId,
    send_id: SendId,
    /// Clé d'expéditeur enregistrée (KEY) : la réserve est prête à être annoncée.
    keyed: bool,
}

/// Issue d'un créneau de dépôt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Deposit {
    /// Rythme ordinaire : le créneau suivant est tiré normalement.
    Usual,
    /// Boîte étalée qui refuse, ou pleine : nouvel essai bien plus tard.
    Later,
    /// Vrai blob qui n'est pas parti : au rythme habituel, sauf en Rapide où les essais s'espacent.
    Failed,
}

/// Résultat d'un échange de relève.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Un blob reçu (`true` : nouveau, rangé dans l'entrée).
    Got(bool),
    /// Le relais a répondu « vide » : la file est entièrement relevée.
    Empty,
    /// La file n'existe plus au relais.
    Lost,
    /// Relais injoignable, réponse inattendue ou file inconnue : rien n'a changé.
    Failed,
}

/// Acquittement dû au relais pour le dernier blob reçu d'une file.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PendingAck {
    blob_id: BlobId,
    /// L'état contenant ce blob a été rendu à l'appelant pour enregistrement ([`Courier::save`]) : ce
    /// n'est qu'ensuite que l'acquittement part, pour qu'un arrêt brutal ne perde jamais un blob que le
    /// relais a déjà supprimé.
    saved: bool,
}

/// Blobs relevés par un réveil ([`Courier::collect_now`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// Blobs nouveaux (vrais ou factices).
    pub received: usize,
    /// Parmi eux, ceux relevés sur une file au rythme effectif Rapide.
    pub received_fast: usize,
}

impl Collected {
    fn add(&mut self, net: usize, fast: bool) {
        self.received = self.received.saturating_add(net);
        if fast {
            self.received_fast = self.received_fast.saturating_add(net);
        }
    }
}

/// Résultat d'un créneau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tick {
    /// Délai avant le prochain créneau, en millisecondes (`None` : aucun créneau, attendre une demande).
    pub next_in_ms: Option<u64>,
    /// Blobs relevés pendant ce créneau (vrais ou factices : le facteur ne peut pas les distinguer).
    pub received: usize,
    /// Parmi eux, ceux relevés sur une file au rythme effectif Rapide (rythme général Rapide, ou
    /// conversation réglée sur Rapide). Sert seulement à décider d'une notification sans contenu.
    pub received_fast: usize,
    /// Vrai si un créneau (dépôt ou relève) a été exécuté par cet appel. Sert aux mesures de l'écran
    /// de debug ; jamais écrit nulle part.
    pub fired: bool,
}

/// Mise de côté de l'état d'un coffre pendant que le facteur en sert un autre. Fournie par l'appelant : la
/// marque d'un coffre est la clé qui chiffre son état. Le facteur l'oublie ensuite ; seul ce coffre, une
/// fois rouvert, la redonne.
pub trait Parking {
    /// Enregistre durablement `state`, chiffré par `owner`, sans toucher à ce que garde `next`. Faux si
    /// c'est impossible : rien ne change alors.
    fn park(&mut self, owner: &Seed, next: &Seed, state: &[u8]) -> bool;
    /// Vrai si la place nécessaire existe déjà ou vient d'être réservée.
    fn ready(&mut self) -> bool;
    /// État gardé pour `owner`, s'il y en a un.
    fn unpark(&mut self, owner: &Seed) -> Option<Zeroizing<Vec<u8>>>;
    /// Efface ce qui est gardé pour `owner` (repris et enregistré depuis).
    fn forget(&mut self, owner: &Seed);
    /// Rafraîchit les dates de ce qui est gardé. Appelé à **chaque** enregistrement, qu'un autre coffre ait
    /// servi ou non : la date de changement, tenue par le système, dirait sinon quand on a changé de coffre.
    fn settle(&mut self);
}

/// État du facteur.
pub struct Courier {
    parking: Option<Box<dyn Parking + Send>>,
    /// L'état repris par le coffre servi n'est effacé de côté qu'après avoir été enregistré.
    reclaimed: Reclaimed,
    table: Table,
    outbox: HashMap<SendId, VecDeque<Blob>>,
    inbox: HashMap<RecvId, VecDeque<(BlobId, Blob)>>,
    lost: HashSet<RecvId>,
    /// Prochain créneau de chaque file (horloge monotone de l'appelant, en mémoire seulement).
    due: HashMap<Slot, u64>,
    /// Clé publique de chaque demande de réserve de la table (même ordre).
    spare_pubs: Vec<[u8; PUB_LEN]>,
    /// Réserves créées, par clé publique du destinataire.
    created: HashMap<[u8; PUB_LEN], Created>,
    /// Files retirées (vrai : détruite au relais).
    retired: HashMap<RecvId, bool>,
    /// Début de la prochaine pause leurre de chaque file (en mémoire seulement).
    pause_at: HashMap<Slot, u64>,
    /// Acquittement à joindre à la prochaine relève de chaque file.
    acks: HashMap<RecvId, PendingAck>,
    /// Échanges encore dus tout de suite par file (suite d'un créneau ou d'un réveil ; en mémoire).
    owed: HashMap<RecvId, u8>,
    /// Files dont le prochain créneau est un rattrapage (en mémoire).
    catch_up: HashSet<RecvId>,
    /// Tours de vidage déjà faits pour une file en cours de retrait (en mémoire).
    retire_rounds: HashMap<RecvId, usize>,
    /// Refus de suite de chaque file étalée (en mémoire).
    refusals: HashMap<SendId, u8>,
    /// Échecs de suite d'un dépôt Rapide, par file (en mémoire) : espace les essais (RT-33).
    failures: HashMap<SendId, u8>,
    /// Dépôts étalés pas encore enregistrés.
    spread_unsaved: u8,
    dirty: bool,
}

impl std::fmt::Debug for Courier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Courier(<masqué>)")
    }
}

impl Default for Courier {
    fn default() -> Self {
        Self::new()
    }
}

/// Tirage exponentiel de moyenne `mean_ms`, borné à [`MAX_GAP_FACTOR`] fois la moyenne.
fn exp_delay_ms(mean_ms: u64) -> u64 {
    let u: f64 = rand::rng().random::<f64>(); // [0, 1)
    let x = (-(1.0 - u).ln()).clamp(0.0, MAX_GAP_FACTOR);
    let mean = f64::from(u32::try_from(mean_ms).unwrap_or(u32::MAX));
    Duration::try_from_secs_f64(x * mean / 1000.0)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(mean_ms)
}

fn flag(b: u8) -> Decoded<bool> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Malformed),
    }
}

/// Où en est la reprise d'un état mis de côté.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reclaimed {
    No,
    /// Repris, pas encore remis à l'appelant.
    Unsaved,
    /// Remis à l'appelant, qui n'a pas encore dit s'il l'a écrit.
    Taken,
}

fn random_blob() -> Option<Blob> {
    let mut bytes = vec![0u8; BLOB_LEN];
    rand::rng().fill_bytes(&mut bytes);
    Blob::from_bytes(&bytes).ok()
}

impl Courier {
    /// Facteur sans table.
    pub fn new() -> Self {
        Self {
            parking: None,
            reclaimed: Reclaimed::No,
            table: Table::default(),
            outbox: HashMap::new(),
            inbox: HashMap::new(),
            lost: HashSet::new(),
            due: HashMap::new(),
            spare_pubs: Vec::new(),
            created: HashMap::new(),
            retired: HashMap::new(),
            pause_at: HashMap::new(),
            acks: HashMap::new(),
            owed: HashMap::new(),
            catch_up: HashSet::new(),
            retire_rounds: HashMap::new(),
            refusals: HashMap::new(),
            failures: HashMap::new(),
            spread_unsaved: 0,
            dirty: false,
        }
    }

    /// Facteur capable de servir plusieurs coffres, un à la fois.
    #[must_use]
    pub fn with_parking(mut self, parking: Box<dyn Parking + Send>) -> Self {
        self.parking = Some(parking);
        self
    }

    /// Sert le coffre `owner`. Faux si l'état de l'autre n'a pas pu être mis de côté : rien ne change.
    fn claim(&mut self, owner: Seed, now: u64) -> bool {
        if self.table.owner == owner {
            return true;
        }
        let Some(mut parking) = self.parking.take() else {
            // Sans mise de côté, le facteur sert le premier coffre venu, et lui seul.
            if !self.table.owner.is_none() {
                return false;
            }
            self.table.owner = owner;
            self.dirty = true;
            return true;
        };
        // Place réservée dès le premier coffre, qu'un autre existe ou non : découvrir qu'elle manque au moment
        // de changer de coffre laisserait le second sans facteur (relecture, RT-36).
        let parked = parking.ready()
            && (self.table.owner.is_none()
                || self
                    .snapshot()
                    .is_ok_and(|s| parking.park(&self.table.owner, &owner, &s)));
        if parked {
            let mut next = parking
                .unpark(&owner)
                .and_then(|s| Self::load(&s, now).ok())
                .filter(|c| c.table.owner == owner)
                .unwrap_or_default();
            next.table.owner = owner;
            next.reclaimed = Reclaimed::Unsaved;
            next.dirty = true;
            *self = next;
        }
        self.parking = Some(parking);
        parked
    }

    /// Marque du coffre servi (nulle : aucun).
    pub fn served(&self) -> Seed {
        self.table.owner.clone()
    }

    /// Rythme en vigueur.
    pub fn mode(&self) -> Mode {
        self.table.mode
    }

    /// Vrai (puis remis à faux) si l'état a changé ou si un créneau a eu lieu depuis le dernier appel :
    /// il faut l'enregistrer (à chaque créneau, réel ou factice, pour ne pas trahir les vrais dépôts), puis
    /// dire si c'est fait ([`Courier::saved`]).
    pub fn take_dirty(&mut self) -> bool {
        if self.dirty && self.reclaimed == Reclaimed::Unsaved {
            self.reclaimed = Reclaimed::Taken;
        }
        std::mem::take(&mut self.dirty)
    }

    /// L'état demandé par le dernier [`Courier::take_dirty`] est écrit sur le stockage (`done`), ou n'a pas pu
    /// l'être : il est alors redemandé, et ce qui était gardé de côté pour le coffre servi le reste.
    pub fn saved(&mut self, done: bool) {
        if !done {
            self.dirty = true;
        }
        if self.reclaimed == Reclaimed::Taken {
            self.reclaimed = if done {
                if let Some(p) = self.parking.as_mut() {
                    p.forget(&self.table.owner);
                }
                Reclaimed::No
            } else {
                Reclaimed::Unsaved
            };
        }
    }

    /// Nombre de blobs relevés en attente du déverrouillage.
    pub fn inbox_len(&self) -> usize {
        self.inbox.values().map(VecDeque::len).sum()
    }

    /// Nombre de blobs en attente de dépôt.
    pub fn pending_len(&self) -> usize {
        self.outbox.values().map(VecDeque::len).sum()
    }

    /// Relais et clé de relève d'une file : de la table, ou réserve créée.
    fn recv_target(&self, id: &RecvId) -> Option<(RelayAddress, AuthKey)> {
        if let Some(e) = self.table.recv_entry(id) {
            return Some((e.relay.clone(), e.seed.key()));
        }
        self.table
            .spares
            .iter()
            .zip(&self.spare_pubs)
            .find(|(_, p)| {
                self.created
                    .get(*p)
                    .is_some_and(|c| c.keyed && c.recv_id == *id)
            })
            .map(|(e, _)| (e.relay.clone(), e.seed.key()))
    }

    fn is_deleted(&self, id: &RecvId) -> bool {
        self.retired.get(id).copied().unwrap_or(false)
    }

    /// Tous les créneaux valides pour la table et l'état actuels.
    fn all_slots(&self) -> Vec<Slot> {
        let mut slots: Vec<Slot> = self
            .table
            .recv
            .iter()
            .map(|e| e.recv_id)
            .chain(self.created.values().filter(|c| c.keyed).map(|c| c.recv_id))
            .filter(|id| !self.is_deleted(id))
            .map(Slot::Recv)
            .collect();
        slots.extend(self.table.send.iter().map(|e| Slot::Send(e.send_id)));
        slots.extend(
            self.spare_pubs
                .iter()
                .filter(|p| !self.created.get(*p).is_some_and(|c| c.keyed))
                .map(|p| Slot::Spare(*p)),
        );
        slots.extend(
            self.retired
                .iter()
                .filter(|(_, deleted)| !**deleted)
                .map(|(id, _)| Slot::Retire(*id)),
        );
        slots
    }

    fn slot_valid(&self, slot: &Slot) -> bool {
        match slot {
            Slot::Recv(id) => !self.is_deleted(id) && self.recv_target(id).is_some(),
            Slot::Send(id) => self.table.send_entry(id).is_some(),
            Slot::Spare(p) => {
                self.spare_pubs.contains(p) && !self.created.get(p).is_some_and(|c| c.keyed)
            }
            Slot::Retire(id) => self.retired.get(id) == Some(&false),
        }
    }

    /// Repousse `at` après une pause leurre si une pause commence avant (dépôts et relèves seulement).
    fn after_pause(&mut self, slot: Slot, at: u64, now: u64) -> u64 {
        let n = u64::from(self.table.decoy_pauses);
        // Une file étalée n'a pas de rythme continu à interrompre : jamais de pause leurre.
        let steady = match slot {
            Slot::Recv(_) => true,
            Slot::Send(id) => !self.table.is_spread(&id),
            Slot::Spare(_) | Slot::Retire(_) => false,
        };
        if n == 0 || !steady {
            return at;
        }
        let mean = DAY_MS.checked_div(n).unwrap_or(DAY_MS);
        let start = *self
            .pause_at
            .entry(slot)
            .or_insert_with(|| now.saturating_add(exp_delay_ms(mean)));
        if start > at {
            return at;
        }
        let end = start
            .max(now)
            .saturating_add(rand::rng().random_range(PAUSE_MIN_MS..=PAUSE_MAX_MS));
        self.pause_at
            .insert(slot, end.saturating_add(exp_delay_ms(mean)));
        end
    }

    fn schedule(&mut self, slot: Slot, now: u64) {
        let mean = match slot {
            Slot::Recv(id) => Some(self.table.recv_mode(&id).recv_mean_ms()),
            // File étalée : un créneau seulement tant que quelque chose attend.
            Slot::Send(id) if self.table.is_spread(&id) => self
                .outbox
                .get(&id)
                .is_some_and(|q| !q.is_empty())
                .then_some(SPREAD_MEAN_MS),
            Slot::Send(id) => match self.table.send_mode(&id).send_mean_ms() {
                Some(m) => Some(m),
                // Mode Rapide : créneau immédiat tant que quelque chose attend, aucun sinon.
                None if self.outbox.get(&id).is_some_and(|q| !q.is_empty()) => Some(0),
                None => None,
            },
            Slot::Spare(p) => Some(if self.spare_urgent(&p) {
                URGENT_SPARE_MEAN_MS
            } else {
                self.table.renew_mean_ms
            }),
            Slot::Retire(_) => Some(RETIRE_MEAN_MS),
        };
        match mean {
            Some(m) => {
                let at = now.saturating_add(if m == 0 { 0 } else { exp_delay_ms(m) });
                let at = self.after_pause(slot, at, now);
                self.due.insert(slot, at);
            }
            None => {
                self.due.remove(&slot);
            }
        }
    }

    /// Vrai si la réserve de clé publique `p` est marquée urgente dans la table.
    fn spare_urgent(&self, p: &[u8; PUB_LEN]) -> bool {
        self.table
            .spares
            .iter()
            .any(|e| e.urgent && &e.recipient_pub() == p)
    }

    fn retry(&mut self, slot: Slot, now: u64) {
        self.due
            .insert(slot, now.saturating_add(exp_delay_ms(RETRY_MEAN_MS)));
    }

    /// Dépôt Rapide échoué : prochain essai après un délai tiré au hasard, de plus en plus long. Sans cela
    /// un relais qui refuse ou ne répond pas ferait tourner le facteur sans pause (RT-33).
    fn back_off(&mut self, id: SendId, now: u64) {
        let count = self.failures.entry(id).or_insert(0);
        let mean = FAST_RETRY_MEAN_MS
            .saturating_mul(1u64.checked_shl(u32::from(*count)).unwrap_or(u64::MAX))
            .min(FAST_RETRY_MAX_MS);
        *count = count.saturating_add(1);
        self.due
            .insert(Slot::Send(id), now.saturating_add(exp_delay_ms(mean)));
    }

    fn reschedule_all(&mut self, now: u64) {
        self.due.clear();
        self.pause_at.clear();
        for s in self.all_slots() {
            self.schedule(s, now);
        }
    }

    fn set_table(&mut self, table: Table, now: u64) {
        let rhythm_changed =
            table.mode != self.table.mode || table.decoy_pauses != self.table.decoy_pauses;
        // Rythme par conversation : seules les files dont le réglage change sont replanifiées ; les
        // créneaux des autres ne bougent pas.
        let mut switched: Vec<Slot> = Vec::new();
        for e in &table.recv {
            if self
                .table
                .recv_entry(&e.recv_id)
                .is_some_and(|old| old.fast != e.fast)
            {
                switched.push(Slot::Recv(e.recv_id));
            }
        }
        for e in &table.send {
            if self
                .table
                .send_entry(&e.send_id)
                .is_some_and(|old| old.pace != e.pace)
            {
                switched.push(Slot::Send(e.send_id));
            }
        }
        // Une réserve qui devient urgente (ou cesse de l'être) est replanifiée, elle seule.
        for e in &table.spares {
            let p = e.recipient_pub();
            if self.spare_pubs.contains(&p) && self.spare_urgent(&p) != e.urgent {
                switched.push(Slot::Spare(p));
            }
        }
        self.spare_pubs = table.spares.iter().map(|e| e.recipient_pub()).collect();
        self.table = table;
        let pubs = &self.spare_pubs;
        self.created.retain(|p, _| pubs.contains(p));
        let table = &self.table;
        self.retired.retain(|id, _| table.recv_entry(id).is_some());
        // Les files retirées de la table perdent leurs blobs (suppression d'un contact : destruction).
        self.outbox.retain(|id, _| table.send_entry(id).is_some());
        self.refusals.retain(|id, _| table.send_entry(id).is_some());
        self.failures.retain(|id, _| table.send_entry(id).is_some());
        let inbox_ids: Vec<RecvId> = self.inbox.keys().copied().collect();
        for id in inbox_ids {
            if self.recv_target(&id).is_none() {
                self.inbox.remove(&id);
            }
        }
        let lost_ids: Vec<RecvId> = self.lost.iter().copied().collect();
        for id in lost_ids {
            if self.recv_target(&id).is_none() {
                self.lost.remove(&id);
            }
        }
        let known: HashSet<RecvId> = self
            .acks
            .keys()
            .chain(self.owed.keys())
            .chain(self.catch_up.iter())
            .chain(self.retire_rounds.keys())
            .copied()
            .filter(|id| self.recv_target(id).is_some())
            .collect();
        self.acks.retain(|id, _| known.contains(id));
        self.owed.retain(|id, _| known.contains(id));
        self.catch_up.retain(|id| known.contains(id));
        self.retire_rounds.retain(|id, _| known.contains(id));
        if rhythm_changed {
            self.reschedule_all(now);
        } else {
            let stale: Vec<Slot> = self
                .due
                .keys()
                .filter(|s| !self.slot_valid(s))
                .copied()
                .collect();
            for s in stale {
                self.due.remove(&s);
                self.pause_at.remove(&s);
            }
            let new: Vec<Slot> = self
                .all_slots()
                .into_iter()
                .filter(|s| !self.due.contains_key(s))
                .collect();
            for s in new {
                self.schedule(s, now);
            }
            for s in switched {
                self.pause_at.remove(&s);
                self.schedule(s, now);
            }
        }
        self.dirty = true;
    }

    /// Traite un message du processus principal (format [`Request`]) et renvoie la réponse encodée.
    /// Un message invalide est refusé sans aucun effet.
    pub fn handle(&mut self, net: &mut dyn Network, request: &[u8], now: u64) -> Vec<u8> {
        let reply = match Request::decode(request) {
            Ok(req) => self.apply(net, req, now),
            Err(Malformed) => Reply::Refused,
        };
        reply
            .encode()
            .or_else(|_| Reply::Refused.encode())
            .unwrap_or_default()
    }

    /// Traite une demande décodée.
    pub fn apply(&mut self, net: &mut dyn Network, request: Request, now: u64) -> Reply {
        match request {
            Request::Claim { owner } => {
                if self.claim(owner, now) {
                    Reply::Ok
                } else {
                    Reply::Refused
                }
            }
            // Table d'un coffre que le facteur ne sert pas : elle effacerait l'état de l'autre.
            Request::SetTable(table) if table.owner != self.table.owner => Reply::Refused,
            Request::SetTable(table) => {
                self.set_table(table, now);
                Reply::Ok
            }
            Request::Enqueue { send_id, blob } => {
                if self.table.send_entry(&send_id).is_none() {
                    return Reply::Refused;
                }
                let total = self.pending_len();
                if self.table.is_spread(&send_id) && self.spread_len() >= MAX_SPREAD_TOTAL {
                    return Reply::Full;
                }
                let q = self.outbox.entry(send_id).or_default();
                if q.len() >= MAX_PENDING_PER_QUEUE || total >= MAX_PENDING_TOTAL {
                    return Reply::Full;
                }
                q.push_back(blob);
                self.dirty = true;
                let slot = Slot::Send(send_id);
                if self.table.is_spread(&send_id) {
                    // Le premier blob ne part pas tout de suite, et les suivants ne déplacent rien.
                    if !self.due.contains_key(&slot) {
                        self.schedule(slot, now);
                    }
                } else if self.table.send_mode(&send_id) == Mode::Fast {
                    self.schedule(slot, now);
                }
                Reply::Ok
            }
            Request::Room { send_id } => {
                if self.table.send_entry(&send_id).is_none() {
                    return Reply::Refused;
                }
                let held = self.outbox.get(&send_id).map_or(0, VecDeque::len);
                let left = |max: usize, used: usize| max.saturating_sub(used);
                let mut total = left(MAX_PENDING_TOTAL, self.pending_len());
                if self.table.is_spread(&send_id) {
                    total = total.min(left(MAX_SPREAD_TOTAL, self.spread_len()));
                }
                Reply::Room {
                    queue: u16::try_from(left(MAX_PENDING_PER_QUEUE, held)).unwrap_or(u16::MAX),
                    total: u16::try_from(total).unwrap_or(u16::MAX),
                }
            }
            Request::Recv { recv_id } => {
                if self.recv_target(&recv_id).is_none() {
                    return Reply::Refused;
                }
                match self.inbox.get(&recv_id).and_then(VecDeque::front) {
                    Some((blob_id, blob)) => Reply::Msg {
                        blob_id: *blob_id,
                        blob: blob.clone(),
                    },
                    None if self.lost.contains(&recv_id) => Reply::Lost,
                    None => Reply::Empty,
                }
            }
            Request::Ack { recv_id, blob_id } => {
                if let Some(q) = self.inbox.get_mut(&recv_id) {
                    let before = q.len();
                    q.retain(|(id, _)| *id != blob_id);
                    self.dirty |= q.len() != before;
                }
                Reply::Ok
            }
            Request::Prepare { relay, command } => match net.prepare(&relay, &command) {
                Ok(p) => Reply::Prepared {
                    ticket: p.ticket,
                    nonce: p.nonce,
                    pow_bits: p.pow_bits,
                },
                Err(Unreachable) => Reply::Unreachable,
            },
            Request::Submit { ticket, signed } => match net.submit(ticket, &signed) {
                Ok(r) => Reply::Response(r),
                Err(Unreachable) => Reply::Unreachable,
            },
            Request::TakePending { send_id } => {
                let mut taken = Vec::new();
                if let Some(q) = self.outbox.get_mut(&send_id) {
                    while taken.len() < MAX_TAKEN {
                        let Some(b) = q.pop_front() else { break };
                        taken.push(b);
                    }
                    self.dirty |= !taken.is_empty();
                }
                Reply::Blobs(taken)
            }
            Request::Spares => Reply::Spares(
                self.spare_pubs
                    .iter()
                    .filter_map(|p| {
                        self.created.get(p).filter(|c| c.keyed).map(|c| SpareIds {
                            recipient_pub: *p,
                            recv_id: c.recv_id,
                            send_id: c.send_id,
                        })
                    })
                    .collect(),
            ),
            Request::Retire { recv_id } => {
                if self.table.recv_entry(&recv_id).is_none() {
                    return Reply::Refused;
                }
                if let std::collections::hash_map::Entry::Vacant(e) = self.retired.entry(recv_id) {
                    e.insert(false);
                    self.schedule(Slot::Retire(recv_id), now);
                    self.dirty = true;
                }
                Reply::Ok
            }
        }
    }

    /// Délai avant le prochain créneau ou la suite d'un créneau en cours (`None` : rien à faire).
    pub fn next_in_ms(&self, now: u64) -> Option<u64> {
        if !self.owed.is_empty() {
            return Some(0);
        }
        self.due.values().min().map(|t| t.saturating_sub(now))
    }

    /// Vrai si un créneau de relève est en cours : des échanges restent dus tout de suite.
    pub fn mid_slot(&self) -> bool {
        !self.owed.is_empty()
    }

    /// Blobs étalés en attente (médias de groupe).
    fn spread_len(&self) -> usize {
        self.outbox
            .iter()
            .filter(|(id, _)| self.table.is_spread(id))
            .map(|(_, q)| q.len())
            .fold(0, usize::saturating_add)
    }

    /// Exécute **au plus un échange** : la suite d'un créneau de relève en cours s'il y en a une, sinon
    /// le début d'un créneau échu (une file), puis indique quand revenir. L'appelant enregistre l'état
    /// ([`Courier::save`]) entre deux appels : un blob n'est acquitté auprès du relais qu'ensuite.
    pub fn tick(&mut self, net: &mut dyn Network, now: u64) -> Tick {
        // Suite d'un créneau : ordre fixe (octets de l'identifiant), indépendant du contenu.
        if let Some(id) = self.owed.keys().min_by_key(|id| *id.as_bytes()).copied() {
            let mut got = Collected::default();
            got.add(self.owed_exchange(net, &id), self.is_fast(&id));
            self.dirty = true;
            return Tick {
                next_in_ms: self.next_in_ms(now),
                received: got.received,
                received_fast: got.received_fast,
                fired: false,
            };
        }
        let next = self
            .due
            .iter()
            .filter(|(_, t)| **t <= now)
            .min_by_key(|(_, t)| **t)
            .map(|(s, t)| (*s, *t));
        let mut got = Collected::default();
        if let Some((slot, due)) = next {
            match slot {
                Slot::Recv(id) => {
                    // Rattrapage : premier créneau après un redémarrage, ou créneau très en retard
                    // (processus suspendu). Dans les deux cas le nombre d'échanges est fixé d'avance.
                    let late = now.saturating_sub(due) >= LATE_MS;
                    let exchanges = if self.catch_up.remove(&id) || late {
                        CATCH_UP_EXCHANGES
                    } else {
                        EXCHANGES_PER_SLOT
                    };
                    self.owed.insert(id, exchanges);
                    got.add(self.owed_exchange(net, &id), self.is_fast(&id));
                    self.schedule(slot, now);
                }
                Slot::Send(id) => match self.deposit(net, &id) {
                    Deposit::Usual => self.schedule(slot, now),
                    Deposit::Later => self.retry(slot, now),
                    Deposit::Failed if self.table.send_mode(&id) == Mode::Fast => {
                        self.back_off(id, now);
                    }
                    Deposit::Failed => self.schedule(slot, now),
                },
                Slot::Spare(p) => {
                    self.due.remove(&slot);
                    match self.create_spare(net, &p) {
                        Some(recv_id) => self.schedule(Slot::Recv(recv_id), now),
                        None => self.retry(slot, now),
                    }
                }
                Slot::Retire(id) => {
                    self.due.remove(&slot);
                    got.add(self.retire_step(net, &id, now), false);
                }
            }
            // Chaque créneau, réel ou factice, demande un enregistrement : les dates d'écriture du fichier
            // d'état suivent le rythme des créneaux et ne trahissent pas les vrais dépôts.
            // Exception : les dépôts étalés, tous réels, enregistrés par paquets.
            let spread = matches!(slot, Slot::Send(id) if self.table.is_spread(&id));
            if spread {
                self.spread_unsaved = self.spread_unsaved.saturating_add(1);
            }
            if !spread || self.spread_unsaved >= SPREAD_SAVE_EVERY || self.spread_len() == 0 {
                self.spread_unsaved = 0;
                self.dirty = true;
            }
        }
        Tick {
            next_in_ms: self.next_in_ms(now),
            received: got.received,
            received_fast: got.received_fast,
            fired: next.is_some(),
        }
    }

    /// Vrai si la file est relevée au rythme Rapide (rythme général, ou conversation réglée ainsi).
    fn is_fast(&self, id: &RecvId) -> bool {
        self.table.recv_mode(id) == Mode::Fast
    }

    /// Exécute un des échanges dus pour `id` ; renvoie le nombre de blobs nouveaux (0 ou 1). Un échec
    /// (relais injoignable, file disparue) abandonne la suite du créneau.
    fn owed_exchange(&mut self, net: &mut dyn Network, id: &RecvId) -> usize {
        let left = self.owed.remove(id).unwrap_or(0).saturating_sub(1);
        let step = self.exchange(net, id);
        if left > 0 && matches!(step, Step::Got(_) | Step::Empty) {
            self.owed.insert(*id, left);
        }
        usize::from(step == Step::Got(true))
    }

    /// Nombre moyen de créneaux attendus par heure pour la table et le rythme actuels (dépôts à la
    /// demande du mode Rapide exclus). Sert à comparer, sur téléphone, créneaux exécutés et attendus.
    pub fn expected_slots_per_hour(&self) -> u64 {
        const HOUR: u64 = 3_600_000;
        let per = |n: usize, mean: u64| {
            u64::try_from(n)
                .unwrap_or(u64::MAX)
                .saturating_mul(HOUR.checked_div(mean).unwrap_or(0))
        };
        let mut total = 0u64;
        for e in &self.table.recv {
            let mean = self.table.recv_mode(&e.recv_id).recv_mean_ms();
            total = total.saturating_add(per(1, mean));
        }
        for e in &self.table.send {
            if self.table.is_spread(&e.send_id) {
                continue;
            }
            if let Some(mean) = self.table.send_mode(&e.send_id).send_mean_ms() {
                total = total.saturating_add(per(1, mean));
            }
        }
        total
    }

    /// Réveil (UnifiedPush, option désactivée par défaut) : commence une relève de chaque file de
    /// réception, de la même forme qu'un créneau ([`EXCHANGES_PER_SLOT`] échanges, les suivants étant
    /// exécutés par [`Courier::tick`]), sans déplacer les créneaux ni rien déposer. Renvoie le nombre de
    /// blobs nouveaux du premier échange.
    pub fn collect_now(&mut self, net: &mut dyn Network) -> Collected {
        let ids: Vec<RecvId> = self
            .all_slots()
            .into_iter()
            .filter_map(|s| match s {
                Slot::Recv(id) => Some(id),
                _ => None,
            })
            .collect();
        let mut got = Collected::default();
        for id in ids {
            let owed = self.owed.get(&id).copied().unwrap_or(0);
            self.owed.insert(id, owed.max(EXCHANGES_PER_SLOT));
            got.add(self.owed_exchange(net, &id), self.is_fast(&id));
        }
        self.dirty = true;
        got
    }

    /// Un échange de relève : `RECV` portant l'acquittement du blob précédent (s'il est enregistré),
    /// réponse rangée dans l'entrée. Entrée pleine : l'échange a lieu quand même, pour garder la forme
    /// du créneau, mais le blob reçu est écarté sans être acquitté (le relais le rendra plus tard).
    fn exchange(&mut self, net: &mut dyn Network, id: &RecvId) -> Step {
        if self.is_deleted(id) {
            return Step::Failed;
        }
        let Some((relay, key)) = self.recv_target(id) else {
            return Step::Failed;
        };
        let held = self.inbox.get(id).map_or(0, VecDeque::len);
        let full = held >= MAX_INBOX_PER_QUEUE || self.inbox_len() >= MAX_INBOX_TOTAL;
        let pending = self.acks.get(id).copied();
        let ack = pending.filter(|a| a.saved).map(|a| a.blob_id);
        let command = Command::Recv { recv_id: *id, ack };
        let response = net.request(&relay, command, Some(&key));
        if ack.is_some() && matches!(response, Ok(Response::Msg { .. } | Response::Empty)) {
            // Acquittement parvenu au relais.
            self.acks.remove(id);
            self.dirty = true;
        }
        match response {
            Ok(Response::Msg { blob_id, blob }) => {
                self.lost.remove(id);
                // Blob déjà reçu (acquittement pas encore parti, ou perdu) : le relais le rend à
                // l'identique, il n'est pas rangé une seconde fois.
                let known = self.acks.get(id).is_some_and(|a| a.blob_id == blob_id)
                    || self
                        .inbox
                        .get(id)
                        .is_some_and(|q| q.iter().any(|(b, _)| *b == blob_id));
                if known || full {
                    return Step::Got(false);
                }
                self.inbox
                    .entry(*id)
                    .or_default()
                    .push_back((blob_id, blob));
                self.acks.insert(
                    *id,
                    PendingAck {
                        blob_id,
                        saved: false,
                    },
                );
                self.dirty = true;
                Step::Got(true)
            }
            Ok(Response::Empty) => {
                self.lost.remove(id);
                Step::Empty
            }
            Ok(Response::Err(pm_proto::ErrorCode::Refused)) => {
                self.lost.insert(*id);
                self.acks.remove(id);
                Step::Lost
            }
            Ok(_) | Err(Unreachable) => Step::Failed,
        }
    }

    /// Crée une réserve (NEW puis KEY, signés par sa graine) ; renvoie son identifiant de lecture une
    /// fois prête. Un KEY perdu est simplement refait (le relais remplace la clé à l'identique).
    fn create_spare(&mut self, net: &mut dyn Network, p: &[u8; PUB_LEN]) -> Option<RecvId> {
        let i = self.spare_pubs.iter().position(|x| x == p)?;
        let e = self.table.spares.get(i)?;
        let (relay, key, sender_pub, lifetime) =
            (e.relay.clone(), e.seed.key(), e.sender_pub, e.lifetime);
        let created = match self.created.get(p) {
            Some(c) => *c,
            None => {
                let new = Command::New {
                    recipient_pub: *p,
                    lifetime,
                };
                let Ok(Response::Ids { recv_id, send_id }) = net.request(&relay, new, Some(&key))
                else {
                    return None;
                };
                let c = Created {
                    recv_id,
                    send_id,
                    keyed: false,
                };
                self.created.insert(*p, c);
                self.dirty = true;
                c
            }
        };
        let keyed = Command::Key {
            recv_id: created.recv_id,
            sender_pub,
        };
        if net.request(&relay, keyed, Some(&key)) != Ok(Response::Ok) {
            return None;
        }
        self.created.insert(
            *p,
            Created {
                keyed: true,
                ..created
            },
        );
        self.dirty = true;
        Some(created.recv_id)
    }

    /// Un pas du retrait d'une file : un échange de relève par appel (l'état est enregistré entre
    /// deux), puis destruction une fois que le relais a répondu « vide ». Rien n'est détruit avant
    /// (entrée pleine, relais injoignable : nouvel essai plus tard). Renvoie le nombre de blobs nouveaux.
    fn retire_step(&mut self, net: &mut dyn Network, id: &RecvId, now: u64) -> usize {
        let slot = Slot::Retire(*id);
        let step = if self.lost.contains(id) {
            // Déjà disparue au relais : rien à vider ni à détruire.
            Step::Lost
        } else {
            self.exchange(net, id)
        };
        match step {
            Step::Got(new) => {
                let rounds = self.retire_rounds.get(id).copied().unwrap_or(0);
                if new && rounds < RETIRE_DRAIN_ROUNDS {
                    self.retire_rounds.insert(*id, rounds.saturating_add(1));
                    self.due.insert(slot, now);
                } else {
                    // Entrée pleine, blob déjà connu (acquittement pas encore enregistré) ou trop de
                    // tours : la suite plus tard.
                    self.retire_rounds.remove(id);
                    self.retry(slot, now);
                }
                usize::from(new)
            }
            Step::Empty | Step::Lost => {
                self.retire_rounds.remove(id);
                let deleted = step == Step::Lost
                    || self.recv_target(id).is_some_and(|(relay, key)| {
                        matches!(
                            net.request(&relay, Command::Del { recv_id: *id }, Some(&key)),
                            Ok(Response::Ok | Response::Err(pm_proto::ErrorCode::Refused))
                        )
                    });
                if deleted {
                    self.retired.insert(*id, true);
                    self.lost.insert(*id);
                    self.acks.remove(id);
                    self.owed.remove(id);
                    self.due.remove(&Slot::Recv(*id));
                    self.pause_at.remove(&Slot::Recv(*id));
                } else {
                    self.retry(slot, now);
                }
                0
            }
            Step::Failed => {
                self.retire_rounds.remove(id);
                self.retry(slot, now);
                0
            }
        }
    }

    /// Dépôt dans la boîte d'un membre de groupe : le plus ancien blob, signé par la graine de l'époque
    /// courante, puis par les graines de rechange tant que le relais refuse. L'ordre est conservé : un blob
    /// refusé reste en tête. Trop de refus de suite : tout ce qui attend pour cette boîte est abandonné.
    fn deposit_spread(&mut self, net: &mut dyn Network, id: &SendId) -> Deposit {
        let Some(blob) = self.outbox.get(id).and_then(|q| q.front().cloned()) else {
            return Deposit::Usual;
        };
        let Some(entry) = self.table.send_entry(id) else {
            return Deposit::Usual;
        };
        let refused = Ok(Response::Err(pm_proto::ErrorCode::Refused));
        let mut sent = refused.clone();
        for seed in std::iter::once(&entry.seed).chain(&entry.previous) {
            let command = Command::Send {
                send_id: *id,
                blob: blob.clone(),
            };
            sent = net.request(&entry.relay, command, Some(&seed.key()));
            if sent != refused {
                break;
            }
        }
        if sent == Ok(Response::Ok) {
            self.refusals.remove(id);
            if let Some(q) = self.outbox.get_mut(id) {
                q.pop_front();
            }
            return Deposit::Usual;
        }
        if sent == Err(Unreachable) {
            return Deposit::Usual;
        }
        if sent == refused {
            let count = self.refusals.entry(*id).or_insert(0);
            *count = count.saturating_add(1);
            if *count >= MAX_SPREAD_REFUSALS {
                self.refusals.remove(id);
                self.outbox.remove(id);
                self.dirty = true;
                return Deposit::Usual;
            }
        }
        Deposit::Later
    }

    fn deposit(&mut self, net: &mut dyn Network, id: &SendId) -> Deposit {
        if self.table.is_spread(id) {
            return self.deposit_spread(net, id);
        }
        let Some(entry) = self.table.send_entry(id) else {
            return Deposit::Usual;
        };
        let (relay, key) = (entry.relay.clone(), entry.seed.key());
        let real = self.outbox.get(id).and_then(|q| q.front().cloned());
        let blob = match real.clone() {
            Some(b) => b,
            None if self.table.send_mode(id).sends_dummies() => match random_blob() {
                Some(b) => b,
                None => return Deposit::Usual,
            },
            None => return Deposit::Usual,
        };
        let sent = net.request(&relay, Command::Send { send_id: *id, blob }, Some(&key));
        // Échec (relais injoignable, file refusée) : le vrai blob reste en tête et repart au prochain
        // créneau ; après un changement de file (`Move`), le principal le reprend (`TakePending`).
        if sent != Ok(Response::Ok) && real.is_some() {
            return Deposit::Failed;
        }
        if real.is_some() {
            self.failures.remove(id);
            if let Some(q) = self.outbox.get_mut(id) {
                q.pop_front();
            }
            self.dirty = true;
        }
        Deposit::Usual
    }

    /// État à enregistrer (table, blobs en attente, blobs relevés), **sans aucun horodatage**. Contient
    /// les graines : l'appelant le chiffre (clé du keystore matériel) avant de l'écrire.
    ///
    /// L'appelant écrit cet état avant le prochain [`Courier::tick`] : les blobs qu'il contient seront
    /// acquittés auprès du relais à la relève suivante, pas avant.
    pub fn save(&mut self) -> Decoded<Zeroizing<Vec<u8>>> {
        let out = self.snapshot()?;
        for a in self.acks.values_mut() {
            a.saved = true;
        }
        if let Some(p) = self.parking.as_mut() {
            p.settle();
        }
        Ok(out)
    }

    /// État encodé, sans considérer qu'il est enregistré (les acquittements attendent toujours).
    fn snapshot(&self) -> Decoded<Zeroizing<Vec<u8>>> {
        let mut w = Writer::default();
        w.u8(STATE_VERSION);
        let written = self.write_state(&mut w);
        let out = Zeroizing::new(std::mem::take(&mut w.buf));
        written.map(|()| out)
    }

    fn write_state(&self, w: &mut Writer) -> Decoded<()> {
        self.table.write(w)?;
        // Ordre fixe (octets des identifiants) : l'état enregistré ne dépend que du contenu.
        let mut outbox: Vec<_> = self.outbox.iter().filter(|(_, q)| !q.is_empty()).collect();
        outbox.sort_by_key(|(id, _)| *id.as_bytes());
        w.u16(outbox.len())?;
        for (id, q) in outbox {
            w.raw(id.as_bytes());
            w.u16(q.len())?;
            for b in q {
                w.raw(b.as_bytes());
            }
        }
        let mut inbox: Vec<_> = self.inbox.iter().filter(|(_, q)| !q.is_empty()).collect();
        inbox.sort_by_key(|(id, _)| *id.as_bytes());
        w.u16(inbox.len())?;
        for (id, q) in inbox {
            w.raw(id.as_bytes());
            w.u16(q.len())?;
            for (blob_id, b) in q {
                w.raw(blob_id.as_bytes());
                w.raw(b.as_bytes());
            }
        }
        let mut created: Vec<_> = self.created.iter().collect();
        created.sort_by_key(|(p, _)| **p);
        w.u16(created.len())?;
        for (p, c) in created {
            w.raw(p);
            w.raw(c.recv_id.as_bytes());
            w.raw(c.send_id.as_bytes());
            w.u8(u8::from(c.keyed));
        }
        let mut retired: Vec<_> = self.retired.iter().collect();
        retired.sort_by_key(|(id, _)| *id.as_bytes());
        w.u16(retired.len())?;
        for (id, deleted) in retired {
            w.raw(id.as_bytes());
            w.u8(u8::from(*deleted));
        }
        let mut acks: Vec<_> = self.acks.iter().collect();
        acks.sort_by_key(|(id, _)| *id.as_bytes());
        w.u16(acks.len())?;
        for (id, a) in acks {
            w.raw(id.as_bytes());
            w.raw(a.blob_id.as_bytes());
        }
        Ok(())
    }

    /// Recharge un état enregistré (décodage strict) ; les créneaux sont retirés depuis `now`.
    pub fn load(bytes: &[u8], now: u64) -> Decoded<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != STATE_VERSION {
            return Err(Malformed);
        }
        let table = Table::read(&mut r)?;
        let mut c = Self::new();
        c.spare_pubs = table.spares.iter().map(|e| e.recipient_pub()).collect();
        c.table = table;
        let n = r.count(MAX_QUEUES)?;
        let mut total = 0usize;
        for _ in 0..n {
            let id = r.send_id()?;
            let count = r.count(MAX_PENDING_PER_QUEUE)?;
            total = total.saturating_add(count);
            if c.table.send_entry(&id).is_none() || count == 0 || total > MAX_PENDING_TOTAL {
                return Err(Malformed);
            }
            let mut q = VecDeque::with_capacity(count);
            for _ in 0..count {
                q.push_back(r.blob()?);
            }
            if c.outbox.insert(id, q).is_some() {
                return Err(Malformed);
            }
        }
        let n = r.count(MAX_QUEUES)?;
        let mut total = 0usize;
        for _ in 0..n {
            let id = r.recv_id()?;
            let count = r.count(MAX_INBOX_PER_QUEUE)?;
            total = total.saturating_add(count);
            if count == 0 || total > MAX_INBOX_TOTAL {
                return Err(Malformed);
            }
            let mut q: VecDeque<(BlobId, Blob)> = VecDeque::with_capacity(count);
            for _ in 0..count {
                let blob_id = r.blob_id()?;
                if q.iter().any(|(b, _)| *b == blob_id) {
                    return Err(Malformed);
                }
                q.push_back((blob_id, r.blob()?));
            }
            if c.inbox.insert(id, q).is_some() {
                return Err(Malformed);
            }
        }
        let n = r.count(MAX_QUEUES)?;
        for _ in 0..n {
            let p: [u8; PUB_LEN] = r.array()?;
            let created = Created {
                recv_id: r.recv_id()?,
                send_id: r.send_id()?,
                keyed: flag(r.u8()?)?,
            };
            if !c.spare_pubs.contains(&p) || c.created.insert(p, created).is_some() {
                return Err(Malformed);
            }
        }
        let n = r.count(MAX_QUEUES)?;
        for _ in 0..n {
            let id = r.recv_id()?;
            let deleted = flag(r.u8()?)?;
            if c.table.recv_entry(&id).is_none() || c.retired.insert(id, deleted).is_some() {
                return Err(Malformed);
            }
            if deleted {
                c.lost.insert(id);
            }
        }
        let n = r.count(MAX_QUEUES)?;
        for _ in 0..n {
            let id = r.recv_id()?;
            // Lu dans un état enregistré : l'acquittement peut partir dès la prochaine relève.
            let ack = PendingAck {
                blob_id: r.blob_id()?,
                saved: true,
            };
            if ack.blob_id.is_zero() || c.is_deleted(&id) || c.acks.insert(id, ack).is_some() {
                return Err(Malformed);
            }
        }
        r.finish()?;
        // Blobs relevés d'une file inconnue (ni table, ni réserve créée) : état invalide.
        if c.inbox
            .keys()
            .chain(c.acks.keys())
            .any(|id| c.recv_target(id).is_none())
        {
            return Err(Malformed);
        }
        c.reschedule_all(now);
        // Le facteur redémarre : le premier créneau de chaque file rattrape l'arriéré.
        c.catch_up = c
            .all_slots()
            .into_iter()
            .filter_map(|s| match s {
                Slot::Recv(id) => Some(id),
                _ => None,
            })
            .collect();
        Ok(c)
    }
}
