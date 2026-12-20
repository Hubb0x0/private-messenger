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
use crate::table::{MAX_QUEUES, Mode, Table};

/// Blobs relevés gardés au plus par file (au-delà, la file n'est plus relevée jusqu'au déverrouillage).
pub const MAX_INBOX_PER_QUEUE: usize = 512;
/// Blobs relevés gardés au plus en tout (≈ 50 Mio).
pub const MAX_INBOX_TOTAL: usize = 4096;
/// Blobs en attente de dépôt au plus par file.
pub const MAX_PENDING_PER_QUEUE: usize = 512;
/// Blobs en attente de dépôt au plus en tout.
pub const MAX_PENDING_TOTAL: usize = 2048;
/// Blobs relevés au plus par créneau de relève.
pub const DRAIN_PER_SLOT: usize = 4;
/// Écart maximal entre deux créneaux, en multiples de la moyenne (borne la queue de la loi).
const MAX_GAP_FACTOR: f64 = 20.0;
/// Version du format d'état enregistré (2 : réserves et retraits).
const STATE_VERSION: u8 = 2;
/// Délai moyen avant de vider puis détruire une file retirée, en millisecondes (3 h).
pub const RETIRE_MEAN_MS: u64 = 3 * 3_600_000;
/// Délai moyen avant une nouvelle tentative (création de réserve, destruction), en millisecondes.
const RETRY_MEAN_MS: u64 = 1_800_000;
/// Créneaux de relève enchaînés au plus pour vider une file retirée avant sa destruction.
const RETIRE_DRAIN_ROUNDS: usize = 16;
/// Durée minimale et maximale d'une pause leurre, en millisecondes.
const PAUSE_MIN_MS: u64 = 3_600_000;
const PAUSE_MAX_MS: u64 = 8 * 3_600_000;
const DAY_MS: u64 = 86_400_000;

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

/// Résultat d'une relève.
#[derive(Clone, Copy, Default)]
struct Collected {
    received: usize,
    /// Le relais a répondu « vide » : la file est entièrement relevée.
    empty: bool,
}

/// Résultat d'un créneau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tick {
    /// Délai avant le prochain créneau, en millisecondes (`None` : aucun créneau, attendre une demande).
    pub next_in_ms: Option<u64>,
    /// Blobs relevés pendant ce créneau (vrais ou factices : le facteur ne peut pas les distinguer).
    pub received: usize,
    /// Vrai si un créneau (dépôt ou relève) a été exécuté par cet appel. Sert aux mesures de l'écran
    /// de debug ; jamais écrit nulle part.
    pub fired: bool,
}

/// État du facteur.
pub struct Courier {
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

fn random_blob() -> Option<Blob> {
    let mut bytes = vec![0u8; BLOB_LEN];
    rand::rng().fill_bytes(&mut bytes);
    Blob::from_bytes(&bytes).ok()
}

impl Courier {
    /// Facteur sans table.
    pub fn new() -> Self {
        Self {
            table: Table::default(),
            outbox: HashMap::new(),
            inbox: HashMap::new(),
            lost: HashSet::new(),
            due: HashMap::new(),
            spare_pubs: Vec::new(),
            created: HashMap::new(),
            retired: HashMap::new(),
            pause_at: HashMap::new(),
            dirty: false,
        }
    }

    /// Rythme en vigueur.
    pub fn mode(&self) -> Mode {
        self.table.mode
    }

    /// Vrai (puis remis à faux) si l'état a changé ou si un créneau a eu lieu depuis le dernier appel :
    /// il faut l'enregistrer (à chaque créneau, réel ou factice, pour ne pas trahir les vrais dépôts).
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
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
        if n == 0 || !matches!(slot, Slot::Recv(_) | Slot::Send(_)) {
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
            Slot::Recv(_) => Some(self.table.mode.recv_mean_ms()),
            Slot::Send(id) => match self.table.mode.send_mean_ms() {
                Some(m) => Some(m),
                // Mode Rapide : créneau immédiat tant que quelque chose attend, aucun sinon.
                None if self.outbox.get(&id).is_some_and(|q| !q.is_empty()) => Some(0),
                None => None,
            },
            Slot::Spare(_) => Some(self.table.renew_mean_ms),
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

    fn retry(&mut self, slot: Slot, now: u64) {
        self.due
            .insert(slot, now.saturating_add(exp_delay_ms(RETRY_MEAN_MS)));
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
        self.spare_pubs = table.spares.iter().map(|e| e.recipient_pub()).collect();
        self.table = table;
        let pubs = &self.spare_pubs;
        self.created.retain(|p, _| pubs.contains(p));
        let table = &self.table;
        self.retired.retain(|id, _| table.recv_entry(id).is_some());
        // Les files retirées de la table perdent leurs blobs (suppression d'un contact : destruction).
        self.outbox.retain(|id, _| table.send_entry(id).is_some());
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
            Request::SetTable(table) => {
                self.set_table(table, now);
                Reply::Ok
            }
            Request::Enqueue { send_id, blob } => {
                if self.table.send_entry(&send_id).is_none() {
                    return Reply::Refused;
                }
                let total = self.pending_len();
                let q = self.outbox.entry(send_id).or_default();
                if q.len() >= MAX_PENDING_PER_QUEUE || total >= MAX_PENDING_TOTAL {
                    return Reply::Full;
                }
                q.push_back(blob);
                self.dirty = true;
                if self.table.mode == Mode::Fast {
                    self.schedule(Slot::Send(send_id), now);
                }
                Reply::Ok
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

    /// Délai avant le prochain créneau (`None` : aucun).
    pub fn next_in_ms(&self, now: u64) -> Option<u64> {
        self.due.values().min().map(|t| t.saturating_sub(now))
    }

    /// Exécute **au plus un** créneau échu (une file), puis indique quand revenir.
    pub fn tick(&mut self, net: &mut dyn Network, now: u64) -> Tick {
        let next = self
            .due
            .iter()
            .filter(|(_, t)| **t <= now)
            .min_by_key(|(_, t)| **t)
            .map(|(s, _)| *s);
        let mut received = 0;
        if let Some(slot) = next {
            match slot {
                Slot::Recv(id) => {
                    received = self.collect(net, &id).received;
                    self.schedule(slot, now);
                }
                Slot::Send(id) => {
                    self.deposit(net, &id);
                    self.schedule(slot, now);
                }
                Slot::Spare(p) => {
                    self.due.remove(&slot);
                    match self.create_spare(net, &p) {
                        Some(recv_id) => self.schedule(Slot::Recv(recv_id), now),
                        None => self.retry(slot, now),
                    }
                }
                Slot::Retire(id) => {
                    self.due.remove(&slot);
                    let (got, done) = self.retire_queue(net, &id);
                    received = got;
                    if done {
                        self.due.remove(&Slot::Recv(id));
                        self.pause_at.remove(&Slot::Recv(id));
                    } else {
                        self.retry(slot, now);
                    }
                }
            }
            // Chaque créneau, réel ou factice, demande un enregistrement : les dates d'écriture du fichier
            // d'état suivent le rythme des créneaux et ne trahissent pas les vrais dépôts.
            self.dirty = true;
        }
        Tick {
            next_in_ms: self.next_in_ms(now),
            received,
            fired: next.is_some(),
        }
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
        let mode = self.table.mode;
        let recv = per(self.table.recv.len(), mode.recv_mean_ms());
        let send = mode
            .send_mean_ms()
            .map_or(0, |m| per(self.table.send.len(), m));
        recv.saturating_add(send)
    }

    /// Réveil (UnifiedPush, option désactivée par défaut) : relève une fois chaque file de réception,
    /// avec les mêmes bornes qu'un créneau, sans déplacer les créneaux ni rien déposer. Renvoie le nombre
    /// de blobs nouveaux.
    pub fn collect_now(&mut self, net: &mut dyn Network) -> usize {
        let ids: Vec<RecvId> = self
            .all_slots()
            .into_iter()
            .filter_map(|s| match s {
                Slot::Recv(id) => Some(id),
                _ => None,
            })
            .collect();
        let received = ids.iter().fold(0usize, |n, id| {
            n.saturating_add(self.collect(net, id).received)
        });
        self.dirty = true;
        received
    }

    fn collect(&mut self, net: &mut dyn Network, id: &RecvId) -> Collected {
        let mut out = Collected::default();
        if self.is_deleted(id) {
            return out;
        }
        let Some((relay, key)) = self.recv_target(id) else {
            return out;
        };
        let mut received: usize = 0;
        for _ in 0..DRAIN_PER_SLOT {
            let held = self.inbox.get(id).map_or(0, VecDeque::len);
            // Plafond atteint : la file n'est plus relevée jusqu'au déverrouillage (rien n'est effacé).
            if held >= MAX_INBOX_PER_QUEUE || self.inbox_len() >= MAX_INBOX_TOTAL {
                break;
            }
            match net.request(&relay, Command::Recv { recv_id: *id }, Some(&key)) {
                Ok(Response::Msg { blob_id, blob }) => {
                    self.lost.remove(id);
                    let q = self.inbox.entry(*id).or_default();
                    // Acquittement perdu lors d'un créneau précédent : le relais rend le même blob.
                    if !q.iter().any(|(b, _)| *b == blob_id) {
                        q.push_back((blob_id, blob));
                        received = received.saturating_add(1);
                        self.dirty = true;
                    }
                    let ack = Command::Ack {
                        recv_id: *id,
                        blob_id,
                    };
                    if net.request(&relay, ack, Some(&key)) != Ok(Response::Ok) {
                        break;
                    }
                }
                Ok(Response::Err(pm_proto::ErrorCode::Refused)) => {
                    self.lost.insert(*id);
                    break;
                }
                Ok(Response::Empty) => {
                    self.lost.remove(id);
                    out.empty = true;
                    break;
                }
                Ok(_) | Err(Unreachable) => break,
            }
        }
        out.received = received;
        out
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

    /// Vide puis détruit une file retirée. Renvoie (blobs relevés, détruite). Rien n'est détruit tant
    /// que le relais n'a pas répondu « vide » (entrée pleine, relais injoignable : nouvel essai).
    fn retire_queue(&mut self, net: &mut dyn Network, id: &RecvId) -> (usize, bool) {
        let mut received = 0usize;
        let mut empty = false;
        for _ in 0..RETIRE_DRAIN_ROUNDS {
            let c = self.collect(net, id);
            received = received.saturating_add(c.received);
            if c.empty {
                empty = true;
                break;
            }
            // Refusée (déjà disparue), injoignable ou entrée pleine : arrêt.
            if c.received == 0 {
                break;
            }
        }
        let Some((relay, key)) = self.recv_target(id) else {
            return (received, false);
        };
        // Déjà disparue au relais : rien à détruire.
        let gone = self.lost.contains(id);
        if !empty && !gone {
            return (received, false);
        }
        let deleted = gone
            || matches!(
                net.request(&relay, Command::Del { recv_id: *id }, Some(&key)),
                Ok(Response::Ok | Response::Err(pm_proto::ErrorCode::Refused))
            );
        if deleted {
            self.retired.insert(*id, true);
            self.lost.insert(*id);
            self.dirty = true;
        }
        (received, deleted)
    }

    fn deposit(&mut self, net: &mut dyn Network, id: &SendId) {
        let Some(entry) = self.table.send_entry(id) else {
            return;
        };
        let (relay, key) = (entry.relay.clone(), entry.seed.key());
        let real = self.outbox.get(id).and_then(|q| q.front().cloned());
        let blob = match real.clone() {
            Some(b) => b,
            None if self.table.mode.sends_dummies() => match random_blob() {
                Some(b) => b,
                None => return,
            },
            None => return,
        };
        let sent = net.request(&relay, Command::Send { send_id: *id, blob }, Some(&key));
        // Échec (relais injoignable, file refusée) : le vrai blob reste en tête et repart au prochain
        // créneau ; après un changement de file (`Move`), le principal le reprend (`TakePending`).
        if sent == Ok(Response::Ok) && real.is_some() {
            if let Some(q) = self.outbox.get_mut(id) {
                q.pop_front();
            }
            self.dirty = true;
        }
    }

    /// État à enregistrer (table, blobs en attente, blobs relevés), **sans aucun horodatage**. Contient
    /// les graines : l'appelant le chiffre (clé du keystore matériel) avant de l'écrire.
    pub fn save(&self) -> Decoded<Zeroizing<Vec<u8>>> {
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
        r.finish()?;
        // Blobs relevés d'une file inconnue (ni table, ni réserve créée) : état invalide.
        if c.inbox.keys().any(|id| c.recv_target(id).is_none()) {
            return Err(Malformed);
        }
        c.reschedule_all(now);
        Ok(c)
    }
}
