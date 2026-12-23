//! Le cœur derrière le facteur (service d'arrière-plan sans coffre, crate `pm-courier`).
//!
//! Le processus principal n'a aucun accès réseau : [`ChannelLink`] fait passer chaque commande par le
//! facteur, à travers un [`Channel`] (sur Android, le service lié du processus `:facteur`).
//! - Les relèves et acquittements des files confiées au facteur sont servis par son entrée (blobs relevés
//!   aux créneaux, gardés chiffrés jusqu'au déverrouillage).
//! - Les dépôts dans les files de conversation confiées au facteur sont mis dans sa sortie : il les
//!   dépose à ses créneaux, à la place des factices (aucune trace de l'heure réelle d'écriture).
//! - Les photos et vocaux de groupe sont mis dans sa sortie, à étaler ([`RelayLink::spread`], RT-24).
//! - Toute autre commande (création de file, poignées de main, groupes, réveils) est préparée par le
//!   facteur, **signée ici** avec le nonce de sa session (les clés ne quittent jamais ce processus), puis
//!   soumise par lui.

use std::collections::HashSet;

pub use pm_courier::{Mode, Table};
use pm_courier::{Pace, RecvEntry, Reply, Request, Seed, SendEntry, SpareIds};
use pm_proto::pow::MAX_WAKE_POW_BITS;
use pm_proto::{AuthKey, Blob, Command, RecvId, Response, SendId, SignedCommand};

use crate::error::{Error, Result};
use crate::messenger::{RelayAddress, RelayLink};

/// Intervalle entre deux signes de vie envoyés à un contact (les factices du facteur, illisibles, ne
/// prouvent rien au contact).
pub const SIGN_OF_LIFE_SECS: u64 = 86_400;
/// Après un changement de file, l'ancienne est encore relevée pendant ce délai (messages en route), puis
/// détruite.
pub const RETIRE_GRACE_SECS: u64 = 3 * 86_400;
/// Une demande de renouvellement d'un contact n'est servie qu'une fois par période au plus.
pub const RENEW_MIN_INTERVAL_SECS: u64 = 86_400;
/// Période moyenne de rotation automatique des files, en jours (valeur par défaut : renouvellement
/// quotidien décalé, red team RT-17).
pub const DEFAULT_ROTATION_DAYS: u32 = 1;
/// Périodes de rotation proposées, en jours (en plus de « désactivée »).
pub const ROTATION_CHOICES: [u32; 5] = [1, 7, 30, 90, 365];
/// Période de rotation minimale, en jours.
pub const MIN_ROTATION_DAYS: u32 = 1;
/// Période de rotation maximale, en jours.
pub const MAX_ROTATION_DAYS: u32 = 365;

/// Canal vers le facteur fermé (service arrêté, processus tué).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelClosed;

/// Transport d'octets vers le facteur (une demande, une réponse).
pub trait Channel {
    /// Envoie une demande encodée et renvoie la réponse encodée.
    fn call(&mut self, request: &[u8]) -> std::result::Result<Vec<u8>, ChannelClosed>;
}

/// [`RelayLink`] du processus principal : tout passe par le facteur.
pub struct ChannelLink<C: Channel> {
    channel: C,
    recv: HashSet<RecvId>,
    send: HashSet<SendId>,
    /// Boîtes de groupe étalées : seuls les médias y passent par le facteur ([`RelayLink::spread`]) ; un
    /// texte de groupe y est toujours déposé tout de suite.
    spread: HashSet<SendId>,
    /// Marque du coffre, et vrai une fois que le facteur le sert.
    owner: Option<Seed>,
    claimed: bool,
}

impl<C: Channel> std::fmt::Debug for ChannelLink<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelLink(<masqué>)")
    }
}

impl<C: Channel> ChannelLink<C> {
    /// Lien sans table : tout est préparé et soumis par le facteur, rien n'est différé.
    pub fn new(channel: C) -> Self {
        Self {
            channel,
            recv: HashSet::new(),
            send: HashSet::new(),
            spread: HashSet::new(),
            owner: None,
            claimed: false,
        }
    }

    /// Lien d'un coffre : le facteur est prévenu de son ouverture avant toute autre demande.
    pub fn with_owner(channel: C, owner: Seed) -> Self {
        Self {
            owner: Some(owner),
            ..Self::new(channel)
        }
    }

    /// À la création du compte : le facteur réserve sa place. [`Error::StorageFull`] s'il ne peut pas ; un facteur
    /// injoignable n'est pas une erreur ici (la demande sera refaite avant toute autre).
    pub fn reserve(&mut self) -> Result<()> {
        let Some(owner) = self.owner.clone() else {
            return Ok(());
        };
        match self.exchange(&Request::Claim { owner }) {
            Ok(Reply::Ok) => {
                self.claimed = true;
                Ok(())
            }
            Ok(_) => Err(Error::StorageFull),
            Err(_) => Ok(()),
        }
    }

    /// Fait servir ce coffre par le facteur, s'il ne le sert pas déjà.
    fn claim(&mut self) -> Result<()> {
        let Some(owner) = self.owner.clone().filter(|_| !self.claimed) else {
            return Ok(());
        };
        match self.exchange(&Request::Claim { owner })? {
            Reply::Ok => {
                self.claimed = true;
                Ok(())
            }
            _ => Err(Error::Network),
        }
    }

    fn call(&mut self, request: &Request) -> Result<Reply> {
        self.claim()?;
        self.exchange(request)
    }

    fn exchange(&mut self, request: &Request) -> Result<Reply> {
        // Le tampon peut contenir des graines (table) : effacé après l'envoi.
        let bytes = zeroize::Zeroizing::new(request.encode().map_err(|_| Error::Malformed)?);
        let reply = self.channel.call(&bytes).map_err(|_| Error::Network)?;
        Reply::decode(&reply).map_err(|_| Error::Network)
    }

    /// Confie au facteur la table des files (à chaque déverrouillage et après chaque changement de
    /// file ou de contact). Les files retirées perdent leurs blobs en attente dans le facteur.
    pub fn set_table(&mut self, mut table: Table) -> Result<()> {
        let recv = table.recv.iter().map(|e| e.recv_id).collect();
        let (spread, send): (Vec<_>, Vec<_>) =
            table.send.iter().partition(|e| e.pace == Pace::Spread);
        let ids = |l: Vec<&SendEntry>| l.into_iter().map(|e| e.send_id).collect();
        let (spread, send) = (ids(spread), ids(send));
        if let Some(owner) = &self.owner {
            table.owner = owner.clone();
        }
        let request = Request::SetTable(table);
        let mut reply = self.call(&request)?;
        if reply == Reply::Refused && self.owner.is_some() {
            // Facteur redémarré sur un état plus ancien, celui de l'autre coffre : à reprendre.
            self.claimed = false;
            reply = self.call(&request)?;
        }
        match reply {
            Reply::Ok => {
                self.recv = recv;
                self.send = send;
                self.spread = spread;
                Ok(())
            }
            _ => Err(Error::Network),
        }
    }

    /// Commande signée ici, transportée par le facteur sur la session qu'il a préparée.
    fn direct(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response> {
        // Une session fermée entre la préparation et la soumission : une seule nouvelle tentative.
        let mut last = Error::Network;
        for _ in 0..2 {
            let prepare = Request::Prepare {
                relay: relay.clone(),
                command: command.clone(),
            };
            let Reply::Prepared {
                ticket,
                nonce,
                pow_bits,
            } = self.call(&prepare)?
            else {
                return Err(Error::Network);
            };
            let mut signed = match key {
                Some(k) => SignedCommand::sign(command.clone(), k, &nonce),
                None => SignedCommand::unsigned(command.clone()),
            };
            // Réveil vers un relais choisi par un contact : difficulté plafonnée (red team RT-04).
            if matches!(command, Command::Wake { .. }) && pow_bits > MAX_WAKE_POW_BITS {
                return Err(Error::Network);
            }
            if signed.needs_pow() {
                signed = signed.solve_pow(&nonce, pow_bits).ok_or(Error::Network)?;
            }
            match self.call(&Request::Submit { ticket, signed })? {
                Reply::Response(r) => return Ok(r),
                Reply::Unreachable => last = Error::Network,
                _ => return Err(Error::Network),
            }
        }
        Err(last)
    }
}

impl<C: Channel> RelayLink for ChannelLink<C> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response> {
        match &command {
            Command::Recv { recv_id, ack } if self.recv.contains(recv_id) => {
                // L'acquittement retire d'abord le blob de l'entrée du facteur (local) ; c'est le
                // facteur qui acquitte auprès du relais, à sa relève suivante.
                if let Some(blob_id) = ack {
                    let ack = Request::Ack {
                        recv_id: *recv_id,
                        blob_id: *blob_id,
                    };
                    if self.call(&ack)? != Reply::Ok {
                        return Err(Error::Network);
                    }
                }
                match self.call(&Request::Recv { recv_id: *recv_id })? {
                    Reply::Msg { blob_id, blob } => Ok(Response::Msg { blob_id, blob }),
                    Reply::Empty => Ok(Response::Empty),
                    // Le relais a refusé la relève du facteur : la file n'existe plus (RT-13).
                    Reply::Lost => Ok(Response::Err(pm_proto::ErrorCode::Refused)),
                    _ => Err(Error::Network),
                }
            }
            Command::Send { send_id, blob } if self.send.contains(send_id) => {
                let enqueue = Request::Enqueue {
                    send_id: *send_id,
                    blob: blob.clone(),
                };
                match self.call(&enqueue)? {
                    // Déposé plus tard, à un créneau du facteur.
                    Reply::Ok => Ok(Response::Ok),
                    // Sortie pleine (ou table pas encore à jour) : l'envoi échoue, l'appli réessaie.
                    _ => Err(Error::Network),
                }
            }
            _ => self.direct(relay, command, key),
        }
    }

    fn spread_room(&mut self, boxes: &[SendId]) -> Result<Option<usize>> {
        let mut least = usize::MAX;
        for id in boxes {
            if !self.spread.contains(id) {
                return Err(Error::Network);
            }
            let Reply::Room { queue, total } = self.call(&Request::Room { send_id: *id })? else {
                return Err(Error::Network);
            };
            let share = usize::from(total).checked_div(boxes.len()).unwrap_or(0);
            least = least.min(usize::from(queue)).min(share);
        }
        Ok(Some(least))
    }

    fn spread(&mut self, send_id: &SendId, blob: Blob) -> Result<()> {
        let enqueue = Request::Enqueue {
            send_id: *send_id,
            blob,
        };
        if !self.spread.contains(send_id) {
            return Err(Error::Network);
        }
        match self.call(&enqueue)? {
            Reply::Ok => Ok(()),
            Reply::Full => Err(Error::TooManyPending),
            _ => Err(Error::Network),
        }
    }

    fn creates_spares(&self) -> bool {
        true
    }

    fn spares(&mut self) -> Result<Vec<SpareIds>> {
        match self.call(&Request::Spares)? {
            Reply::Spares(s) => Ok(s),
            _ => Err(Error::Network),
        }
    }

    fn retire(&mut self, relay: &RelayAddress, recv_id: RecvId, key: &AuthKey) -> Result<bool> {
        // Une file hors table (jamais confiée au facteur) est détruite sur-le-champ.
        if !self.recv.contains(&recv_id) {
            crate::messenger::expect_ok(self.direct(relay, Command::Del { recv_id }, Some(key)))?;
            return Ok(true);
        }
        match self.call(&Request::Retire { recv_id })? {
            Reply::Ok => Ok(false),
            _ => Err(Error::Network),
        }
    }

    fn take_pending(&mut self, send_id: &SendId) -> Result<Vec<Blob>> {
        let mut all = Vec::new();
        loop {
            // Un lot déjà repris n'est plus dans le facteur : si le canal échoue ensuite, il est rendu
            // quand même plutôt que perdu (le reste demeure dans la sortie du facteur).
            match self.call(&Request::TakePending { send_id: *send_id }) {
                Ok(Reply::Blobs(b)) if b.is_empty() => return Ok(all),
                Ok(Reply::Blobs(b)) => all.extend(b),
                _ if !all.is_empty() => return Ok(all),
                Ok(_) => return Err(Error::Network),
                Err(e) => return Err(e),
            }
        }
    }
}

/// Entrées de table : graines et identifiants seulement (aucune clé de file).
pub(crate) fn recv_entry(relay: &RelayAddress, recv_id: RecvId, seed: &[u8; 32]) -> RecvEntry {
    RecvEntry {
        relay: relay.clone(),
        recv_id,
        seed: Seed::from_bytes(seed),
        fast: false,
    }
}

pub(crate) fn send_entry(relay: &RelayAddress, send_id: SendId, seed: &[u8; 32]) -> SendEntry {
    SendEntry {
        relay: relay.clone(),
        send_id,
        seed: Seed::from_bytes(seed),
        pace: Pace::General,
        previous: Vec::new(),
    }
}

/// Délai exponentiel de moyenne `days` jours, borné à dix fois la moyenne (rotation sans rythme
/// reconnaissable).
pub(crate) fn rotation_delay(days: u32) -> u64 {
    use rand::Rng;
    let mean = f64::from(days) * 86_400.0;
    let u: f64 = rand::rng().random::<f64>();
    let x = (-(1.0 - u).ln()).clamp(0.0, 10.0);
    std::time::Duration::try_from_secs_f64(x * mean)
        .map(|d| d.as_secs())
        .unwrap_or(86_400)
        .max(1)
}
