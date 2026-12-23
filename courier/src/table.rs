//! Table des files confiée au facteur : pour chaque file, le relais, l'identifiant et la graine
//! d'authentification nécessaires pour relever ou déposer — **rien d'autre**. Aucune clé de file (le
//! facteur ne peut ni lire ni fabriquer un vrai message), aucune clé d'identité, session, état MLS, clé du
//! coffre, nom ou identifiant de contact.

use pm_proto::secrets::{AUTH_SEED_LEN, AuthKey};
use pm_proto::{PUB_LEN, QueueLifetime, RecvId, RelayAddress, SendId};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::{Decoded, Malformed, Reader, Writer};

/// Nombre maximal de files dans chaque sens (conversations, invitations en attente, boîtes de groupe).
pub const MAX_QUEUES: usize = 512;

/// Pauses leurres par file et par jour, au plus (red team RT-17).
pub const MAX_DECOY_PAUSES: u8 = 3;
/// Période moyenne minimale de création des files de réserve, en millisecondes (1 min : tests).
pub const MIN_RENEW_MEAN_MS: u64 = 60_000;
/// Période moyenne maximale de création des files de réserve, en millisecondes (400 jours).
pub const MAX_RENEW_MEAN_MS: u64 = 400 * 86_400_000;

/// Délai moyen entre deux dépôts d'une file « étalée » ([`Pace::Spread`]), en millisecondes. Mesuré par
/// `redteam/tests/group_media_timing.rs` (RT-24) : en dessous, un média de groupe se repère nettement ;
/// au-dessus, le gain devient faible.
pub const SPREAD_MEAN_MS: u64 = 120_000;
/// Graines de rechange au plus d'une file étalée.
pub const MAX_PREVIOUS_SEEDS: usize = 4;

/// Boîtes tenues par ce téléphone au plus (mode direct) : chacune garde des circuits Tor ouverts en
/// permanence.
pub const MAX_HOSTS: usize = 8;

/// Rythme propre à une file de dépôt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// Rythme de la table ([`Table::mode`]).
    General,
    /// Conversation réglée sur Rapide par l'utilisateur : dépôt immédiat, aucun dépôt factice, quel que
    /// soit [`Table::mode`].
    Fast,
    /// Boîte d'un membre de groupe : les blobs confiés partent un par un, à des instants aléatoires
    /// ([`SPREAD_MEAN_MS`] en moyenne) propres à cette boîte ; rien d'autre n'y est déposé.
    Spread,
    /// Boîte tenue par le téléphone du contact (mode direct) : comme [`Self::General`], factices compris ;
    /// un téléphone injoignable n'est réessayé qu'après un délai.
    Direct,
    /// Boîte du mode direct d'une conversation réglée sur Rapide.
    DirectFast,
}

impl Pace {
    /// Vrai pour une boîte tenue par le téléphone du contact.
    pub fn is_direct(self) -> bool {
        matches!(self, Self::Direct | Self::DirectFast)
    }
}

/// Rythme choisi par l'utilisateur (red team RT-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Défaut : un créneau par file toutes les 5 min en moyenne, dépôt factice si rien n'attend.
    Discreet,
    /// Un créneau par file toutes les minutes en moyenne, dépôt factice si rien n'attend.
    Balanced,
    /// Envoi immédiat, aucun dépôt factice : l'activité réelle est visible du relais.
    Fast,
}

impl Mode {
    fn code(self) -> u8 {
        match self {
            Self::Discreet => 1,
            Self::Balanced => 2,
            Self::Fast => 3,
        }
    }

    fn from_code(c: u8) -> Decoded<Self> {
        match c {
            1 => Ok(Self::Discreet),
            2 => Ok(Self::Balanced),
            3 => Ok(Self::Fast),
            _ => Err(Malformed),
        }
    }

    /// Intervalle moyen entre deux créneaux de dépôt d'une même file, en millisecondes (`None` : dépôt
    /// immédiat, sans créneau).
    pub fn send_mean_ms(self) -> Option<u64> {
        match self {
            Self::Discreet => Some(300_000),
            Self::Balanced => Some(60_000),
            Self::Fast => None,
        }
    }

    /// Intervalle moyen entre deux relèves d'une même file, en millisecondes : moitié de l'intervalle de
    /// dépôt (30 s en mode Rapide).
    pub fn recv_mean_ms(self) -> u64 {
        match self {
            Self::Discreet => 150_000,
            Self::Balanced | Self::Fast => 30_000,
        }
    }

    /// Vrai si le facteur dépose des blobs factices quand rien n'attend.
    pub fn sends_dummies(self) -> bool {
        self.send_mean_ms().is_some()
    }
}

/// Graine d'authentification d'une file (secret : `Debug` masqué, pas de `Display`, effacée à la destruction).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Seed([u8; AUTH_SEED_LEN]);

impl Seed {
    /// Graine reçue du processus principal.
    pub fn from_bytes(b: &[u8; AUTH_SEED_LEN]) -> Self {
        Self(*b)
    }

    /// Clé de signature dérivée (la copie intermédiaire est effacée par `AuthKey::from_seed`).
    pub fn key(&self) -> AuthKey {
        let mut copy = self.0;
        AuthKey::from_seed(&mut copy)
    }

    /// Octets de la graine (réservé au facteur et à son réseau).
    pub fn expose(&self) -> &[u8; AUTH_SEED_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seed(<masqué>)")
    }
}

impl PartialEq for Seed {
    fn eq(&self, other: &Self) -> bool {
        // Comparaison sans court-circuit (temps constant).
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

/// File à relever.
#[derive(Clone, PartialEq)]
pub struct RecvEntry {
    /// Relais qui porte la file.
    pub relay: RelayAddress,
    /// Identifiant de lecture.
    pub recv_id: RecvId,
    /// Graine d'authentification du destinataire.
    pub seed: Seed,
    /// Conversation réglée sur Rapide par l'utilisateur (rythme par conversation) : cette file suit le
    /// rythme Rapide quel que soit [`Table::mode`].
    pub fast: bool,
}

/// File où déposer.
#[derive(Clone, PartialEq)]
pub struct SendEntry {
    /// Relais qui porte la file.
    pub relay: RelayAddress,
    /// Identifiant de dépôt.
    pub send_id: SendId,
    /// Graine d'authentification de l'expéditeur.
    pub seed: Seed,
    /// Rythme de cette file.
    pub pace: Pace,
    /// Autres graines à essayer dans l'ordre si le relais refuse la première : un membre de groupe en
    /// retard garde sur sa boîte la clé d'une époque passée. Au plus [`MAX_PREVIOUS_SEEDS`], et
    /// seulement pour [`Pace::Spread`].
    pub previous: Vec<Seed>,
}

/// File de réserve à créer par le facteur, à un instant aléatoire qui lui est propre (red team RT-17).
/// La graine vient du processus principal, qui la garde aussi : rien ne sort du facteur.
#[derive(Clone, PartialEq)]
pub struct SpareEntry {
    /// Relais où créer la file.
    pub relay: RelayAddress,
    /// Graine d'authentification du destinataire (nous).
    pub seed: Seed,
    /// Clé publique d'expéditeur à enregistrer (KEY) : celle que le contact recevra dans l'annonce.
    pub sender_pub: [u8; PUB_LEN],
    /// Durée de vie demandée au relais.
    pub lifetime: QueueLifetime,
    /// Réserve urgente (« renouveler toutes mes files », file perdue par un relais) : créée vite, mais
    /// toujours à un instant aléatoire qui lui est propre (relecture indépendante, M7).
    pub urgent: bool,
}

impl SpareEntry {
    /// Clé publique du destinataire : sert d'identifiant de la réserve entre le principal et le facteur.
    pub fn recipient_pub(&self) -> [u8; PUB_LEN] {
        self.seed.key().public()
    }
}

/// Boîte à tenir sur ce téléphone pour un contact (mode direct) : un service onion qui n'accepte que
/// des dépôts signés par ce contact.
#[derive(Clone, PartialEq)]
pub struct HostEntry {
    /// Graine de l'adresse onion.
    pub onion: Seed,
    /// Boîte, vue du principal.
    pub recv_id: RecvId,
    /// Identifiant de dépôt donné au contact.
    pub send_id: SendId,
    /// Clé publique d'envoi du contact.
    pub sender_pub: [u8; PUB_LEN],
    /// Conversation réglée sur Rapide (notification sans contenu).
    pub fast: bool,
}

/// Table complète, remplacée d'un bloc par le processus principal.
#[derive(Clone, PartialEq)]
pub struct Table {
    /// Rythme.
    pub mode: Mode,
    /// Files à relever (identifiants distincts).
    pub recv: Vec<RecvEntry>,
    /// Files où déposer (identifiants distincts).
    pub send: Vec<SendEntry>,
    /// Files de réserve à créer (clés publiques distinctes).
    pub spares: Vec<SpareEntry>,
    /// Délai moyen avant la création de chaque réserve, en millisecondes (loi exponentielle).
    pub renew_mean_ms: u64,
    /// Pauses leurres par file et par jour (0 : désactivées, le défaut ; au plus [`MAX_DECOY_PAUSES`]).
    pub decoy_pauses: u8,
    /// Boîtes à tenir (mode direct ; vide par défaut : ce téléphone n'accepte alors aucune connexion).
    pub hosts: Vec<HostEntry>,
    /// Boîtes fermées dont les blobs déjà reçus attendent encore le principal.
    pub closed: Vec<RecvId>,
}

impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Table(<masqué>)")
    }
}

impl Default for Table {
    fn default() -> Self {
        Self {
            mode: Mode::Discreet,
            recv: Vec::new(),
            send: Vec::new(),
            spares: Vec::new(),
            renew_mean_ms: 86_400_000,
            decoy_pauses: 0,
            hosts: Vec::new(),
            closed: Vec::new(),
        }
    }
}

fn flag(b: bool) -> u8 {
    u8::from(b)
}

fn flag_from(c: u8) -> Decoded<bool> {
    match c {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Malformed),
    }
}

fn write_pace(w: &mut Writer, e: &SendEntry) -> Decoded<()> {
    match e.pace {
        Pace::General => w.u8(0),
        Pace::Fast => w.u8(1),
        Pace::Spread => w.u8(2),
        Pace::Direct => w.u8(3),
        Pace::DirectFast => w.u8(4),
    }
    if e.pace != Pace::Spread {
        return if e.previous.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        };
    }
    let n = u8::try_from(e.previous.len()).map_err(|_| Malformed)?;
    if e.previous.len() > MAX_PREVIOUS_SEEDS {
        return Err(Malformed);
    }
    w.u8(n);
    for s in &e.previous {
        w.raw(s.expose());
    }
    Ok(())
}

fn read_pace(r: &mut Reader<'_>) -> Decoded<(Pace, Vec<Seed>)> {
    match r.u8()? {
        0 => Ok((Pace::General, Vec::new())),
        1 => Ok((Pace::Fast, Vec::new())),
        3 => Ok((Pace::Direct, Vec::new())),
        4 => Ok((Pace::DirectFast, Vec::new())),
        2 => {
            let n = usize::from(r.u8()?);
            if n > MAX_PREVIOUS_SEEDS {
                return Err(Malformed);
            }
            let mut previous = Vec::with_capacity(n);
            for _ in 0..n {
                previous.push(Seed(r.array()?));
            }
            Ok((Pace::Spread, previous))
        }
        _ => Err(Malformed),
    }
}

fn lifetime_code(l: QueueLifetime) -> u8 {
    match l {
        QueueLifetime::Relay => 0,
        QueueLifetime::Week => 1,
        QueueLifetime::Month => 2,
    }
}

fn lifetime_from_code(c: u8) -> Decoded<QueueLifetime> {
    match c {
        0 => Ok(QueueLifetime::Relay),
        1 => Ok(QueueLifetime::Week),
        2 => Ok(QueueLifetime::Month),
        _ => Err(Malformed),
    }
}

impl Table {
    pub(crate) fn write(&self, w: &mut Writer) -> Decoded<()> {
        if self.recv.len() > MAX_QUEUES
            || self.send.len() > MAX_QUEUES
            || self.spares.len() > MAX_QUEUES
            || !(MIN_RENEW_MEAN_MS..=MAX_RENEW_MEAN_MS).contains(&self.renew_mean_ms)
            || self.decoy_pauses > MAX_DECOY_PAUSES
            || self.hosts.len() > MAX_HOSTS
            || self.closed.len() > MAX_QUEUES
        {
            return Err(Malformed);
        }
        w.u8(self.mode.code());
        w.u16(self.recv.len())?;
        for e in &self.recv {
            w.relay(&e.relay)?;
            w.raw(e.recv_id.as_bytes());
            w.raw(e.seed.expose());
            w.u8(flag(e.fast));
        }
        w.u16(self.send.len())?;
        for e in &self.send {
            w.relay(&e.relay)?;
            w.raw(e.send_id.as_bytes());
            w.raw(e.seed.expose());
            write_pace(w, e)?;
        }
        w.u16(self.spares.len())?;
        for e in &self.spares {
            w.relay(&e.relay)?;
            w.raw(e.seed.expose());
            w.raw(&e.sender_pub);
            w.u8(lifetime_code(e.lifetime));
            w.u8(flag(e.urgent));
        }
        w.u16(self.hosts.len())?;
        for e in &self.hosts {
            w.raw(e.onion.expose());
            w.raw(e.recv_id.as_bytes());
            w.raw(e.send_id.as_bytes());
            w.raw(&e.sender_pub);
            w.u8(flag(e.fast));
        }
        w.u16(self.closed.len())?;
        for id in &self.closed {
            w.raw(id.as_bytes());
        }
        w.u64(self.renew_mean_ms);
        w.u8(self.decoy_pauses);
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Decoded<Self> {
        let mode = Mode::from_code(r.u8()?)?;
        let n = r.count(MAX_QUEUES)?;
        let mut recv: Vec<RecvEntry> = Vec::with_capacity(n);
        for _ in 0..n {
            let relay = r.relay()?;
            let recv_id = r.recv_id()?;
            let seed = Seed(r.array()?);
            let fast = flag_from(r.u8()?)?;
            if recv.iter().any(|e| e.recv_id == recv_id) {
                return Err(Malformed);
            }
            recv.push(RecvEntry {
                relay,
                recv_id,
                seed,
                fast,
            });
        }
        let n = r.count(MAX_QUEUES)?;
        let mut send: Vec<SendEntry> = Vec::with_capacity(n);
        for _ in 0..n {
            let relay = r.relay()?;
            let send_id = r.send_id()?;
            let seed = Seed(r.array()?);
            let (pace, previous) = read_pace(r)?;
            if send.iter().any(|e| e.send_id == send_id) {
                return Err(Malformed);
            }
            send.push(SendEntry {
                relay,
                send_id,
                seed,
                pace,
                previous,
            });
        }
        let n = r.count(MAX_QUEUES)?;
        let mut spares: Vec<SpareEntry> = Vec::with_capacity(n);
        let mut pubs: Vec<[u8; PUB_LEN]> = Vec::with_capacity(n);
        for _ in 0..n {
            let e = SpareEntry {
                relay: r.relay()?,
                seed: Seed(r.array()?),
                sender_pub: r.array()?,
                lifetime: lifetime_from_code(r.u8()?)?,
                urgent: flag_from(r.u8()?)?,
            };
            let p = e.recipient_pub();
            if pubs.contains(&p) {
                return Err(Malformed);
            }
            pubs.push(p);
            spares.push(e);
        }
        // Un identifiant ne désigne qu'une file, qu'elle soit relevée ou tenue ici.
        let mut taken: Vec<RecvId> = recv.iter().map(|e| e.recv_id).collect();
        let n = r.count(MAX_HOSTS)?;
        let mut hosts: Vec<HostEntry> = Vec::with_capacity(n);
        for _ in 0..n {
            let e = HostEntry {
                onion: Seed(r.array()?),
                recv_id: r.recv_id()?,
                send_id: r.send_id()?,
                sender_pub: r.array()?,
                fast: flag_from(r.u8()?)?,
            };
            if taken.contains(&e.recv_id) || hosts.iter().any(|h| h.onion == e.onion) {
                return Err(Malformed);
            }
            taken.push(e.recv_id);
            hosts.push(e);
        }
        let n = r.count(MAX_QUEUES)?;
        let mut closed: Vec<RecvId> = Vec::with_capacity(n);
        for _ in 0..n {
            let id = r.recv_id()?;
            if taken.contains(&id) {
                return Err(Malformed);
            }
            taken.push(id);
            closed.push(id);
        }
        let renew_mean_ms = r.u64()?;
        let decoy_pauses = r.u8()?;
        if !(MIN_RENEW_MEAN_MS..=MAX_RENEW_MEAN_MS).contains(&renew_mean_ms)
            || decoy_pauses > MAX_DECOY_PAUSES
        {
            return Err(Malformed);
        }
        Ok(Self {
            mode,
            recv,
            send,
            spares,
            renew_mean_ms,
            decoy_pauses,
            hosts,
            closed,
        })
    }

    /// Rythme effectif d'une file à relever : Rapide si sa conversation l'est, sinon celui de la table.
    pub(crate) fn recv_mode(&self, id: &RecvId) -> Mode {
        match self.recv_entry(id) {
            Some(e) if e.fast => Mode::Fast,
            _ => self.mode,
        }
    }

    /// Rythme effectif d'une file où déposer (hors files étalées, [`Table::is_spread`]).
    pub(crate) fn send_mode(&self, id: &SendId) -> Mode {
        match self.send_entry(id) {
            Some(e) if matches!(e.pace, Pace::Fast | Pace::DirectFast) => Mode::Fast,
            _ => self.mode,
        }
    }

    /// Vrai pour la boîte d'un membre de groupe : dépôts étalés, jamais de factice.
    pub(crate) fn is_spread(&self, id: &SendId) -> bool {
        self.send_entry(id).is_some_and(|e| e.pace == Pace::Spread)
    }

    /// Vrai si la file est la boîte tenue par le téléphone d'un contact.
    pub(crate) fn is_direct(&self, id: &SendId) -> bool {
        self.send_entry(id).is_some_and(|e| e.pace.is_direct())
    }

    pub(crate) fn host_entry(&self, id: &RecvId) -> Option<&HostEntry> {
        self.hosts.iter().find(|e| &e.recv_id == id)
    }

    /// Boîte tenue ici, ou fermée mais pas encore vidée par le principal.
    pub(crate) fn is_ours(&self, id: &RecvId) -> bool {
        self.host_entry(id).is_some() || self.closed.contains(id)
    }

    pub(crate) fn recv_entry(&self, id: &RecvId) -> Option<&RecvEntry> {
        self.recv.iter().find(|e| &e.recv_id == id)
    }

    pub(crate) fn send_entry(&self, id: &SendId) -> Option<&SendEntry> {
        self.send.iter().find(|e| &e.send_id == id)
    }
}
