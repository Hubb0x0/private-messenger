//! Liaison du facteur (service d'arrière-plan sans coffre).
//!
//! - Processus principal : [`CourierChannel`] est implémenté par l'application (appel Binder vers le
//!   service lié du processus `:facteur`) ; le cœur y fait passer toutes ses commandes. Ce processus n'a
//!   aucun accès réseau.
//! - Processus `:facteur` : [`CourierService`] tient l'état du facteur (`pm_courier::Courier`) et le seul
//!   client Tor de l'appareil. Il ne reçoit jamais la phrase de passe, la clé du coffre, l'identité, les
//!   sessions ni les clés de file, et n'écrit aucun journal ni horodatage : son état ([`CourierService::take_state`])
//!   est chiffré par l'application avec une clé du keystore matériel avant d'être écrit.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use pm_core::courier::{Channel, ChannelClosed, ChannelLink, Mode, Table};
use pm_core::messenger::RelayLink;
use pm_core::parking::LazyBoxes;
use pm_courier::Courier;
use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_proto::secrets::AuthKey;
use pm_proto::{Command, RelayAddress, Response, SignedCommand};

use crate::{MessengerError, Result};

/// Canal vers le facteur, implémenté par l'application (processus principal).
#[uniffi::export(with_foreign)]
pub trait CourierChannel: Send + Sync {
    /// Transmet une demande encodée au facteur et renvoie sa réponse encodée.
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>>;
}

/// Rythme des dépôts et relèves (red team RT-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CourierMode {
    /// Défaut : créneaux toutes les 5 min en moyenne par conversation, factices si rien n'attend.
    Discreet,
    /// Créneaux toutes les minutes en moyenne par conversation, factices si rien n'attend.
    Balanced,
    /// Envoi immédiat, sans factice : l'activité réelle est visible du relais.
    Fast,
}

impl From<CourierMode> for Mode {
    fn from(m: CourierMode) -> Self {
        match m {
            CourierMode::Discreet => Self::Discreet,
            CourierMode::Balanced => Self::Balanced,
            CourierMode::Fast => Self::Fast,
        }
    }
}

impl From<Mode> for CourierMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Discreet => Self::Discreet,
            Mode::Balanced => Self::Balanced,
            Mode::Fast => Self::Fast,
        }
    }
}

/// Canal de l'application vu par le cœur.
pub(crate) struct Foreign(pub(crate) Arc<dyn CourierChannel>);

impl Channel for Foreign {
    fn call(&mut self, request: &[u8]) -> std::result::Result<Vec<u8>, ChannelClosed> {
        self.0.call(request.to_vec()).map_err(|_| ChannelClosed)
    }
}

/// Lien de la messagerie : un [`RelayLink`] auquel on peut confier une table de facteur.
pub(crate) trait MessengerLink: RelayLink + Send {
    /// Confie la table au facteur (sans effet pour un lien direct de test).
    fn set_table(&mut self, table: Table) -> pm_core::Result<()>;
}

impl MessengerLink for ChannelLink<Foreign> {
    fn set_table(&mut self, table: Table) -> pm_core::Result<()> {
        ChannelLink::set_table(self, table)
    }
}

/// Résultat d'un créneau du facteur.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CourierTick {
    /// Délai avant le prochain créneau, en millisecondes (`None` : attendre une demande).
    pub next_in_ms: Option<u64>,
    /// Blobs relevés pendant ce créneau (vrais ou factices : indiscernables pour le facteur).
    pub received: u32,
    /// Parmi eux, ceux relevés sur une file au rythme effectif Rapide (notification sans contenu).
    pub received_fast: u32,
    /// Vrai si un créneau a été exécuté (mesures de l'écran de debug, jamais écrites).
    pub fired: bool,
}

/// Réseau du facteur : le lien Tor. Le démarrage de Tor est lancé en arrière-plan ([`Network::warm_up`])
/// et attendu avant chaque opération, avec son propre délai.
struct TorNet {
    tor_dir: String,
    link: Option<pm_transport::Link<pm_transport::tor::TorConnector>>,
    /// Vrai quand Tor peut transporter du trafic (lu sans verrou par l'application).
    ready: Arc<AtomicBool>,
    /// Vrai pendant une tentative de démarrage.
    starting: Arc<AtomicBool>,
    /// Ponts en vigueur pour le client Tor courant.
    bridges: pm_transport::tor::Bridges,
    /// Nouveaux ponts déposés par [`CourierService::set_bridges`], à appliquer avant le prochain usage.
    pending_bridges: Arc<Mutex<Option<pm_transport::tor::Bridges>>>,
    /// Vrai : ponts exigés mais illisibles, aucun client Tor n'est créé.
    blocked: Arc<AtomicBool>,
}

impl TorNet {
    fn link(
        &mut self,
    ) -> std::result::Result<&mut pm_transport::Link<pm_transport::tor::TorConnector>, Unreachable>
    {
        if self.blocked.load(Ordering::SeqCst) {
            self.link = None;
            return Err(Unreachable);
        }
        // Changement de ponts : l'ancien client Tor est abandonné (ses circuits avec lui) ; le suivant
        // est créé avec la nouvelle liste. Jamais deux clients à la fois.
        let pending = self.pending_bridges.lock().map_err(|_| Unreachable)?.take();
        if let Some(bridges) = pending {
            self.bridges = bridges;
            self.link = None;
            self.ready.store(false, Ordering::SeqCst);
            self.starting.store(false, Ordering::SeqCst);
        }
        if self.link.is_none() {
            let dirs = pm_transport::tor::TorDirs::under(Path::new(&self.tor_dir))
                .with_bridges(self.bridges.clone());
            self.link = Some(pm_transport::tor::tor_link(&dirs).map_err(|_| Unreachable)?);
        }
        let link = self.link.as_mut().ok_or(Unreachable)?;
        if !self.ready.load(Ordering::SeqCst) && !self.starting.swap(true, Ordering::SeqCst) {
            pm_transport::tor::TorConnector::start_in_background(
                link,
                Arc::clone(&self.ready),
                Arc::clone(&self.starting),
            );
        }
        Ok(link)
    }
}

impl Network for TorNet {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> std::result::Result<Response, Unreachable> {
        self.link()?
            .request(relay, command, key)
            .map_err(|_| Unreachable)
    }

    fn prepare(
        &mut self,
        relay: &RelayAddress,
        command: &Command,
    ) -> std::result::Result<Prepared, Unreachable> {
        let p = self
            .link()?
            .prepare(relay, command)
            .map_err(|_| Unreachable)?;
        Ok(Prepared {
            ticket: p.ticket,
            nonce: p.nonce,
            pow_bits: p.pow_bits,
        })
    }

    fn submit(
        &mut self,
        ticket: u64,
        signed: &SignedCommand,
    ) -> std::result::Result<Response, Unreachable> {
        self.link()?.submit(ticket, signed).map_err(|_| Unreachable)
    }

    fn warm_up(&mut self) {
        let _ = self.link();
    }
}

struct ServiceInner {
    courier: Courier,
    net: Box<dyn Network + Send>,
}

/// Le facteur (processus `:facteur`).
#[derive(uniffi::Object)]
pub struct CourierService {
    inner: Mutex<ServiceInner>,
    /// Réseau prêt (Tor démarré). Lu sans prendre le verrou : l'application l'interroge pendant
    /// qu'une opération attend.
    ready: Arc<AtomicBool>,
    /// Ponts à appliquer au prochain usage du réseau (voir [`TorNet`]).
    pending_bridges: Arc<Mutex<Option<pm_transport::tor::Bridges>>>,
    /// Nombre de ponts demandés en dernier.
    bridge_count: std::sync::atomic::AtomicU32,
    /// Vrai : aucun usage du réseau (voir [`CourierService::block_network`]).
    blocked: Arc<AtomicBool>,
    /// Changements de coffre servi.
    changes: std::sync::atomic::AtomicU32,
}

impl std::fmt::Debug for CourierService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CourierService(<masqué>)")
    }
}

impl CourierService {
    /// Facteur sur un réseau déjà prêt (relais en mémoire des tests).
    #[cfg(any(test, feature = "in-process-relay"))]
    pub(crate) fn with_network(
        saved: Option<Vec<u8>>,
        boxes_dir: Option<&str>,
        now_ms: u64,
        net: Box<dyn Network + Send>,
    ) -> Arc<Self> {
        Self::with_readiness(
            saved,
            boxes_dir,
            now_ms,
            net,
            Arc::new(AtomicBool::new(true)),
            Arc::new(Mutex::new(None)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    fn with_readiness(
        saved: Option<Vec<u8>>,
        boxes_dir: Option<&str>,
        now_ms: u64,
        net: Box<dyn Network + Send>,
        ready: Arc<AtomicBool>,
        pending_bridges: Arc<Mutex<Option<pm_transport::tor::Bridges>>>,
        blocked: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let saved = saved.map(zeroize::Zeroizing::new);
        // État illisible : facteur vide ; le processus principal renverra la table au déverrouillage.
        let courier = saved
            .as_deref()
            .and_then(|s| Courier::load(s, now_ms).ok())
            .unwrap_or_default();
        let courier = match boxes_dir {
            Some(dir) => courier.with_parking(Box::new(LazyBoxes::new(Path::new(dir)))),
            None => courier,
        };
        Arc::new(Self {
            inner: Mutex::new(ServiceInner { courier, net }),
            ready,
            pending_bridges,
            bridge_count: std::sync::atomic::AtomicU32::new(0),
            blocked,
            changes: std::sync::atomic::AtomicU32::new(0),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, ServiceInner>> {
        self.inner.lock().map_err(|_| MessengerError::Internal)
    }
}

#[uniffi::export]
impl CourierService {
    /// Démarre le facteur avec son état enregistré (déchiffré par l'application ; `None` au premier
    /// lancement). Le client Tor (données dans `tor_dir`) démarre avec [`CourierService::warm_up`], ou à
    /// la première commande. `boxes_dir` : dossier des deux boîtes où l'état d'un coffre est mis de côté,
    /// chiffré, quand un autre coffre s'ouvre (créées au premier usage). `now_ms` :
    /// horloge monotone de l'appareil (temps écoulé depuis le démarrage, sommeil compris).
    #[uniffi::constructor]
    pub fn new(
        tor_dir: String,
        boxes_dir: String,
        saved: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Arc<Self> {
        let ready = Arc::new(AtomicBool::new(false));
        let pending_bridges = Arc::new(Mutex::new(None));
        let blocked = Arc::new(AtomicBool::new(false));
        Self::with_readiness(
            saved,
            Some(&boxes_dir),
            now_ms,
            Box::new(TorNet {
                tor_dir,
                link: None,
                ready: Arc::clone(&ready),
                starting: Arc::new(AtomicBool::new(false)),
                bridges: pm_transport::tor::Bridges::default(),
                pending_bridges: Arc::clone(&pending_bridges),
                blocked: Arc::clone(&blocked),
            }),
            ready,
            pending_bridges,
            blocked,
        )
    }

    /// Fixe les ponts Tor **simples** (une ligne `adresse:port empreinte` par pont ; texte vide : plus
    /// de pont). Tout ou rien : un texte refusé (`InvalidInput` : ligne invalide, transport enfichable,
    /// trop de ponts) ne change rien. Le client Tor est recréé avec ces ponts au prochain usage du
    /// réseau ([`CourierService::warm_up`] ou une commande) ; avec des ponts, Tor n'est **jamais** joint
    /// directement. Renvoie le nombre de ponts retenus. À appeler au démarrage du service (ponts
    /// enregistrés) avant `warm_up`, puis à chaque changement de réglage.
    pub fn set_bridges(&self, lines: String) -> Result<u32> {
        let bridges =
            pm_transport::tor::Bridges::parse(&lines).map_err(|_| MessengerError::InvalidInput)?;
        let count = u32::try_from(bridges.len()).map_err(|_| MessengerError::Internal)?;
        *self
            .pending_bridges
            .lock()
            .map_err(|_| MessengerError::Internal)? = Some(bridges);
        self.ready.store(false, Ordering::SeqCst);
        self.bridge_count.store(count, Ordering::SeqCst);
        self.blocked.store(false, Ordering::SeqCst);
        Ok(count)
    }

    /// Interdit tout usage du réseau jusqu'au prochain [`CourierService::set_bridges`] accepté : des
    /// ponts sont exigés mais leur enregistrement est illisible (red team RT-26). Sans cela, le facteur
    /// joindrait Tor directement, ce que l'utilisateur voulait éviter.
    pub fn block_network(&self) {
        self.blocked.store(true, Ordering::SeqCst);
        self.ready.store(false, Ordering::SeqCst);
    }

    /// Vrai après [`CourierService::block_network`], jusqu'aux prochains ponts acceptés.
    pub fn network_blocked(&self) -> bool {
        self.blocked.load(Ordering::SeqCst)
    }

    /// Nombre de ponts demandés en dernier (0 : connexion ordinaire à Tor).
    pub fn bridge_count(&self) -> u32 {
        self.bridge_count.load(Ordering::SeqCst)
    }

    /// Lance le démarrage de Tor s'il n'est pas prêt, sans attendre (à appeler au démarrage du service,
    /// puis tant que [`CourierService::network_ready`] est faux).
    pub fn warm_up(&self) -> Result<()> {
        self.lock()?.net.warm_up();
        Ok(())
    }

    /// Vrai quand Tor peut transporter du trafic. Ne bloque jamais : l'application s'en sert pour
    /// afficher « connexion à Tor… » pendant qu'une opération attend le démarrage.
    pub fn network_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Traite une demande du processus principal (format strict ; invalide = refusée sans effet).
    pub fn handle(&self, request: Vec<u8>, now_ms: u64) -> Result<Vec<u8>> {
        let request = zeroize::Zeroizing::new(request);
        let mut guard = self.lock()?;
        let ServiceInner { courier, net } = &mut *guard;
        let before = courier.served();
        let answer = courier.handle(net.as_mut(), &request, now_ms);
        if courier.served() != before {
            self.changes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(answer)
    }

    /// Nombre de fois où le facteur est passé d'un coffre à un autre depuis son démarrage. Le service oublie
    /// alors ce qui concernait le précédent (compteurs, notification, jeton de réveil).
    pub fn vault_changes(&self) -> u32 {
        self.changes.load(Ordering::SeqCst)
    }

    /// Exécute au plus un créneau échu.
    pub fn tick(&self, now_ms: u64) -> Result<CourierTick> {
        let mut guard = self.lock()?;
        let ServiceInner { courier, net } = &mut *guard;
        let t = courier.tick(net.as_mut(), now_ms);
        Ok(CourierTick {
            next_in_ms: t.next_in_ms,
            received: u32::try_from(t.received).unwrap_or(u32::MAX),
            received_fast: u32::try_from(t.received_fast).unwrap_or(u32::MAX),
            fired: t.fired,
        })
    }

    /// Réveil UnifiedPush (option) : relève une fois chaque file de réception, sans déplacer les
    /// créneaux ; renvoie le nombre de blobs nouveaux (`fired` est toujours faux, `next_in_ms` vide).
    pub fn collect_now(&self) -> Result<CourierTick> {
        let mut guard = self.lock()?;
        let ServiceInner { courier, net } = &mut *guard;
        let got = courier.collect_now(net.as_mut());
        Ok(CourierTick {
            next_in_ms: None,
            received: u32::try_from(got.received).unwrap_or(u32::MAX),
            received_fast: u32::try_from(got.received_fast).unwrap_or(u32::MAX),
            fired: false,
        })
    }

    /// Délai avant le prochain créneau, sans rien exécuter.
    pub fn next_in_ms(&self, now_ms: u64) -> Result<Option<u64>> {
        Ok(self.lock()?.courier.next_in_ms(now_ms))
    }

    /// État à enregistrer s'il a changé depuis le dernier appel (`None` sinon). Contient les graines
    /// d'authentification : à chiffrer avant écriture. Aucun horodatage.
    pub fn take_state(&self) -> Result<Option<Vec<u8>>> {
        let mut guard = self.lock()?;
        if !guard.courier.take_dirty() {
            return Ok(None);
        }
        let saved = guard.courier.save().map_err(|_| MessengerError::Internal)?;
        Ok(Some(saved.to_vec()))
    }

    /// L'état rendu par le dernier [`CourierService::take_state`] est écrit sur le stockage, ou non (il sera
    /// alors rendu de nouveau).
    pub fn state_saved(&self, done: bool) -> Result<()> {
        self.lock()?.courier.saved(done);
        Ok(())
    }

    /// Rythme en vigueur (choisi par le processus principal avec la table).
    pub fn mode(&self) -> Result<CourierMode> {
        Ok(self.lock()?.courier.mode().into())
    }

    /// Créneaux attendus par heure pour la table et le rythme actuels (écran de debug).
    pub fn expected_slots_per_hour(&self) -> Result<u64> {
        Ok(self.lock()?.courier.expected_slots_per_hour())
    }

    /// Blobs relevés en attente du déverrouillage.
    pub fn inbox_len(&self) -> Result<u32> {
        Ok(u32::try_from(self.lock()?.courier.inbox_len()).unwrap_or(u32::MAX))
    }
}
