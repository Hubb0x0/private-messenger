//! Transport anonyme de la messagerie privée (PROTOCOL.md §3.4, §5).
//!
//! C'est la **seule** crate autorisée à ouvrir des connexions réseau côté client. Elle fournit [`Link`],
//! au-dessus d'un [`Connector`] : en production [`tor::TorConnector`] (Arti), qui n'accepte que des
//! relais `.onion`. Elle ne dépend pas du cœur (`pm-core`) : seul le facteur (`pm-courier`, processus
//! séparé sans coffre) l'utilise ; le processus principal n'a aucun accès réseau (DECISIONS, facteur).
//!
//! - **Une connexion par file** : la clé d'isolation est dérivée localement de l'identifiant de file de la
//!   commande ; deux files ne partagent jamais une connexion (ni, avec Tor, un circuit). La création de file
//!   (`NEW`) utilise une connexion jetable.
//! - Blocs de taille fixe (petits ou grands selon la commande seule, voir `pm_proto`) dans les deux sens ; preuve de travail calculée à la
//!   demande du relais.
//! - Deux usages : [`Link::request`] signe lui-même (clé fournie par le facteur) ; [`Link::prepare`] puis
//!   [`Link::submit`] transportent une commande signée ailleurs (processus principal) sur la session
//!   dont le nonce a été donné.
//! - Aucune journalisation ; toutes les erreurs deviennent [`NetError`], sans détail.

pub mod host;
pub mod session;
pub mod tor;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

use pm_proto::{AuthKey, Command, RelayAddress, Response, SessionNonce, SignedCommand};
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;

use crate::session::{BlockSession, Failure};

/// Délai maximal d'une opération réseau (connexion via Tor comprise).
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

/// Délai accordé au démarrage du réseau (Tor) avant une opération. Il est compté **à part** : le délai
/// d'une opération ([`OPERATION_TIMEOUT`]) ne commence qu'une fois le réseau prêt.
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
/// Une connexion inutilisée depuis plus longtemps n'est pas réutilisée (le relais ferme les connexions
/// inactives après 120 s par défaut).
pub const REUSE_WINDOW: Duration = Duration::from_secs(90);
/// Délai maximal d'un réveil (`WAKE`, meilleur effort) : le relais de réveil est choisi par le contact,
/// qui ne doit pas pouvoir bloquer nos envois pendant [`OPERATION_TIMEOUT`] (red team RT-04).
pub const WAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Difficulté maximale de preuve de travail acceptée pour un réveil (défaut des relais : 20) : au-delà,
/// le réveil est abandonné sans calcul (red team RT-04).
pub use pm_proto::pow::MAX_WAKE_POW_BITS;
/// Nombre maximal de connexions ouvertes simultanément par un [`Link`].
pub const MAX_SESSIONS: usize = 256;

/// Erreur de transport, volontairement sans détail (ni adresse, ni cause réseau).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetError;

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relais injoignable")
    }
}

impl std::error::Error for NetError {}

/// Résultat du transport.
pub type NetResult<T> = Result<T, NetError>;

/// Nombre maximal de sessions préparées et pas encore utilisées (voir [`Link::prepare`]).
pub const MAX_TICKETS: usize = 64;

/// Session préparée pour une commande signée ailleurs : nonce et difficulté du relais.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prepared {
    /// Ticket à rendre à [`Link::submit`].
    pub ticket: u64,
    /// Nonce de la session (à signer).
    pub nonce: SessionNonce,
    /// Difficulté de preuve de travail exigée par le relais.
    pub pow_bits: u8,
}

/// Clé d'isolation : regroupe les commandes d'une même file sur une même connexion. Purement locale,
/// jamais transmise ; masquée en débogage.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IsolationKey([u8; 32]);

impl std::fmt::Debug for IsolationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IsolationKey(<masqué>)")
    }
}

impl IsolationKey {
    /// Clé d'une commande : identifiant de la file (ou de la file de réveil) visée, ou clé aléatoire
    /// jetable pour `NEW` et l'inscription d'un réveil.
    pub fn for_command(command: &Command) -> NetResult<(Self, bool)> {
        let id = match command {
            Command::New { .. } | Command::WakeRegister { .. } => {
                let mut k = [0u8; 32];
                OsRng.try_fill_bytes(&mut k).map_err(|_| NetError)?;
                return Ok((Self(k), false));
            }
            Command::Send { send_id, .. } => *send_id.as_bytes(),
            Command::Key { recv_id, .. }
            | Command::Recv { recv_id, .. }
            | Command::Del { recv_id } => *recv_id.as_bytes(),
            Command::Wake { wake_id }
            | Command::WakeTouch { wake_id }
            | Command::WakeDel { wake_id } => *wake_id.as_bytes(),
        };
        Ok((Self(id), true))
    }
}

/// Moyen d'ouvrir un flux vers un relais.
pub trait Connector {
    /// Flux bidirectionnel.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// Vrai si ce connecteur accepte de joindre ce relais (sinon aucune connexion n'est tentée).
    fn accepts(&self, relay: &RelayAddress) -> bool;

    /// Attend que le réseau soit prêt à transporter du trafic (démarrage de Tor). Par défaut : prêt.
    fn ready(&self) -> impl Future<Output = io::Result<()>> + Send {
        async { Ok(()) }
    }

    /// Ouvre un flux vers le relais ; chaque appel doit être isolé des autres (circuit distinct avec Tor).
    fn connect(
        &self,
        relay: &RelayAddress,
        isolation: &IsolationKey,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

struct Cached<S> {
    session: BlockSession<S>,
    last_used: Instant,
}

type Slot = (RelayAddress, IsolationKey);

/// Session préparée par [`Link::prepare`], en attente de sa commande signée.
struct Ticket<S> {
    slot: Slot,
    reusable: bool,
    command: Command,
    session: BlockSession<S>,
}

/// Lien vers les relais (interface synchrone) sur un runtime tokio interne.
pub struct Link<C: Connector> {
    runtime: Runtime,
    connector: C,
    sessions: HashMap<Slot, Cached<C::Stream>>,
    /// Sessions préparées, réservées jusqu'à leur soumission (ni réutilisées ni évincées entre-temps,
    /// même si la preuve de travail dure plusieurs minutes).
    tickets: HashMap<u64, Ticket<C::Stream>>,
}

impl<C: Connector> std::fmt::Debug for Link<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Link(<masqué>)")
    }
}

impl<C: Connector> Link<C> {
    /// Lien avec son propre runtime.
    pub fn new(connector: C) -> NetResult<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| NetError)?;
        Ok(Self::with_runtime(runtime, connector))
    }

    /// Lien sur un runtime existant (celui où vit déjà le connecteur, par exemple le client Tor).
    pub fn with_runtime(runtime: Runtime, connector: C) -> Self {
        Self {
            runtime,
            connector,
            sessions: HashMap::new(),
            tickets: HashMap::new(),
        }
    }

    /// Lance une tâche sur le runtime du lien (par exemple le démarrage du réseau en arrière-plan).
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        drop(self.runtime.spawn(task));
    }

    /// Contexte du runtime (création d'un service onion, qui lance ses propres tâches).
    pub(crate) fn enter(&self) -> tokio::runtime::EnterGuard<'_> {
        self.runtime.enter()
    }

    /// Comme [`Self::spawn`], en gardant de quoi arrêter la tâche.
    pub(crate) fn spawn_task(
        &self,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        self.runtime.spawn(task)
    }

    /// Connecteur sous-jacent.
    pub fn connector(&self) -> &C {
        &self.connector
    }

    /// Nombre de connexions gardées ouvertes.
    pub fn open_sessions(&self) -> usize {
        self.sessions.len()
    }

    fn evict(&mut self) {
        self.sessions
            .retain(|_, c| c.last_used.elapsed() < REUSE_WINDOW);
        while self.sessions.len() >= MAX_SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, c)| c.last_used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.sessions.remove(&k);
                }
                None => break,
            }
        }
    }
}

impl<C: Connector> Link<C> {
    /// Envoie une commande, signée avec `key` (ou non signée), et renvoie la réponse du relais. La
    /// preuve de travail est calculée à la demande du relais.
    pub fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> NetResult<Response> {
        if !self.connector.accepts(relay) {
            return Err(NetError);
        }
        let (isolation, reusable) = IsolationKey::for_command(&command)?;
        self.evict();
        let slot = (relay.clone(), isolation.clone());
        let cached = self.sessions.remove(&slot);
        let connector = &self.connector;
        let is_wake = matches!(command, Command::Wake { .. });
        let exchange = async {
            if let Some(mut c) = cached {
                match c.session.request(command.clone(), key).await {
                    Ok(r) => return Ok((r, c.session)),
                    // Connexion réutilisée fermée par le relais avant toute réponse : la commande n'a pas
                    // été traitée, on la rejoue une fois sur une connexion neuve.
                    Err(Failure::Closed) => {}
                    Err(Failure::Broken) => return Err(NetError),
                }
            }
            let mut session = open(connector, relay, &isolation).await?;
            let r = session.request(command, key).await.map_err(|_| NetError)?;
            Ok((r, session))
        };
        let result = self.runtime.block_on(async {
            if is_wake {
                tokio::time::timeout(WAKE_TIMEOUT, exchange)
                    .await
                    .map_err(|_| NetError)?
            } else {
                exchange.await
            }
        });
        let (response, session) = result?;
        if reusable {
            self.sessions.insert(
                slot,
                Cached {
                    session,
                    last_used: Instant::now(),
                },
            );
        }
        Ok(response)
    }

    /// Ouvre (ou réutilise) la session qui portera `command` et renvoie son nonce et sa difficulté, pour
    /// une signature faite ailleurs ; [`Link::submit`] l'envoie ensuite sur cette même session.
    pub fn prepare(&mut self, relay: &RelayAddress, command: &Command) -> NetResult<Prepared> {
        if !self.connector.accepts(relay) {
            return Err(NetError);
        }
        let (isolation, reusable) = IsolationKey::for_command(command)?;
        self.evict();
        if self.tickets.len() >= MAX_TICKETS {
            // Sessions préparées jamais soumises : abandonnées (connexions fermées).
            self.tickets.clear();
        }
        let slot = (relay.clone(), isolation.clone());
        let session = match self.sessions.remove(&slot) {
            Some(c) => c.session,
            None => {
                let connector = &self.connector;
                self.runtime.block_on(open(connector, relay, &isolation))?
            }
        };
        let (nonce, pow_bits) = (session.nonce(), session.pow_bits());
        let mut raw = [0u8; 8];
        OsRng.try_fill_bytes(&mut raw).map_err(|_| NetError)?;
        let ticket = u64::from_be_bytes(raw);
        self.tickets.insert(
            ticket,
            Ticket {
                slot,
                reusable,
                command: command.clone(),
                session,
            },
        );
        Ok(Prepared {
            ticket,
            nonce,
            pow_bits,
        })
    }

    /// Envoie une commande signée sur la session préparée par [`Link::prepare`] (la commande doit être
    /// celle qui a été préparée). Une session fermée entre-temps donne [`NetError`] : il faut tout
    /// recommencer (nouveau nonce, nouvelle signature).
    pub fn submit(&mut self, ticket: u64, signed: &SignedCommand) -> NetResult<Response> {
        let Ticket {
            slot,
            reusable,
            command,
            mut session,
        } = self.tickets.remove(&ticket).ok_or(NetError)?;
        if signed.command() != &command {
            return Err(NetError);
        }
        let is_wake = matches!(command, Command::Wake { .. });
        let result = self.runtime.block_on(async {
            let exchange = session.request_signed(signed);
            if is_wake {
                tokio::time::timeout(WAKE_TIMEOUT, exchange)
                    .await
                    .map_err(|_| NetError)?
                    .map_err(|_| NetError)
            } else {
                exchange.await.map_err(|_| NetError)
            }
        });
        let response = result?;
        if reusable {
            self.evict();
            self.sessions.insert(
                slot,
                Cached {
                    session,
                    last_used: Instant::now(),
                },
            );
        }
        Ok(response)
    }
}

async fn open<C: Connector>(
    connector: &C,
    relay: &RelayAddress,
    isolation: &IsolationKey,
) -> NetResult<BlockSession<C::Stream>> {
    // Le démarrage du réseau est attendu d'abord, avec son propre délai : une première action lancée
    // juste après l'ouverture de l'application n'échoue plus pendant que Tor démarre.
    tokio::time::timeout(STARTUP_TIMEOUT, connector.ready())
        .await
        .map_err(|_| NetError)?
        .map_err(|_| NetError)?;
    let stream = tokio::time::timeout(OPERATION_TIMEOUT, connector.connect(relay, isolation))
        .await
        .map_err(|_| NetError)?
        .map_err(|_| NetError)?;
    BlockSession::open(stream).await.map_err(|_| NetError)
}
