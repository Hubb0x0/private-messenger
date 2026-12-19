//! Transport anonyme de la messagerie privée (PROTOCOL.md §3.4, §5).
//!
//! C'est la **seule** crate autorisée à ouvrir des connexions réseau côté client. Elle fournit [`Link`],
//! l'implémentation de [`pm_core::messenger::RelayLink`] utilisée par l'application, au-dessus d'un
//! [`Connector`] : en production [`tor::TorConnector`] (Arti), qui n'accepte que des relais `.onion`.
//!
//! - **Une connexion par file** : la clé d'isolation est dérivée localement de l'identifiant de file de la
//!   commande ; deux files ne partagent jamais une connexion (ni, avec Tor, un circuit). La création de file
//!   (`NEW`) utilise une connexion jetable.
//! - Blocs de taille fixe ([`pm_proto::BLOCK_LEN`]) dans les deux sens ; preuve de travail calculée à la
//!   demande du relais.
//! - Aucune journalisation ; toutes les erreurs deviennent [`pm_core::Error::Network`], sans détail.

pub mod session;
pub mod tor;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

use pm_core::Error;
use pm_core::messenger::{RelayAddress, RelayLink};
use pm_proto::{AuthKey, Command, Response};
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;

use crate::session::{BlockSession, Failure};

/// Délai maximal d'une opération réseau (connexion via Tor comprise).
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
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
    pub fn for_command(command: &Command) -> pm_core::Result<(Self, bool)> {
        let id = match command {
            Command::New { .. } | Command::WakeRegister { .. } => {
                let mut k = [0u8; 32];
                OsRng.try_fill_bytes(&mut k).map_err(|_| Error::Crypto)?;
                return Ok((Self(k), false));
            }
            Command::Send { send_id, .. } => *send_id.as_bytes(),
            Command::Key { recv_id, .. }
            | Command::Recv { recv_id }
            | Command::Ack { recv_id, .. }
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

/// Lien vers les relais : implémente [`RelayLink`] (interface synchrone du cœur) sur un runtime tokio
/// interne.
pub struct Link<C: Connector> {
    runtime: Runtime,
    connector: C,
    sessions: HashMap<(RelayAddress, IsolationKey), Cached<C::Stream>>,
}

impl<C: Connector> std::fmt::Debug for Link<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Link(<masqué>)")
    }
}

impl<C: Connector> Link<C> {
    /// Lien avec son propre runtime.
    pub fn new(connector: C) -> pm_core::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| Error::Network)?;
        Ok(Self::with_runtime(runtime, connector))
    }

    /// Lien sur un runtime existant (celui où vit déjà le connecteur, par exemple le client Tor).
    pub fn with_runtime(runtime: Runtime, connector: C) -> Self {
        Self {
            runtime,
            connector,
            sessions: HashMap::new(),
        }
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

impl<C: Connector> RelayLink for Link<C> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if !self.connector.accepts(relay) {
            return Err(Error::Network);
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
                    Err(Failure::Broken) => return Err(Error::Network),
                }
            }
            let stream =
                tokio::time::timeout(OPERATION_TIMEOUT, connector.connect(relay, &isolation))
                    .await
                    .map_err(|_| Error::Network)?
                    .map_err(|_| Error::Network)?;
            let mut session = BlockSession::open(stream)
                .await
                .map_err(|_| Error::Network)?;
            let r = session
                .request(command, key)
                .await
                .map_err(|_| Error::Network)?;
            Ok((r, session))
        };
        let result = self.runtime.block_on(async {
            if is_wake {
                tokio::time::timeout(WAKE_TIMEOUT, exchange)
                    .await
                    .map_err(|_| Error::Network)?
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
}
