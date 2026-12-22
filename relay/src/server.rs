//! Serveur TCP du relais : un bloc par requête, un bloc par réponse, aucune journalisation.
//!
//! En production, le relais écoute en local et n'est joignable que par son service onion Tor
//! (tâche 12) : il ne voit jamais l'adresse IP des clients, et n'en lit ni n'en conserve aucune.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pm_proto::pow::PowLedger;
use pm_proto::{BLOCK_LEN, ErrorCode, Response, SMALL_BLOCK_LEN, SignedCommand, command_block_len};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::config::Config;
use crate::state::RelayState;

/// Erreur de démarrage du serveur (sans détail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartError;

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("démarrage impossible")
    }
}

impl std::error::Error for StartError {}

/// Heure courante arrondie à l'heure (seule granularité temporelle utilisée par le relais).
pub fn current_hour() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 3600)
        .unwrap_or(0)
}

/// Registre des connexions ouvertes (parade RT-21). Il ne contient aucune donnée sur les clients :
/// un numéro d'ordre local et de quoi fermer la connexion.
///
/// Une connexion est « muette » tant qu'aucune de ses commandes n'a été acceptée. Quand le relais est
/// plein, la plus ancienne muette cède sa place au nouveau venu ; une connexion qui a fait accepter une
/// commande (donc possède une file, créée contre une preuve de travail) n'est jamais évincée.
#[derive(Debug, Default)]
struct Registry {
    next: u64,
    open: usize,
    /// Connexions muettes, par ordre d'arrivée.
    silent: BTreeMap<u64, oneshot::Sender<()>>,
    /// Connexions évincées dont la tâche n'a pas encore fini : leur place est déjà rendue.
    evicted: BTreeSet<u64>,
}

impl Registry {
    /// Enregistre une connexion. `None` : relais plein de connexions qui ont fait leurs preuves.
    fn admit(&mut self, max: usize) -> Option<(u64, oneshot::Receiver<()>)> {
        if self.open >= max {
            // Le signal ferme la connexion évincée ; sa place est rendue tout de suite.
            let (old, signal) = self.silent.pop_first()?;
            let _ = signal.send(());
            self.evicted.insert(old);
            self.open = self.open.saturating_sub(1);
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        let (tx, rx) = oneshot::channel();
        self.silent.insert(id, tx);
        self.open = self.open.saturating_add(1);
        Some((id, rx))
    }

    /// Première commande acceptée : la connexion ne peut plus être évincée.
    fn proven(&mut self, id: u64) -> Option<oneshot::Sender<()>> {
        self.silent.remove(&id)
    }

    /// Fin d'une connexion. C'est le registre, sous son verrou, qui sait si sa place a déjà été
    /// rendue par [`Registry::admit`] : la tâche de la connexion ne peut pas le savoir sans course
    /// (l'éviction peut arriver entre sa fin et cet appel).
    fn close(&mut self, id: u64) {
        self.silent.remove(&id);
        if !self.evicted.remove(&id) {
            self.open = self.open.saturating_sub(1);
        }
    }
}

/// Ouvre l'écoute et renvoie l'adresse effective et la future du serveur (à exécuter).
pub async fn bind(
    config: Config,
) -> Result<(SocketAddr, impl Future<Output = ()> + Send + 'static), StartError> {
    let limits = config.limits().map_err(|_| StartError)?;
    let state = Arc::new(Mutex::new(RelayState::new(limits).map_err(|_| StartError)?));
    let listener = TcpListener::bind(&config.listen)
        .await
        .map_err(|_| StartError)?;
    let addr = listener.local_addr().map_err(|_| StartError)?;
    let idle = Duration::from_secs(config.idle_timeout_secs);
    let max = usable_slots(
        config.max_connections,
        std::fs::read_to_string("/proc/self/limits").ok().as_deref(),
    );
    Ok((addr, serve(listener, state, idle, max)))
}

/// Descripteurs gardés pour autre chose que les connexions (écoute, sortie, marge).
const RESERVED_DESCRIPTORS: usize = 64;

/// Nombre de places réellement utilisables : jamais plus que ce que le système laisse ouvrir. Sinon
/// les descripteurs manqueraient avant que le relais se sache plein, et l'éviction des connexions
/// muettes (RT-21) ne se déclencherait pas. `limits` : contenu de `/proc/self/limits`, s'il est lisible.
fn usable_slots(configured: usize, limits: Option<&str>) -> usize {
    let soft = limits.and_then(|text| {
        text.lines()
            .find_map(|l| l.strip_prefix("Max open files"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|v| v.parse::<usize>().ok())
    });
    match soft {
        Some(soft) => configured
            .min(soft.saturating_sub(RESERVED_DESCRIPTORS))
            .max(1),
        None => configured,
    }
}

async fn serve(listener: TcpListener, state: Arc<Mutex<RelayState>>, idle: Duration, max: usize) {
    // Expiration périodique (TTL des blobs, files inactives).
    let sweeper = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            if let Ok(mut st) = sweeper.lock() {
                st.sweep(current_hour());
            }
        }
    });

    let registry = Arc::new(Mutex::new(Registry::default()));
    loop {
        // L'adresse du pair renvoyée par `accept` est ignorée immédiatement : jamais lue ni stockée.
        let Ok((stream, _)) = listener.accept().await else {
            // Panne passagère (par exemple plus de descripteurs) : ne pas tourner à vide.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Some((id, evict)) = registry.lock().ok().and_then(|mut r| r.admit(max)) else {
            // Plein de connexions prouvées : fermeture immédiate, sans `Hello`.
            continue;
        };
        let state = Arc::clone(&state);
        let registry = Arc::clone(&registry);
        tokio::spawn(async move {
            tokio::select! {
                _ = handle_connection(stream, state, idle, id, &registry) => {}
                // Le signal n'arrive que par l'éviction ; l'émetteur lâché (connexion prouvée) ne
                // ferme rien.
                _ = evict => {}
            }
            if let Ok(mut r) = registry.lock() {
                r.close(id);
            }
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<RelayState>>,
    idle: Duration,
    id: u64,
    registry: &Mutex<Registry>,
) -> Result<(), ()> {
    let (nonce, pow_bits) = {
        let mut st = state.lock().map_err(|_| ())?;
        (st.session_nonce(), st.pow_bits())
    };
    write_block(
        &mut stream,
        &Response::Hello { nonce, pow_bits },
        SMALL_BLOCK_LEN,
        idle,
    )
    .await?;
    // Le grand tampon (16 Kio) n'est alloué qu'au premier grand bloc : une connexion muette ne coûte
    // qu'un petit bloc (RT-21, parade C).
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    // Preuves de travail déjà consommées dans cette session (rejeu refusé, red team RT-01).
    let mut ledger = PowLedger::new();
    // Garde l'émetteur d'éviction en vie une fois la connexion prouvée (sinon le lâcher réveillerait
    // la tâche).
    let mut keep = None;
    loop {
        // Le début du bloc (version et code) fixe sa taille : petite pour une commande de contrôle,
        // grande pour un dépôt. Rien d'autre n'est lu d'un bloc de version ou de code inconnus.
        let Some(start) = buf.get_mut(..SMALL_BLOCK_LEN) else {
            return Err(());
        };
        read_exact(&mut stream, start, idle).await?;
        let Ok(len) = command_block_len(start) else {
            return refuse_malformed(&mut stream, idle).await;
        };
        if len > BLOCK_LEN {
            return refuse_malformed(&mut stream, idle).await;
        }
        if buf.len() < len {
            buf.resize(len, 0);
        }
        if let Some(more) = buf.get_mut(SMALL_BLOCK_LEN..len) {
            read_exact(&mut stream, more, idle).await?;
        }
        let Some(Ok(cmd)) = buf.get(..len).map(SignedCommand::decode) else {
            return refuse_malformed(&mut stream, idle).await;
        };
        let response = if ledger.admit(&nonce, &cmd) {
            state
                .lock()
                .map_err(|_| ())?
                .handle(&cmd, &nonce, current_hour())
        } else {
            Response::Err(ErrorCode::Refused)
        };
        if keep.is_none() && !matches!(response, Response::Err(_)) {
            keep = registry.lock().map_err(|_| ())?.proven(id);
        }
        // La taille de la réponse dépend de la commande seule (toute réponse à une relève est grande).
        write_block(&mut stream, &response, cmd.command().response_len(), idle).await?;
    }
}

async fn read_exact(stream: &mut TcpStream, buf: &mut [u8], idle: Duration) -> Result<(), ()> {
    tokio::time::timeout(idle, stream.read_exact(buf))
        .await
        .map_err(|_| ())?
        .map(|_| ())
        .map_err(|_| ())
}

/// Bloc invalide : réponse générique puis fermeture.
async fn refuse_malformed(stream: &mut TcpStream, idle: Duration) -> Result<(), ()> {
    write_block(
        stream,
        &Response::Err(ErrorCode::Malformed),
        SMALL_BLOCK_LEN,
        idle,
    )
    .await
}

async fn write_block(
    stream: &mut TcpStream,
    r: &Response,
    len: usize,
    idle: Duration,
) -> Result<(), ()> {
    tokio::time::timeout(idle, stream.write_all(&r.encode(len)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_never_exceed_what_the_system_lets_us_open() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max cpu time              unlimited            unlimited            seconds\n\
                      Max open files            1024                 524288               files\n";
        assert_eq!(usable_slots(16_384, Some(limits)), 960);
        assert_eq!(usable_slots(100, Some(limits)), 100);
        assert_eq!(
            usable_slots(16_384, Some("Max open files unlimited unlimited files")),
            16_384
        );
        assert_eq!(usable_slots(16_384, Some("Max open files 10 10 files")), 1);
        assert_eq!(usable_slots(16_384, None), 16_384);
        assert_eq!(usable_slots(16_384, Some("illisible")), 16_384);
    }

    #[test]
    fn a_full_registry_evicts_the_oldest_silent_connection_only() {
        let mut r = Registry::default();
        let (a, mut a_rx) = r.admit(2).unwrap();
        let (b, mut b_rx) = r.admit(2).unwrap();
        // `a` fait ses preuves : c'est `b`, la seule muette, qui cède.
        let keep = r.proven(a);
        assert!(keep.is_some());
        let (c, mut c_rx) = r.admit(2).unwrap();
        assert!(a_rx.try_recv().is_err());
        assert!(b_rx.try_recv().is_ok());
        r.close(b);
        assert_eq!(r.open, 2);
        // Plus aucune muette après les preuves de `c` : refus, personne n'est évincé.
        let keep_c = r.proven(c);
        assert!(r.admit(2).is_none());
        assert!(c_rx.try_recv().is_err());
        assert_eq!(r.open, 2);
        // Une fin normale rend la place.
        r.close(a);
        assert_eq!(r.open, 1);
        assert!(r.admit(2).is_some());
        drop((keep, keep_c));
    }

    /// Course signalée par le propriétaire : la connexion se termine d'elle-même, constate qu'elle n'a
    /// pas reçu de signal d'éviction, puis — avant qu'elle ne prenne le verrou du registre — `admit`
    /// l'évince et rend sa place. Sa fermeture ne doit pas rendre la place une seconde fois.
    #[test]
    fn an_eviction_racing_with_a_normal_end_frees_the_slot_once() {
        let mut r = Registry::default();
        let (a, _a_rx) = r.admit(2).unwrap();
        let (b, _b_rx) = r.admit(2).unwrap();
        // `a` a fini et n'a vu aucun signal ; le registre l'évince à cet instant pour `c`.
        let (c, _c_rx) = r.admit(2).unwrap();
        assert_eq!(r.open, 2);
        // `a` ferme sans savoir qu'elle vient d'être évincée.
        r.close(a);
        assert_eq!(r.open, 2, "place rendue deux fois");
        // Le compte reste juste ensuite : plein, donc `b` (muette) cède, et les fins normales rendent.
        assert!(r.admit(2).is_some());
        assert_eq!(r.open, 2);
        r.close(b);
        assert_eq!(r.open, 2, "`b` avait déjà été évincée");
        r.close(c);
        assert_eq!(r.open, 1);
    }
}
