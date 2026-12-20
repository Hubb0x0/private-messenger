//! Serveur TCP du relais : un bloc par requête, un bloc par réponse, aucune journalisation.
//!
//! En production, le relais écoute en local et n'est joignable que par son service onion Tor
//! (tâche 12) : il ne voit jamais l'adresse IP des clients, et n'en lit ni n'en conserve aucune.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pm_proto::pow::PowLedger;
use pm_proto::{BLOCK_LEN, ErrorCode, Response, SMALL_BLOCK_LEN, SignedCommand, command_block_len};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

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
    let slots = Arc::new(Semaphore::new(config.max_connections));
    Ok((addr, serve(listener, state, idle, slots)))
}

async fn serve(
    listener: TcpListener,
    state: Arc<Mutex<RelayState>>,
    idle: Duration,
    slots: Arc<Semaphore>,
) {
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

    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        // L'adresse du pair renvoyée par `accept` est ignorée immédiatement : jamais lue ni stockée.
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_connection(stream, state, idle).await;
            drop(permit);
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<RelayState>>,
    idle: Duration,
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
    let mut buf = vec![0u8; BLOCK_LEN];
    // Preuves de travail déjà consommées dans cette session (rejeu refusé, red team RT-01).
    let mut ledger = PowLedger::new();
    loop {
        // Le début du bloc (version et code) fixe sa taille : petite pour une commande de contrôle,
        // grande pour un dépôt. Rien d'autre n'est lu d'un bloc de version ou de code inconnus.
        let (start, rest) = buf.split_at_mut(SMALL_BLOCK_LEN);
        read_exact(&mut stream, start, idle).await?;
        let Ok(len) = command_block_len(start) else {
            return refuse_malformed(&mut stream, idle).await;
        };
        if let Some(more) = rest.get_mut(..len.saturating_sub(SMALL_BLOCK_LEN)) {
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
