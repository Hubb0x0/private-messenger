//! Serveur TCP du relais de réveil : un bloc par requête, un bloc par réponse, aucune journalisation.
//!
//! Comme le relais de messages, il écoute en local et n'est joignable que par son service onion : il ne
//! voit jamais l'adresse IP des clients. Une tâche d'échéancier envoie les pushs dus.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pm_admission::{Proof, Registry, usable_slots};
use pm_proto::pow::PowLedger;
use pm_proto::{
    BLOCK_LEN, Command, ErrorCode, Response, SMALL_BLOCK_LEN, SignedCommand, WakeId,
    command_block_len,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::config::Config;
use crate::push::{PushOutcome, Pusher};
use crate::state::{DuePush, WakeState};

/// Pas maximal de l'échéancier (secondes) : borne l'attente même sans échéance connue.
const MAX_TICK_SECS: u64 = 30;

/// Erreur de démarrage (sans détail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartError;

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("démarrage impossible")
    }
}

impl std::error::Error for StartError {}

/// Secondes Unix courantes.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Destination des pushs dus : le vrai émetteur HTTPS, ou un puits de test.
pub trait PushSink: Clone + Send + Sync + 'static {
    /// Envoie un push vide.
    fn push(&self, due: &DuePush, now: u64) -> impl Future<Output = PushOutcome> + Send;
}

impl PushSink for Pusher {
    fn push(&self, due: &DuePush, _now: u64) -> impl Future<Output = PushOutcome> + Send {
        Pusher::push(self, &due.target)
    }
}

/// Nombre maximal de pushs en cours d'envoi en même temps ; les suivants attendent leur tour (red team,
/// relecteur indépendant : sans plafond, des milliers d'inscriptions réveillées ensemble ouvraient
/// autant de connexions HTTPS simultanées).
pub const MAX_CONCURRENT_PUSHES: usize = 256;

/// Places du relais (red team RT-21) : voir [`pm_admission`].
type Slots = Mutex<Registry<WakeId, oneshot::Sender<()>>>;

/// Ouvre l'écoute ; renvoie l'adresse effective et la future du serveur (à exécuter).
pub async fn bind<P: PushSink>(
    config: Config,
    sink: P,
) -> Result<(SocketAddr, impl Future<Output = ()> + Send + 'static), StartError> {
    let limits = config.limits().map_err(|_| StartError)?;
    let state = Arc::new(Mutex::new(WakeState::new(limits).map_err(|_| StartError)?));
    let listener = TcpListener::bind(&config.listen)
        .await
        .map_err(|_| StartError)?;
    let addr = listener.local_addr().map_err(|_| StartError)?;
    let idle = Duration::from_secs(config.idle_timeout_secs);
    let max = usable_slots(
        config.max_connections,
        std::fs::read_to_string("/proc/self/limits").ok().as_deref(),
    );
    Ok((addr, serve(listener, state, idle, max, sink)))
}

async fn serve<P: PushSink>(
    listener: TcpListener,
    state: Arc<Mutex<WakeState>>,
    idle: Duration,
    max: usize,
    sink: P,
) {
    let wakeup = Arc::new(Notify::new());
    tokio::spawn(scheduler(Arc::clone(&state), Arc::clone(&wakeup), sink));
    let slots: Arc<Slots> = Arc::new(Mutex::new(Registry::new(max)));
    loop {
        // L'adresse du pair est ignorée immédiatement : jamais lue ni stockée.
        let Ok((stream, _)) = listener.accept().await else {
            // Panne passagère (par exemple plus de descripteurs) : ne pas tourner à vide.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // Toujours admis : plein, le relais ferme une autre connexion en lâchant son signal.
        let (signal, evicted) = oneshot::channel();
        let Ok(id) = slots.lock().map(|mut r| r.admit(signal)) else {
            return;
        };
        let state = Arc::clone(&state);
        let wakeup = Arc::clone(&wakeup);
        let slots = Arc::clone(&slots);
        tokio::spawn(async move {
            tokio::select! {
                _ = handle_connection(stream, state, idle, wakeup, id, &slots) => {}
                _ = evicted => {}
            }
            if let Ok(mut r) = slots.lock() {
                r.close(id);
            }
        });
    }
}

/// Envoie les pushs dus, dort jusqu'à la prochaine échéance (ou une nouvelle demande), efface les
/// inscriptions expirées.
async fn scheduler<P: PushSink>(state: Arc<Mutex<WakeState>>, wakeup: Arc<Notify>, sink: P) {
    let pushes = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES));
    loop {
        let now = now_secs();
        let (due, next) = match state.lock() {
            Ok(mut st) => {
                st.sweep(now);
                let due = st.due(now);
                (due, st.next_deadline())
            }
            Err(_) => return,
        };
        for push in due {
            // Attend une place libre : les pushs en trop partent dès qu'un envoi se termine.
            let Ok(permit) = Arc::clone(&pushes).acquire_owned().await else {
                return;
            };
            let sink = sink.clone();
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                if sink.push(&push, now).await == PushOutcome::Gone
                    && let Ok(mut st) = state.lock()
                {
                    st.forget(&push.wake_id);
                }
                drop(permit);
            });
        }
        let wait = next
            .map(|t| t.saturating_sub(now_secs()))
            .unwrap_or(MAX_TICK_SECS)
            .clamp(1, MAX_TICK_SECS);
        let _ = tokio::time::timeout(Duration::from_secs(wait), wakeup.notified()).await;
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<WakeState>>,
    idle: Duration,
    wakeup: Arc<Notify>,
    id: u64,
    slots: &Slots,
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
    // qu'un petit bloc (RT-21).
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    // Preuves de travail déjà consommées dans cette session (rejeu refusé, red team RT-01).
    let mut ledger = PowLedger::new();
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
                .handle(&cmd, &nonce, now_secs())
        } else {
            Response::Err(ErrorCode::Refused)
        };
        if let Some(proof) = proof_of(&cmd, &response) {
            slots.lock().map_err(|_| ())?.accepted(id, proof);
        }
        // Une échéance a pu être ajoutée : l'échéancier la recalcule.
        wakeup.notify_one();
        // La taille de la réponse dépend de la commande seule (toute réponse à une relève est grande).
        write_block(&mut stream, &response, cmd.command().response_len(), idle).await?;
    }
}

/// Ce qui protège la connexion après cette réponse (RT-21) : l'inscription dont le propriétaire a signé
/// la commande (celle qu'il vient de créer, pour une inscription), ou la preuve de travail d'une demande
/// de réveil. Rien si la commande a été refusée.
fn proof_of(cmd: &SignedCommand, response: &Response) -> Option<Proof<WakeId>> {
    match (response, cmd.command()) {
        (Response::Err(_), _) => None,
        (Response::WakeId { wake_id }, _) => Some(Proof::Key(*wake_id)),
        (_, Command::WakeTouch { wake_id } | Command::WakeDel { wake_id }) => {
            Some(Proof::Key(*wake_id))
        }
        _ => Some(Proof::Paid),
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
    use pm_proto::{AuthKey, SessionNonce};

    use super::*;

    /// Règle de protection (RT-21) : une inscription ne donne qu'un seul droit, quelle que soit la
    /// commande de son propriétaire ; une demande de réveil ne protège que sa connexion ; un refus rien.
    #[test]
    fn a_registration_counts_once_and_a_refusal_protects_nothing() {
        let wake_id = WakeId::from_bytes([5; 32]);
        let nonce = SessionNonce::from_bytes([1; 32]);
        let owner = AuthKey::from_seed(&mut [2; 32]);
        let signed = |c: Command| SignedCommand::sign(c, &owner, &nonce);
        let ours = Some(Proof::Key(wake_id));
        let refused = Response::Err(ErrorCode::Refused);
        for cmd in [
            signed(Command::WakeTouch { wake_id }),
            signed(Command::WakeDel { wake_id }),
        ] {
            assert_eq!(proof_of(&cmd, &Response::Ok), ours);
            assert_eq!(proof_of(&cmd, &refused), None);
        }
        let wake = SignedCommand::unsigned(Command::Wake { wake_id });
        assert_eq!(proof_of(&wake, &Response::Ok), Some(Proof::Paid));
        assert_eq!(proof_of(&wake, &refused), None);
        assert_eq!(proof_of(&wake, &Response::WakeId { wake_id }), ours);
    }
}
