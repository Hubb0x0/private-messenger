//! Serveur TCP du relais : un bloc par requête, un bloc par réponse, aucune journalisation.
//!
//! En production, le relais écoute en local et n'est joignable que par son service onion Tor
//! (tâche 12) : il ne voit jamais l'adresse IP des clients, et n'en lit ni n'en conserve aucune.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pm_admission::{Proof, Registry, usable_slots};
use pm_proto::pow::PowLedger;
use pm_proto::{
    BLOCK_LEN, ErrorCode, RecvId, Response, SMALL_BLOCK_LEN, SignedCommand, command_block_len,
};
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

/// Places du relais (red team RT-21) : voir [`pm_admission`].
type Slots = Mutex<Registry<RecvId, oneshot::Sender<()>>>;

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

    let registry = Arc::new(Mutex::new(Registry::new(max)));
    loop {
        // L'adresse du pair renvoyée par `accept` est ignorée immédiatement : jamais lue ni stockée.
        let Ok((stream, _)) = listener.accept().await else {
            // Panne passagère (par exemple plus de descripteurs) : ne pas tourner à vide.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // Toujours admis : plein, le relais ferme une autre connexion en lâchant son signal.
        let (signal, evicted) = oneshot::channel();
        let Ok(id) = registry.lock().map(|mut r| r.admit(signal)) else {
            return;
        };
        let state = Arc::clone(&state);
        let registry = Arc::clone(&registry);
        tokio::spawn(async move {
            tokio::select! {
                _ = handle_connection(stream, state, idle, id, &registry) => {}
                _ = evicted => {}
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
    registry: &Slots,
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
        let (response, proof) = if ledger.admit(&nonce, &cmd) {
            let mut st = state.lock().map_err(|_| ())?;
            // Avant la commande : une destruction (`DEL`) oublie la file.
            let owner = st.queue_of(cmd.command());
            let response = st.handle(&cmd, &nonce, current_hour());
            let proof = proof_of(&cmd, &response, owner);
            (response, proof)
        } else {
            (Response::Err(ErrorCode::Refused), None)
        };
        if let Some(proof) = proof {
            registry.lock().map_err(|_| ())?.accepted(id, proof);
        }
        // La taille de la réponse dépend de la commande seule (toute réponse à une relève est grande).
        write_block(&mut stream, &response, cmd.command().response_len(), idle).await?;
    }
}

/// Ce qui protège la connexion après cette réponse (RT-21) : la file dont le client a signé la commande
/// (celle qu'il vient de créer, pour `NEW`), ou la preuve de travail d'un dépôt non signé. Rien si la
/// commande a été refusée.
fn proof_of(
    cmd: &SignedCommand,
    response: &Response,
    owner: Option<RecvId>,
) -> Option<Proof<RecvId>> {
    match response {
        Response::Err(_) => None,
        Response::Ids { recv_id, .. } => Some(Proof::Key(*recv_id)),
        _ if cmd.is_unsigned() => Some(Proof::Paid),
        _ => owner.map(Proof::Key),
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
    // Code de test uniquement (politique de clippy.toml).
    #![allow(clippy::unwrap_used)]

    use pm_proto::{AuthKey, Blob, Command, QueueLifetime, SendId, SessionNonce};

    use super::*;

    /// Règle de protection (RT-21) : les deux identifiants d'une file ne donnent qu'un seul droit, un
    /// dépôt non signé ne protège que sa connexion, un refus ne protège rien.
    #[test]
    fn a_queue_counts_once_whatever_the_command_and_a_refusal_protects_nothing() {
        let mut st = RelayState::new(crate::state::Limits {
            pow_bits: 0,
            ..Default::default()
        })
        .unwrap();
        let nonce = SessionNonce::from_bytes([1; 32]);
        let (owner, sender) = (
            AuthKey::from_seed(&mut [2; 32]),
            AuthKey::from_seed(&mut [3; 32]),
        );
        let mut run = |cmd: SignedCommand| {
            let queue = st.queue_of(cmd.command());
            let response = st.handle(&cmd, &nonce, 0);
            (proof_of(&cmd, &response, queue), response)
        };
        let signed = |c: Command, k: &AuthKey| SignedCommand::sign(c, k, &nonce);

        let new = Command::New {
            recipient_pub: owner.public(),
            lifetime: QueueLifetime::Relay,
        };
        let (proof, response) = run(signed(new, &owner));
        let Response::Ids { recv_id, send_id } = response else {
            unreachable!()
        };
        let ours = Some(Proof::Key(recv_id));
        assert_eq!(proof, ours);

        let blob = Blob::from_bytes(&[4; pm_proto::BLOB_LEN]).unwrap();
        let send = |send_id: SendId| Command::Send {
            send_id,
            blob: blob.clone(),
        };
        assert_eq!(
            run(SignedCommand::unsigned(send(send_id))).0,
            Some(Proof::Paid)
        );
        let key = Command::Key {
            recv_id,
            sender_pub: sender.public(),
        };
        assert_eq!(run(signed(key, &owner)).0, ours);
        assert_eq!(run(signed(send(send_id), &sender)).0, ours);
        let recv = || Command::Recv { recv_id, ack: None };
        assert_eq!(run(signed(recv(), &owner)).0, ours);
        // Refus : mauvaise clé, file inconnue.
        assert_eq!(run(signed(recv(), &sender)).0, None);
        assert_eq!(
            run(signed(send(SendId::from_bytes([9; 32])), &sender)).0,
            None
        );
        assert_eq!(run(signed(Command::Del { recv_id }, &owner)).0, ours);
        assert_eq!(run(signed(recv(), &owner)).0, None, "file détruite");
    }
}
