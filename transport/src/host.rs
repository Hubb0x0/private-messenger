//! Boîte tenue par ce téléphone pour **un** contact (mode direct, partie 2, module 4).
//!
//! Le service onion d'un contact parle le même protocole qu'un relais, réduit à **un seul verbe** :
//! « déposer un blob » (`SEND`) dans la seule file prévue, signé par la clé de ce contact. Toute autre
//! commande est refusée et la connexion fermée (règle A4). Rien n'est lu, rendu ni listé.
//!
//! Le contact ne reçoit « reçu » qu'une fois le blob **enregistré** par le facteur ([`Mailroom::answer`]) :
//! un arrêt brutal ne perd donc jamais un message qu'il croit arrivé.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pm_proto::{
    Blob, Command, ErrorCode, NONCE_LEN, PUB_LEN, RecvId, Response, SMALL_BLOCK_LEN, SendId,
    SessionNonce, SignedCommand,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, oneshot};

/// Port du service onion d'un téléphone.
pub const DIRECT_PORT: u16 = 5223;
/// Boîtes au plus : chacune garde des circuits Tor ouverts en permanence (batterie).
pub const MAX_HOSTS: usize = 8;
/// Connexions simultanées au plus par boîte.
pub const MAX_STREAMS: usize = 2;
/// Dépôts au plus par connexion.
pub const MAX_DEPOSITS: usize = 64;
/// Silence toléré avant fermeture d'une connexion.
pub const IDLE: Duration = Duration::from_secs(90);
/// Attente de l'enregistrement par le facteur ; au-delà, refus : le contact garde le message.
pub const KEEP_TIMEOUT: Duration = Duration::from_secs(45);

/// Boîte d'un contact : ce qu'il faut pour vérifier un dépôt, rien d'autre.
#[derive(Clone, PartialEq, Eq)]
pub struct BoxSpec {
    /// Boîte, vue du facteur.
    pub recv_id: RecvId,
    /// Identifiant de dépôt donné au contact.
    pub send_id: SendId,
    /// Clé publique d'envoi du contact.
    pub sender_pub: [u8; PUB_LEN],
}

/// Blob déposé, en attente d'enregistrement.
pub struct Arrival {
    /// Boîte.
    pub recv_id: RecvId,
    /// Blob chiffré de bout en bout.
    pub blob: Blob,
    /// À rendre à [`Mailroom::answer`].
    pub ticket: u64,
}

type Bell = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct Inner {
    queue: VecDeque<Arrival>,
    waiting: HashMap<u64, oneshot::Sender<bool>>,
    next: u64,
    bell: Option<Bell>,
    busy: bool,
}

/// Dépôts reçus par toutes les boîtes, partagés entre les connexions et le facteur.
#[derive(Clone, Default)]
pub struct Mailroom(Arc<Mutex<Inner>>);

impl std::fmt::Debug for Mailroom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mailroom(<masqué>)")
    }
}

impl Mailroom {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Sonnette appelée à chaque dépôt (elle réveille la boucle du facteur, sans rien transmettre).
    pub fn set_bell(&self, bell: Bell) {
        self.lock().bell = Some(bell);
    }

    /// Vrai pendant que le facteur dépose lui-même chez un contact : il ne peut rien enregistrer, et ce
    /// contact fait peut-être la même chose. Les dépôts sont alors refusés tout de suite plutôt que de
    /// laisser les deux téléphones s'attendre l'un l'autre.
    pub fn set_busy(&self, busy: bool) {
        self.lock().busy = busy;
    }

    /// Prochain dépôt à enregistrer.
    pub fn take(&self) -> Option<Arrival> {
        self.lock().queue.pop_front()
    }

    /// Vrai si un dépôt attend.
    pub fn has_mail(&self) -> bool {
        !self.lock().queue.is_empty()
    }

    /// Réponse au contact : `true` une fois le blob enregistré, `false` s'il n'a pas été gardé.
    pub fn answer(&self, ticket: u64, kept: bool) {
        let waiting = self.lock().waiting.remove(&ticket);
        if let Some(w) = waiting {
            let _ = w.send(kept);
        }
    }

    async fn deposit(&self, recv_id: RecvId, blob: Blob) -> bool {
        let (tx, rx) = oneshot::channel();
        let (ticket, bell) = {
            let mut inner = self.lock();
            if inner.busy {
                return false;
            }
            let ticket = inner.next;
            inner.next = inner.next.wrapping_add(1);
            inner.waiting.insert(ticket, tx);
            inner.queue.push_back(Arrival {
                recv_id,
                blob,
                ticket,
            });
            (ticket, inner.bell.clone())
        };
        if let Some(bell) = bell {
            bell();
        }
        let kept = tokio::time::timeout(KEEP_TIMEOUT, rx).await;
        let mut inner = self.lock();
        inner.waiting.remove(&ticket);
        // Pas encore pris par le facteur : retiré, le contact le représentera.
        inner.queue.retain(|a| a.ticket != ticket);
        matches!(kept, Ok(Ok(true)))
    }
}

/// Sert une connexion entrante jusqu'à sa fermeture. `places` borne les connexions simultanées.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: S,
    spec: BoxSpec,
    room: Mailroom,
    places: Arc<Semaphore>,
) {
    let Ok(_place) = places.try_acquire() else {
        return;
    };
    let _ = session(&mut stream, &spec, &room).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.shutdown()).await;
}

/// `None` : connexion à fermer.
async fn session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    spec: &BoxSpec,
    room: &Mailroom,
) -> Option<()> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut nonce).ok()?;
    let nonce = SessionNonce::from_bytes(nonce);
    let hello = Response::Hello { nonce, pow_bits: 0 };
    write(stream, &hello, SMALL_BLOCK_LEN).await?;
    // Seule taille lue : celle d'un dépôt. Une commande plus courte n'arrive jamais au bout.
    let len = Command::Send {
        send_id: spec.send_id,
        blob: Blob::from_bytes(&vec![0u8; pm_proto::BLOB_LEN]).ok()?,
    }
    .block_len();
    let mut block = vec![0u8; len];
    for _ in 0..MAX_DEPOSITS {
        tokio::time::timeout(IDLE, stream.read_exact(&mut block))
            .await
            .ok()?
            .ok()?;
        let signed = SignedCommand::decode(&block).ok()?;
        let reply_len = signed.command().response_len();
        let valid = signed.verify(&spec.sender_pub, &nonce);
        let blob = match signed.command() {
            Command::Send { send_id, blob } if valid && *send_id == spec.send_id => blob.clone(),
            _ => {
                write(stream, &Response::Err(ErrorCode::Refused), reply_len).await?;
                return None;
            }
        };
        if !room.deposit(spec.recv_id, blob).await {
            // Pas enregistré : ni « reçu » ni « refusé », la connexion se ferme et le contact réessaiera.
            return None;
        }
        write(stream, &Response::Ok, reply_len).await?;
    }
    Some(())
}

async fn write<S: AsyncWrite + Unpin>(stream: &mut S, r: &Response, len: usize) -> Option<()> {
    let bytes = r.encode(len);
    let send = async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    };
    tokio::time::timeout(IDLE, send).await.ok()?.ok()
}
