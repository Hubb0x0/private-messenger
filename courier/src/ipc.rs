//! Messages entre le processus principal (application déverrouillée) et le facteur. Format strict,
//! versionné et borné : un message inconnu, tronqué, trop long ou suivi d'octets en trop est rejeté
//! sans effet (règle A3). Aucun message ne fait sortir une graine : la table ne circule que du principal
//! vers le facteur.

use pm_proto::{
    Blob, BlobId, Command, PUB_LEN, RecvId, RelayAddress, Response, SMALL_BLOCK_LEN, SendId,
    SessionNonce, SignedCommand,
};

use crate::codec::{Decoded, Malformed, Reader, Writer};
use crate::table::{MAX_QUEUES, Seed, Table};

/// Version du format (7 : boîtes du mode direct).
pub const IPC_VERSION: u8 = 7;

/// Taille maximale d'un message (sous la limite d'une transaction Binder Android, 1 Mio partagé).
pub const MAX_FRAME: usize = 512 * 1024;

/// Nombre maximal de blobs rendus par [`Request::TakePending`] en une fois.
pub const MAX_TAKEN: usize = 32;

impl std::fmt::Debug for SpareIds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SpareIds(<masqué>)")
    }
}

const REQ_SET_TABLE: u8 = 1;
const REQ_ENQUEUE: u8 = 2;
const REQ_RECV: u8 = 3;
const REQ_ACK: u8 = 4;
const REQ_PREPARE: u8 = 5;
const REQ_SUBMIT: u8 = 6;
const REQ_TAKE_PENDING: u8 = 7;
const REQ_SPARES: u8 = 8;
const REQ_RETIRE: u8 = 9;
const REQ_ROOM: u8 = 10;
const REQ_ADDRESS: u8 = 11;
const REQ_PENDING: u8 = 12;

const REP_OK: u8 = 0x81;
const REP_FULL: u8 = 0x82;
const REP_MSG: u8 = 0x83;
const REP_EMPTY: u8 = 0x84;
const REP_LOST: u8 = 0x85;
const REP_PREPARED: u8 = 0x86;
const REP_RESPONSE: u8 = 0x87;
const REP_BLOBS: u8 = 0x88;
const REP_UNREACHABLE: u8 = 0x89;
const REP_REFUSED: u8 = 0x8a;
const REP_SPARES: u8 = 0x8b;
const REP_ROOM: u8 = 0x8c;
const REP_ADDRESS: u8 = 0x8d;

/// File de réserve créée par le facteur : identifiants seulement (la graine reste dans le facteur et
/// dans le coffre du principal, qui l'a fournie).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpareIds {
    /// Clé publique du destinataire (identifie la demande de réserve de la table).
    pub recipient_pub: [u8; PUB_LEN],
    /// Identifiant de lecture.
    pub recv_id: RecvId,
    /// Identifiant de dépôt (à annoncer au contact).
    pub send_id: SendId,
}

/// Demande du processus principal au facteur.
#[derive(Debug, PartialEq)]
pub enum Request {
    /// Remplace la table des files (les blobs en attente des files retirées sont détruits).
    SetTable(Table),
    /// Met un blob chiffré de bout en bout dans la sortie d'une file de la table.
    Enqueue {
        /// File de destination.
        send_id: SendId,
        /// Blob déjà chiffré.
        blob: Blob,
    },
    /// Plus ancien blob relevé pour une file de la table.
    Recv {
        /// File.
        recv_id: RecvId,
    },
    /// Oublie un blob relevé (déjà acquitté auprès du relais par le facteur).
    Ack {
        /// File.
        recv_id: RecvId,
        /// Blob.
        blob_id: BlobId,
    },
    /// Ouvre la session qui portera une commande signée par le principal.
    Prepare {
        /// Relais.
        relay: RelayAddress,
        /// Commande (non signée).
        command: Command,
    },
    /// Envoie la commande signée sur la session préparée.
    Submit {
        /// Ticket de [`Reply::Prepared`].
        ticket: u64,
        /// Commande signée (et munie de sa preuve de travail).
        signed: SignedCommand,
    },
    /// Rend (et retire) les blobs pas encore déposés d'une file, au plus [`MAX_TAKEN`].
    TakePending {
        /// File.
        send_id: SendId,
    },
    /// Files de réserve déjà créées (et munies de leur clé d'expéditeur).
    Spares,
    /// Place restante dans la sortie d'une file de la table (un média de groupe est accepté en entier
    /// ou refusé en entier).
    Room {
        /// File.
        send_id: SendId,
    },
    /// Retire une file de la table : le facteur la vide puis la détruit (DEL signé par sa graine) à un
    /// instant aléatoire ; ensuite sa relève répond [`Reply::Lost`] une fois son entrée vidée.
    Retire {
        /// File.
        recv_id: RecvId,
    },
    /// Blobs qui attendent leur départ vers une file ([`Reply::Room`] : `queue` ; `total` : partout).
    Pending {
        /// File.
        send_id: SendId,
    },
    /// Adresse onion d'une boîte (mode direct), calculée depuis sa graine. Aucun effet, aucun réseau.
    Address {
        /// Graine de l'adresse.
        onion: Seed,
    },
}

/// Réponse du facteur.
#[derive(Debug, PartialEq)]
pub enum Reply {
    /// Fait.
    Ok,
    /// Sortie de la file pleine : réessayer plus tard.
    Full,
    /// Blob relevé.
    Msg {
        /// Identifiant.
        blob_id: BlobId,
        /// Blob chiffré.
        blob: Blob,
    },
    /// Rien d'attente pour cette file.
    Empty,
    /// Le relais a refusé la relève : la file n'existe plus.
    Lost,
    /// Session préparée.
    Prepared {
        /// Ticket à rendre dans [`Request::Submit`].
        ticket: u64,
        /// Nonce de la session.
        nonce: SessionNonce,
        /// Difficulté exigée par le relais.
        pow_bits: u8,
    },
    /// Réponse du relais à la commande soumise.
    Response(Response),
    /// Blobs en attente rendus.
    Blobs(Vec<Blob>),
    /// Relais injoignable.
    Unreachable,
    /// Demande impossible (file absente de la table, message invalide).
    Refused,
    /// Files de réserve créées (au plus [`MAX_QUEUES`]).
    Spares(Vec<SpareIds>),
    /// Blobs encore acceptés.
    Room {
        /// Pour la file demandée.
        queue: u16,
        /// En tout, toutes files confondues.
        total: u16,
    },
    /// Adresse demandée.
    Address(RelayAddress),
}

fn finish(w: Writer) -> Decoded<Vec<u8>> {
    if w.buf.len() > MAX_FRAME {
        return Err(Malformed);
    }
    Ok(w.buf)
}

fn start(r: &mut Reader<'_>, len: usize) -> Decoded<u8> {
    if len > MAX_FRAME || r.u8()? != IPC_VERSION {
        return Err(Malformed);
    }
    r.u8()
}

impl Request {
    /// Encode la demande. Le tampon peut contenir des graines ([`Request::SetTable`]) : l'appelant
    /// l'efface après envoi.
    pub fn encode(&self) -> Decoded<Vec<u8>> {
        let mut w = Writer::default();
        w.u8(IPC_VERSION);
        match self {
            Self::SetTable(t) => {
                w.u8(REQ_SET_TABLE);
                t.write(&mut w)?;
            }
            Self::Enqueue { send_id, blob } => {
                w.u8(REQ_ENQUEUE);
                w.raw(send_id.as_bytes());
                w.raw(blob.as_bytes());
            }
            Self::Recv { recv_id } => {
                w.u8(REQ_RECV);
                w.raw(recv_id.as_bytes());
            }
            Self::Ack { recv_id, blob_id } => {
                w.u8(REQ_ACK);
                w.raw(recv_id.as_bytes());
                w.raw(blob_id.as_bytes());
            }
            Self::Prepare { relay, command } => {
                w.u8(REQ_PREPARE);
                w.relay(relay)?;
                w.block(&SignedCommand::unsigned(command.clone()).encode())?;
            }
            Self::Submit { ticket, signed } => {
                w.u8(REQ_SUBMIT);
                w.u64(*ticket);
                w.block(&signed.encode())?;
            }
            Self::TakePending { send_id } => {
                w.u8(REQ_TAKE_PENDING);
                w.raw(send_id.as_bytes());
            }
            Self::Spares => w.u8(REQ_SPARES),
            Self::Room { send_id } => {
                w.u8(REQ_ROOM);
                w.raw(send_id.as_bytes());
            }
            Self::Retire { recv_id } => {
                w.u8(REQ_RETIRE);
                w.raw(recv_id.as_bytes());
            }
            Self::Pending { send_id } => {
                w.u8(REQ_PENDING);
                w.raw(send_id.as_bytes());
            }
            Self::Address { onion } => {
                w.u8(REQ_ADDRESS);
                w.raw(onion.expose());
            }
        }
        finish(w)
    }

    /// Décode strictement une demande.
    pub fn decode(b: &[u8]) -> Decoded<Self> {
        let mut r = Reader::new(b);
        let req = match start(&mut r, b.len())? {
            REQ_SET_TABLE => Self::SetTable(Table::read(&mut r)?),
            REQ_ENQUEUE => Self::Enqueue {
                send_id: r.send_id()?,
                blob: r.blob()?,
            },
            REQ_RECV => Self::Recv {
                recv_id: r.recv_id()?,
            },
            REQ_ACK => Self::Ack {
                recv_id: r.recv_id()?,
                blob_id: r.blob_id()?,
            },
            REQ_PREPARE => {
                let relay = r.relay()?;
                let signed = SignedCommand::decode(r.block()?).map_err(|_| Malformed)?;
                // Seule une commande nue est acceptée ici (aucune signature transmise pour rien).
                if signed != SignedCommand::unsigned(signed.command().clone()) {
                    return Err(Malformed);
                }
                Self::Prepare {
                    relay,
                    command: signed.command().clone(),
                }
            }
            REQ_SUBMIT => Self::Submit {
                ticket: r.u64()?,
                signed: SignedCommand::decode(r.block()?).map_err(|_| Malformed)?,
            },
            REQ_TAKE_PENDING => Self::TakePending {
                send_id: r.send_id()?,
            },
            REQ_SPARES => Self::Spares,
            REQ_ROOM => Self::Room {
                send_id: r.send_id()?,
            },
            REQ_RETIRE => Self::Retire {
                recv_id: r.recv_id()?,
            },
            REQ_PENDING => Self::Pending {
                send_id: r.send_id()?,
            },
            REQ_ADDRESS => Self::Address {
                onion: Seed::from_bytes(&r.array()?),
            },
            _ => return Err(Malformed),
        };
        r.finish()?;
        Ok(req)
    }
}

impl Reply {
    /// Encode la réponse.
    pub fn encode(&self) -> Decoded<Vec<u8>> {
        let mut w = Writer::default();
        w.u8(IPC_VERSION);
        match self {
            Self::Ok => w.u8(REP_OK),
            Self::Full => w.u8(REP_FULL),
            Self::Msg { blob_id, blob } => {
                w.u8(REP_MSG);
                w.raw(blob_id.as_bytes());
                w.raw(blob.as_bytes());
            }
            Self::Empty => w.u8(REP_EMPTY),
            Self::Lost => w.u8(REP_LOST),
            Self::Prepared {
                ticket,
                nonce,
                pow_bits,
            } => {
                w.u8(REP_PREPARED);
                w.u64(*ticket);
                w.raw(nonce.as_bytes());
                w.u8(*pow_bits);
            }
            Self::Response(resp) => {
                w.u8(REP_RESPONSE);
                w.block(&resp.encode(SMALL_BLOCK_LEN))?;
            }
            Self::Blobs(blobs) => {
                if blobs.len() > MAX_TAKEN {
                    return Err(Malformed);
                }
                w.u8(REP_BLOBS);
                w.u16(blobs.len())?;
                for b in blobs {
                    w.raw(b.as_bytes());
                }
            }
            Self::Room { queue, total } => {
                w.u8(REP_ROOM);
                w.u16(usize::from(*queue))?;
                w.u16(usize::from(*total))?;
            }
            Self::Address(a) => {
                w.u8(REP_ADDRESS);
                w.relay(a)?;
            }
            Self::Unreachable => w.u8(REP_UNREACHABLE),
            Self::Refused => w.u8(REP_REFUSED),
            Self::Spares(spares) => {
                if spares.len() > MAX_QUEUES {
                    return Err(Malformed);
                }
                w.u8(REP_SPARES);
                w.u16(spares.len())?;
                for s in spares {
                    w.raw(&s.recipient_pub);
                    w.raw(s.recv_id.as_bytes());
                    w.raw(s.send_id.as_bytes());
                }
            }
        }
        finish(w)
    }

    /// Décode strictement une réponse.
    pub fn decode(b: &[u8]) -> Decoded<Self> {
        let mut r = Reader::new(b);
        let rep = match start(&mut r, b.len())? {
            REP_OK => Self::Ok,
            REP_FULL => Self::Full,
            REP_MSG => Self::Msg {
                blob_id: r.blob_id()?,
                blob: r.blob()?,
            },
            REP_EMPTY => Self::Empty,
            REP_LOST => Self::Lost,
            REP_PREPARED => Self::Prepared {
                ticket: r.u64()?,
                nonce: SessionNonce::from_bytes(r.array()?),
                pow_bits: r.u8()?,
            },
            REP_RESPONSE => Self::Response(Response::decode(r.block()?).map_err(|_| Malformed)?),
            REP_BLOBS => {
                let n = r.count(MAX_TAKEN)?;
                let mut blobs = Vec::with_capacity(n);
                for _ in 0..n {
                    blobs.push(r.blob()?);
                }
                Self::Blobs(blobs)
            }
            REP_ROOM => Self::Room {
                queue: r.u16()?,
                total: r.u16()?,
            },
            REP_ADDRESS => Self::Address(r.relay()?),
            REP_UNREACHABLE => Self::Unreachable,
            REP_REFUSED => Self::Refused,
            REP_SPARES => {
                let n = r.count(MAX_QUEUES)?;
                let mut spares: Vec<SpareIds> = Vec::with_capacity(n);
                for _ in 0..n {
                    let s = SpareIds {
                        recipient_pub: r.array()?,
                        recv_id: r.recv_id()?,
                        send_id: r.send_id()?,
                    };
                    if spares.iter().any(|o| o.recipient_pub == s.recipient_pub) {
                        return Err(Malformed);
                    }
                    spares.push(s);
                }
                Self::Spares(spares)
            }
            _ => return Err(Malformed),
        };
        r.finish()?;
        Ok(rep)
    }
}
