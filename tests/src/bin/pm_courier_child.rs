//! Le facteur (`pm_courier::Courier`) dans son propre processus, comme le processus `:facteur` de
//! l'app Android : il ne reçoit du processus principal que des messages IPC (format de
//! `pm_courier::ipc`) et parle seul au relais, en TCP local (le connecteur Tor est remplacé). Outil de
//! test, jamais livré.
//!
//! Protocole sur l'entrée et la sortie standard (trames binaires, entiers gros-boutistes) :
//! - requête : `op` (1 octet), longueur (4 octets), charge ;
//! - `op = 1` : requête IPC, la réponse est la réponse IPC du facteur ;
//! - `op = 2` : charge = nombre de créneaux (4 octets) ; exécute ces créneaux sur une horloge
//!   simulée (aucune attente réelle) puis répond comme `op = 3` ;
//! - `op = 3` : répond blobs en attente (4 octets) puis blobs relevés non remis (4 octets) ;
//! - fin de l'entrée standard : fin du processus.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process::ExitCode;

use pm_courier::Courier;
use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_proto::secrets::AuthKey;
use pm_proto::{Command, RelayAddress, Response, SignedCommand};
use pm_transport::{Connector, IsolationKey, Link};
use tokio::net::TcpStream;

/// Taille maximale d'une trame (bornée comme les messages IPC du facteur).
const MAX_FRAME: usize = pm_courier::ipc::MAX_FRAME;

/// Connecteur de test : TCP local direct, uniquement vers 127.0.0.1.
struct LocalTcp;

impl Connector for LocalTcp {
    type Stream = TcpStream;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        relay.as_str().starts_with("127.0.0.1:")
    }

    async fn connect(&self, relay: &RelayAddress, _: &IsolationKey) -> io::Result<TcpStream> {
        TcpStream::connect(relay.as_str()).await
    }
}

struct Net(Link<LocalTcp>);

impl Network for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        self.0.request(relay, command, key).map_err(|_| Unreachable)
    }

    fn prepare(
        &mut self,
        relay: &RelayAddress,
        command: &Command,
    ) -> Result<Prepared, Unreachable> {
        let p = self.0.prepare(relay, command).map_err(|_| Unreachable)?;
        Ok(Prepared {
            ticket: p.ticket,
            nonce: p.nonce,
            pow_bits: p.pow_bits,
        })
    }

    fn submit(&mut self, ticket: u64, signed: &SignedCommand) -> Result<Response, Unreachable> {
        self.0.submit(ticket, signed).map_err(|_| Unreachable)
    }
}

fn read_frame(input: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match input.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let [op, a, b, c, d] = head;
    let len = usize::try_from(u32::from_be_bytes([a, b, c, d]))
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0u8; len];
    input.read_exact(&mut body)?;
    Ok(Some((op, body)))
}

fn write_frame(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(body)?;
    out.flush()
}

fn counts(courier: &Courier) -> Vec<u8> {
    let pending = u32::try_from(courier.pending_len()).unwrap_or(u32::MAX);
    let inbox = u32::try_from(courier.inbox_len()).unwrap_or(u32::MAX);
    let mut out = pending.to_be_bytes().to_vec();
    out.extend_from_slice(&inbox.to_be_bytes());
    out
}

fn serve() -> io::Result<()> {
    let mut net = Net(Link::new(LocalTcp).map_err(|_| io::ErrorKind::Other)?);
    let mut courier = Courier::new();
    let mut clock: u64 = 0;
    let mut input = BufReader::new(io::stdin().lock());
    let mut out = BufWriter::new(io::stdout().lock());
    while let Some((op, body)) = read_frame(&mut input)? {
        let reply = match op {
            1 => {
                let answer = courier.handle(&mut net, &body, clock);
                // Comme le service : la réponse ne part qu'une fois l'état écrit (RT-38).
                let written = courier.save().is_ok();
                courier.saved(written);
                courier.settle(answer, written)
            }
            2 => {
                let n: [u8; 4] = body
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                for _ in 0..u32::from_be_bytes(n) {
                    let Some(wait) = courier.next_in_ms(clock) else {
                        break;
                    };
                    clock = clock.saturating_add(wait);
                    courier.tick(&mut net, clock);
                    // Comme le service : l'état est rendu pour enregistrement après chaque échange (un
                    // blob n'est acquitté auprès du relais qu'ensuite) ; ici la copie est aussitôt effacée.
                    let written = courier.save().is_ok();
                    // Comme le vrai facteur : rien n'est acquitté avant la confirmation de l'écriture (RT-37).
                    courier.saved(written);
                }
                counts(&courier)
            }
            3 => counts(&courier),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        write_frame(&mut out, &reply)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
