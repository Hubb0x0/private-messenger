//! Outils des tests de bout en bout.
//!
//! **Réservé aux tests locaux.** [`TcpLink`] relie le cœur à un relais par TCP **direct**, sans Tor : il
//! n'est utilisé par aucune application et cette crate n'est jamais livrée. En production, tout le trafic
//! passe par le transport Tor (`pm-transport`, tâche 11).
//!
//! [`CoreLink`] branche le cœur directement sur un [`pm_transport::Link`] (connecteur TCP de test ou Tor),
//! sans le facteur : il sert aux tests du transport avec de vrais clients.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use pm_core::Error;
use pm_core::messenger::{RelayAddress, RelayLink};
use pm_proto::{AuthKey, Command, Response, SessionNonce, SignedCommand};

/// Le cœur sur un [`pm_transport::Link`], dans le même processus (tests uniquement : en production, le
/// réseau n'est que dans le facteur).
pub struct CoreLink<C: pm_transport::Connector>(pub pm_transport::Link<C>);

impl<C: pm_transport::Connector> RelayLink for CoreLink<C> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        self.0
            .request(relay, command, key)
            .map_err(|_| Error::Network)
    }
}

const TIMEOUT: Duration = Duration::from_secs(10);

struct Session {
    stream: TcpStream,
    nonce: SessionNonce,
    pow_bits: u8,
}

/// Lien TCP direct vers des relais locaux (une connexion par relais, rouverte en cas d'erreur).
/// Compte les octets échangés pour vérifier qu'ils ne forment que des blocs de taille fixe.
#[derive(Default)]
pub struct TcpLink {
    sessions: HashMap<String, Session>,
    /// Tailles de chaque écriture et lecture sur le réseau.
    pub transfers: Vec<usize>,
}

impl TcpLink {
    /// Lien sans connexion ouverte.
    pub fn new() -> Self {
        Self::default()
    }

    fn session(&mut self, relay: &RelayAddress) -> pm_core::Result<&mut Session> {
        if !self.sessions.contains_key(relay.as_str()) {
            let mut stream = TcpStream::connect(relay.as_str()).map_err(|_| Error::Network)?;
            stream
                .set_read_timeout(Some(TIMEOUT))
                .map_err(|_| Error::Network)?;
            stream
                .set_write_timeout(Some(TIMEOUT))
                .map_err(|_| Error::Network)?;
            let hello = read_block(&mut stream, pm_proto::SMALL_BLOCK_LEN, &mut self.transfers)?;
            let Response::Hello { nonce, pow_bits } = hello else {
                return Err(Error::Network);
            };
            self.sessions.insert(
                relay.as_str().to_owned(),
                Session {
                    stream,
                    nonce,
                    pow_bits,
                },
            );
        }
        self.sessions.get_mut(relay.as_str()).ok_or(Error::Network)
    }
}

impl RelayLink for TcpLink {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let result = self.exchange(relay, command, key);
        if result.is_err() {
            // Connexion abandonnée : la prochaine requête en rouvrira une (nouveau nonce).
            self.sessions.remove(relay.as_str());
        }
        result
    }
}

impl TcpLink {
    fn exchange(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let session = self.session(relay)?;
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &session.nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed
                .solve_pow(&session.nonce, session.pow_bits)
                .ok_or(Error::Network)?;
        }
        let block = signed.encode();
        session
            .stream
            .write_all(&block[..])
            .map_err(|_| Error::Network)?;
        let mut stream = session.stream.try_clone().map_err(|_| Error::Network)?;
        self.transfers.push(block.len());
        // La taille de la réponse est fixée par la commande envoyée.
        let len = signed.command().response_len();
        read_block(&mut stream, len, &mut self.transfers)
    }
}

fn read_block(
    stream: &mut TcpStream,
    len: usize,
    transfers: &mut Vec<usize>,
) -> pm_core::Result<Response> {
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|_| Error::Network)?;
    transfers.push(buf.len());
    Response::decode(&buf).map_err(|_| Error::Network)
}
