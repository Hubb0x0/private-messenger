//! Tests de `Link` sans le cœur : connecteur TCP de test (sans Tor) vers de vrais serveurs relais locaux.
//! Couvre l'envoi direct (`request`) et l'envoi en deux temps du facteur (`prepare` puis `submit`, la
//! signature et la preuve de travail étant faites ailleurs).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pm_proto::{AuthKey, Command, QueueLifetime, RelayAddress, Response, SignedCommand};
use pm_relay::config::Config;
use pm_transport::{Connector, IsolationKey, Link};
use tokio::net::TcpStream;

/// Connecteur de test : TCP local direct, compte les connexions ouvertes.
#[derive(Clone, Default)]
struct LocalTcp {
    opened: Arc<Mutex<usize>>,
}

impl Connector for LocalTcp {
    type Stream = TcpStream;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        relay.as_str().starts_with("127.0.0.1:")
    }

    async fn connect(&self, relay: &RelayAddress, _: &IsolationKey) -> io::Result<TcpStream> {
        *self.opened.lock().unwrap() += 1;
        TcpStream::connect(relay.as_str()).await
    }
}

fn start_relay(idle_secs: u64) -> RelayAddress {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".into(),
        pow_bits: 8,
        idle_timeout_secs: idle_secs,
        ..Config::default()
    };
    let (addr, server) = rt.block_on(pm_relay::server::bind(config)).unwrap();
    std::thread::spawn(move || rt.block_on(server));
    RelayAddress::new(&addr.to_string()).unwrap()
}

fn new_queue(key: &AuthKey) -> Command {
    Command::New {
        recipient_pub: key.public(),
        lifetime: QueueLifetime::Relay,
    }
}

#[test]
fn non_accepted_relay_is_refused_without_connecting() {
    let c = LocalTcp::default();
    let mut l = Link::new(c.clone()).unwrap();
    let onion = RelayAddress::new("exemple.onion:5223").unwrap();
    let key = AuthKey::from_seed(&mut [1; 32]);
    assert!(l.request(&onion, new_queue(&key), Some(&key)).is_err());
    assert!(l.prepare(&onion, &new_queue(&key)).is_err());
    assert_eq!(*c.opened.lock().unwrap(), 0);
}

#[test]
fn reconnects_after_relay_closed_idle_connection() {
    let relay = start_relay(1);
    let mut l = Link::new(LocalTcp::default()).unwrap();
    let key = AuthKey::from_seed(&mut [2; 32]);
    let Response::Ids { recv_id, .. } = l.request(&relay, new_queue(&key), Some(&key)).unwrap()
    else {
        panic!()
    };
    let recv = || Command::Recv { recv_id, ack: None };
    assert_eq!(
        l.request(&relay, recv(), Some(&key)).unwrap(),
        Response::Empty
    );
    std::thread::sleep(Duration::from_millis(2500)); // le relais ferme la connexion inactive
    assert_eq!(
        l.request(&relay, recv(), Some(&key)).unwrap(),
        Response::Empty
    );
}

#[test]
fn unreachable_relay_gives_generic_network_error() {
    let mut l = Link::new(LocalTcp::default()).unwrap();
    let dead = RelayAddress::new("127.0.0.1:1").unwrap();
    let key = AuthKey::from_seed(&mut [3; 32]);
    let e = l.request(&dead, new_queue(&key), Some(&key)).unwrap_err();
    assert_eq!(e.to_string(), "relais injoignable");
}

/// Envoi en deux temps : la commande est signée (et sa preuve de travail calculée) hors du lien, avec le
/// nonce et la difficulté de la session préparée, puis soumise sur cette même session.
#[test]
fn prepared_command_signed_elsewhere_is_accepted() {
    let relay = start_relay(60);
    let mut l = Link::new(LocalTcp::default()).unwrap();
    let key = AuthKey::from_seed(&mut [4; 32]);
    let command = new_queue(&key);
    let p = l.prepare(&relay, &command).unwrap();
    assert_eq!(p.pow_bits, 8);
    let signed = SignedCommand::sign(command, &key, &p.nonce)
        .solve_pow(&p.nonce, p.pow_bits)
        .unwrap();
    let Response::Ids { recv_id, .. } = l.submit(p.ticket, &signed).unwrap() else {
        panic!()
    };
    // Session reprise ensuite par `request` pour la même file.
    let recv = Command::Recv { recv_id, ack: None };
    let p = l.prepare(&relay, &recv).unwrap();
    let signed = SignedCommand::sign(recv, &key, &p.nonce);
    assert_eq!(l.submit(p.ticket, &signed).unwrap(), Response::Empty);
}

/// Un ticket ne sert qu'une fois, et seulement pour la commande préparée (le facteur ne peut pas faire
/// passer une autre commande sur une session préparée).
#[test]
fn ticket_is_single_use_and_bound_to_its_command() {
    let relay = start_relay(60);
    let mut l = Link::new(LocalTcp::default()).unwrap();
    let key = AuthKey::from_seed(&mut [5; 32]);
    let other = AuthKey::from_seed(&mut [6; 32]);
    let p = l.prepare(&relay, &new_queue(&key)).unwrap();
    let wrong = SignedCommand::sign(new_queue(&other), &other, &p.nonce)
        .solve_pow(&p.nonce, p.pow_bits)
        .unwrap();
    assert!(l.submit(p.ticket, &wrong).is_err());
    let right = SignedCommand::sign(new_queue(&key), &key, &p.nonce)
        .solve_pow(&p.nonce, p.pow_bits)
        .unwrap();
    assert!(l.submit(p.ticket, &right).is_err(), "ticket consommé");
    assert!(l.submit(12345, &right).is_err(), "ticket inconnu");
}

/// Une session préparée est réservée : une requête directe vers la même file pendant la signature ouvre
/// sa propre connexion et ne consomme pas le nonce de la session préparée.
#[test]
fn prepared_session_is_reserved_until_submitted() {
    let relay = start_relay(60);
    let c = LocalTcp::default();
    let mut l = Link::new(c.clone()).unwrap();
    let key = AuthKey::from_seed(&mut [7; 32]);
    let Response::Ids { recv_id, .. } = l.request(&relay, new_queue(&key), Some(&key)).unwrap()
    else {
        panic!()
    };
    let recv = Command::Recv { recv_id, ack: None };
    let p = l.prepare(&relay, &recv).unwrap();
    assert_eq!(
        l.request(&relay, recv.clone(), Some(&key)).unwrap(),
        Response::Empty
    );
    let signed = SignedCommand::sign(recv, &key, &p.nonce);
    assert_eq!(l.submit(p.ticket, &signed).unwrap(), Response::Empty);
}
