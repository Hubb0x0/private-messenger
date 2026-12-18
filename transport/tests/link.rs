//! Tests de `Link` : connecteur TCP de test (sans Tor) vers de vrais serveurs relais locaux.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_proto::{AuthKey, Command, QueueLifetime, Response};
use pm_relay::config::Config;
use pm_transport::{Connector, IsolationKey, Link};
use tokio::net::TcpStream;

/// Connecteur de test : TCP local direct, enregistre chaque connexion ouverte.
#[derive(Clone, Default)]
struct LocalTcp {
    opened: Arc<Mutex<Vec<(String, IsolationKey)>>>,
}

impl Connector for LocalTcp {
    type Stream = TcpStream;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        relay.as_str().starts_with("127.0.0.1:")
    }

    async fn connect(
        &self,
        relay: &RelayAddress,
        isolation: &IsolationKey,
    ) -> io::Result<TcpStream> {
        self.opened
            .lock()
            .unwrap()
            .push((relay.as_str().to_owned(), isolation.clone()));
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn link(c: &LocalTcp) -> Link<LocalTcp> {
    Link::new(c.clone()).unwrap()
}

#[test]
fn messenger_works_over_link_with_one_connection_per_queue() {
    let relay = start_relay(60);
    let (ca, cb) = (LocalTcp::default(), LocalTcp::default());
    let (mut la, mut lb) = (link(&ca), link(&cb));
    let mut alice = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();
    let mut bob = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();

    let inv = alice.create_invitation(&mut la, &relay, now()).unwrap();
    let a = bob
        .accept_invitation(&mut lb, &inv, &relay, "Alice", now())
        .unwrap();
    let Event::ContactRequested { contact: b } = alice.poll(&mut la, now()).unwrap()[0].clone()
    else {
        panic!()
    };
    bob.poll(&mut lb, now()).unwrap();
    alice.poll(&mut la, now()).unwrap();
    for i in 0..5 {
        let m = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Text(format!("{i}")),
        )
        .unwrap();
        alice.send(&mut la, &b, &m).unwrap();
        bob.send(&mut lb, &a, &m).unwrap();
    }
    assert_eq!(bob.poll(&mut lb, now()).unwrap().len(), 5);
    assert_eq!(alice.poll(&mut la, now()).unwrap().len(), 5);

    // Alice : NEW (jetable), sa file de réception, la file de réponse de Bob où elle écrit.
    // Bob : NEW (jetable), sa file de réception, la file d'invitation d'Alice où il écrit.
    for c in [&ca, &cb] {
        let opened = c.opened.lock().unwrap().clone();
        assert_eq!(
            opened.len(),
            3,
            "une connexion par file + une jetable pour NEW"
        );
        let mut keys: Vec<_> = opened.iter().map(|(_, k)| k.clone()).collect();
        keys.dedup();
        assert_eq!(keys.len(), 3, "clés d'isolation toutes distinctes");
    }
}

#[test]
fn non_accepted_relay_is_refused_without_connecting() {
    let c = LocalTcp::default();
    let mut l = link(&c);
    let onion = RelayAddress::new("exemple.onion:5223").unwrap();
    let key = AuthKey::from_seed(&mut [1; 32]);
    let r = l.request(
        &onion,
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        Some(&key),
    );
    assert!(matches!(r, Err(Error::Network)));
    assert!(c.opened.lock().unwrap().is_empty());
}

#[test]
fn reconnects_after_relay_closed_idle_connection() {
    let relay = start_relay(1);
    let c = LocalTcp::default();
    let mut l = link(&c);
    let key = AuthKey::from_seed(&mut [2; 32]);
    let Response::Ids { recv_id, .. } = l
        .request(
            &relay,
            Command::New {
                recipient_pub: key.public(),
                lifetime: QueueLifetime::Relay,
            },
            Some(&key),
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        l.request(&relay, Command::Recv { recv_id }, Some(&key))
            .unwrap(),
        Response::Empty
    );
    std::thread::sleep(Duration::from_millis(2500)); // le relais ferme la connexion inactive
    assert_eq!(
        l.request(&relay, Command::Recv { recv_id }, Some(&key))
            .unwrap(),
        Response::Empty
    );
}

#[test]
fn unreachable_relay_gives_generic_network_error() {
    let c = LocalTcp::default();
    let mut l = link(&c);
    let dead = RelayAddress::new("127.0.0.1:1").unwrap();
    let key = AuthKey::from_seed(&mut [3; 32]);
    assert!(matches!(
        l.request(
            &dead,
            Command::New {
                recipient_pub: key.public(),
                lifetime: QueueLifetime::Relay,
            },
            Some(&key)
        ),
        Err(Error::Network)
    ));
}

/// Connecteur qui retient les écritures jusqu'au `flush`, comme le flux de données d'Arti (qui n'émet une
/// cellule partielle qu'au `flush`). Tampon plus grand qu'un bloc : sans `flush`, rien ne part.
#[derive(Clone, Default)]
struct Buffering;

impl Connector for Buffering {
    type Stream = tokio::io::BufWriter<TcpStream>;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        relay.as_str().starts_with("127.0.0.1:")
    }

    async fn connect(
        &self,
        relay: &RelayAddress,
        _isolation: &IsolationKey,
    ) -> io::Result<Self::Stream> {
        let tcp = TcpStream::connect(relay.as_str()).await?;
        Ok(tokio::io::BufWriter::with_capacity(4 * 16384, tcp))
    }
}

#[test]
fn every_block_is_flushed_on_buffered_streams() {
    let relay = start_relay(60);
    let mut l = Link::new(Buffering).unwrap();
    let mut alice = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();
    let started = std::time::Instant::now();
    alice.create_invitation(&mut l, &relay, now()).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "bloc envoyé sans attendre un délai"
    );
}

/// Flux TCP qui compte les octets réellement écrits et lus (ce que voit un observateur du flux).
struct Counting {
    inner: TcpStream,
    written: Arc<Mutex<Vec<usize>>>,
    read: Arc<Mutex<Vec<usize>>>,
    slot: usize,
}

impl tokio::io::AsyncRead for Counting {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        let slot = self.slot;
        self.read.lock().unwrap()[slot] += n;
        r
    }
}

impl tokio::io::AsyncWrite for Counting {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            let slot = self.slot;
            self.written.lock().unwrap()[slot] += *n;
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Default)]
struct CountingTcp {
    written: Arc<Mutex<Vec<usize>>>,
    read: Arc<Mutex<Vec<usize>>>,
}

impl Connector for CountingTcp {
    type Stream = Counting;

    fn accepts(&self, relay: &RelayAddress) -> bool {
        relay.as_str().starts_with("127.0.0.1:")
    }

    async fn connect(
        &self,
        relay: &RelayAddress,
        _isolation: &IsolationKey,
    ) -> io::Result<Counting> {
        let inner = TcpStream::connect(relay.as_str()).await?;
        let slot = {
            let mut w = self.written.lock().unwrap();
            self.read.lock().unwrap().push(0);
            w.push(0);
            w.len() - 1
        };
        Ok(Counting {
            inner,
            written: self.written.clone(),
            read: self.read.clone(),
            slot,
        })
    }
}

/// Tâche 13 : sur chaque connexion, tout ce qui circule dans les deux sens est une suite de blocs de
/// taille identique (`BLOCK_LEN`), quels que soient la commande, la longueur du texte ou le bruit.
#[test]
fn every_request_and_response_is_exactly_whole_blocks() {
    let relay = start_relay(60);
    let (ca, cb) = (CountingTcp::default(), CountingTcp::default());
    let (mut la, mut lb) = (
        Link::new(ca.clone()).unwrap(),
        Link::new(cb.clone()).unwrap(),
    );
    let mut alice = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();
    let mut bob = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();

    let inv = alice.create_invitation(&mut la, &relay, now()).unwrap();
    let a = bob
        .accept_invitation(&mut lb, &inv, &relay, "Alice", now())
        .unwrap();
    let Event::ContactRequested { contact: b } = alice.poll(&mut la, now()).unwrap()[0].clone()
    else {
        panic!()
    };
    bob.poll(&mut lb, now()).unwrap();
    alice.poll(&mut la, now()).unwrap();
    for t in ["a", &"x".repeat(4000)] {
        let m = AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into()));
        alice.send(&mut la, &b, &m.unwrap()).unwrap();
    }
    assert!(alice.send_noise(&mut la).unwrap());
    assert!(bob.send_noise(&mut lb).unwrap());
    assert_eq!(
        bob.poll(&mut lb, now()).unwrap().len(),
        2,
        "le bruit est jeté"
    );
    alice.poll(&mut la, now()).unwrap();
    bob.delete_contact(&mut lb, &a).unwrap();

    for c in [&ca, &cb] {
        let (w, r) = (c.written.lock().unwrap(), c.read.lock().unwrap());
        for (written, read) in w.iter().zip(r.iter()) {
            assert!(*written > 0);
            assert_eq!(written % pm_proto::BLOCK_LEN, 0, "écrit : {written}");
            assert_eq!(read % pm_proto::BLOCK_LEN, 0, "lu : {read}");
            // HELLO du relais + une réponse par requête.
            assert_eq!(
                read / pm_proto::BLOCK_LEN,
                written / pm_proto::BLOCK_LEN + 1
            );
        }
    }
}
