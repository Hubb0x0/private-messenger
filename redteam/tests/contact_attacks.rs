//! Red team — ce qu'un **contact malveillant** peut faire au client (docs/REDTEAM.md).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::io;
use std::time::{Duration, Instant};

use pm_core::messenger::RelayAddress;
use pm_proto::{Command, Response, SessionNonce, WakeId};
use pm_transport::{Connector, IsolationKey, Link};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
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

/// Faux relais de réveil choisi par le contact : `hello` = `Some(bits)` annonce cette difficulté puis
/// ne répond plus ; `None` accepte la connexion et ne dit jamais rien.
fn hostile_wake_relay(hello: Option<u8>) -> RelayAddress {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        rt.block_on(async move {
            let mut held = Vec::new();
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                if let Some(bits) = hello {
                    let h = Response::Hello {
                        nonce: SessionNonce::from_bytes([1; 32]),
                        pow_bits: bits,
                    };
                    s.write_all(&h.encode(pm_proto::SMALL_BLOCK_LEN))
                        .await
                        .unwrap();
                }
                held.push(s);
            }
        })
    });
    RelayAddress::new(&addr.to_string()).unwrap()
}

fn wake(
    link: &mut Link<LocalTcp>,
    relay: &RelayAddress,
) -> (pm_transport::NetResult<Response>, Duration) {
    let t = Instant::now();
    let r = link.request(
        relay,
        Command::Wake {
            wake_id: WakeId::from_bytes([3; 32]),
        },
        None,
    );
    (r, t.elapsed())
}

/// RT-04 — Un contact annonce un relais de réveil qui exige la difficulté maximale (28 bits) : chaque
/// message envoyé à ce contact coûterait ~2^28 hachages au téléphone, verrou de l'application tenu.
/// Le client doit refuser une difficulté de réveil déraisonnable sans calculer.
#[test]
fn rt04_a_contact_cannot_make_us_burn_cpu_on_wake_proofs() {
    let relay = hostile_wake_relay(Some(28));
    let mut link = Link::new(LocalTcp).unwrap();
    let (r, took) = wake(&mut link, &relay);
    assert!(r.is_err());
    assert!(took < Duration::from_secs(5), "réveil bloqué {took:?}");
}

/// RT-04 (variante) — relais de réveil muet : le réveil, simple meilleur effort, ne doit pas bloquer
/// l'envoi pendant le délai réseau ordinaire (60 s).
#[test]
fn rt04_a_silent_wake_relay_does_not_block_sending_for_long() {
    let relay = hostile_wake_relay(None);
    let mut link = Link::new(LocalTcp).unwrap();
    let (r, took) = wake(&mut link, &relay);
    assert!(r.is_err());
    assert!(took < Duration::from_secs(25), "réveil bloqué {took:?}");
}
