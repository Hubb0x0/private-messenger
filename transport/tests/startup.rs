//! Démarrage du réseau (Tor) : il est attendu **avant** l'opération et ne compte pas dans son délai.
//! Défaut révélé par les émulateurs : la première action après l'ouverture échouait par « réseau Tor
//! indisponible », parce que le délai de 60 s de l'opération incluait le démarrage de Tor.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pm_proto::{Command, RecvId, RelayAddress, Response, SMALL_BLOCK_LEN, SessionNonce};
use pm_transport::{Connector, IsolationKey, Link, OPERATION_TIMEOUT, STARTUP_TIMEOUT};
use tokio::io::{AsyncWriteExt, DuplexStream};

/// Réseau simulé : prêt après `startup` (ou jamais), puis un relais en mémoire qui dit `Hello`.
struct Slow {
    startup: Option<Duration>,
    connects: Arc<AtomicUsize>,
}

impl Connector for Slow {
    type Stream = DuplexStream;

    fn accepts(&self, _: &RelayAddress) -> bool {
        true
    }

    async fn ready(&self) -> io::Result<()> {
        match self.startup {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending::<()>().await,
        }
        Ok(())
    }

    async fn connect(&self, _: &RelayAddress, _: &IsolationKey) -> io::Result<DuplexStream> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let (ours, mut theirs) = tokio::io::duplex(4 * SMALL_BLOCK_LEN);
        tokio::spawn(async move {
            let hello = Response::Hello {
                nonce: SessionNonce::from_bytes([9; pm_proto::NONCE_LEN]),
                pow_bits: 0,
            };
            let _ = theirs.write_all(&hello.encode(SMALL_BLOCK_LEN)).await;
            // Garde le flux ouvert.
            std::future::pending::<()>().await;
        });
        Ok(ours)
    }
}

fn link(startup: Option<Duration>) -> (Link<Slow>, Arc<AtomicUsize>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let connector = Slow {
        startup,
        connects: Arc::clone(&connects),
    };
    (Link::with_runtime(runtime, connector), connects)
}

fn recv() -> Command {
    Command::Recv {
        recv_id: RecvId::from_bytes([1; pm_proto::QUEUE_ID_LEN]),
        ack: None,
    }
}

#[test]
fn a_startup_longer_than_the_operation_timeout_does_not_fail_the_operation() {
    let startup = OPERATION_TIMEOUT + Duration::from_secs(40);
    assert!(startup < STARTUP_TIMEOUT);
    let (mut link, connects) = link(Some(startup));
    let relay = RelayAddress::new("relais.test:1").unwrap();
    let prepared = link.prepare(&relay, &recv());
    assert!(
        prepared.is_ok(),
        "l'opération a échoué pendant le démarrage du réseau"
    );
    assert_eq!(connects.load(Ordering::SeqCst), 1);
}

#[test]
fn a_network_that_never_starts_fails_after_the_startup_timeout_without_connecting() {
    let (mut link, connects) = link(None);
    let relay = RelayAddress::new("relais.test:1").unwrap();
    assert!(link.prepare(&relay, &recv()).is_err());
    assert_eq!(
        connects.load(Ordering::SeqCst),
        0,
        "aucune connexion avant que le réseau soit prêt"
    );
}
