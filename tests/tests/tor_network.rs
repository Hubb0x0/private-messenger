//! Test d'intégration sur le **vrai réseau Tor** (tâche 11) : Arti démarre (amorçage depuis les autorités
//! d'annuaire), puis deux clients joignent un relais `pm-relay` publié en **service onion** et mènent une
//! conversation complète à travers lui (invitation, poignée de main, messages dans les deux sens).
//!
//! Exécuté par le job CI `tor` (`cargo test -p pm-e2e --features tor-network-tests --test tor_network`), qui démarre le
//! relais et un service onion, puis fournit son adresse dans `PM_TEST_ONION` (`<56 car.>.onion:5223`).
#![cfg(feature = "tor-network-tests")]
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pm_core::Error;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::Identity;
use pm_e2e::CoreLink;
use pm_transport::tor::{TorConnector, TorDirs, tor_link};

/// Délai maximal pour l'amorçage d'Arti et la publication du service onion.
const PATIENCE: Duration = Duration::from_secs(15 * 60);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

/// Réessaie une opération tant que le réseau n'est pas prêt (amorçage, descripteur onion pas encore
/// publié), dans la limite de [`PATIENCE`].
fn patiently<T>(what: &str, mut op: impl FnMut() -> pm_core::Result<T>) -> T {
    let deadline = Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        match op() {
            Ok(v) => return v,
            Err(Error::Network) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_secs(10));
            }
            Err(e) => panic!("{what} : {e}"),
        }
    }
}

/// Relève jusqu'à obtenir au moins un événement.
fn poll_until_event(m: &mut Messenger, link: &mut dyn RelayLink) -> Vec<Event> {
    patiently("relève", || {
        let ev = m.poll(link, now())?;
        if ev.is_empty() {
            // Le message n'est peut-être pas encore déposé : on réessaie.
            Err(Error::Network)
        } else {
            Ok(ev)
        }
    })
}

#[test]
fn conversation_through_a_real_onion_relay() {
    let onion = RelayAddress::new(
        &std::env::var("PM_TEST_ONION").expect("PM_TEST_ONION : adresse du relais onion de test"),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut alice_link: CoreLink<TorConnector> =
        CoreLink(tor_link(&TorDirs::under(&dir.path().join("a"))).unwrap());
    let mut bob_link: CoreLink<TorConnector> =
        CoreLink(tor_link(&TorDirs::under(&dir.path().join("b"))).unwrap());
    assert!(!alice_link.0.connector().is_bootstrapped());

    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();

    // Amorçage d'Arti puis première connexion au service onion (création de file, preuve de travail).
    let invitation = patiently("invitation", || {
        alice.create_invitation(&mut alice_link, &onion, now())
    });
    assert!(alice_link.0.connector().is_bootstrapped());

    let a = patiently("acceptation", || {
        bob.accept_invitation(&mut bob_link, &invitation, &onion, "Alice", now())
    });
    assert!(bob_link.0.connector().is_bootstrapped());

    let ev = poll_until_event(&mut alice, &mut alice_link);
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    assert_eq!(
        poll_until_event(&mut bob, &mut bob_link),
        vec![Event::ContactConnected { contact: a.clone() }]
    );
    assert_eq!(
        poll_until_event(&mut alice, &mut alice_link),
        vec![Event::ContactConnected { contact: b.clone() }]
    );

    let m1 = text("bonjour par Tor");
    patiently("envoi", || alice.send(&mut alice_link, &b, &m1));
    assert_eq!(
        poll_until_event(&mut bob, &mut bob_link),
        vec![Event::Message {
            contact: a.clone(),
            message: m1
        }]
    );
    let m2 = text("bien reçu, par Tor aussi");
    patiently("réponse", || bob.send(&mut bob_link, &a, &m2));
    assert_eq!(
        poll_until_event(&mut alice, &mut alice_link),
        vec![Event::Message {
            contact: b,
            message: m2
        }]
    );
}

/// Chaîne complète d'une erreur (diagnostic : les erreurs du lien sont volontairement génériques).
fn report(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(" ← ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    out
}

/// Diagnostic par étapes, avec Arti utilisé directement et la même configuration que `TorConnector` :
/// amorçage, puis flux vers le service onion. En cas d'échec, l'erreur détaillée d'Arti est affichée (le
/// lien de production, lui, ne renvoie qu'une erreur générique). Ne concerne que l'adresse onion jetable du
/// job CI : aucune donnée de l'application n'est affichée.
#[test]
fn arti_bootstraps_and_reaches_the_onion_relay() {
    use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
    use arti_client::{IsolationToken, StreamPrefs, TorClient};

    let onion = std::env::var("PM_TEST_ONION").expect("PM_TEST_ONION");
    let (host, port) = onion.rsplit_once(':').unwrap();
    let port: u16 = port.parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dirs = TorDirs::under(dir.path());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    // Installe le fournisseur rustls exactement comme en production.
    drop(TorConnector::new(&rt, &dirs).unwrap());

    rt.block_on(async {
        let config = TorClientConfigBuilder::from_directories(&dirs.state, &dirs.cache)
            .build()
            .unwrap();
        let t0 = Instant::now();
        let client = match TorClient::create_bootstrapped(config).await {
            Ok(c) => c,
            Err(e) => panic!("amorçage d'Arti : {}", report(&e)),
        };
        eprintln!("amorçage d'Arti en {:?}", t0.elapsed());

        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        loop {
            prefs.set_isolation(IsolationToken::new());
            let t1 = Instant::now();
            match client.connect_with_prefs((host, port), &prefs).await {
                Ok(_) => {
                    eprintln!("flux vers le service onion ouvert en {:?}", t1.elapsed());
                    return;
                }
                Err(e) if Instant::now() < deadline => {
                    eprintln!(
                        "service onion pas encore joignable ({:?}) : {}",
                        t1.elapsed(),
                        report(&e)
                    );
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
                Err(e) => panic!("service onion : {}", report(&e)),
            }
        }
    });
}
