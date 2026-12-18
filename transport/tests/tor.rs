//! Tests hors ligne du connecteur Tor (aucune connexion réseau n'est ouverte).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(clippy::unwrap_used)]

use pm_core::messenger::RelayAddress;
use pm_transport::Connector;
use pm_transport::tor::{TorConnector, TorDirs};

#[test]
fn only_onion_relays_are_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tor = TorConnector::new(&rt, &TorDirs::under(dir.path())).unwrap();
    let ok =
        RelayAddress::new("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:5223")
            .unwrap();
    assert!(tor.accepts(&ok));
    for bad in [
        "127.0.0.1:5223",
        "relais.example.org:5223",
        "onion:5223",
        ".onion:5223",
        "abc.onion",
        "abc.onion:0",
        "abc.onion:99999",
        "abc.onion.example.org:5223",
    ] {
        assert!(!tor.accepts(&RelayAddress::new(bad).unwrap()), "{bad}");
    }
}

#[test]
fn client_is_created_offline_without_bootstrapping() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tor = TorConnector::new(&rt, &TorDirs::under(dir.path())).unwrap();
    assert!(!tor.is_bootstrapped());
}
