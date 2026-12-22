//! Ponts Tor simples (B5, étape 1) : réglage du facteur, tout ou rien, sans réseau.
#![allow(clippy::unwrap_used, missing_docs)]

use pm_ffi::{CourierService, MessengerError};

const A: &str = "192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8";
const B: &str = "[2001:db8::42]:9001 7DD62766BF2052432051D7B7E08A22F7E34A4543";

#[test]
fn bridges_are_set_all_or_nothing_and_pluggable_transports_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let service = CourierService::new(
        dir.path().to_str().unwrap().to_owned(),
        String::new(),
        None,
        0,
    );
    assert_eq!(service.bridge_count(), 0);
    assert_eq!(service.set_bridges(format!("{A}\n{B}\n")).unwrap(), 2);
    assert_eq!(service.bridge_count(), 2);
    assert!(!service.network_ready());

    // Refus : rien ne change (les deux ponts restent demandés).
    for bad in [
        format!(
            "{A}\nobfs4 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 cert=x iat-mode=0"
        ),
        "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72".to_owned(),
        "pas un pont".to_owned(),
        [A; 9].join("\n"),
    ] {
        assert!(matches!(
            service.set_bridges(bad),
            Err(MessengerError::InvalidInput)
        ));
        assert_eq!(service.bridge_count(), 2);
    }

    // Texte vide : retour à la connexion ordinaire.
    assert_eq!(service.set_bridges(String::new()).unwrap(), 0);
    assert_eq!(service.bridge_count(), 0);
}
