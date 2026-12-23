//! Ponts Tor simples (B5, étape 1) : réglage du facteur, tout ou rien, sans réseau.
#![allow(clippy::unwrap_used, missing_docs)]

use pm_ffi::{CourierService, MessengerError};

const A: &str = "192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8";
const B: &str = "[2001:db8::42]:9001 7DD62766BF2052432051D7B7E08A22F7E34A4543";

#[test]
fn bridges_are_set_all_or_nothing_and_pluggable_transports_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let service = CourierService::new(dir.path().to_str().unwrap().to_owned(), None, 0, None);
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

/// RT-26 : ponts exigés mais illisibles. Le client Tor n'est même pas créé (il laisserait ses dossiers).
#[test]
fn rt26_a_blocked_courier_never_starts_tor() {
    let dir = tempfile::tempdir().unwrap();
    let tor = dir.path().join("tor");
    let service = CourierService::new(tor.to_str().unwrap().to_owned(), None, 0, None);
    service.block_network();
    assert!(service.network_blocked());
    service.warm_up().unwrap();
    assert!(!tor.exists() && !service.network_ready());

    // Un texte refusé ne débloque rien ; des ponts acceptés, si.
    assert!(service.set_bridges("pas un pont".to_owned()).is_err());
    assert!(service.network_blocked());
    assert_eq!(service.set_bridges(A.to_owned()).unwrap(), 1);
    assert!(!service.network_blocked());
    service.warm_up().unwrap();
    assert!(tor.exists());
}

/// Ponts obfs4 : acceptés seulement si leur programme est livré, sous leur forme exacte, sans mélange avec
/// des ponts simples (Tor choisirait, et un pont simple ne déguise rien).
#[test]
fn obfs4_bridges_need_their_program() {
    let line = format!(
        "obfs4 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 cert={} iat-mode=0",
        "A".repeat(70)
    );
    let dir = tempfile::tempdir().unwrap();
    let tor = dir.path().to_str().unwrap().to_owned();
    let without = CourierService::new(tor.clone(), None, 0, None);
    assert!(matches!(
        without.set_bridges(line.clone()),
        Err(MessengerError::InvalidInput)
    ));
    assert_eq!(without.bridge_count(), 0);

    let with = CourierService::new(tor, None, 0, Some("/absent/libpm_obfs4.so".to_owned()));
    assert_eq!(with.set_bridges(line.clone()).unwrap(), 1);
    assert!(with.set_bridges(format!("{line}\n{A}")).is_err());
    assert!(with.set_bridges(line.replace("iat-mode=0", "")).is_err());
    assert!(
        with.set_bridges(line.replace("obfs4", "snowflake"))
            .is_err()
    );
    assert_eq!(with.bridge_count(), 1);
}
