//! Tests du coffre local : identité, chiffrement SQLCipher, dérivation de clé à deux facteurs.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::secrets::Identity;
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::{Client, ContactId};
use pm_core::store::{PARAMS_FILE, Store, VaultParams};

/// Paramètres faibles réservés aux tests (rapidité) ; l'application utilise `KdfParams::default()`.
fn fast() -> KdfParams {
    KdfParams::new(256, 1, 1).unwrap()
}

#[test]
fn create_then_open_returns_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes(&mut [7; 32]);
    let created = Store::create(
        dir.path(),
        &Passphrase::new(b"phrase de passe").unwrap(),
        &device,
        fast(),
    )
    .unwrap();
    let id1 = created.identity().unwrap();
    drop(created);

    let opened = Store::open(
        dir.path(),
        &Passphrase::new(b"phrase de passe").unwrap(),
        &device,
    )
    .unwrap();
    let id2 = opened.identity().unwrap();
    assert_eq!(id1.public_key().unwrap(), id2.public_key().unwrap());
    // La partie privée relue correspond bien à la clé publique : une session ouverte vers l'identité
    // relue se déchiffre (les octets privés, eux, ne sortent jamais du crate).
    let mut alice = Client::new(&id2).unwrap();
    let mut bob = Client::new(&Identity::generate().unwrap()).unwrap();
    let (a, b) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    bob.start_session(&a, &alice.prekey_bundle().unwrap())
        .unwrap();
    let wire = bob.encrypt(&a, b"ok").unwrap();
    assert_eq!(alice.decrypt(&b, &wire).unwrap(), b"ok");
}

#[test]
fn two_vaults_have_different_identities() {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let device = DeviceSecret::from_bytes(&mut [1; 32]);
    let a = Store::create(d1.path(), &Passphrase::new(b"x").unwrap(), &device, fast()).unwrap();
    let b = Store::create(d2.path(), &Passphrase::new(b"x").unwrap(), &device, fast()).unwrap();
    assert_ne!(
        a.identity().unwrap().public_key().unwrap(),
        b.identity().unwrap().public_key().unwrap()
    );
}

#[test]
fn wrong_passphrase_and_wrong_device_give_same_generic_error() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes(&mut [3; 32]);
    drop(
        Store::create(
            dir.path(),
            &Passphrase::new(b"bonne").unwrap(),
            &device,
            fast(),
        )
        .unwrap(),
    );

    let e1 = Store::open(dir.path(), &Passphrase::new(b"mauvaise").unwrap(), &device).unwrap_err();
    let e2 = Store::open(
        dir.path(),
        &Passphrase::new(b"bonne").unwrap(),
        &DeviceSecret::from_bytes(&mut [4; 32]),
    )
    .unwrap_err();
    assert!(matches!(e1, Error::WrongCredentials));
    assert!(matches!(e2, Error::WrongCredentials));
    // Aucun oracle : le message est identique quel que soit le facteur erroné.
    assert_eq!(e1.to_string(), e2.to_string());
}

#[test]
fn database_file_is_not_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes(&mut [9; 32]);
    let store = Store::create(
        dir.path(),
        &Passphrase::new(b"pp").unwrap(),
        &device,
        fast(),
    )
    .unwrap();
    let public = store.identity().unwrap().public_key().unwrap().serialize();
    drop(store);

    let mut found_db = false;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        if path.file_name().unwrap() == PARAMS_FILE {
            continue;
        }
        found_db = true;
        assert!(
            !bytes.starts_with(b"SQLite format 3\0"),
            "{path:?} en clair"
        );
        assert!(
            !bytes.windows(public.len()).any(|w| w == &public[..]),
            "clé publique en clair dans {path:?}"
        );
    }
    assert!(found_db);
}

#[test]
fn create_refuses_existing_vault() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes(&mut [2; 32]);
    drop(
        Store::create(
            dir.path(),
            &Passphrase::new(b"pp").unwrap(),
            &device,
            fast(),
        )
        .unwrap(),
    );
    let err = Store::create(
        dir.path(),
        &Passphrase::new(b"pp").unwrap(),
        &device,
        fast(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::AlreadyExists));
}

#[test]
fn open_missing_vault_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let err = Store::open(
        dir.path(),
        &Passphrase::new(b"pp").unwrap(),
        &DeviceSecret::from_bytes(&mut [0; 32]),
    )
    .unwrap_err();
    assert!(matches!(err, Error::NotFound));
}

#[test]
fn corrupted_params_file_is_rejected_without_panic() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes(&mut [5; 32]);
    drop(
        Store::create(
            dir.path(),
            &Passphrase::new(b"pp").unwrap(),
            &device,
            fast(),
        )
        .unwrap(),
    );
    let params_path = dir.path().join(PARAMS_FILE);
    let original = std::fs::read(&params_path).unwrap();

    // Tronqué.
    std::fs::write(&params_path, &original[..10]).unwrap();
    assert!(matches!(
        Store::open(dir.path(), &Passphrase::new(b"pp").unwrap(), &device),
        Err(Error::InvalidParams)
    ));
    // Paramètre mémoire démesuré (déni de service) : rejeté avant toute dérivation.
    let mut huge = original.clone();
    huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    std::fs::write(&params_path, &huge).unwrap();
    assert!(matches!(
        Store::open(dir.path(), &Passphrase::new(b"pp").unwrap(), &device),
        Err(Error::InvalidParams)
    ));
}

#[test]
fn vault_params_roundtrip_and_strict_parsing() {
    let params = VaultParams::new(fast(), [0xAB; 16]);
    let bytes = params.to_bytes();
    assert_eq!(bytes.len(), 32);
    assert_eq!(VaultParams::parse(&bytes).unwrap(), params);

    let mut bad_magic = bytes;
    bad_magic[0] ^= 1;
    assert!(VaultParams::parse(&bad_magic).is_err());

    let mut bad_version = bytes;
    bad_version[4] = 99;
    assert!(VaultParams::parse(&bad_version).is_err());

    let mut bad_reserved = bytes;
    bad_reserved[6] = 1;
    assert!(VaultParams::parse(&bad_reserved).is_err());

    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(VaultParams::parse(&longer).is_err());
    assert!(VaultParams::parse(&[]).is_err());
}
