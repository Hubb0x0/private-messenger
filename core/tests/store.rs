//! Tests du coffre local : identité, chiffrement SQLCipher, dérivation de clé à deux facteurs.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_core::Error;
use pm_core::keys::{DeviceSecret, KdfParams};
use pm_core::store::{PARAMS_FILE, Store, VaultParams};

/// Paramètres faibles réservés aux tests (rapidité) ; l'application utilise `KdfParams::default()`.
fn fast() -> KdfParams {
    KdfParams::new(256, 1, 1).unwrap()
}

#[test]
fn create_then_open_returns_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes([7; 32]);
    let created = Store::create(dir.path(), b"phrase de passe", &device, fast()).unwrap();
    let id1 = created.identity_key_pair().unwrap();
    drop(created);

    let opened = Store::open(dir.path(), b"phrase de passe", &device).unwrap();
    let id2 = opened.identity_key_pair().unwrap();
    assert_eq!(id1.public_key(), id2.public_key());
    assert_eq!(id1.private_key().serialize(), id2.private_key().serialize());
}

#[test]
fn two_vaults_have_different_identities() {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let device = DeviceSecret::from_bytes([1; 32]);
    let a = Store::create(d1.path(), b"x", &device, fast()).unwrap();
    let b = Store::create(d2.path(), b"x", &device, fast()).unwrap();
    assert_ne!(
        a.identity_key_pair().unwrap().public_key(),
        b.identity_key_pair().unwrap().public_key()
    );
}

#[test]
fn wrong_passphrase_and_wrong_device_give_same_generic_error() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes([3; 32]);
    drop(Store::create(dir.path(), b"bonne", &device, fast()).unwrap());

    let e1 = Store::open(dir.path(), b"mauvaise", &device).unwrap_err();
    let e2 = Store::open(dir.path(), b"bonne", &DeviceSecret::from_bytes([4; 32])).unwrap_err();
    assert!(matches!(e1, Error::WrongCredentials));
    assert!(matches!(e2, Error::WrongCredentials));
    // Aucun oracle : le message est identique quel que soit le facteur erroné.
    assert_eq!(e1.to_string(), e2.to_string());
}

#[test]
fn database_file_is_not_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes([9; 32]);
    let store = Store::create(dir.path(), b"pp", &device, fast()).unwrap();
    let public = store.identity_key_pair().unwrap().public_key().serialize();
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
    let device = DeviceSecret::from_bytes([2; 32]);
    drop(Store::create(dir.path(), b"pp", &device, fast()).unwrap());
    let err = Store::create(dir.path(), b"pp", &device, fast()).unwrap_err();
    assert!(matches!(err, Error::AlreadyExists));
}

#[test]
fn open_missing_vault_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let err = Store::open(dir.path(), b"pp", &DeviceSecret::from_bytes([0; 32])).unwrap_err();
    assert!(matches!(err, Error::NotFound));
}

#[test]
fn corrupted_params_file_is_rejected_without_panic() {
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceSecret::from_bytes([5; 32]);
    drop(Store::create(dir.path(), b"pp", &device, fast()).unwrap());
    let params_path = dir.path().join(PARAMS_FILE);
    let original = std::fs::read(&params_path).unwrap();

    // Tronqué.
    std::fs::write(&params_path, &original[..10]).unwrap();
    assert!(matches!(
        Store::open(dir.path(), b"pp", &device),
        Err(Error::InvalidParams)
    ));
    // Paramètre mémoire démesuré (déni de service) : rejeté avant toute dérivation.
    let mut huge = original.clone();
    huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    std::fs::write(&params_path, &huge).unwrap();
    assert!(matches!(
        Store::open(dir.path(), b"pp", &device),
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
