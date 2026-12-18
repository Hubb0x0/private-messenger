//! Tests du format de message applicatif : taille fixe, version, décodage strict.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::message::{APP_MESSAGE_LEN, AppMessage, Body, MAX_TEXT_LEN, MessageId};
use pm_core::session::{Client, ContactId};

fn id(b: u8) -> MessageId {
    MessageId::from_bytes([b; 16])
}

fn samples() -> Vec<AppMessage> {
    vec![
        AppMessage::new(id(1), None, 0, Body::Text("bonjour".into())).unwrap(),
        AppMessage::new(id(2), Some(id(1)), 3600, Body::Text("réponse é ✓".into())).unwrap(),
        AppMessage::new(
            id(3),
            None,
            0,
            Body::Edit {
                target: id(1),
                text: "corrigé".into(),
            },
        )
        .unwrap(),
        AppMessage::new(id(4), None, 0, Body::Delete { target: id(1) }).unwrap(),
        AppMessage::new(id(5), None, 0, Body::Receipt { target: id(2) }).unwrap(),
        AppMessage::new(id(6), None, 0, Body::SetEphemeral { seconds: 300 }).unwrap(),
        AppMessage::new(id(7), None, 0, Body::SetEphemeral { seconds: 0 }).unwrap(),
        AppMessage::new(id(8), None, 0, Body::Noise).unwrap(),
        AppMessage::new(id(9), None, 2_419_200, Body::Text("x".repeat(MAX_TEXT_LEN))).unwrap(),
    ]
}

#[test]
fn roundtrip_every_kind_and_fixed_size() {
    for m in samples() {
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), APP_MESSAGE_LEN);
        assert_eq!(AppMessage::decode(&bytes).unwrap(), m);
    }
}

#[test]
fn constructor_validates() {
    assert!(AppMessage::new(id(1), None, 0, Body::Text(String::new())).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::Text("x".repeat(MAX_TEXT_LEN + 1))).is_err());
    assert!(AppMessage::new(id(1), None, 299, Body::Text("x".into())).is_err());
    assert!(AppMessage::new(id(1), None, 2_419_201, Body::Text("x".into())).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::SetEphemeral { seconds: 10 }).is_err());
    assert!(
        AppMessage::new(
            id(1),
            None,
            0,
            Body::Edit {
                target: id(2),
                text: String::new()
            }
        )
        .is_err()
    );
}

#[test]
fn random_ids_differ() {
    assert_ne!(MessageId::random().unwrap(), MessageId::random().unwrap());
}

fn valid() -> Vec<u8> {
    AppMessage::new(id(1), None, 0, Body::Text("abc".into()))
        .unwrap()
        .encode()
        .unwrap()
        .to_vec()
}

fn rejected(bytes: &[u8]) -> bool {
    matches!(AppMessage::decode(bytes), Err(Error::Malformed))
}

#[test]
fn strict_decoding_rejects_every_violation() {
    let v = valid();
    assert!(AppMessage::decode(&v).is_ok());

    assert!(rejected(&v[..APP_MESSAGE_LEN - 1]));
    let mut longer = v.clone();
    longer.push(0);
    assert!(rejected(&longer));
    assert!(rejected(&[]));

    let mut m = v.clone();
    m[0] = 2; // version inconnue
    assert!(rejected(&m));
    for kind in [0u8, 2, 8, 255] {
        let mut m = v.clone();
        m[1] = kind; // type inconnu ou pièce jointe (non encore supportée)
        assert!(rejected(&m), "type {kind}");
    }
    let mut m = v.clone();
    m[2] = 0b10; // drapeau inconnu
    assert!(rejected(&m));
    let mut m = v.clone();
    m[3] = 1; // octet réservé
    assert!(rejected(&m));
    let mut m = v.clone();
    m[20] = 1; // reply_to non nul sans drapeau
    assert!(rejected(&m));
    let mut m = v.clone();
    m[36..40].copy_from_slice(&10u32.to_be_bytes()); // expiration hors bornes
    assert!(rejected(&m));
    let mut m = v.clone();
    m[40..42].copy_from_slice(&u16::MAX.to_be_bytes()); // longueur de charge démesurée
    assert!(rejected(&m));
    let mut m = v.clone();
    m[40..42].copy_from_slice(&0u16.to_be_bytes()); // texte vide
    assert!(rejected(&m));
    let mut m = v.clone();
    m[42] = 0xff; // UTF-8 invalide
    assert!(rejected(&m));
    let mut m = v.clone();
    m[APP_MESSAGE_LEN - 1] = 1; // padding non nul
    assert!(rejected(&m));
    let mut m = v.clone();
    m[45] = b'!'; // octet juste après la charge (padding) non nul
    assert!(rejected(&m));
}

#[test]
fn noise_must_have_empty_payload() {
    let mut m = AppMessage::new(id(8), None, 0, Body::Noise)
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    m[40..42].copy_from_slice(&1u16.to_be_bytes());
    m[42] = 0;
    assert!(rejected(&m));
}

#[test]
fn encrypted_messages_have_identical_sizes_regardless_of_content() {
    let mut rng = rand::rng();
    let mut alice = Client::new(&IdentityKeyPair::generate(&mut rng).into()).unwrap();
    let mut bob = Client::new(&IdentityKeyPair::generate(&mut rng).into()).unwrap();
    let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    alice
        .start_session(&b, &bob.prekey_bundle().unwrap())
        .unwrap();
    let c = alice.encrypt(&b, &samples()[0].encode().unwrap()).unwrap();
    bob.decrypt(&a, &c).unwrap();
    let r = bob.encrypt(&a, &samples()[7].encode().unwrap()).unwrap();
    alice.decrypt(&b, &r).unwrap();

    let sizes: Vec<usize> = samples()
        .iter()
        .map(|m| alice.encrypt(&b, &m.encode().unwrap()).unwrap().len())
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");
}
