//! Règles anti-compromission A1 et A2 (CLAUDE.md §1 bis) : les types secrets ne sont ni affichables ni
//! sérialisables, s'effacent à la destruction, et seules des clés publiques sortent de l'appareil.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::bundle::PublicKeyBundle;
use pm_core::secrets::{AuthKey, DeviceSecret, Identity, Passphrase, QueueKey, StorageKey};
use pm_core::session::Client;

/// Échoue **à la compilation** si `$t` implémente `$tr` (ambiguïté de résolution de trait).
macro_rules! assert_not_impl {
    ($t:ty, $tr:path) => {{
        trait AmbiguousIfImpl<A> {
            fn some_item() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        struct Invalid;
        impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
        let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        let _ = Invalid;
    }};
}

macro_rules! assert_secret_type {
    ($($t:ty),+) => {$(
        assert_not_impl!($t, std::fmt::Debug);
        assert_not_impl!($t, std::fmt::Display);
        assert_not_impl!($t, serde::Serialize);
        assert_zeroize::<$t>();
    )+};
}

fn assert_zeroize<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn secret_types_are_neither_printable_nor_serializable_and_zeroize_on_drop() {
    assert_secret_type!(
        Passphrase,
        DeviceSecret,
        StorageKey,
        QueueKey,
        Identity,
        AuthKey
    );
}

#[test]
fn caller_copy_of_device_secret_is_wiped() {
    let mut bytes = [0xA5u8; 32];
    let _secret = DeviceSecret::from_bytes(&mut bytes);
    assert_eq!(bytes, [0u8; 32]);
}

#[test]
fn passphrase_is_bounded() {
    assert!(matches!(Passphrase::new(b""), Err(Error::InvalidParams)));
    assert!(Passphrase::new(&[b'a'; 1024]).is_ok());
    assert!(Passphrase::new(&[b'a'; 1025]).is_err());
}

/// Règle A2 : le bundle qui quitte l'appareil ne contient que des clés publiques.
#[test]
fn public_key_bundle_never_contains_the_identity_private_key() {
    let pair = IdentityKeyPair::generate(&mut rand::rng());
    let private = pair.private_key().serialize();
    let public = pair.identity_key().serialize();
    let mut client = Client::new(&Identity::from(pair)).unwrap();
    for _ in 0..5 {
        let bundle = client.prekey_bundle().unwrap();
        let bytes = bundle.as_bytes();
        assert!(!bytes.windows(private.len()).any(|w| w == &private[..]));
        // C'est bien la clé publique d'identité qui y figure.
        assert!(bytes.windows(public.len()).any(|w| w == &public[..]));
        assert_eq!(PublicKeyBundle::decode(bytes).unwrap(), bundle);
    }
}

#[test]
fn public_key_bundle_decoding_is_strict() {
    let mut client = Client::new(&Identity::generate().unwrap()).unwrap();
    let bytes = client.prekey_bundle().unwrap().as_bytes().to_vec();
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(PublicKeyBundle::decode(&longer).is_err());
    assert!(PublicKeyBundle::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(PublicKeyBundle::decode(&[]).is_err());
}
