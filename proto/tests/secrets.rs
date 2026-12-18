//! Règle anti-compromission A1 : les types secrets du protocole ne sont ni affichables ni
//! sérialisables, s'effacent à la destruction et ne laissent pas de copie de leur graine.

// Tests : un échec doit interrompre le test.
#![allow(clippy::unwrap_used)]

use pm_proto::secrets::AuthKey;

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

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn auth_key_is_neither_printable_nor_serializable() {
    assert_not_impl!(AuthKey, std::fmt::Debug);
    assert_not_impl!(AuthKey, std::fmt::Display);
    assert_not_impl!(AuthKey, serde::Serialize);
    assert_zeroize_on_drop::<AuthKey>();
}

#[test]
fn auth_key_seed_is_wiped_from_caller_memory() {
    let mut seed = [0x5Au8; 32];
    let key = AuthKey::from_seed(&mut seed);
    assert_eq!(seed, [0u8; 32]);
    // La partie publique reste utilisable.
    assert_ne!(key.public(), [0u8; 32]);
}
