//! Tâche 24 : signature des releases et journal de transparence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use pm_release::{Error, Log, Manifest, ReleaseSigningKey, ReleaseVerifyingKey};

const SUMS_1: &str = "\
eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  pm-relay-x86_64-linux
e322a6e1f69f41c6ea26787b9536710bcaad8346e624211832b767dd3c4dc8e7  private-messenger-unsigned.apk
";
const SUMS_2: &str = "\
d16552a208b968150e13c946ae9e6c9c919d284c68d190516a49e94c1e9ee51c  private-messenger-unsigned.apk
";

fn key(seed: u8) -> ReleaseSigningKey {
    ReleaseSigningKey::from_seed(&mut [seed; 32])
}

/// Journal de deux releases signé par la clé 1.
fn two_releases() -> (ReleaseVerifyingKey, String) {
    let k = key(1);
    let pk = k.verifying_key();
    let mut text = String::new();
    let log = Log::parse(&text, &pk).unwrap();
    text.push_str(&log.append(&k, "0.1.0", SUMS_1.as_bytes()).unwrap());
    let log = Log::parse(&text, &pk).unwrap();
    text.push_str(&log.append(&k, "0.2.0", SUMS_2.as_bytes()).unwrap());
    (pk, text)
}

#[test]
fn a_signed_release_is_found_in_the_log_and_verified() {
    let (pk, text) = two_releases();
    let log = Log::parse(&text, &pk).unwrap();
    assert_eq!(log.len(), 2);
    let manifest = log.verify_release("0.1.0", SUMS_1.as_bytes()).unwrap();
    assert_eq!(manifest.entries().len(), 2);
    assert_eq!(manifest.entries()[0].1, "pm-relay-x86_64-linux");
    log.verify_release("0.2.0", SUMS_2.as_bytes()).unwrap();
}

#[test]
fn a_release_absent_from_the_log_or_with_other_hashes_is_refused() {
    let (pk, text) = two_releases();
    let log = Log::parse(&text, &pk).unwrap();
    // Version ciblée qui n'a jamais été publiée dans le journal.
    assert!(matches!(
        log.verify_release("0.3.0", SUMS_1.as_bytes()),
        Err(Error::NotInLog)
    ));
    // Binaire différent pour une version publiée (mise à jour piégée envoyée à une cible).
    let other = SUMS_1.replace("eb92", "eb93");
    assert!(matches!(
        log.verify_release("0.1.0", other.as_bytes()),
        Err(Error::ManifestMismatch)
    ));
}

#[test]
fn any_change_to_the_log_is_detected() {
    let (pk, text) = two_releases();
    let lines: Vec<&str> = text.lines().collect();
    // Entrée retirée, entrées échangées, entrée modifiée, entrée dupliquée, clé différente.
    let removed = format!("{}\n", lines[1]);
    let swapped = format!("{}\n{}\n", lines[1], lines[0]);
    let modified = text.replace("0.2.0", "0.2.1");
    let duplicated = format!("{text}{}\n", lines[1]);
    for bad in [removed, swapped, modified, duplicated] {
        assert!(
            Log::parse(&bad, &pk).is_err(),
            "journal modifié accepté : {bad}"
        );
    }
    assert!(matches!(
        Log::parse(&text, &key(2).verifying_key()),
        Err(Error::BadSignature)
    ));
}

#[test]
fn a_version_cannot_be_published_twice() {
    let (pk, text) = two_releases();
    let log = Log::parse(&text, &pk).unwrap();
    assert!(matches!(
        log.append(&key(1), "0.1.0", SUMS_2.as_bytes()),
        Err(Error::DuplicateVersion)
    ));
}

#[test]
fn appending_with_another_key_is_refused() {
    let (pk, text) = two_releases();
    let log = Log::parse(&text, &pk).unwrap();
    assert!(matches!(
        log.append(&key(2), "0.3.0", SUMS_2.as_bytes()),
        Err(Error::WrongKey)
    ));
}

#[test]
fn a_rewritten_history_does_not_extend_the_old_log() {
    let (pk, text) = two_releases();
    let old = Log::parse(&text, &pk).unwrap();
    let k = key(1);
    // Ajout honnête : le nouveau journal prolonge l'ancien.
    let grown = format!(
        "{text}{}",
        old.append(&k, "0.3.0", SUMS_2.as_bytes()).unwrap()
    );
    assert!(Log::parse(&grown, &pk).unwrap().extends(&old));
    // Histoire réécrite par l'éditeur (même clé) : un témoin qui a gardé l'ancien journal le voit.
    let mut forged = String::new();
    let empty = Log::parse("", &pk).unwrap();
    forged.push_str(&empty.append(&k, "0.1.0", SUMS_2.as_bytes()).unwrap());
    let forged = Log::parse(&forged, &pk).unwrap();
    assert!(!forged.extends(&old));
    assert!(!empty.extends(&old));
    assert!(old.extends(&empty));
}

#[test]
fn manifests_and_log_lines_are_parsed_strictly() {
    for bad in [
        "",
        "EB9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  a\n",
        "eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e a\n",
        "eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  ../a\n",
        "eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  a",
        "eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  a\n\
         eb9252c704d24d5bb069a9bfeea587f9aca9773cc53d359e70565bbe7ac7650e  a\n",
    ] {
        assert!(
            Manifest::parse(bad.as_bytes()).is_err(),
            "manifeste accepté : {bad:?}"
        );
    }
    let (pk, text) = two_releases();
    for bad in [
        text.replace(' ', "  "),
        text.replace('\n', "\r\n"),
        text.trim_end().to_owned(),
        text.to_uppercase(),
        format!("{text}\n"),
    ] {
        assert!(
            Log::parse(&bad, &pk).is_err(),
            "journal non canonique accepté"
        );
    }
    assert!(matches!(
        Log::parse("", &pk)
            .unwrap()
            .append(&key(1), "0.1.0 bis", SUMS_1.as_bytes()),
        Err(Error::Format)
    ));
}

#[test]
fn keys_roundtrip_through_their_text_form_only_for_the_public_part() {
    let k = key(7);
    let pk = k.verifying_key();
    let text = pk.to_hex();
    assert_eq!(ReleaseVerifyingKey::from_hex(&text).unwrap(), pk);
    assert!(ReleaseVerifyingKey::from_hex(&text.to_uppercase()).is_err());
    assert!(ReleaseVerifyingKey::from_hex(&text[2..]).is_err());
}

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

/// Règle A1 : la clé de signature n'est ni affichable, ni clonable ; elle s'efface, et la graine de
/// l'appelant aussi.
#[test]
fn the_signing_key_is_neither_printable_nor_copyable() {
    assert_not_impl!(ReleaseSigningKey, std::fmt::Debug);
    assert_not_impl!(ReleaseSigningKey, std::fmt::Display);
    assert_not_impl!(ReleaseSigningKey, Clone);
    assert_zeroize_on_drop::<ReleaseSigningKey>();
    let mut seed = [9u8; 32];
    let _k = ReleaseSigningKey::from_seed(&mut seed);
    assert_eq!(seed, [0u8; 32]);
}

/// Deux journaux valides de la même clé, raboutés : chaque ligne est bien signée et numérotée, seul
/// le chaînage révèle la manipulation.
#[test]
fn spliced_logs_signed_with_the_same_key_are_refused() {
    let k = key(1);
    let pk = k.verifying_key();
    let (_, honest) = two_releases();
    let empty = Log::parse("", &pk).unwrap();
    let mut other = empty.append(&k, "0.0.9", SUMS_2.as_bytes()).unwrap();
    let first = Log::parse(&other, &pk).unwrap();
    other.push_str(&first.append(&k, "0.2.0", SUMS_1.as_bytes()).unwrap());
    let spliced = format!(
        "{}\n{}\n",
        honest.lines().next().unwrap(),
        other.lines().nth(1).unwrap()
    );
    assert!(matches!(Log::parse(&spliced, &pk), Err(Error::BrokenChain)));
}
