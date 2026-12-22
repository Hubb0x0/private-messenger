//! Coffre à deux emplacements : même forme avec ou sans second coffre (module « coffre leurre »).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use std::path::Path;
use std::time::SystemTime;

use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::slots::{HEADER_FILE, PAGE, SLOT_FILES, Slot, create, open};
use pm_core::store::Store;

/// Capacité des tests : 1 Mio par emplacement.
const PAGES: u32 = 256;

fn fast() -> KdfParams {
    KdfParams::new(256, 1, 1).unwrap()
}
fn device() -> DeviceSecret {
    DeviceSecret::from_bytes(&mut [7; 32])
}
fn pass(b: &[u8]) -> Passphrase {
    Passphrase::new(b).unwrap()
}
fn new(dir: &Path, second: Option<&[u8]>) -> (Store, Slot) {
    let second = second.map(pass);
    create(
        dir,
        &pass(b"premier"),
        second.as_ref(),
        &device(),
        fast(),
        PAGES,
    )
    .unwrap()
}
fn shape(dir: &Path) -> Vec<(String, u64, SystemTime)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let m = e.metadata().unwrap();
            (
                e.file_name().into_string().unwrap(),
                m.len(),
                m.modified().unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn both_vaults_open_with_their_own_passphrase_and_are_unrelated() {
    let d = tempfile::tempdir().unwrap();
    let (a, slot_a) = new(d.path(), Some(b"second"));
    let id_a = a.identity().unwrap().public_key().unwrap();
    a.set_pref("x", Some("premier")).unwrap();
    drop(a);
    let (b, slot_b) = open(d.path(), &pass(b"second"), &device()).unwrap();
    assert_ne!(slot_a, slot_b);
    assert_ne!(b.identity().unwrap().public_key().unwrap(), id_a);
    assert_eq!(b.pref("x").unwrap(), None);
    b.set_pref("x", Some("second")).unwrap();
    drop(b);
    // Se servir du second ne change rien au premier.
    let (a, again) = open(d.path(), &pass(b"premier"), &device()).unwrap();
    assert_eq!(again, slot_a);
    assert_eq!(a.identity().unwrap().public_key().unwrap(), id_a);
    assert_eq!(a.pref("x").unwrap().as_deref(), Some("premier"));
}

#[test]
fn opening_one_vault_leaves_every_byte_of_the_other_unchanged() {
    let d = tempfile::tempdir().unwrap();
    let (a, slot) = new(d.path(), Some(b"second"));
    drop(a);
    let path = d.path().join(SLOT_FILES[slot.index()]);
    let before = std::fs::read(&path).unwrap();
    let (b, _) = open(d.path(), &pass(b"second"), &device()).unwrap();
    for i in 0..50 {
        b.set_pref(&format!("p{i}"), Some(&"v".repeat(900)))
            .unwrap();
    }
    drop(b);
    assert!(open(d.path(), &pass(b"faux"), &device()).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn wrong_passphrase_is_the_same_error_with_or_without_a_second_vault() {
    for second in [None, Some(&b"second"[..])] {
        let d = tempfile::tempdir().unwrap();
        drop(new(d.path(), second));
        let e = open(d.path(), &pass(b"faux"), &device()).unwrap_err();
        assert!(matches!(e, Error::WrongCredentials));
    }
}

#[test]
fn the_two_passphrases_must_differ_and_nothing_is_left_behind() {
    let d = tempfile::tempdir().unwrap();
    let same = pass(b"premier");
    let r = create(d.path(), &same, Some(&same), &device(), fast(), PAGES);
    assert!(matches!(r, Err(Error::InvalidParams)));
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn creation_refuses_to_replace_an_existing_vault() {
    let d = tempfile::tempdir().unwrap();
    drop(new(d.path(), None));
    let before = std::fs::read(d.path().join(SLOT_FILES[0])).unwrap();
    let r = create(d.path(), &pass(b"autre"), None, &device(), fast(), PAGES);
    assert!(matches!(r, Err(Error::AlreadyExists)));
    assert_eq!(std::fs::read(d.path().join(SLOT_FILES[0])).unwrap(), before);
}

#[test]
fn files_keep_the_same_names_sizes_and_dates_in_every_case() {
    let expected = |d: &Path| {
        let s = shape(d);
        let names: Vec<_> = s.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, [SLOT_FILES[0], SLOT_FILES[1], HEADER_FILE]);
        assert!(s.iter().all(|f| f.2 == SystemTime::UNIX_EPOCH), "{s:?}");
        assert_eq!(s[0].1, u64::from(PAGES) * PAGE);
        assert_eq!(s[0].1, s[1].1);
        s
    };
    let mut seen = Vec::new();
    for second in [None, Some(&b"second"[..])] {
        let d = tempfile::tempdir().unwrap();
        let (a, _) = new(d.path(), second);
        // Utilisation : écritures, effacements ; l'application tuée ne ferme pas la base.
        for i in 0..60 {
            a.set_pref(&format!("p{i}"), Some(&"v".repeat(1000)))
                .unwrap();
        }
        for i in 0..60 {
            a.set_pref(&format!("p{i}"), None).unwrap();
        }
        a.settle();
        seen.push(expected(d.path()));
        drop(a);
        seen.push(expected(d.path()));
        let _ = open(d.path(), &pass(b"faux"), &device());
        seen.push(expected(d.path()));
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn a_full_vault_refuses_the_write_keeps_its_size_and_stays_usable() {
    let d = tempfile::tempdir().unwrap();
    let (a, slot) = new(d.path(), None);
    let mut n = 0;
    while a
        .set_pref(&format!("p{n}"), Some(&"v".repeat(1000)))
        .is_ok()
    {
        n += 1;
        assert!(n < 2000);
    }
    assert!(n > 100, "{n}");
    assert_eq!(a.free_bytes().unwrap() / PAGE, 0);
    let len = |s: usize| {
        std::fs::metadata(d.path().join(SLOT_FILES[s]))
            .unwrap()
            .len()
    };
    assert_eq!(len(slot.index()), len(1 - slot.index()));
    a.set_pref("p0", None).unwrap();
    a.set_pref("p1", None).unwrap();
    a.set_pref("p2", None).unwrap();
    a.set_pref("p3", None).unwrap();
    a.set_pref("petit", Some("ok")).unwrap();
    drop(a);
    let (a, _) = open(d.path(), &pass(b"premier"), &device()).unwrap();
    assert_eq!(a.pref("petit").unwrap().as_deref(), Some("ok"));
}

#[test]
fn the_first_vault_lands_in_either_slot() {
    let mut seen = [0usize; 2];
    for _ in 0..24 {
        let d = tempfile::tempdir().unwrap();
        seen[new(d.path(), None).1.index()] += 1;
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

/// Chaque coffre naît avec ses propres valeurs tirées au sort, le second comme le premier.
#[test]
fn both_vaults_are_born_with_their_own_random_marks_and_epochs() {
    use pm_core::slots::{COURIER_PREF, EPOCH_KEY_PREF, EPOCH_PREF, EPOCH_START, secret_pref};
    let d = tempfile::tempdir().unwrap();
    drop(new(d.path(), Some(b"second")));
    let read = |p: &[u8]| {
        let (s, _) = open(d.path(), &pass(p), &device()).unwrap();
        let epoch: u64 = s.pref(EPOCH_PREF).unwrap().unwrap().parse().unwrap();
        let marks = [COURIER_PREF, EPOCH_KEY_PREF].map(|n| *secret_pref(&s, n).unwrap());
        (epoch, marks)
    };
    let (a, b) = (read(b"premier"), read(b"second"));
    assert_eq!(EPOCH_START, 4_294_967_296, "valeur figée");
    assert!(a.0 >= EPOCH_START && b.0 >= EPOCH_START && a.0 != b.0);
    let mut all = [a.1, b.1].concat();
    all.push([0; 32]);
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 5, "tous différents, aucun nul");
    assert_eq!(read(b"premier"), a);
}

#[test]
fn an_altered_mark_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    let (s, _) = new(d.path(), None);
    let get = |v: Option<&str>| {
        s.set_pref("vault.courier", v).unwrap();
        pm_core::slots::secret_pref(&s, "vault.courier")
    };
    let good = "0a".repeat(32);
    assert_eq!(*get(Some(&good)).unwrap(), [10; 32]);
    for bad in [
        None,
        Some(&good[..62]),
        Some(&good.replace('a', "z")),
        Some(&"é".repeat(32)),
    ] {
        assert!(matches!(get(bad), Err(Error::Corrupted)), "{bad:?}");
    }
}

#[test]
fn a_damaged_header_or_slot_is_an_error_never_a_panic() {
    let d = tempfile::tempdir().unwrap();
    drop(new(d.path(), None));
    let h = d.path().join(HEADER_FILE);
    let good = std::fs::read(&h).unwrap();
    for i in 0..16 {
        let mut bad = good.clone();
        bad[i] ^= 0xff;
        std::fs::write(&h, &bad).unwrap();
        assert!(open(d.path(), &pass(b"premier"), &device()).is_err(), "{i}");
    }
    std::fs::write(&h, &good[..good.len() - 1]).unwrap();
    assert!(open(d.path(), &pass(b"premier"), &device()).is_err());
    std::fs::write(&h, &good).unwrap();
    assert!(open(d.path(), &pass(b"premier"), &device()).is_ok());
}

/// Le sel de chaque emplacement est tiré au sort et compte vraiment dans la clé.
#[test]
fn each_slot_has_its_own_random_salt_and_the_key_depends_on_it() {
    let salts = |dir: &Path| -> [Vec<u8>; 2] {
        let h = std::fs::read(dir.join(HEADER_FILE)).unwrap();
        [h[16..32].to_vec(), h[32..48].to_vec()]
    };
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (s, slot) = new(d.path(), None);
    drop(s);
    drop(new(e.path(), None));
    let mut all = [salts(d.path()), salts(e.path())].concat();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 4);

    let h = d.path().join(HEADER_FILE);
    let good = std::fs::read(&h).unwrap();
    let mut bad = good.clone();
    bad[16 + 16 * slot.index()] ^= 1;
    std::fs::write(&h, &bad).unwrap();
    assert!(matches!(
        open(d.path(), &pass(b"premier"), &device()),
        Err(Error::WrongCredentials)
    ));
    // Le sel de l'autre emplacement ne change rien pour celui-ci.
    let mut other = good;
    other[16 + 16 * (1 - slot.index())] ^= 1;
    std::fs::write(&h, &other).unwrap();
    assert!(open(d.path(), &pass(b"premier"), &device()).is_ok());
}

#[test]
fn a_vault_exists_once_created() {
    let d = tempfile::tempdir().unwrap();
    assert!(!pm_core::slots::exists(d.path()));
    drop(new(d.path(), None));
    assert!(pm_core::slots::exists(d.path()));
}

#[test]
fn a_sealed_epoch_is_read_only_by_its_own_vault() {
    use pm_core::slots::{EPOCH_ENTRY, seal_epoch, unseal_epoch};
    let d = tempfile::tempdir().unwrap();
    let (a, _) = new(d.path(), Some(b"second"));
    let (b, _) = open(d.path(), &pass(b"second"), &device()).unwrap();
    let one = seal_epoch(&a, 77).unwrap();
    let two = seal_epoch(&a, 77).unwrap();
    assert!(one.len() == EPOCH_ENTRY && one != two);
    assert_eq!(unseal_epoch(&a, &one).unwrap(), Some(77));
    assert_eq!(unseal_epoch(&b, &one).unwrap(), None);
    assert_eq!(unseal_epoch(&a, &one[..20]).unwrap(), None);
    let mut bad = one;
    bad[30] ^= 1;
    assert_eq!(unseal_epoch(&a, &bad).unwrap(), None);
}

/// Des écritures ne laissent aucune date : ni pendant l'usage (`settle`), ni à la fermeture.
#[test]
fn writes_leave_no_date_behind() {
    let d = tempfile::tempdir().unwrap();
    let (a, _) = new(d.path(), None);
    let old = |dir: &Path| {
        shape(dir)
            .iter()
            .filter(|f| SLOT_FILES.contains(&f.0.as_str()) || f.0 == HEADER_FILE)
            .all(|f| f.2 == SystemTime::UNIX_EPOCH)
    };
    a.set_pref("x", Some("1")).unwrap();
    assert!(!old(d.path()), "témoin : l'écriture se voit");
    a.settle();
    assert!(old(d.path()));
    a.set_pref("x", Some("2")).unwrap();
    drop(a);
    assert!(old(d.path()));
}

#[test]
fn the_free_space_is_the_real_one_and_a_full_vault_says_so() {
    let d = tempfile::tempdir().unwrap();
    let (a, _) = new(d.path(), None);
    let empty = a.free_bytes().unwrap();
    assert!(empty % PAGE == 0 && empty > PAGE * u64::from(PAGES) / 2);
    assert!(empty < PAGE * u64::from(PAGES));
    // Cent valeurs de mille octets.
    for i in 0..100 {
        a.set_pref(&format!("p{i}"), Some(&"v".repeat(1_000)))
            .unwrap();
    }
    let used = empty - a.free_bytes().unwrap();
    assert!((100_000..60 * PAGE).contains(&used), "{used}");
    let full =
        (100..2_000).find_map(|i| a.set_pref(&format!("p{i}"), Some(&"v".repeat(1_000))).err());
    assert!(matches!(full, Some(Error::StorageFull)), "{full:?}");
}
