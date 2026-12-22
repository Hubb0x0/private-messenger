//! Le facteur sert un coffre à la fois : l'état de l'autre est mis de côté, chiffré, sans rien perdre.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_core::parking::{BOX_CHUNKS, BOX_FILES, Boxes, LazyBoxes};
use pm_courier::{Parking, Seed};

const CHUNKS: u32 = 6;

fn seed(b: u8) -> Seed {
    Seed::from_bytes(&[b; 32])
}
fn boxes(d: &tempfile::TempDir) -> Boxes {
    Boxes::with_chunks(d.path(), CHUNKS).unwrap()
}
fn raw(d: &tempfile::TempDir) -> [Vec<u8>; 2] {
    BOX_FILES.map(|f| std::fs::read(d.path().join(f)).unwrap())
}

#[test]
fn a_parked_state_returns_only_to_its_owner() {
    for len in [0usize, 1, 65_515, 65_516, 65_517, 200_000] {
        let d = tempfile::tempdir().unwrap();
        let state: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        assert!(boxes(&d).park(&seed(1), &seed(2), &state));
        let mut b = boxes(&d);
        assert!(b.unpark(&seed(2)).is_none());
        assert_eq!(**b.unpark(&seed(1)).unwrap(), *state, "{len}");
    }
}

#[test]
fn parking_one_never_overwrites_the_other() {
    for _ in 0..12 {
        let d = tempfile::tempdir().unwrap();
        let mut b = boxes(&d);
        assert!(b.park(&seed(1), &seed(2), b"un"));
        for i in 0..3u8 {
            // 2 est servi, 1 se rouvre : 2 est mis de côté pendant que 1 est encore dans sa boîte.
            assert!(b.park(&seed(2), &seed(1), &[2, i]));
            assert_eq!(**b.unpark(&seed(1)).unwrap(), *b"un");
            assert!(b.park(&seed(1), &seed(2), b"un"));
            assert_eq!(**b.unpark(&seed(2)).unwrap(), [2, i]);
        }
    }
}

#[test]
fn a_state_too_large_is_refused_and_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let mut b = boxes(&d);
    assert!(b.park(&seed(1), &seed(2), b"un"));
    let before = raw(&d);
    let max = 65_536 * usize::try_from(CHUNKS).unwrap() - 20;
    assert!(!b.park(&seed(1), &seed(2), &vec![0; max + 1]));
    assert_eq!(raw(&d), before);
    assert!(b.park(&seed(1), &seed(2), &vec![0; max]));
    assert_eq!(b.unpark(&seed(1)).unwrap().len(), max);
}

#[test]
fn the_real_size_holds_the_largest_state() {
    use pm_courier::courier::{MAX_INBOX_TOTAL, MAX_PENDING_TOTAL};
    let blobs = (MAX_INBOX_TOTAL + MAX_PENDING_TOTAL) * (pm_proto::BLOB_LEN + 16);
    // Table et listes : au plus 512 entrées de moins de 700 octets dans chacune des huit listes.
    let lists = 8 * 512 * 700;
    assert!(blobs + lists < 65_536 * usize::try_from(BOX_CHUNKS).unwrap());
}

#[test]
fn a_forgotten_state_is_erased_with_no_trace_of_its_length() {
    let d = tempfile::tempdir().unwrap();
    let mut b = boxes(&d);
    assert!(b.park(&seed(1), &seed(2), &vec![7; 150_000]));
    let before = raw(&d);
    b.forget(&seed(1));
    assert!(b.unpark(&seed(1)).is_none());
    let after = raw(&d);
    let i = usize::from(before[1] != after[1]);
    assert_eq!(before[1 - i], after[1 - i]);
    for c in 0..3 {
        let part = c * 65_576..(c + 1) * 65_576;
        assert_ne!(before[i][part.clone()], after[i][part], "{c}");
    }
}

#[test]
fn any_altered_byte_of_a_used_chunk_is_detected() {
    let d = tempfile::tempdir().unwrap();
    let mut b = boxes(&d);
    assert!(b.park(&seed(1), &seed(2), &vec![7; 150_000]));
    let good = raw(&d);
    for at in [0, 23, 24, 5_000, 65_575, 65_576, 65_600, 131_152, 196_727] {
        for (f, bytes) in BOX_FILES.iter().zip(&good) {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            std::fs::write(d.path().join(f), bad).unwrap();
        }
        assert!(b.unpark(&seed(1)).is_none(), "{at}");
    }
}

#[test]
fn chunks_of_two_parkings_do_not_mix() {
    let d = tempfile::tempdir().unwrap();
    let mut b = boxes(&d);
    assert!(b.park(&seed(1), &seed(2), &vec![7; 150_000]));
    let old = raw(&d);
    assert!(b.park(&seed(1), &seed(2), &vec![8; 150_000]));
    let new = raw(&d);
    // Premier morceau du second état, suite du premier.
    for ((f, o), n) in BOX_FILES.iter().zip(&old).zip(&new) {
        let mixed = [&n[..65_576], &o[65_576..]].concat();
        std::fs::write(d.path().join(f), mixed).unwrap();
    }
    assert!(b.unpark(&seed(1)).is_none());
}

#[test]
fn boxes_have_the_same_shape_before_and_after_use_and_are_repaired_if_cut() {
    let d = tempfile::tempdir().unwrap();
    let shape = || {
        BOX_FILES.map(|f| {
            let m = std::fs::metadata(d.path().join(f)).unwrap();
            (m.len(), m.modified().unwrap())
        })
    };
    let mut b = boxes(&d);
    let first = shape();
    assert_eq!(first[0], first[1]);
    assert_eq!(first[0].1, std::time::UNIX_EPOCH);
    assert!(b.park(&seed(1), &seed(2), &vec![7; 150_000]));
    assert_eq!(shape(), first);
    b.forget(&seed(1));
    assert_eq!(shape(), first);
    std::fs::File::options()
        .write(true)
        .open(d.path().join(BOX_FILES[0]))
        .unwrap()
        .set_modified(std::time::SystemTime::now())
        .unwrap();
    assert_ne!(shape(), first, "témoin : la date se voit");
    b.settle();
    assert_eq!(shape(), first);
    std::fs::write(d.path().join(BOX_FILES[1]), b"coupe").unwrap();
    boxes(&d);
    assert_eq!(shape(), first);
}

/// Les boîtes réelles ne sont créées qu'au premier usage, puis se comportent comme les autres.
#[test]
fn lazy_boxes_are_created_at_the_first_use_and_keep_everything() {
    let d = tempfile::tempdir().unwrap();
    let mut b = LazyBoxes::new(d.path());
    b.settle();
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    assert!(b.park(&seed(1), &seed(2), b"etat"));
    assert_eq!(**b.unpark(&seed(1)).unwrap(), *b"etat");
    assert!(b.unpark(&seed(2)).is_none());

    // Les dates sont remises à zéro, que les boîtes soient ouvertes ou non.
    let touch = || {
        for f in BOX_FILES {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(d.path().join(f))
                .unwrap();
            file.set_modified(std::time::SystemTime::now()).unwrap();
        }
    };
    let old = || {
        BOX_FILES.iter().all(|f| {
            let m = std::fs::metadata(d.path().join(f)).unwrap();
            m.modified().unwrap() == std::time::UNIX_EPOCH
        })
    };
    touch();
    b.settle();
    assert!(old());
    touch();
    LazyBoxes::new(d.path()).settle();
    assert!(old());

    b.forget(&seed(1));
    assert!(b.unpark(&seed(1)).is_none());
    // Dossier impossible à créer : refus, pas de panique.
    std::fs::write(d.path().join("fichier"), b"x").unwrap();
    let mut none = LazyBoxes::new(&d.path().join("fichier"));
    assert!(!none.park(&seed(1), &seed(2), b"etat") && none.unpark(&seed(1)).is_none());
}

/// La première boîte utilisée est tirée au sort : elle ne dit rien.
#[test]
fn the_first_parked_state_lands_in_either_box() {
    let mut seen = [false; 2];
    for _ in 0..40 {
        let d = tempfile::tempdir().unwrap();
        let mut b = boxes(&d);
        let before = raw(&d);
        assert!(b.park(&seed(1), &seed(2), b"etat"));
        let after = raw(&d);
        let changed = [0, 1].map(|i| before[i] != after[i]);
        assert!(changed[0] != changed[1]);
        seen[usize::from(changed[1])] = true;
    }
    assert_eq!(seen, [true; 2]);
}

/// La plus grande taille permise passe exactement ; un octet de plus est refusé.
#[test]
fn the_largest_state_is_read_back() {
    let d = tempfile::tempdir().unwrap();
    let mut b = boxes(&d);
    let mut len = usize::try_from(CHUNKS).unwrap() * 65_536;
    while !b.park(&seed(1), &seed(2), &vec![9; len]) {
        len -= 1;
    }
    assert_eq!(b.unpark(&seed(1)).unwrap().len(), len);
}
