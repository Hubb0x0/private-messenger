//! Relecture indépendante du module « coffre leurre » : fichiers laissés par un arrêt brutal, et ordre de
//! création des réglages (`docs/REDTEAM.md`, RT-36). Les tests `rt36_*` échouaient avant la correction.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::print_stdout
)]

use std::path::Path;

use pm_core::keys::KdfParams;
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::slots::{FIXED_PREFS, HEADER_FILE, SLOT_FILES, Slot, create, open};
use pm_core::store::Store;

const PAGES: u32 = 256;
const DEVICE: [u8; 32] = [7; 32];

fn pass(b: &[u8]) -> Passphrase {
    Passphrase::new(b).unwrap()
}
fn device() -> DeviceSecret {
    DeviceSecret::from_bytes(&mut DEVICE.clone())
}
fn unlock(dir: &Path, p: &[u8]) -> (Store, Slot) {
    open(dir, &pass(p), &device()).unwrap()
}
fn phone(dir: &Path) {
    let kdf = KdfParams::new(256, 1, 1).unwrap();
    drop(
        create(
            dir,
            &pass(b"vrai"),
            Some(&pass(b"leurre")),
            &device(),
            kdf,
            PAGES,
        )
        .unwrap(),
    );
}
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}
fn copy(from: &Path, to: &Path) {
    for f in names(from) {
        std::fs::copy(from.join(&f), to.join(&f)).unwrap();
    }
}

/// L'application est tuée (verrouillage d'urgence : `killProcess`) pendant une écriture du vrai coffre, avant
/// que SQLite ait synchronisé son journal : l'en-tête du journal est encore à zéro. SQLite ne rejoue ni
/// n'efface un tel journal ; seule une écriture du **même** coffre le fera. Le propriétaire ouvre ensuite le
/// leurre et s'en sert : `x.db-journal`, au nom de l'autre emplacement, reste à côté.
#[test]
fn rt36_a_killed_write_leaves_no_journal_naming_the_other_slot() {
    let d = tempfile::tempdir().unwrap();
    phone(d.path());
    let crashed = tempfile::tempdir().unwrap();
    let (real, slot) = unlock(d.path(), b"vrai");
    real.atomically(|| {
        real.set_pref("x", Some(&"v".repeat(900)))?;
        copy(d.path(), crashed.path());
        Ok(())
    })
    .unwrap();
    drop(real);
    for i in 0..3 {
        let (decoy, other) = unlock(crashed.path(), b"leurre");
        assert_eq!(other, slot.other());
        decoy.set_pref("y", Some(&i.to_string())).unwrap();
    }
    assert_eq!(
        names(crashed.path()),
        [SLOT_FILES[0], SLOT_FILES[1], HEADER_FILE],
        "le leurre est {}",
        SLOT_FILES[slot.other().index()]
    );
}

fn rowids(dir: &Path, slot: Slot, p: &[u8]) -> Vec<String> {
    use std::fmt::Write as _;
    let head = std::fs::read(dir.join(HEADER_FILE)).unwrap();
    let at = 16 + 16 * slot.index();
    let params = argon2::Params::new(256, 1, 1, Some(32)).unwrap();
    let mut ikm = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(p, &head[at..at + 16], &mut ikm)
        .unwrap();
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&DEVICE), &ikm)
        .expand(b"pm-core/storage-key/v1", &mut key)
        .unwrap();
    let hex = key.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    });
    let c = rusqlite::Connection::open(dir.join(SLOT_FILES[slot.index()])).unwrap();
    c.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))
        .unwrap();
    let mut q = c.prepare("SELECT name FROM prefs ORDER BY rowid").unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Qui a la phrase du leurre lit l'ordre de création de ses réglages (`rowid`). Le coffre saisi en premier
/// reçoit son relais à la création du compte, avant tout ; le second, plus tard, par les Réglages.
/// Mêmes appels, dans le même ordre, que `AppModel.createAccount`, `checkEpoch`, `confirmMode`, `setRelay`
/// (ordre côté application : `AppTest.rt36_*`).
#[test]
fn rt36_the_order_of_the_settings_does_not_tell_which_vault_was_typed_second() {
    let d = tempfile::tempdir().unwrap();
    phone(d.path());
    let first_opening = |s: &Store| {
        s.set_pref("vault.epoch", Some("4294967299")).unwrap();
        s.set_pref("vault.epoch_at", Some("1766448000")).unwrap();
        s.set_pref("courier_mode", Some("DISCREET")).unwrap();
    };
    let (first, a) = unlock(d.path(), b"vrai");
    first.set_pref("relay", Some("r:5223")).unwrap();
    first_opening(&first);
    drop(first);
    let (second, b) = unlock(d.path(), b"leurre");
    first_opening(&second);
    second.set_pref("relay", Some("r:5223")).unwrap();
    // Le changer ensuite ne change pas son rang.
    second.set_pref("relay", Some("autre:5223")).unwrap();
    drop(second);
    assert_eq!(rowids(d.path(), b, b"leurre"), rowids(d.path(), a, b"vrai"));
}

/// L'application ne crée aucun réglage à nom fixe que le cœur n'a pas écrit d'avance dans les deux coffres.
#[test]
fn rt36_every_fixed_setting_of_the_app_is_created_with_both_vaults() {
    let app = include_str!("../../android/app/src/main/kotlin/app/privatemessenger/AppModel.kt");
    let names: Vec<&str> = app
        .lines()
        .filter_map(|l| l.trim().strip_prefix("private const val PREF_"))
        .map(|l| l.split('"').nth(1).unwrap())
        // Préfixe complété par l'identifiant d'un groupe : une ligne par groupe, au fil de l'usage.
        .filter(|n| *n != "group_name_")
        .collect();
    assert!(names.len() >= 14, "{names:?}");
    for n in names {
        assert!(FIXED_PREFS.contains(&n), "{n} manque à FIXED_PREFS");
    }
    // Effacer un réglage garde sa ligne, et il se lit comme absent.
    let d = tempfile::tempdir().unwrap();
    phone(d.path());
    let (s, slot) = unlock(d.path(), b"vrai");
    assert!(s.pref("relay").unwrap().is_none());
    s.set_pref("relay", Some("r:5223")).unwrap();
    s.set_pref("relay", None).unwrap();
    s.set_pref("autre", Some("x")).unwrap();
    s.set_pref("autre", None).unwrap();
    assert!(s.pref("relay").unwrap().is_none());
    drop(s);
    assert_eq!(rowids(d.path(), slot, b"vrai"), FIXED_PREFS);
}

/// Contrôle (doit réussir) : un journal « chaud » du vrai coffre, rejoué par l'ouverture du leurre donc avec
/// une mauvaise clé, n'abîme pas le vrai coffre. Écritures assez grosses pour déborder du cache.
#[test]
fn control_a_hot_journal_replayed_by_the_other_passphrase_damages_nothing() {
    let d = tempfile::tempdir().unwrap();
    phone(d.path());
    let crashed = tempfile::tempdir().unwrap();
    let (real, slot) = unlock(d.path(), b"vrai");
    for i in 0..100 {
        real.set_pref(&format!("p{i}"), Some(&"a".repeat(900)))
            .unwrap();
    }
    // Entrée connue : copie faite pendant la transaction, journal rendu « chaud » (synchronisé).
    let before = std::fs::read(d.path().join(SLOT_FILES[slot.index()])).unwrap();
    real.atomically(|| {
        for i in 0..100 {
            real.set_pref(&format!("p{i}"), Some(&"b".repeat(900)))?;
        }
        copy(d.path(), crashed.path());
        Ok(())
    })
    .unwrap();
    drop(real);
    let journal = crashed
        .path()
        .join(format!("{}-journal", SLOT_FILES[slot.index()]));
    let mut j = std::fs::read(&journal).unwrap();
    // En-tête sur un secteur ; puis des enregistrements : numéro de page, page, somme de contrôle.
    let sector = usize::try_from(u32::from_be_bytes(j[20..24].try_into().unwrap())).unwrap();
    let records = (j.len() - sector) / (4096 + 8);
    j[..8].copy_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    j[8..12].copy_from_slice(&u32::try_from(records).unwrap().to_be_bytes());
    std::fs::write(&journal, &j).unwrap();
    // Pages déjà réécrites dans la base au moment de l'arrêt : abîmées exprès.
    let db = crashed.path().join(SLOT_FILES[slot.index()]);
    let mut b = std::fs::read(&db).unwrap();
    let first = usize::try_from(u32::from_be_bytes(
        j[sector..sector + 4].try_into().unwrap(),
    ))
    .unwrap();
    b[(first - 1) * 4096..first * 4096].fill(0xaa);
    std::fs::write(&db, &b).unwrap();
    // Même image rejouée par la bonne phrase, pour comparer.
    let right = tempfile::tempdir().unwrap();
    copy(crashed.path(), right.path());
    drop(unlock(right.path(), b"vrai"));
    drop(unlock(crashed.path(), b"leurre"));
    assert!(!journal.exists(), "rejoué");
    let differing = |x: &[u8], y: &[u8]| -> Vec<usize> {
        let pages = x.chunks(4096).zip(y.chunks(4096)).enumerate();
        pages
            .filter(|(_, (a, b))| a != b)
            .map(|(i, _)| i + 1)
            .collect()
    };
    let after = std::fs::read(&db).unwrap();
    let by_right = std::fs::read(right.path().join(SLOT_FILES[slot.index()])).unwrap();
    println!(
        "pages différentes de l'original : leurre {:?}, bonne phrase {:?} ; {records} enregistrements, page abîmée {first}",
        differing(&after, &before),
        differing(&by_right, &before)
    );
    let (real, _) = unlock(crashed.path(), b"vrai");
    for i in 0..100 {
        assert_eq!(
            real.pref(&format!("p{i}")).unwrap().unwrap(),
            "a".repeat(900)
        );
    }
    // Les pages du journal ont leur propre tirage : chiffré différent, même contenu, quelle que soit la phrase.
    assert_eq!(differing(&after, &before), differing(&by_right, &before));
}
