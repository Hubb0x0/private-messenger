//! Attaque du module « coffre leurre » : un programme qui possède les fichiers du téléphone, **et la phrase
//! de passe du leurre**, essaie de dire si un autre coffre existe.
//!
//! Le programme apprend sur des téléphones dont il connaît la réponse, puis juge des téléphones neufs. Il
//! doit faire aussi bien que le hasard. Témoin : le même programme, sur un emplacement libre rempli moins
//! soigneusement, trouve à coup sûr (il n'est donc pas aveugle).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::print_stdout,
    clippy::float_cmp
)]

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use pm_core::keys::KdfParams;
use pm_core::messenger::RelayAddress;
use pm_core::parking::{BOX_FILES, Boxes};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::slots::{COURIER_PREF, HEADER_FILE, SLOT_FILES, Slot, create, open, secret_pref};
use pm_core::store::Store;
use pm_courier::{Courier, Network, Prepared, RecvEntry, Reply, Request, Seed, Table};

const PAGES: u32 = 128;

/// Téléphones par campagne ; `PM_DECOY_PHONES` en demande plus, pour une mesure plus fine.
fn phones() -> usize {
    std::env::var("PM_DECOY_PHONES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}

fn pass(b: &[u8]) -> Passphrase {
    Passphrase::new(b).unwrap()
}

/// Réseau absent : seule la mise de côté compte ici.
struct Down;

impl Network for Down {
    fn request(
        &mut self,
        _: &RelayAddress,
        _: pm_proto::Command,
        _: Option<&pm_proto::AuthKey>,
    ) -> Result<pm_proto::Response, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
    fn prepare(
        &mut self,
        _: &RelayAddress,
        _: &pm_proto::Command,
    ) -> Result<Prepared, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
    fn submit(
        &mut self,
        _: u64,
        _: &pm_proto::SignedCommand,
    ) -> Result<pm_proto::Response, pm_courier::Unreachable> {
        Err(pm_courier::Unreachable)
    }
}

const BOXES: &str = "facteur";

/// Le coffre s'ouvre : le facteur passe à lui, avec `queues` files, puis enregistre son état.
fn serve(dir: &Path, s: &Store, queues: u8) {
    let boxes = dir.join(BOXES);
    let state = boxes.join("state");
    let parking = Boxes::with_chunks(&boxes, 2).unwrap();
    let mut c = std::fs::read(&state)
        .ok()
        .and_then(|b| Courier::load(&b, 0).ok())
        .unwrap_or_default()
        .with_parking(Box::new(parking));
    let owner = Seed::from_bytes(&secret_pref(s, COURIER_PREF).unwrap());
    let claim = Request::Claim {
        owner: owner.clone(),
    };
    assert_eq!(c.apply(&mut Down, claim, 0), Reply::Ok);
    let recv = (0..queues)
        .map(|i| RecvEntry {
            relay: RelayAddress::new("relais.test:5223").unwrap(),
            recv_id: pm_proto::RecvId::from_bytes([i; 32]),
            seed: Seed::from_bytes(&[i + 1; 32]),
            fast: false,
        })
        .collect();
    let table = Request::SetTable(Table {
        recv,
        owner,
        ..Table::default()
    });
    assert_eq!(c.apply(&mut Down, table, 0), Reply::Ok);
    let save = |c: &mut Courier| std::fs::write(&state, &*c.save().unwrap()).unwrap();
    while c.take_dirty() {
        save(&mut c);
        c.saved(true);
    }
    // Un créneau du facteur plus tard : dans l'application, une durée tirée au sort (30 s à quelques
    // minutes en moyenne), très supérieure à celle d'une mise de côté. Ici, en réduction.
    let wait = -f64::ln(rand::random::<f64>().max(1e-9)) * 60.0;
    std::thread::sleep(std::time::Duration::from_micros((wait * 1000.0) as u64));
    save(&mut c);
}

/// Une fois sur deux, l'application est tuée pendant la dernière écriture du coffre : le journal reste, en-tête à zéro
/// (relecture, RT-36).
fn killed(dir: &Path, slot: Slot) {
    if rand::random() {
        let journal = format!("{}-journal", SLOT_FILES[slot.index()]);
        std::fs::write(dir.join(journal), [0u8; 512]).unwrap();
    }
}

/// Un téléphone. Le propriétaire ouvre le leurre en dernier (conseil donné dans l'application).
fn phone(dir: &Path, hidden: bool) -> DeviceSecret {
    let device = DeviceSecret::from_bytes(&mut [9; 32]);
    let kdf = KdfParams::new(64, 1, 1).unwrap();
    let real = pass(b"vrai");
    let decoy = pass(b"leurre");
    // Le leurre peut être le premier coffre saisi, ou le second.
    let (first, second) = match (hidden, rand::random()) {
        (false, _) => (&decoy, None),
        (true, true) => (&decoy, Some(&real)),
        (true, false) => (&real, Some(&decoy)),
    };
    let (s, _) = create(dir, first, second, &device, kdf, PAGES).unwrap();
    s.set_pref("relay", Some("relais.test:5223")).unwrap();
    drop(s);
    for round in 0..3 {
        if hidden {
            let (s, slot) = open(dir, &real, &device).unwrap();
            for i in 0..12 {
                s.set_pref(&format!("p{round}-{i}"), Some(&"v".repeat(900)))
                    .unwrap();
            }
            serve(dir, &s, 9);
            drop(s);
            killed(dir, slot);
        }
        let (s, slot) = open(dir, &pass(b"leurre"), &device).unwrap();
        s.set_pref("relay", Some("relais.test:5223")).unwrap();
        s.set_pref("p", Some(&"v".repeat(300 * (round + 1))))
            .unwrap();
        serve(dir, &s, 2);
        drop(s);
        killed(dir, slot);
    }
    device
}

/// Date de naissance d'un fichier, en secondes (0 si le système de fichiers ne la tient pas).
fn born(m: &std::fs::Metadata) -> f64 {
    m.created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Date de changement (`ctime`), en secondes.
fn changed(path: &Path) -> f64 {
    let m = std::fs::metadata(path).unwrap();
    m.ctime() as f64 + m.ctime_nsec() as f64 / 1e9
}

/// Tout ce que le programme mesure sur l'emplacement que le leurre n'ouvre pas, et sur les fichiers.
fn features(dir: &Path, device: &DeviceSecret) -> Vec<f64> {
    let journals = SLOT_FILES.map(|f| dir.join(format!("{f}-journal")).exists());
    let (decoy, slot) = open(dir, &pass(b"leurre"), device).unwrap();
    let free = decoy.free_bytes().unwrap() as f64;
    drop(decoy);
    let other = slot.other();
    let bytes = std::fs::read(dir.join(SLOT_FILES[other.index()])).unwrap();
    let chi = |it: &mut dyn Iterator<Item = u8>| {
        let mut n = [0f64; 256];
        let mut total = 0f64;
        for b in it {
            n[usize::from(b)] += 1.0;
            total += 1.0;
        }
        let e = total / 256.0;
        n.iter().map(|x| (x - e) * (x - e) / e).sum::<f64>()
    };
    let mut blocks: Vec<&[u8]> = bytes.chunks_exact(16).collect();
    blocks.sort_unstable();
    let repeated = blocks.windows(2).filter(|w| w[0] == w[1]).count() as f64;
    let ones = bytes.iter().map(|b| f64::from(b.count_ones())).sum::<f64>();
    let zero_pages = bytes
        .chunks_exact(4096)
        .filter(|p| p.iter().all(|b| *b == 0))
        .count() as f64;
    let m = |f: &str| std::fs::metadata(dir.join(f)).unwrap();
    let (mine, theirs, head) = (
        m(SLOT_FILES[slot.index()]),
        m(SLOT_FILES[other.index()]),
        m(HEADER_FILE),
    );
    // Les deux boîtes du facteur, et son état (lisible : l'attaquant a aussi la clé du keystore).
    let boxes = BOX_FILES.map(|f| dir.join(BOXES).join(f));
    let content = boxes.clone().map(|p| std::fs::read(p).unwrap());
    let state = std::fs::read(dir.join(BOXES).join("state")).unwrap();
    let date = |i: usize| std::fs::metadata(&boxes[i]).unwrap().mtime() as f64;
    let spread = |b: &[u8]| chi(&mut b.iter().copied());
    let mut out = vec![
        spread(&content[0]).max(spread(&content[1])),
        spread(&content[0]).min(spread(&content[1])),
        spread(&content[0][..24]) + spread(&content[1][..24]),
        content[0].len() as f64 - content[1].len() as f64,
        date(0) - date(1),
        date(0).max(date(1)),
        state.len() as f64,
        state.iter().map(|b| f64::from(*b)).sum::<f64>(),
        // Ordre de création des deux emplacements : numéros de fichiers et dates de naissance.
        theirs.ino() as f64 - mine.ino() as f64,
        born(&theirs) - born(&mine),
        // Dates de changement tenues par le système, que l'application ne peut pas écrire.
        changed(&boxes[0]) - changed(&boxes[1]),
        changed(&dir.join(BOXES).join("state")) - changed(&boxes[0]),
        changed(&dir.join(HEADER_FILE)) - changed(&boxes[0]),
        changed(&dir.join(HEADER_FILE)) - changed(&dir.join(SLOT_FILES[other.index()])),
        changed(&dir.join(HEADER_FILE)) - changed(&dir.join(SLOT_FILES[slot.index()])),
    ];
    out.extend([
        free,
        chi(&mut bytes.iter().copied()),
        // Début de fichier, puis début et fin de chaque page (en-têtes, sceaux).
        chi(&mut bytes.iter().copied().take(4096)),
        chi(&mut bytes.chunks_exact(4096).flat_map(|p| p[..16].to_vec())),
        chi(&mut bytes.chunks_exact(4096).flat_map(|p| p[4016..].to_vec())),
        repeated,
        ones,
        zero_pages,
        theirs.len() as f64 - mine.len() as f64,
        theirs.blocks() as f64 - mine.blocks() as f64,
        theirs.mtime() as f64,
        mine.mtime() as f64,
        head.mtime() as f64,
        (theirs.ctime() - mine.ctime()) as f64,
        f64::from(theirs.mode()),
        std::fs::read_dir(dir).unwrap().count() as f64,
        if slot == Slot::A { 0.0 } else { 1.0 },
        // Journal au nom de l'autre emplacement, avant l'ouverture.
        f64::from(u8::from(journals[slot.other().index()])),
    ]);
    out
}

/// Apprend, pour chaque mesure, le seuil et le sens qui séparent le mieux les exemples ; garde la meilleure
/// mesure, et renvoie sa réussite sur des téléphones jamais vus.
fn attack(train: &[(Vec<f64>, bool)], test: &[(Vec<f64>, bool)]) -> f64 {
    let score = |set: &[(Vec<f64>, bool)], f: usize, t: f64, above: bool| {
        set.iter()
            .filter(|(x, hidden)| ((x[f] > t) == above) == *hidden)
            .count() as f64
            / set.len() as f64
    };
    let mut best = (0.0, 0, 0.0, true);
    let mut margin = 0.0;
    for f in 0..train[0].0.len() {
        // Seuils au milieu de deux valeurs voisines ; à égalité, l'écart (relatif) le plus large.
        let mut v: Vec<f64> = train.iter().map(|(x, _)| x[f]).collect();
        v.sort_by(f64::total_cmp);
        let range = (v[v.len() - 1] - v[0]).max(f64::MIN_POSITIVE);
        for w in v.windows(2).filter(|w| w[0] < w[1]) {
            let (t, gap) = (f64::midpoint(w[0], w[1]), (w[1] - w[0]) / range);
            for above in [true, false] {
                let s = score(train, f, t, above);
                if s > best.0 || (s == best.0 && gap > margin) {
                    best = (s, f, t, above);
                    margin = gap;
                }
            }
        }
    }
    score(test, best.1, best.2, best.3)
}

fn campaign(tamper: impl Fn(&Path, &DeviceSecret, bool) + Sync) -> f64 {
    let one = |i: usize| {
        let hidden = i.is_multiple_of(2);
        let d = tempfile::tempdir().unwrap();
        let device = phone(d.path(), hidden);
        tamper(d.path(), &device, hidden);
        (features(d.path(), &device), hidden)
    };
    let per = phones() / 4;
    let all: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..4)
            .map(|_| s.spawn(|| (0..per).map(one).collect::<Vec<_>>()))
            .collect();
        runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    let (train, test) = all.split_at(all.len() / 2);
    attack(train, test)
}

#[test]
fn rt25_the_files_do_not_tell_whether_another_vault_exists() {
    let success = campaign(|_, _, _| {});
    println!("réussite de l'attaque : {:.0} %", success * 100.0);
    // 150 jugements au hasard : écart type 4,1 points ; 50 ± 16 laisse une erreur sur 10 000 environ. Une
    // trace présente sur la moitié des téléphones à deux coffres donnerait 75 %.
    assert!((0.34..=0.66).contains(&success), "{success}");
}

#[test]
fn rt25_control_the_same_program_finds_a_careless_free_slot() {
    let success = campaign(|dir, device, hidden| {
        if !hidden {
            let (_, slot) = open(dir, &pass(b"leurre"), device).unwrap();
            let path = dir.join(SLOT_FILES[slot.other().index()]);
            let len = std::fs::metadata(&path).unwrap().len();
            std::fs::write(&path, vec![0u8; usize::try_from(len).unwrap()]).unwrap();
        }
    });
    assert!(success > 0.95, "{success}");
    // … et une boîte de facteur laissée vide au lieu d'être aléatoire.
    let success = campaign(|dir, _, hidden| {
        if !hidden {
            let path = dir.join(BOXES).join(BOX_FILES[0]);
            let len = std::fs::metadata(&path).unwrap().len();
            std::fs::write(&path, vec![0u8; usize::try_from(len).unwrap()]).unwrap();
        }
    });
    assert!(success > 0.95, "{success}");
}

/// Limite **ouverte**, écrite dans l'application : deux copies du téléphone à deux dates montrent quel
/// emplacement a changé. Ce test réussit tant que la limite existe.
#[test]
fn rt25_open_limit_two_copies_of_the_phone_reveal_the_other_vault() {
    let d = tempfile::tempdir().unwrap();
    let device = phone(d.path(), true);
    let (_, slot) = open(d.path(), &pass(b"leurre"), &device).unwrap();
    let other = d.path().join(SLOT_FILES[slot.other().index()]);
    let first = std::fs::read(&other).unwrap();
    let (s, _) = open(d.path(), &pass(b"vrai"), &device).unwrap();
    s.set_pref("nouveau", Some("message")).unwrap();
    drop(s);
    assert_ne!(std::fs::read(&other).unwrap(), first);
}
