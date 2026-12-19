//! RT-17 — Coupures réseau (extension de RT-15) : une coupure touche **toutes** les files d'un appareil
//! en même temps (tunnel, mode avion, batterie vide, redémarrage). Le facteur ne dépose ni ne relève
//! pendant la coupure : un relais qui héberge plusieurs de ces files voit des trous simultanés.
//!
//! Peut-il (1) regrouper les files d'un même appareil, (2) relier les deux sens d'une conversation ?
//!
//! Modèle (graine fixe ; le facteur réel a été vérifié poissonnien par RT-15, d'où un modèle direct) :
//! - 100 appareils, 5 contacts chacun (250 conversations, 500 files), 7 jours, rythme Discret : dépôts
//!   de moyenne 5 min par l'expéditeur, relèves de moyenne 2 min 30 par le destinataire ;
//! - coupure réseau quotidienne par appareil, de 1 h à 8 h, à heure variable ; redémarrage du téléphone
//!   une fois sur trois jours : sans relance automatique, le facteur reste arrêté jusqu'à l'ouverture de
//!   l'application (3 h en moyenne) ;
//! - le relais découpe le temps en tranches de 30 min et note, pour chaque file, les tranches sans dépôt
//!   et les tranches sans relève (hors coupure, une tranche vide de dépôts a une probabilité e⁻⁶).
//! - attaque (1) : pour chaque file, la série « sans dépôt » est comparée à toutes les autres séries
//!   (dépôts et relèves) ; la plus corrélée désigne l'appareil. Attaque (2) : la file partenaire est celle
//!   dont les relèves suivent les dépôts de X et dont les dépôts suivent les relèves de X.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

const DEVICES: usize = 100;
const CONTACTS: usize = 5;
const DAYS: usize = 7;
const BIN: f64 = 1800.0;
const BINS: usize = DAYS * 48;
const WORDS: usize = BINS.div_ceil(64);
const DAY: f64 = 86_400.0;
const HOUR: f64 = 3600.0;
const SEND_MEAN: f64 = 300.0;
const RECV_MEAN: f64 = 150.0;

/// Atténuations simulées.
#[derive(Clone, Copy, Debug)]
struct Defense {
    /// Coupures réseau (désactivées : témoin).
    outages: bool,
    /// Le facteur redémarre au démarrage du téléphone (après le premier déverrouillage, sans le coffre).
    boot_restart: bool,
    /// Reprise décalée : après une coupure, chaque file reprend après un délai aléatoire de 0 à ce
    /// nombre de secondes.
    resume_spread: f64,
    /// Pauses leurres : chaque file s'interrompt seule, ce nombre de fois par jour, de 1 h à 8 h, à
    /// heure aléatoire (les vraies coupures se fondent parmi elles).
    decoy_pauses: usize,
    /// Durée d'observation par le relais, en jours (1 à 7).
    days: usize,
}

const BASELINE: Defense = Defense {
    outages: true,
    boot_restart: false,
    resume_spread: 0.0,
    decoy_pauses: 0,
    days: DAYS,
};

/// Placement des files sur les relais.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Placement {
    /// Un seul relais (ou des relais qui coopèrent) : l'attaquant voit tout.
    Single,
    /// Chaque file sur un relais tiré parmi `n` ; l'attaquant est l'un d'eux.
    Random(usize),
    /// Les deux sens d'une conversation sur deux relais différents parmi `n` ; l'attaquant est l'un
    /// d'eux.
    PerDirection(usize),
}

type Bits = [u64; WORDS];

fn set(b: &mut Bits, i: usize) {
    b[i / 64] |= 1 << (i % 64);
}

fn and_count(a: &Bits, b: &Bits) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x & y).count_ones()).sum()
}

fn count(a: &Bits) -> u32 {
    a.iter().map(|x| x.count_ones()).sum()
}

/// Excès de tranches vides communes par rapport au hasard.
fn score(a: &Bits, b: &Bits, bins: usize) -> f64 {
    let expected =
        f64::from(count(a)) * f64::from(count(b)) / f64::from(u32::try_from(bins).unwrap());
    f64::from(and_count(a, b)) - expected
}

/// Intervalles d'absence `[début, fin)` en secondes.
type Gaps = Vec<(f64, f64)>;

fn device_gaps(rng: &mut StdRng, d: Defense) -> Gaps {
    let mut gaps = Vec::new();
    if !d.outages {
        return gaps;
    }
    for day in 0..DAYS {
        let base = DAY * f64::from(u32::try_from(day).unwrap());
        let len = rng.random_range(HOUR..8.0 * HOUR);
        let start = base + rng.random_range(0.0..DAY);
        gaps.push((start, start + len));
        if rng.random_range(0..3) == 0 {
            let at = base + rng.random_range(0.0..DAY);
            // Démarrage puis premier déverrouillage : quelques minutes avec la relance automatique ;
            // sans elle, jusqu'à l'ouverture de l'application.
            let down = if d.boot_restart {
                rng.random_range(120.0..600.0)
            } else {
                -3.0 * HOUR * (1.0 - rng.random::<f64>()).ln()
            };
            gaps.push((at, at + down));
        }
    }
    gaps
}

/// Absences propres à une file (côté d'un appareil) : reprise décalée et pauses leurres.
fn queue_gaps(rng: &mut StdRng, device: &Gaps, d: Defense) -> Gaps {
    let mut gaps: Gaps = device
        .iter()
        .map(|&(s, e)| (s, e + rng.random_range(0.0..=d.resume_spread)))
        .collect();
    for _ in 0..d.decoy_pauses {
        for day in 0..DAYS {
            let start = DAY * f64::from(u32::try_from(day).unwrap()) + rng.random_range(0.0..DAY);
            gaps.push((start, start + rng.random_range(HOUR..8.0 * HOUR)));
        }
    }
    gaps
}

/// Tranches sans événement observé, pour un processus de Poisson de moyenne `mean` interrompu par `gaps`.
fn empty_bins(rng: &mut StdRng, gaps: &Gaps, mean: f64, bins: usize) -> Bits {
    let mut b = [0u64; WORDS];
    for i in 0..bins {
        let (s, e) = (
            BIN * f64::from(u32::try_from(i).unwrap()),
            BIN * f64::from(u32::try_from(i + 1).unwrap()),
        );
        let mut off = 0.0;
        // Fusion simple : les absences se chevauchent rarement ; on borne au total de la tranche.
        for &(gs, ge) in gaps {
            off += (ge.min(e) - gs.max(s)).max(0.0);
        }
        let online = (BIN - off).max(0.0);
        if rng.random::<f64>() < (-online / mean).exp() {
            set(&mut b, i);
        }
    }
    b
}

struct World {
    /// Pour chaque file : (expéditeur, destinataire).
    queues: Vec<(usize, usize)>,
    /// Séries « sans dépôt » (expéditeur) et « sans relève » (destinataire).
    send: Vec<Bits>,
    recv: Vec<Bits>,
    bins: usize,
}

fn world(seed: u64, d: Defense) -> World {
    let mut rng = StdRng::seed_from_u64(seed);
    // Graphe de contacts : appariement aléatoire de « demi-liens », sans boucle ni doublon.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    'retry: loop {
        let mut stubs: Vec<usize> = (0..DEVICES)
            .flat_map(|v| std::iter::repeat_n(v, CONTACTS))
            .collect();
        stubs.shuffle(&mut rng);
        pairs.clear();
        for c in stubs.chunks(2) {
            let (a, b) = (c[0].min(c[1]), c[0].max(c[1]));
            if a == b || pairs.contains(&(a, b)) {
                continue 'retry;
            }
            pairs.push((a, b));
        }
        break;
    }
    let devices: Vec<Gaps> = (0..DEVICES).map(|_| device_gaps(&mut rng, d)).collect();
    let mut queues = Vec::new();
    let (mut send, mut recv) = (Vec::new(), Vec::new());
    for &(a, b) in &pairs {
        for (s, r) in [(a, b), (b, a)] {
            queues.push((s, r));
            let gs = queue_gaps(&mut rng, &devices[s], d);
            let gr = queue_gaps(&mut rng, &devices[r], d);
            send.push(empty_bins(&mut rng, &gs, SEND_MEAN, d.days * 48));
            recv.push(empty_bins(&mut rng, &gr, RECV_MEAN, d.days * 48));
        }
    }
    World {
        queues,
        send,
        recv,
        bins: d.days * 48,
    }
}

/// Files vues par le relais attaquant.
fn visible(seed: u64, n: usize, p: Placement) -> Vec<bool> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed);
    match p {
        Placement::Single => vec![true; n],
        Placement::Random(r) => (0..n).map(|_| rng.random_range(0..r) == 0).collect(),
        Placement::PerDirection(r) => {
            let mut v = vec![false; n];
            for c in 0..n / 2 {
                let x = rng.random_range(0..r);
                let y = (x + rng.random_range(1..r)) % r;
                v[2 * c] = x == 0;
                v[2 * c + 1] = y == 0;
            }
            v
        }
    }
}

/// (part des files de l'attaquant rattachées à une autre file du même appareil, part de **toutes** les
/// conversations reliées par cet attaquant). Une file seule de son appareil sur ce relais compte comme
/// non rattachée.
fn attack(w: &World, seen: &[bool]) -> (Option<f64>, Option<f64>) {
    let n = w.queues.len();
    let ids: Vec<usize> = (0..n).filter(|&q| seen[q]).collect();
    // Séries visibles : (appareil, série).
    let series: Vec<(usize, usize, &Bits)> = ids
        .iter()
        .flat_map(|&q| {
            [
                (q, w.queues[q].0, &w.send[q]),
                (q, w.queues[q].1, &w.recv[q]),
            ]
        })
        .collect();
    let (mut dev_ok, mut dev_total) = (0u32, 0u32);
    for &q in &ids {
        let me = w.queues[q].0;
        // Possible seulement si une autre file visible concerne le même appareil.
        dev_total += 1;
        if !series.iter().any(|&(o, dv, _)| o != q && dv == me) {
            continue;
        }
        let best = series
            .iter()
            .filter(|&&(o, _, _)| o != q)
            .max_by(|a, b| {
                score(&w.send[q], a.2, w.bins).total_cmp(&score(&w.send[q], b.2, w.bins))
            })
            .unwrap();
        dev_ok += u32::from(best.1 == me);
    }
    let (mut conv_ok, conv_total) = (0u32, u32::try_from(n).unwrap());
    for &q in &ids {
        let partner = q ^ 1;
        if !seen[partner] {
            continue;
        }
        let best = ids
            .iter()
            .filter(|&&y| y != q)
            .max_by(|&&a, &&b| {
                let s = |y: usize| {
                    score(&w.send[q], &w.recv[y], w.bins) + score(&w.recv[q], &w.send[y], w.bins)
                };
                s(a).total_cmp(&s(b))
            })
            .unwrap();
        conv_ok += u32::from(*best == partner);
    }
    let ratio = |ok: u32, t: u32| (t > 0).then(|| f64::from(ok) / f64::from(t));
    (ratio(dev_ok, dev_total), ratio(conv_ok, conv_total))
}

fn measure(d: Defense, p: Placement) -> (Option<f64>, Option<f64>) {
    const SEEDS: u64 = 2;
    let (mut dv, mut cv, mut nd, mut nc) = (0.0, 0.0, 0.0, 0.0);
    for seed in 0..SEEDS {
        let w = world(seed, d);
        let (a, b) = attack(&w, &visible(seed, w.queues.len(), p));
        if let Some(a) = a {
            dv += a;
            nd += 1.0;
        }
        if let Some(b) = b {
            cv += b;
            nc += 1.0;
        }
    }
    ((nd > 0.0).then(|| dv / nd), (nc > 0.0).then(|| cv / nc))
}

fn show(x: Option<f64>) -> String {
    x.map_or_else(|| "—".to_owned(), |v| format!("{v:.2}"))
}

/// Constat RT-17 et atténuations chiffrées (docs/REDTEAM.md, RT-17) ; affiche le tableau complet.
#[test]
fn rt17_simultaneous_outages_group_a_devices_queues() {
    let control = Defense {
        outages: false,
        ..BASELINE
    };
    let restart = Defense {
        boot_restart: true,
        ..BASELINE
    };
    let spread = Defense {
        resume_spread: 2.0 * HOUR,
        ..restart
    };
    let decoy1 = Defense {
        decoy_pauses: 1,
        ..restart
    };
    let decoy3 = Defense {
        decoy_pauses: 3,
        ..restart
    };
    let day1 = Defense {
        days: 1,
        ..BASELINE
    };
    let day1_decoy3 = Defense { days: 1, ..decoy3 };
    let rows = [
        ("témoin sans coupure", control),
        ("coupures, aujourd'hui", BASELINE),
        ("+ relance au démarrage", restart),
        ("+ reprise décalée 0–2 h", spread),
        ("+ 1 pause leurre/j", decoy1),
        ("+ 3 pauses leurres/j", decoy3),
        ("coupures, file renouvelée/j", day1),
        ("3 leurres/j + renouv./j", day1_decoy3),
    ];
    let places = [
        Placement::Single,
        Placement::Random(5),
        Placement::Random(20),
        Placement::PerDirection(5),
    ];
    println!(
        "{:28} | un relais (app. / conv.) | 1 relais sur 5 | 1 relais sur 20 | sens séparés, 5 relais",
        "scénario"
    );
    let mut table = Vec::new();
    for (name, d) in rows {
        let r: Vec<_> = places.iter().map(|&p| measure(d, p)).collect();
        let cells: Vec<String> = r
            .iter()
            .map(|&(a, c)| format!("{} / {}", show(a), show(c)))
            .collect();
        println!("{name:28} | {}", cells.join(" | "));
        table.push(r);
    }
    let get = |row: usize, col: usize| table[row][col];
    // Témoin : au niveau du hasard.
    assert!(get(0, 0).0.unwrap() < 0.05 && get(0, 0).1.unwrap() < 0.02);
    // Constat : avec un seul relais, les coupures regroupent les files d'un appareil et relient les
    // conversations presque à coup sûr en une semaine.
    assert!(get(1, 0).0.unwrap() > 0.9, "appareil {:?}", get(1, 0).0);
    assert!(get(1, 0).1.unwrap() > 0.9, "conversation {:?}", get(1, 0).1);
    // Relais différents par sens : aucune conversation visible des deux côtés par un même relais.
    assert_eq!(get(1, 3).1, Some(0.0));
    // Plusieurs relais au hasard : la part des conversations reliées tombe vers 1/n².
    assert!(get(1, 1).1.unwrap() < 0.1 && get(1, 2).1.unwrap() < 0.01);
    // La relance au démarrage et la reprise décalée ne suffisent pas : la coupure commence au même
    // instant pour toutes les files.
    assert!(get(2, 0).0.unwrap() > 0.8 && get(3, 0).0.unwrap() > 0.8);
    // Les pauses leurres réduisent le regroupement, d'autant plus qu'elles sont nombreuses.
    assert!(get(5, 0).0.unwrap() < get(4, 0).0.unwrap());
    assert!(get(4, 0).0.unwrap() < get(1, 0).0.unwrap());
    // Un horizon d'un jour (file renouvelée chaque jour) affaiblit l'attaque, sans l'annuler.
    assert!(get(6, 0).1.unwrap() < get(1, 0).1.unwrap());
    // Combinaison : leurres + renouvellement quotidien, nettement sous la situation actuelle.
    assert!(get(7, 0).1.unwrap() < 0.5 * get(1, 0).1.unwrap());
}
