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

// --- Combinaison retenue (plan de travail, partie 1) : renouvellement quotidien décalé par file ---

/// Tronçon d'une file entre deux renouvellements : pour le relais, une file distincte.
struct Segment {
    /// File d'origine (indice dans `World::queues`).
    queue: usize,
    /// Tranches où le tronçon existe.
    alive: Bits,
    send: Bits,
    recv: Bits,
    /// Tranche de début.
    start: usize,
    end: usize,
}

fn and(a: &Bits, b: &Bits) -> Bits {
    let mut out = [0u64; WORDS];
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        *o = x & y;
    }
    out
}

/// Excès de tranches vides communes, sur la seule période où les deux tronçons existent.
fn overlap_score(a: &Bits, alive_a: &Bits, b: &Bits, alive_b: &Bits) -> f64 {
    let both = and(alive_a, alive_b);
    let n = count(&both);
    if n == 0 {
        return f64::NEG_INFINITY;
    }
    let (ea, eb) = (and(a, &both), and(b, &both));
    f64::from(and_count(&ea, &eb)) - f64::from(count(&ea)) * f64::from(count(&eb)) / f64::from(n)
}

/// Découpe chaque file en tronçons : renouvellement à des instants exponentiels de moyenne `mean`
/// secondes, propres à chaque file (le facteur crée la réserve à son heure). `None` : aucun
/// renouvellement.
fn segments(seed: u64, w: &World, mean: Option<f64>) -> Vec<Segment> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x5e9);
    let mut out = Vec::new();
    for q in 0..w.queues.len() {
        let mut cuts = vec![0usize];
        if let Some(mean) = mean {
            let mut t = 0.0;
            loop {
                t += -mean * (1.0 - rng.random::<f64>()).ln();
                if t >= BIN * f64::from(u32::try_from(BINS).unwrap()) {
                    break;
                }
                let bin = (0..BINS)
                    .take_while(|&i| BIN * f64::from(u32::try_from(i + 1).unwrap()) <= t)
                    .count();
                if bin > *cuts.last().unwrap() {
                    cuts.push(bin);
                }
            }
        }
        cuts.push(BINS);
        for c in cuts.windows(2) {
            let mut alive = [0u64; WORDS];
            for i in c[0]..c[1] {
                set(&mut alive, i);
            }
            out.push(Segment {
                queue: q,
                send: and(&w.send[q], &alive),
                recv: and(&w.recv[q], &alive),
                alive,
                start: c[0],
                end: c[1],
            });
        }
    }
    out
}

/// Relais de chaque tronçon (0 : l'attaquant). `separate` : un tronçon évite le relais du tronçon du
/// sens opposé en cours à sa création (file de réserve créée ailleurs que la file du contact).
fn place(seed: u64, segs: &[Segment], relays: usize, separate: bool) -> Vec<usize> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x91ace);
    let mut order: Vec<usize> = (0..segs.len()).collect();
    order.sort_by_key(|&i| segs[i].start);
    let mut relay = vec![usize::MAX; segs.len()];
    for &i in &order {
        let s = &segs[i];
        let opposite = segs
            .iter()
            .enumerate()
            .find(|(j, o)| {
                o.queue == (s.queue ^ 1)
                    && o.start <= s.start
                    && s.start < o.end
                    && relay[*j] != usize::MAX
            })
            .map(|(j, _)| relay[j]);
        relay[i] = loop {
            let r = rng.random_range(0..relays);
            if relays == 1 || !separate || Some(r) != opposite {
                break r;
            }
        };
    }
    relay
}

/// (part des tronçons vus par l'attaquant rattachés à une autre file du même appareil, part de tous
/// les tronçons dont l'attaquant retrouve le sens opposé de la conversation).
fn attack_segments(w: &World, segs: &[Segment], relay: &[usize]) -> (f64, f64) {
    let seen: Vec<usize> = (0..segs.len()).filter(|&i| relay[i] == 0).collect();
    let (mut dev_ok, mut conv_ok) = (0u32, 0u32);
    for &i in &seen {
        let s = &segs[i];
        let me = w.queues[s.queue].0;
        // (1) Appareil : la série la plus corrélée à nos dépôts, parmi dépôts et relèves des autres.
        let mut best: Option<(f64, usize)> = None;
        for &j in &seen {
            if j == i {
                continue;
            }
            let o = &segs[j];
            for (series, device) in [
                (&o.send, w.queues[o.queue].0),
                (&o.recv, w.queues[o.queue].1),
            ] {
                let sc = overlap_score(&s.send, &s.alive, series, &o.alive);
                if best.is_none_or(|(b, _)| sc > b) {
                    best = Some((sc, device));
                }
            }
        }
        dev_ok += u32::from(best.is_some_and(|(sc, d)| sc.is_finite() && d == me));
        // (2) Conversation : le tronçon dont les relèves suivent nos dépôts et inversement.
        let mut best: Option<(f64, usize)> = None;
        for &j in &seen {
            if j == i {
                continue;
            }
            let o = &segs[j];
            let sc = overlap_score(&s.send, &s.alive, &o.recv, &o.alive)
                + overlap_score(&s.recv, &s.alive, &o.send, &o.alive);
            if best.is_none_or(|(b, _)| sc > b) {
                best = Some((sc, o.queue));
            }
        }
        conv_ok += u32::from(best.is_some_and(|(sc, q)| sc.is_finite() && q == (s.queue ^ 1)));
    }
    let ratio = |ok: u32, total: usize| {
        if total == 0 {
            0.0
        } else {
            f64::from(ok) / f64::from(u32::try_from(total).unwrap())
        }
    };
    (ratio(dev_ok, seen.len()), ratio(conv_ok, segs.len()))
}

/// Plan de travail, partie 1 : la combinaison codée (relance du facteur au démarrage, renouvellement
/// quotidien à des heures propres à chaque file, sens séparés, leurres en option) mesurée contre la
/// situation d'avant. Affiche le tableau (docs/REDTEAM.md, RT-17).
#[test]
fn rt17_combined_defences_staggered_daily_renewal() {
    let restart = Defense {
        boot_restart: true,
        ..BASELINE
    };
    let decoys = |n| Defense {
        decoy_pauses: n,
        ..restart
    };
    // (nom, défense, renouvellement moyen, relais, sens séparés)
    let rows: [(&str, Defense, Option<f64>, usize, bool); 9] = [
        ("avant : 1 relais, sans renouv.", BASELINE, None, 1, false),
        ("avant : 5 relais au hasard", BASELINE, None, 5, false),
        ("renouv./j décalé, 1 relais", restart, Some(DAY), 1, false),
        (
            "renouv./j décalé, 2 relais séparés",
            restart,
            Some(DAY),
            2,
            true,
        ),
        (
            "renouv./j décalé, 5 relais séparés",
            restart,
            Some(DAY),
            5,
            true,
        ),
        (
            "idem + 1 leurre/j, 1 relais",
            decoys(1),
            Some(DAY),
            1,
            false,
        ),
        (
            "idem + 3 leurres/j, 1 relais",
            decoys(3),
            Some(DAY),
            1,
            false,
        ),
        (
            "idem + 3 leurres/j, 2 relais sép.",
            decoys(3),
            Some(DAY),
            2,
            true,
        ),
        (
            "renouv./7 j décalé, 2 relais sép.",
            restart,
            Some(7.0 * DAY),
            2,
            true,
        ),
    ];
    println!("{:36} | appareil | conversation", "scénario");
    let mut table = Vec::new();
    for (name, d, mean, relays, separate) in rows {
        let seed = 0;
        let w = world(seed, d);
        let segs = segments(seed, &w, mean);
        let relay = place(seed, &segs, relays, separate);
        let r = attack_segments(&w, &segs, &relay);
        println!("{name:36} | {:.2}     | {:.2}", r.0, r.1);
        table.push(r);
    }
    // Avant : un relais unique regroupe et relie presque tout.
    assert!(table[0].0 > 0.9 && table[0].1 > 0.9);
    // Sens séparés : avec deux relais, les deux sens ne sont jamais chez le même au même moment.
    assert!(table[3].1 < 0.02, "{:?}", table[3]);
    assert!(table[4].1 < 0.02, "{:?}", table[4]);
    // Renouvellement décalé seul (un relais) : moins bon pour l'attaquant qu'avant.
    assert!(table[2].1 < table[0].1);
    // Les leurres réduisent encore le regroupement par appareil.
    assert!(table[6].0 < table[2].0);
}
