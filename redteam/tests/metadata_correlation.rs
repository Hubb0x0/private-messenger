//! Métadonnées : un relais malveillant qui héberge les deux files d'une conversation observe l'instant
//! exact de chaque dépôt (`SEND`) sur chaque file (pas l'expéditeur : Tor, une connexion par file).
//! Peut-il dire quelles files forment une conversation, donc relier deux interlocuteurs ?
//!
//! Simulation (graine fixe, résultats chiffrés dans docs/REDTEAM.md, RT-15) :
//! - 50 conversations, 100 files, 24 h ; rafales d'échanges (début toutes les 3 h en moyenne, 2 à 10
//!   messages alternés, réponse après 20 s de relève + 40 s de saisie en moyenne) ;
//! - bruit de trafic du cœur (`pm_core::noise`, mêmes délais que l'application) : chaque participant
//!   dépose des messages factices dans la file de son interlocuteur ;
//! - attaque : pour chaque file X, le relais classe les autres files Y par excès de dépôts sur Y dans les
//!   W secondes qui suivent un dépôt sur X (par rapport au hasard) et désigne la meilleure.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::noise::NoiseLevel;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const PAIRS: usize = 50;
const DAY: f64 = 86_400.0;
const SEEDS: u64 = 4;
const WINDOW: f64 = 180.0;

/// Conversion exacte d'un petit compteur.
fn f64_of(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap())
}

fn exp(rng: &mut StdRng, mean: f64) -> f64 {
    -mean * (1.0 - rng.random::<f64>()).ln()
}

/// Dépôts observés par file : la file `2p` reçoit ce que B écrit à A, `2p+1` ce que A écrit à B.
/// Ordonnancement des dépôts.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Comportement actuel : un vrai message part aussitôt, le bruit s'y ajoute.
    Current,
    /// Contre-mesure candidate (non implémentée) : dépôts uniquement aux instants du processus de bruit ;
    /// un vrai message attend le prochain instant et remplace le message factice.
    Substitution,
}

fn simulate(level: NoiseLevel, mode: Mode, contacts: u32, days: f64, seed: u64) -> Vec<Vec<f64>> {
    let end = DAY * days;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut queues = vec![Vec::new(); 2 * PAIRS];
    for p in 0..PAIRS {
        // Vrais messages (instants où l'utilisateur appuie sur « envoyer »), par participant.
        let mut real = [Vec::new(), Vec::new()];
        let mut t = exp(&mut rng, 3.0 * 3600.0);
        while t < end {
            let n = rng.random_range(2..=10);
            let mut writer = rng.random_range(0..2usize);
            let mut at = t;
            for _ in 0..n {
                real[writer].push(at);
                writer = 1 - writer;
                at += exp(&mut rng, 20.0) + exp(&mut rng, 40.0);
            }
            t += exp(&mut rng, 3.0 * 3600.0);
        }
        // Bruit : le cœur tire le destinataire uniformément parmi les contacts, donc la file de cette
        // conversation reçoit une part 1/contacts du bruit de chaque participant.
        for side in 0..2 {
            let mut slots = Vec::new();
            let mut at = 0.0;
            while let Some(d) = level.next_delay(&mut rng) {
                at += d.as_secs_f64();
                if at >= end {
                    break;
                }
                if rng.random_range(0..contacts) == 0 {
                    slots.push(at);
                }
            }
            let q = &mut queues[2 * p + side];
            match mode {
                Mode::Current => {
                    q.extend_from_slice(&real[side]);
                    q.extend(slots);
                }
                // Le relais ne voit que les instants des créneaux, quel que soit leur contenu.
                Mode::Substitution => q.extend(slots),
            }
        }
    }
    for q in &mut queues {
        q.sort_by(f64::total_cmp);
    }
    queues
}

/// Nombre de dépôts sur `y` qui suivent un dépôt sur `x` de moins de `WINDOW` secondes, moins ce que
/// le hasard donnerait (dépôts de `y` × part de la journée couverte par les fenêtres de `x`).
fn score(x: &[f64], y: &[f64], span: f64) -> f64 {
    let mut covered = 0.0;
    let mut end = f64::MIN;
    for &a in x {
        let (s, e) = (a.max(end), a + WINDOW);
        if e > s {
            covered += e - s;
        }
        end = end.max(e);
    }
    let hits = y
        .iter()
        .filter(|&&b| {
            let i = x.partition_point(|&a| a < b);
            i > 0 && b - x[i - 1] <= WINDOW
        })
        .count();
    f64_of(hits) - f64_of(y.len()) * covered / span
}

/// Part des files pour lesquelles le relais désigne la bonne file partenaire.
fn linking_accuracy(level: NoiseLevel, mode: Mode, contacts: u32, days: f64) -> f64 {
    let mut right = 0usize;
    let mut total = 0usize;
    let span = DAY * days;
    for seed in 0..SEEDS {
        let q = simulate(level, mode, contacts, days, seed);
        for x in 0..q.len() {
            let partner = x ^ 1;
            let best = (0..q.len())
                .filter(|&y| y != x)
                .max_by(|&a, &b| score(&q[x], &q[a], span).total_cmp(&score(&q[x], &q[b], span)))
                .unwrap();
            right += usize::from(best == partner);
            total += 1;
        }
    }
    f64_of(right) / f64_of(total)
}

#[test]
fn rt15_open_finding_deposit_timing_links_conversations() {
    use NoiseLevel::{High, Low, Normal, Off};
    let acc = |level, contacts, days| linking_accuracy(level, Mode::Current, contacts, days);
    // Au hasard, le relais tomberait juste une fois sur 99 (≈ 0,01).
    // Sans bruit : la conversation est reconnue presque à coup sûr en un jour.
    assert!(acc(Off, 1, 1.0) > 0.95);
    // Un seul contact, bruit dense : en un jour, l'attaque échoue.
    assert!(acc(High, 1, 1.0) < 0.1);
    assert!(acc(Low, 1, 1.0) > 0.8, "bruit faible : presque sans effet");
    // Dix contacts (le bruit se répartit entre eux) : même le bruit dense ne protège plus qu'en partie.
    assert!(acc(Normal, 10, 1.0) > 0.8);
    // Une semaine d'observation : toutes les conversations sont reliées, quel que soit le bruit.
    for level in [Off, Low, Normal, High] {
        assert!(acc(level, 10, 7.0) > 0.95, "{level:?}");
    }
}

/// Contre-mesure candidate, chiffrée pour la décision du propriétaire (RT-15, non implémentée) : si les
/// dépôts n'ont lieu qu'aux instants du bruit, ces instants ne dépendent plus des vrais messages et
/// l'attaque retombe au niveau du hasard, même après une semaine. Coût : latence moyenne d'un intervalle
/// (5 min en `Normal`, 1 min en `High`), dépôts permanents (batterie, données).
#[test]
fn rt15_countermeasure_substitution_defeats_timing_correlation() {
    for level in [NoiseLevel::Normal, NoiseLevel::High] {
        let acc = linking_accuracy(level, Mode::Substitution, 10, 7.0);
        assert!(acc < 0.05, "{level:?} {acc}");
    }
}
