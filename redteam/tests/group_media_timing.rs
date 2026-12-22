//! Médias dans les groupes : un relais malveillant qui héberge la boîte d'un membre voit l'instant de chaque
//! dépôt dans cette boîte (jamais son auteur, sa taille ni son contenu : tous les blocs se ressemblent).
//! Peut-il dire si une photo ou un message vocal a été envoyé ce jour-là ?
//!
//! Simulation (graine fixe, résultats dans docs/REDTEAM.md, RT-24) :
//! - une journée de discussion en texte : débuts toutes les 3 h en moyenne, 2 à 20 messages par discussion
//!   (groupe), une minute entre deux messages en moyenne ;
//! - la moitié des journées contient en plus un média (`GROUP_MEDIA_DEPOSITS` dépôts, quelle que soit sa
//!   taille), envoyé soit d'un coup, soit étalé avec des délais exponentiels comme le fait le facteur ;
//! - attaque : plus grand nombre de dépôts dans une fenêtre glissante, avec la fenêtre et le seuil les plus
//!   favorables à l'attaquant. 50 % = hasard.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::print_stdout
)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const DAY: f64 = 86_400.0;
const DAYS: usize = 600;
const PARTS: usize = pm_core::group::GROUP_MEDIA_DEPOSITS;
/// Fenêtres essayées par l'attaquant, en secondes.
const WINDOWS: [f64; 7] = [30.0, 120.0, 600.0, 1_800.0, 7_200.0, 21_600.0, DAY];

fn exp(rng: &mut StdRng, mean: f64) -> f64 {
    -mean * (1.0 - rng.random::<f64>()).ln()
}

/// Dépôts d'une journée de texte.
fn text_day(rng: &mut StdRng) -> Vec<f64> {
    let mut out = Vec::new();
    let mut start = exp(rng, 10_800.0);
    while start < DAY {
        let mut at = start;
        for _ in 0..rng.random_range(2..=20) {
            out.push(at);
            at += exp(rng, 60.0);
        }
        start += exp(rng, 10_800.0);
    }
    out
}

/// Ajoute un média : `mean` nul = tous les blocs d'un coup (une demi-seconde par dépôt).
fn add_media(rng: &mut StdRng, day: &mut Vec<f64>, mean: f64) {
    let mut at = rng.random::<f64>() * DAY * 0.5;
    for _ in 0..PARTS {
        day.push(at);
        at += if mean > 0.0 { exp(rng, mean) } else { 0.5 };
    }
}

/// Plus grand nombre de dépôts dans une fenêtre de `w` secondes.
fn peak(times: &[f64], w: f64) -> usize {
    let mut best = 0;
    let mut from = 0;
    for to in 0..times.len() {
        while times[to] - times[from] > w {
            from += 1;
        }
        best = best.max(to + 1 - from);
    }
    best
}

fn f(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap())
}

/// Taux de réussite du meilleur détecteur (fenêtre et seuil choisis après coup, au mieux pour lui).
fn detection(mean: f64) -> f64 {
    let mut rng = StdRng::seed_from_u64(24);
    let mut days: Vec<(bool, Vec<f64>)> = Vec::new();
    for i in 0..DAYS {
        let mut day = text_day(&mut rng);
        let media = i % 2 == 0;
        if media {
            add_media(&mut rng, &mut day, mean);
        }
        day.sort_by(f64::total_cmp);
        days.push((media, day));
    }
    let mut best = 0.0f64;
    for w in WINDOWS {
        let peaks: Vec<(bool, usize)> = days.iter().map(|(m, d)| (*m, peak(d, w))).collect();
        for limit in 0..=400 {
            let right = peaks.iter().filter(|(m, p)| (*p > limit) == *m).count();
            best = best.max(f(right) / f(DAYS));
        }
    }
    best
}

#[test]
fn rt24_spreading_a_group_media_hides_it_better_than_a_burst_but_not_completely() {
    let mut rates = Vec::new();
    for mean in [0.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0] {
        let rate = 100.0 * detection(mean);
        println!(
            "délai moyen {mean:>4} s : média repéré {rate:.0} %, durée moyenne {:.0} min",
            mean * f(PARTS) / 60.0
        );
        rates.push(rate);
    }
    // En rafale, le relais ne se trompe pas ; le rythme du facteur lui retire au moins vingt points.
    assert!(rates[0] > 99.0);
    let used = f64::from(u32::try_from(pm_courier::table::SPREAD_MEAN_MS).unwrap()) / 1_000.0;
    let real = 100.0 * detection(used);
    assert!(real <= 80.0, "repéré à {real:.0} %");
    // Limite connue, écrite dans docs/REDTEAM.md : on reste loin du hasard. Si cette ligne échoue, la
    // protection s'est améliorée et la documentation est à revoir.
    assert!(real >= 60.0, "repéré à {real:.0} %");
}
