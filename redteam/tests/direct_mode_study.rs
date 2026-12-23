//! Mode direct, de téléphone à téléphone par services onion (docs/studies/C5_MODE_SANS_RELAIS.md).
//!
//! 1. L'étude C5, écrite avant le code : délais et corrélation d'un mode direct **immédiat**.
//! 2. Red team RT-30 : le mode direct **tel qu'il est codé** (partie 2, module 4), au rythme du facteur et
//!    avec ses factices. Le résultat est une limite assumée, affichée dans l'application avant
//!    d'accepter : un observateur des deux connexions relie toujours les deux téléphones.
//!
//! Modèle de l'étude :
//! - 20 conversations, 14 jours ; chaque correspondant écrit en moyenne 10 messages par jour (processus
//!   de Poisson) ;
//! - chaque téléphone alterne des périodes « joignable » (processus du facteur vivant, Tor prêt, service
//!   onion publié) et « injoignable » (Doze, application tuée, pas de réseau), de durées exponentielles ;
//!   écrire un message rend l'expéditeur joignable pendant 2 minutes ;
//! - **direct** : un message n'arrive que lorsque les deux téléphones sont joignables en même temps ;
//! - **relais** : il arrive dès que le destinataire est joignable (le rythme du facteur s'y ajoute, voir
//!   RT-15 ; il n'est pas rejoué ici) ;
//! - **mixte** : direct si les deux sont joignables à l'écriture, relais sinon ;
//! - observateur : quelqu'un qui voit le trafic réseau des 40 téléphones (opérateur, réseau local) et
//!   cherche qui parle à qui ; en direct, un message produit une salve chez l'expéditeur et, moins de
//!   3 secondes plus tard, une salve chez le destinataire.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::panic
)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const PAIRS: usize = 20;
const DAY: f64 = 86_400.0;
const DAYS: f64 = 14.0;
const PER_DAY: f64 = 10.0;
const AWAKE_AFTER_WRITING: f64 = 120.0;

fn f64_of(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap())
}

fn exp(rng: &mut StdRng, mean: f64) -> f64 {
    -mean * (1.0 - rng.random::<f64>()).ln()
}

/// Profil de disponibilité d'un téléphone : durées moyennes joignable / injoignable (secondes).
#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    on: f64,
    off: f64,
}

const ALWAYS: Profile = Profile {
    name: "service permanent (joignable ~95 %)",
    on: 6.0 * 3600.0,
    off: 20.0 * 60.0,
};
const DOZE: Profile = Profile {
    name: "Android ordinaire (joignable ~25 %)",
    on: 20.0 * 60.0,
    off: 60.0 * 60.0,
};
const RARE: Profile = Profile {
    name: "application ouverte de temps en temps (~8 %)",
    on: 5.0 * 60.0,
    off: 55.0 * 60.0,
};

/// Périodes joignables d'un téléphone sur la durée simulée.
fn availability(rng: &mut StdRng, p: Profile) -> Vec<(f64, f64)> {
    let mut out = Vec::new();
    let mut t = -exp(rng, p.off);
    while t < DAYS * DAY {
        let start = t + exp(rng, p.off);
        let end = start + exp(rng, p.on);
        out.push((start, end));
        t = end;
    }
    out
}

fn online(periods: &[(f64, f64)], t: f64) -> bool {
    periods.iter().any(|&(a, b)| a <= t && t < b)
}

/// Premier instant ≥ `t` où le téléphone est joignable.
fn next_online(periods: &[(f64, f64)], t: f64) -> Option<f64> {
    periods
        .iter()
        .find(|&&(_, b)| b > t)
        .map(|&(a, _)| a.max(t))
}

/// Premier instant ≥ `t` où les deux sont joignables ; l'expéditeur l'est aussi pendant les deux
/// minutes qui suivent l'écriture.
fn next_both(sender: &[(f64, f64)], recipient: &[(f64, f64)], t: f64) -> Option<f64> {
    if let Some(r) = next_online(recipient, t)
        && r < t + AWAKE_AFTER_WRITING
    {
        return Some(r);
    }
    for &(a, b) in sender {
        if b <= t {
            continue;
        }
        let from = a.max(t);
        if let Some(r) = next_online(recipient, from)
            && r < b
        {
            return Some(r);
        }
    }
    None
}

struct Outcome {
    /// Délais de remise (secondes) ; `INFINITY` si non remis à la fin de la simulation.
    direct: Vec<f64>,
    relay: Vec<f64>,
    mixed: Vec<f64>,
    /// Part des messages du mode mixte partis en direct.
    mixed_direct_share: f64,
    /// Par téléphone : instants des salves visibles en mode direct, et en mode mixte.
    bursts_direct: Vec<Vec<f64>>,
    bursts_mixed: Vec<Vec<f64>>,
}

fn simulate(p: Profile, seed: u64) -> Outcome {
    let mut rng = StdRng::seed_from_u64(seed);
    let phones: Vec<Vec<(f64, f64)>> = (0..2 * PAIRS).map(|_| availability(&mut rng, p)).collect();
    let mut o = Outcome {
        direct: Vec::new(),
        relay: Vec::new(),
        mixed: Vec::new(),
        mixed_direct_share: 0.0,
        bursts_direct: vec![Vec::new(); 2 * PAIRS],
        bursts_mixed: vec![Vec::new(); 2 * PAIRS],
    };
    let mut mixed_direct = 0usize;
    for pair in 0..PAIRS {
        for (from, to) in [(2 * pair, 2 * pair + 1), (2 * pair + 1, 2 * pair)] {
            let mut t = exp(&mut rng, DAY / PER_DAY);
            // Les messages écrits le dernier jour ne sont pas comptés (ils n'ont pas eu le temps d'arriver).
            while t < (DAYS - 1.0) * DAY {
                let latency = 1.0 + 2.0 * rng.random::<f64>();
                let direct = next_both(&phones[from], &phones[to], t);
                o.direct
                    .push(direct.map_or(f64::INFINITY, |d| d - t + latency));
                if let Some(d) = direct {
                    o.bursts_direct[from].push(d);
                    o.bursts_direct[to].push(d + latency);
                }
                let relay = next_online(&phones[to], t).map_or(f64::INFINITY, |d| d - t + latency);
                o.relay.push(relay);
                if online(&phones[to], t) {
                    mixed_direct += 1;
                    o.mixed.push(latency);
                    o.bursts_mixed[from].push(t);
                    o.bursts_mixed[to].push(t + latency);
                } else {
                    o.mixed.push(relay);
                }
                t += exp(&mut rng, DAY / PER_DAY);
            }
        }
    }
    o.mixed_direct_share = f64_of(mixed_direct) / f64_of(o.mixed.len());
    o
}

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let i = ((f64_of(s.len()) - 1.0) * q).round();
    s[(0..s.len()).find(|&k| f64_of(k) >= i).unwrap()]
}

fn share_over(v: &[f64], limit: f64) -> f64 {
    f64_of(v.iter().filter(|&&d| d > limit).count()) / f64_of(v.len())
}

/// Part des téléphones dont l'observateur désigne le bon interlocuteur : pour chaque téléphone X, celui
/// des 39 autres qui a le plus de salves dans les 3 secondes qui suivent ou précèdent une salve de X.
fn linking(bursts: &[Vec<f64>]) -> f64 {
    let mut right = 0usize;
    for (x, bx) in bursts.iter().enumerate() {
        let mut best = (0usize, None);
        for (y, by) in bursts.iter().enumerate() {
            if x == y {
                continue;
            }
            let hits = bx
                .iter()
                .filter(|&&t| by.iter().any(|&u| (u - t).abs() <= 3.0))
                .count();
            if hits > best.0 {
                best = (hits, Some(y));
            }
        }
        if best.1 == Some(x ^ 1) {
            right += 1;
        }
    }
    f64_of(right) / f64_of(bursts.len())
}

fn human(secs: f64) -> String {
    if secs.is_infinite() {
        "jamais (sur 14 j)".to_owned()
    } else if secs < 90.0 {
        format!("{secs:.0} s")
    } else if secs < 5400.0 {
        format!("{:.0} min", secs / 60.0)
    } else {
        format!("{:.1} h", secs / 3600.0)
    }
}

#[test]
fn c5_study_direct_onion_mode_delays_and_linkability() {
    let mut always_direct_median = 0.0;
    let mut doze_direct_p90 = 0.0;
    let mut doze_relay_p90 = 0.0;
    let mut links = Vec::new();
    for p in [ALWAYS, DOZE, RARE] {
        let o = simulate(p, 42);
        println!("\n== {} ==", p.name);
        for (name, v) in [
            ("direct", &o.direct),
            ("relais", &o.relay),
            ("mixte ", &o.mixed),
        ] {
            println!(
                "{name} : médiane {:>10}, 90 % en {:>18}, plus d'1 h : {:>5.1} %, plus de 24 h : {:>5.1} %",
                human(quantile(v, 0.5)),
                human(quantile(v, 0.9)),
                100.0 * share_over(v, 3600.0),
                100.0 * share_over(v, DAY),
            );
        }
        let (direct, mixed) = (linking(&o.bursts_direct), linking(&o.bursts_mixed));
        println!(
            "mixte : {:.0} % des messages partent en direct ; observateur réseau : relie {:.0} % des \
             téléphones en direct, {:.0} % en mixte",
            100.0 * o.mixed_direct_share,
            100.0 * direct,
            100.0 * mixed
        );
        links.push((direct, mixed));
        if p.on == ALWAYS.on {
            always_direct_median = quantile(&o.direct, 0.5);
        }
        if p.on == DOZE.on {
            doze_direct_p90 = quantile(&o.direct, 0.9);
            doze_relay_p90 = quantile(&o.relay, 0.9);
        }
    }
    // 1. Avec un service permanent des deux côtés, le direct est quasi immédiat.
    assert!(always_direct_median < 10.0);
    // 2. Sur un Android ordinaire, le direct fait attendre nettement plus que le relais.
    assert!(doze_direct_p90 > 2.0 * doze_relay_p90);
    // 3. Sans trafic de couverture, un observateur du réseau relie presque tous les interlocuteurs dès
    //    que des messages partent en direct, y compris en mode mixte.
    for (direct, mixed) in links {
        assert!(direct > 0.9, "direct : {direct}");
        assert!(mixed > 0.9, "mixte : {mixed}");
    }
}

/// Salves vues par un observateur des 40 connexions pendant `hours` : chaque téléphone a un contact
/// (son voisin) et deux autres conversations par relais, au rythme `mode` du facteur. Avec `direct`, les
/// dépôts vers le voisin (vrais ou factices : même apparence) arrivent chez lui 1 à 3 secondes plus
/// tard ; sinon ils vont dans une file de relais et rien n'arrive chez le voisin à cet instant.
fn courier_bursts(mode: pm_courier::Mode, direct: bool, hours: f64, seed: u64) -> Vec<Vec<f64>> {
    let mut rng = StdRng::seed_from_u64(seed);
    let end = hours * 3600.0;
    let secs = |ms: u64| f64::from(u32::try_from(ms / 1000).unwrap());
    let send = secs(mode.send_mean_ms().unwrap());
    let recv = secs(mode.recv_mean_ms());
    let mut bursts = vec![Vec::new(); 2 * PAIRS];
    for x in 0..2 * PAIRS {
        for conversation in 0..3 {
            for mean in [send, recv] {
                let mut t = exp(&mut rng, mean);
                while t < end {
                    bursts[x].push(t);
                    t += exp(&mut rng, mean);
                }
            }
            if direct && conversation == 0 {
                let mut t = exp(&mut rng, send);
                while t < end {
                    bursts[x].push(t);
                    bursts[x ^ 1].push(t + 1.0 + 2.0 * rng.random::<f64>());
                    t += exp(&mut rng, send);
                }
            }
        }
    }
    bursts
}

/// RT-30, attaque réussie et assumée : les factices cachent **quand** on écrit, pas **à qui** le téléphone
/// parle. Aucun message n'est nécessaire : les dépôts du mode direct suffisent.
#[test]
fn rt30_an_observer_of_both_lines_links_direct_phones_even_with_dummies() {
    for mode in [pm_courier::Mode::Discreet, pm_courier::Mode::Balanced] {
        for hours in [1.0, 6.0] {
            let link = |direct| linking(&courier_bursts(mode, direct, hours, 7));
            let (direct, relay) = (link(true), link(false));
            println!(
                "{mode:?}, {hours:>2} h d'observation : relie {:>3.0} % en direct, {:>2.0} % par relais \
                 (hasard 3 %)",
                100.0 * direct,
                100.0 * relay
            );
            if hours > 5.0 {
                assert!(
                    direct > 0.9,
                    "{mode:?} : la limite affichée doit être revue : {direct}"
                );
            }
            assert!(
                relay < 0.2,
                "{mode:?} : le relais ne relie pas ainsi : {relay}"
            );
        }
    }
}
