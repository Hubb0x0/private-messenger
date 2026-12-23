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

// --- RT-15 corrigé : le facteur réel (`pm_courier::Courier`) ---

mod courier_sim {
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, VecDeque};

    use pm_courier::{
        Courier, Mode, Network, Pace, Prepared, Request, Seed, SendEntry, Table, Unreachable,
    };
    use pm_proto::{AuthKey, BLOB_LEN, Blob, Command, RelayAddress, Response, SendId};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::{DAY, PAIRS, exp};

    /// Réseau factice : le relais (attaquant) note l'instant de chaque dépôt, rien d'autre.
    struct Recorder {
        now: u64,
        sends: Vec<(SendId, u64)>,
    }

    impl Network for Recorder {
        fn request(
            &mut self,
            _relay: &RelayAddress,
            command: Command,
            _key: Option<&AuthKey>,
        ) -> Result<Response, Unreachable> {
            Ok(match command {
                Command::Send { send_id, .. } => {
                    self.sends.push((send_id, self.now));
                    Response::Ok
                }
                Command::Recv { .. } => Response::Empty,
                _ => Response::Ok,
            })
        }
        fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
            Err(Unreachable)
        }
        fn submit(&mut self, _: u64, _: &pm_proto::SignedCommand) -> Result<Response, Unreachable> {
            Err(Unreachable)
        }
    }

    fn ms(s: f64) -> u64 {
        // Durées simulées positives et bornées (quelques jours) : conversion sans perte utile.
        let v = s.max(0.0).round();
        format!("{v:.0}").parse::<u64>().unwrap() * 1000
    }

    fn secs(ms: u64) -> f64 {
        f64::from(u32::try_from(ms / 1000).unwrap())
    }

    /// Mêmes conversations que `simulate` (rafales toutes les 3 h en moyenne, 2 à 10 messages alternés),
    /// mais chaque participant a son facteur : un vrai message est remis au facteur (`Enqueue`) et part
    /// au créneau ; la réponse est écrite après réception (relève de 20 s puis 40 s de saisie, en
    /// moyenne) du message **effectivement déposé**. Renvoie les instants de dépôt vus par le relais.
    pub fn simulate(mode: Mode, days: f64, seed: u64) -> (Vec<Vec<f64>>, Vec<f64>) {
        let (queues, latencies, _) = simulate_mixed(mode, 0, days, seed);
        (queues, latencies)
    }

    /// Comme `simulate`, mais les `fast_pairs` premières conversations sont marquées Rapide **dans la
    /// table** (réglage par conversation), et chacun de leurs deux téléphones a, dans le même facteur,
    /// une seconde conversation restée au rythme général, où personne n'écrit. Troisième valeur
    /// renvoyée : les dépôts de ces files voisines (`2 * p + côté`).
    pub fn simulate_mixed(
        mode: Mode,
        fast_pairs: usize,
        days: f64,
        seed: u64,
    ) -> (Vec<Vec<f64>>, Vec<f64>, Vec<Vec<f64>>) {
        let end = ms(DAY * days);
        let mut rng = StdRng::seed_from_u64(seed);
        let relay = RelayAddress::new("relais.example:5223").unwrap();
        let blob = Blob::from_bytes(&[0x42; BLOB_LEN]).unwrap();
        let mut queues = vec![Vec::new(); 2 * PAIRS];
        let mut neighbours = vec![Vec::new(); 2 * fast_pairs];
        let mut latencies = Vec::new();
        let id_of = |q: usize, neighbour: bool| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&u64::try_from(q).unwrap().to_be_bytes());
            b[31] = u8::from(neighbour);
            SendId::from_bytes(b)
        };
        for p in 0..PAIRS {
            let fast = p < fast_pairs;
            let ids = [2 * p + 1, 2 * p].map(|q| id_of(q, false));
            let neighbour_ids = [2 * p, 2 * p + 1].map(|q| id_of(q, true));
            let mut net = Recorder {
                now: 0,
                sends: Vec::new(),
            };
            let mut couriers = [Courier::new(), Courier::new()];
            for (side, c) in couriers.iter_mut().enumerate() {
                let mut send = vec![SendEntry {
                    relay: relay.clone(),
                    send_id: ids[side],
                    seed: Seed::from_bytes(&[u8::try_from(side).unwrap() + 1; 32]),
                    pace: if fast { Pace::Fast } else { Pace::General },
                    previous: Vec::new(),
                }];
                if fast {
                    send.push(SendEntry {
                        relay: relay.clone(),
                        send_id: neighbour_ids[side],
                        seed: Seed::from_bytes(&[u8::try_from(side).unwrap() + 3; 32]),
                        pace: Pace::General,
                        previous: Vec::new(),
                    });
                }
                let table = Table {
                    mode,
                    recv: Vec::new(),
                    send,
                    ..Table::default()
                };
                c.apply(&mut net, Request::SetTable(table), 0);
            }
            // Écritures à venir : (instant, auteur, rafale), et messages restants par rafale.
            let mut writes = BinaryHeap::new();
            let mut remaining = Vec::new();
            let mut t = exp(&mut rng, 3.0 * 3600.0);
            while ms(t) < end {
                let burst = remaining.len();
                remaining.push(rng.random_range(2..=10u32) - 1);
                writes.push(Reverse((ms(t), rng.random_range(0..2usize), burst)));
                t += exp(&mut rng, 3.0 * 3600.0);
            }
            // Messages remis à chaque facteur et pas encore déposés : (rafale, instant d'écriture).
            let mut queued: [VecDeque<(usize, u64)>; 2] = [VecDeque::new(), VecDeque::new()];
            let mut now = 0u64;
            loop {
                let slot = (0..2)
                    .filter_map(|i| couriers[i].next_in_ms(now).map(|d| (now + d, i)))
                    .min();
                let write = writes.peek().map(|Reverse(w)| *w);
                let next = match (slot, write) {
                    (Some(s), Some(w)) if w.0 < s.0 => Err(w),
                    (Some(s), _) => Ok(s),
                    (None, Some(w)) => Err(w),
                    (None, None) => break,
                };
                match next {
                    Err((at, writer, burst)) => {
                        if at >= end {
                            break;
                        }
                        writes.pop();
                        now = at;
                        let enqueue = Request::Enqueue {
                            send_id: ids[writer],
                            blob: blob.clone(),
                        };
                        couriers[writer].apply(&mut net, enqueue, now);
                        queued[writer].push_back((burst, now));
                    }
                    Ok((at, side)) => {
                        if at >= end {
                            break;
                        }
                        now = at;
                        net.now = now;
                        let before = couriers[side].pending_len();
                        couriers[side].tick(&mut net, now);
                        // Comme le service : état enregistré après chaque échange.
                        couriers[side].save().unwrap();
                        couriers[side].saved(true);
                        if couriers[side].pending_len() < before {
                            let (burst, written) = queued[side].pop_front().unwrap();
                            latencies.push(secs(now - written));
                            if remaining[burst] > 0 {
                                remaining[burst] -= 1;
                                let reply = now + ms(exp(&mut rng, 20.0) + exp(&mut rng, 40.0));
                                writes.push(Reverse((reply, 1 - side, burst)));
                            }
                        }
                    }
                }
            }
            for (id, at) in net.sends {
                if id == ids[0] {
                    queues[2 * p + 1].push(secs(at));
                } else if id == ids[1] {
                    queues[2 * p].push(secs(at));
                } else if id == neighbour_ids[0] {
                    neighbours[2 * p].push(secs(at));
                } else {
                    neighbours[2 * p + 1].push(secs(at));
                }
            }
        }
        for q in queues.iter_mut().chain(&mut neighbours) {
            q.sort_by(f64::total_cmp);
        }
        (queues, latencies, neighbours)
    }
}

/// Part des files reliées à la bonne partenaire quand les dépôts sont ceux du facteur réel.
fn courier_linking(mode: pm_courier::Mode, days: f64, seeds: u64) -> (f64, f64) {
    let (mut right, mut total, mut lat) = (0usize, 0usize, Vec::new());
    let span = DAY * days;
    for seed in 0..seeds {
        let (q, l) = courier_sim::simulate(mode, days, seed);
        lat.extend(l);
        for x in 0..q.len() {
            // Chaque score calculé une seule fois (même classement que `linking_accuracy`).
            let scores: Vec<(usize, f64)> = (0..q.len())
                .filter(|&y| y != x)
                .map(|y| (y, score(&q[x], &q[y], span)))
                .collect();
            let best = scores.iter().max_by(|a, b| a.1.total_cmp(&b.1)).unwrap().0;
            right += usize::from(best == x ^ 1);
            total += 1;
        }
    }
    lat.sort_by(f64::total_cmp);
    let median = lat.get(lat.len() / 2).copied().unwrap_or(0.0);
    (f64_of(right) / f64_of(total), median)
}

/// RT-15 — CORRIGÉ (décisions du propriétaire) : avec le facteur, chaque file dépose à son propre
/// rythme (loi exponentielle de moyenne 5 min en Discret, 1 min en Équilibré), un vrai message
/// remplaçant un factice. Le relais qui voit les deux files pendant une semaine ne relie plus les
/// conversations (hasard : 1/99 ≈ 0,01). En Rapide (envoi immédiat, sans factices), elles restent
/// reliées : c'est l'avertissement affiché par l'application.
#[test]
fn rt15_the_courier_rhythm_defeats_deposit_timing_correlation() {
    use pm_courier::Mode;
    let (discreet, lat_d) = courier_linking(Mode::Discreet, 7.0, 2);
    let (balanced, lat_b) = courier_linking(Mode::Balanced, 1.0, 2);
    let (fast, lat_f) = courier_linking(Mode::Fast, 7.0, 2);
    println!(
        "RT-15 facteur : Discret 7 j {discreet:.3} (latence médiane {lat_d:.0} s), Équilibré 1 j \
         {balanced:.3} ({lat_b:.0} s), Rapide 7 j {fast:.3} ({lat_f:.0} s)"
    );
    assert!(discreet < 0.05, "Discret {discreet}");
    assert!(balanced < 0.05, "Équilibré {balanced}");
    assert!(fast > 0.95, "Rapide : reliées (avertissement) {fast}");
    // Latence médiane de l'ordre de l'intervalle moyen (la file d'attente d'une rafale l'allonge).
    assert!(lat_d < 900.0 && lat_b < 180.0 && lat_f < 1.0);
}

/// Étude « rythme par conversation » (docs/studies/C3_RYTHME_PAR_CONVERSATION.md) : la moitié des
/// conversations en Rapide, l'autre en Discret, toutes sur le même relais pendant une semaine. Mesure
/// ce que le relais apprend : (1) il relie toujours les deux files d'une conversation Rapide ; (2) il
/// ne relie pas celles d'une conversation Discret, même entourée de conversations Rapides ; (3) il
/// reconnaît le rythme de chaque file au seul nombre de dépôts. Aucun mélange n'est codé dans
/// l'application : chaque paire simulée a ses deux facteurs, comme si le rythme se réglait par contact.
#[test]
fn c3_study_mixed_rhythms_fast_pairs_stay_linked_discreet_pairs_stay_hidden() {
    use pm_courier::Mode;
    let days = 7.0;
    let span = DAY * days;
    let (mut fast_right, mut fast_total, mut disc_right, mut disc_total) =
        (0usize, 0usize, 0usize, 0usize);
    let (mut classified, mut queues_seen) = (0usize, 0usize);
    for seed in 0..2 {
        let (fast, _) = courier_sim::simulate(Mode::Fast, days, seed);
        let (discreet, _) = courier_sim::simulate(Mode::Discreet, days, seed + 100);
        // Paires 0..25 en Rapide, 25..50 en Discret.
        let half = PAIRS;
        let q: Vec<&Vec<f64>> = (0..2 * PAIRS)
            .map(|i| if i < half { &fast[i] } else { &discreet[i] })
            .collect();
        // Seuil de classement : à mi-chemin (en moyenne géométrique) entre le nombre de dépôts attendu
        // en Discret (un toutes les 5 min) et l'activité réelle simulée.
        let per_day_discreet = 288.0;
        for (i, deposits) in q.iter().enumerate() {
            let per_day = f64_of(deposits.len()) / days;
            let guess_discreet = per_day > per_day_discreet / 2.0;
            classified += usize::from(guess_discreet == (i >= half));
            queues_seen += 1;
        }
        for x in 0..q.len() {
            let best = (0..q.len())
                .filter(|&y| y != x)
                .map(|y| (y, score(q[x], q[y], span)))
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .unwrap()
                .0;
            if x < half {
                fast_right += usize::from(best == x ^ 1);
                fast_total += 1;
            } else {
                disc_right += usize::from(best == x ^ 1);
                disc_total += 1;
            }
        }
    }
    let fast_rate = f64_of(fast_right) / f64_of(fast_total);
    let disc_rate = f64_of(disc_right) / f64_of(disc_total);
    let class_rate = f64_of(classified) / f64_of(queues_seen);
    println!(
        "C3 rythmes mélangés, 7 j : files Rapide reliées {fast_rate:.3}, files Discret reliées \
         {disc_rate:.3}, rythme de la file reconnu {class_rate:.3}"
    );
    assert!(fast_rate > 0.95, "Rapide : {fast_rate}");
    // Seuil : le hasard vaut ici environ 2 % (une file Discrète n'a pour rivales sérieuses que les
    // 49 autres files Discrètes, les files Rapides ont trop peu de dépôts pour l'emporter) ; sur
    // 100 files, 10 % n'est dépassé par hasard qu'une fois sur 30 000 (DECISIONS, « Seuil du test C3 »).
    assert!(disc_rate < 0.10, "Discret : {disc_rate}");
    assert!(class_rate > 0.99, "classement : {class_rate}");
}

/// B3 — rythme par conversation, avec le **vrai** mélange : la table est en Discret, la moitié des
/// conversations y est marquée Rapide, et chaque téléphone d'une conversation Rapide tient dans le
/// même facteur une conversation voisine restée en Discret. Le relais relie les deux files d'une
/// conversation Rapide (limite affichée dans l'application), ne relie pas celles d'une conversation
/// Discrète, et ne rapproche pas la file Rapide d'un téléphone de sa voisine Discrète par les heures
/// de dépôt (les coupures de réseau, RT-17, sont hors de cette mesure).
#[test]
fn b3_a_fast_conversation_does_not_expose_the_discreet_ones_of_the_same_courier() {
    use pm_courier::Mode;
    let days = 7.0;
    let span = DAY * days;
    let fast_pairs = PAIRS / 2;
    let (mut fast, mut disc, mut same_phone) =
        ((0usize, 0usize), (0usize, 0usize), (0usize, 0usize));
    for seed in 0..2 {
        let (queues, _, neighbours) =
            courier_sim::simulate_mixed(Mode::Discreet, fast_pairs, days, seed);
        let all: Vec<&Vec<f64>> = queues.iter().chain(&neighbours).collect();
        let best = |x: usize| {
            (0..all.len())
                .filter(|&y| y != x)
                .map(|y| (y, score(all[x], all[y], span)))
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .unwrap()
                .0
        };
        for x in 0..queues.len() {
            let hit = usize::from(best(x) == x ^ 1);
            if x < 2 * fast_pairs {
                fast = (fast.0 + hit, fast.1 + 1);
            } else {
                disc = (disc.0 + hit, disc.1 + 1);
            }
        }
        // File voisine `n` : même téléphone que la file Rapide `n ^ 1`.
        for n in 0..neighbours.len() {
            let hit = usize::from(best(queues.len() + n) == n ^ 1);
            same_phone = (same_phone.0 + hit, same_phone.1 + 1);
        }
    }
    let rate = |(hit, total): (usize, usize)| f64_of(hit) / f64_of(total);
    println!(
        "B3 mélange réel, 7 j : Rapide reliées {:.3}, Discret reliées {:.3}, voisine Discrète \
         rapprochée de la file Rapide du même téléphone {:.3}",
        rate(fast),
        rate(disc),
        rate(same_phone)
    );
    assert!(rate(fast) > 0.95, "Rapide : {}", rate(fast));
    // Hasard : 1 à 2 % ; seuil à 10 % pour 100 files (même raison que le test C3).
    assert!(rate(disc) < 0.10, "Discret : {}", rate(disc));
    assert!(
        rate(same_phone) < 0.10,
        "même téléphone : {}",
        rate(same_phone)
    );
}
