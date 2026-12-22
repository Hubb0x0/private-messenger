//! RT-32 — Prototype de mixnet, hors de l'application (docs/studies/P3_5_MIXNET.md) : combien de
//! conversations un attaquant relie-t-il **avant** (Tor, aujourd'hui) et **après** (mixnet) ?
//!
//! Les téléphones utilisent le vrai facteur (`pm_courier::Courier`) ; seul le transport est simulé.
//! 100 téléphones, 50 conversations (rafales toutes les 3 h en moyenne, 2 à 10 messages alternés), deux
//! files par conversation : ce que A dépose, B le relève, et inversement.
//!
//! Attaquants :
//! - **relais** : il voit l'heure exacte de chaque dépôt et de chaque relève, file par file, jamais qui ;
//! - **observateur global** : il voit l'heure et la taille de tout ce que chaque téléphone (adresse IP)
//!   émet, jamais les files ;
//! - **les deux ensemble** : ils cherchent quel téléphone dépose dans une file et quel téléphone la
//!   relève. Les deux trouvés : la conversation est reliée à deux adresses IP.
//!
//! Transports :
//! - **Tor** : un échange du téléphone arrive au relais 0,3 à 2 s plus tard, sans mélange ;
//! - **mixnet** : trois couches de mélange, délai exponentiel de moyenne 50 ms par couche (valeur de la
//!   documentation de Nym), et trafic de couverture à débit constant : le téléphone émet des paquets
//!   identiques à des instants indépendants de ce qu'il fait. C'est le **meilleur cas** pour le mixnet :
//!   aucun nœud malveillant, aucune perte, débit jamais dépassé. L'observateur ne voit plus qu'une
//!   chose : si le téléphone émet, donc s'il est en ligne.
//!
//! Coupures : une par jour et par téléphone, de 1 h à 8 h (même modèle que RT-17).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::panic
)]

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use pm_courier::{
    Courier, Mode, Network, Pace, Prepared, RecvEntry, Request, Seed, SendEntry, Table, Unreachable,
};
use pm_proto::{AuthKey, BLOB_LEN, Blob, Command, RecvId, RelayAddress, Response, SendId};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const PAIRS: usize = 50;
const PHONES: usize = 2 * PAIRS;
const DAY: f64 = 86_400.0;
const HOUR: f64 = 3600.0;
/// Fenêtre de l'attaque par les horaires (même valeur que RT-15).
const WINDOW: f64 = 180.0;
/// Délai moyen de mélange par couche, trois couches (nym.com/docs, « Packet mixing »).
const MIX_MEAN: f64 = 0.05;
/// Marge de l'attaquant sur le trajet dans le mixnet.
const MIX_SLACK: f64 = 10.0;

fn f64_of(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap())
}

fn exp(rng: &mut StdRng, mean: f64) -> f64 {
    -mean * (1.0 - rng.random::<f64>()).ln()
}

fn ms(s: f64) -> u64 {
    format!("{:.0}", s.max(0.0) * 1000.0).parse().unwrap()
}

fn secs(ms: u64) -> f64 {
    f64::from(u32::try_from(ms).unwrap()) / 1000.0
}

/// Ce que fait réellement chaque téléphone, avant tout transport.
struct World {
    /// Par file `q` : instants des dépôts (téléphone `q`) et des relèves (téléphone `q ^ 1`).
    deposits: Vec<Vec<f64>>,
    polls: Vec<Vec<f64>>,
    /// Par téléphone : coupures `[début, fin)`.
    gaps: Vec<Vec<(f64, f64)>>,
    span: f64,
}

struct Wire<'a> {
    now: u64,
    gaps: &'a [(f64, f64)],
    deposits: Vec<u64>,
    polls: Vec<u64>,
}

impl Network for Wire<'_> {
    fn request(
        &mut self,
        _: &RelayAddress,
        command: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        let t = secs(self.now);
        if self.gaps.iter().any(|&(s, e)| s <= t && t < e) {
            return Err(Unreachable);
        }
        Ok(match command {
            Command::Send { .. } => {
                self.deposits.push(self.now);
                Response::Ok
            }
            Command::Recv { .. } => {
                self.polls.push(self.now);
                Response::Empty
            }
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

fn world(mode: Mode, outages: bool, days: u32, seed: u64) -> World {
    let mut rng = StdRng::seed_from_u64(seed);
    let span = DAY * f64::from(days);
    let end = ms(span);
    let relay = RelayAddress::new("relais.example:5223").unwrap();
    let blob = Blob::from_bytes(&[0x42; BLOB_LEN]).unwrap();
    let gaps: Vec<Vec<(f64, f64)>> = (0..PHONES)
        .map(|_| {
            let mut g = Vec::new();
            for d in 0..days {
                if outages {
                    let s = DAY * f64::from(d) + rng.random_range(0.0..DAY);
                    g.push((s, s + rng.random_range(HOUR..8.0 * HOUR)));
                }
            }
            g
        })
        .collect();
    let mut w = World {
        deposits: vec![Vec::new(); PHONES],
        polls: vec![Vec::new(); PHONES],
        gaps,
        span,
    };
    for p in 0..PAIRS {
        // Téléphone `2p + côté` : dépose dans la file `2p + côté`, relève la file de l'autre.
        let id = |side: usize| {
            let mut b = [0x11u8; 32];
            b[..8].copy_from_slice(&u64::try_from(2 * p + side).unwrap().to_be_bytes());
            b
        };
        let gaps = [w.gaps[2 * p].clone(), w.gaps[2 * p + 1].clone()];
        let mut wires = [0, 1].map(|side| Wire {
            now: 0,
            gaps: &gaps[side],
            deposits: Vec::new(),
            polls: Vec::new(),
        });
        let mut couriers = [Courier::new(), Courier::new()];
        for side in 0..2 {
            let seed_of = |k: usize| Seed::from_bytes(&[u8::try_from(k).unwrap() + 1; 32]);
            let table = Table {
                mode,
                recv: vec![RecvEntry {
                    relay: relay.clone(),
                    recv_id: RecvId::from_bytes(id(1 - side)),
                    seed: seed_of(side + 2),
                    fast: false,
                }],
                send: vec![SendEntry {
                    relay: relay.clone(),
                    send_id: SendId::from_bytes(id(side)),
                    seed: seed_of(side),
                    pace: Pace::General,
                    previous: Vec::new(),
                }],
                ..Table::default()
            };
            couriers[side].apply(&mut wires[side], Request::SetTable(table), 0);
        }
        // Écritures à venir : (instant, auteur, messages restants dans la rafale).
        let mut writes = BinaryHeap::new();
        let mut t = exp(&mut rng, 3.0 * HOUR);
        while t < span {
            writes.push(Reverse((
                ms(t),
                rng.random_range(0..2usize),
                rng.random_range(1..10u32),
            )));
            t += exp(&mut rng, 3.0 * HOUR);
        }
        // Rafales remises au facteur, puis déposées et pas encore relevées, par auteur.
        let mut queued: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
        let mut stored: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
        let mut now = 0u64;
        loop {
            let slot = (0..2)
                .filter_map(|i| couriers[i].next_in_ms(now).map(|d| (now + d, i)))
                .min()
                .unwrap();
            if let Some(&Reverse((at, writer, left))) = writes.peek()
                && at < slot.0
            {
                if at >= end {
                    break;
                }
                writes.pop();
                now = at;
                wires[writer].now = now;
                let enqueue = Request::Enqueue {
                    send_id: SendId::from_bytes(id(writer)),
                    blob: blob.clone(),
                };
                couriers[writer].apply(&mut wires[writer], enqueue, now);
                queued[writer].push(left);
                continue;
            }
            let (at, side) = slot;
            if at >= end {
                break;
            }
            now = at;
            wires[side].now = now;
            let (before, polled) = (couriers[side].pending_len(), wires[side].polls.len());
            couriers[side].tick(&mut wires[side], now);
            // Comme le service : état enregistré après chaque échange.
            couriers[side].save().unwrap();
            if couriers[side].pending_len() < before {
                let left = queued[side].remove(0);
                stored[side].push(left);
            }
            if wires[side].polls.len() > polled {
                for left in std::mem::take(&mut stored[1 - side]) {
                    if left > 0 {
                        writes.push(Reverse((now + ms(exp(&mut rng, 40.0)), side, left - 1)));
                    }
                }
            }
        }
        for (side, wire) in wires.into_iter().enumerate() {
            w.deposits[2 * p + side] = wire.deposits.into_iter().map(secs).collect();
            w.polls[2 * p + (1 - side)] = wire.polls.into_iter().map(secs).collect();
        }
    }
    w
}

#[derive(Clone, Copy, PartialEq)]
enum Transport {
    Tor,
    Mixnet,
}

impl Transport {
    fn delay(self, rng: &mut StdRng) -> f64 {
        match self {
            Transport::Tor => rng.random_range(0.3..2.0),
            Transport::Mixnet => {
                rng.random_range(0.3..1.0) + (0..3).map(|_| exp(rng, MIX_MEAN)).sum::<f64>()
            }
        }
    }
}

/// Instants tels que le relais les voit, après le transport.
fn at_relay(rng: &mut StdRng, sent: &[Vec<f64>], transport: Transport) -> Vec<Vec<f64>> {
    sent.iter()
        .map(|q| {
            let mut v: Vec<f64> = q.iter().map(|t| t + transport.delay(rng)).collect();
            v.sort_by(f64::total_cmp);
            v
        })
        .collect()
}

/// Ce que l'observateur global voit partir de chaque téléphone. Un dépôt et une relève n'ont pas la même
/// forme : avec Tor, il les distingue.
struct Seen {
    deposits: Vec<Vec<f64>>,
    polls: Vec<Vec<f64>>,
}

/// Avec le mixnet, un débit constant tant que le téléphone est en ligne (un paquet toutes les 5 minutes en
/// moyenne est gardé ici : ces instants ne portent aucune information, leur densité ne change rien).
fn on_the_wire(rng: &mut StdRng, w: &World, transport: Transport) -> Seen {
    if transport == Transport::Tor {
        return Seen {
            deposits: w.deposits.clone(),
            polls: (0..PHONES)
                .map(|phone| w.polls[phone ^ 1].clone())
                .collect(),
        };
    }
    let mut steady = || -> Vec<Vec<f64>> {
        (0..PHONES)
            .map(|phone| {
                let mut v = Vec::new();
                let mut t = exp(rng, 300.0);
                while t < w.span {
                    if !offline(&w.gaps[phone], t, 0.0) {
                        v.push(t);
                    }
                    t += exp(rng, 300.0);
                }
                v
            })
            .collect()
    };
    Seen {
        deposits: steady(),
        polls: steady(),
    }
}

/// Hors ligne à l'instant `t`, en laissant `slack` secondes aux paquets déjà partis.
fn offline(gaps: &[(f64, f64)], t: f64, slack: f64) -> bool {
    gaps.iter().any(|&(s, e)| s + slack <= t && t < e)
}

/// Attaque de RT-15 : excès d'événements de `y` dans les `window` secondes qui suivent ceux de `x`.
fn follows(x: &[f64], y: &[f64], window: f64, span: f64) -> f64 {
    let mut covered = 0.0;
    let mut end = f64::MIN;
    for &a in x {
        let (s, e) = (a.max(end), a + window);
        if e > s {
            covered += e - s;
        }
        end = end.max(e);
    }
    let hits = y
        .iter()
        .filter(|&&b| {
            let i = x.partition_point(|&a| a < b);
            i > 0 && b - x[i - 1] <= window
        })
        .count();
    f64_of(hits) - f64_of(y.len()) * covered / span
}

/// Meilleur candidat ; les ex æquo sont départagés au hasard (sinon l'ordre des indices fausserait la
/// mesure quand l'attaquant ne sait rien).
fn best(rng: &mut StdRng, candidates: impl Iterator<Item = (usize, f64)>) -> usize {
    candidates
        .map(|(i, s)| (i, s, rng.random::<f64>()))
        .max_by(|a, b| a.1.total_cmp(&b.1).then(a.2.total_cmp(&b.2)))
        .unwrap()
        .0
}

/// Part des séries dont la partenaire (`x ^ 1`) est désignée par les horaires.
fn linked_by_timing(rng: &mut StdRng, series: &[Vec<f64>], span: f64) -> f64 {
    let right = (0..series.len())
        .filter(|&x| {
            let scores = (0..series.len())
                .filter(|&y| y != x)
                .map(|y| (y, follows(&series[x], &series[y], WINDOW, span)));
            best(rng, scores) == x ^ 1
        })
        .count();
    f64_of(right) / f64_of(series.len())
}

/// Téléphone à l'origine d'une série d'événements vus au relais.
fn origin(
    rng: &mut StdRng,
    w: &World,
    wire: &[Vec<f64>],
    transport: Transport,
    events: &[f64],
) -> usize {
    let scores = (0..PHONES).map(|phone| {
        let score = match transport {
            // Chaque événement au relais suit de moins de 2 s un envoi du bon téléphone.
            Transport::Tor => follows(&wire[phone], events, 2.0, w.span),
            // Seule information : une file n'est jamais servie par un téléphone hors ligne, et ses
            // silences doivent s'expliquer (maximum de vraisemblance d'un processus de Poisson).
            Transport::Mixnet => {
                let gaps = &w.gaps[phone];
                let clash = events
                    .iter()
                    .filter(|&&t| offline(gaps, t, MIX_SLACK))
                    .count();
                let away: f64 = gaps
                    .iter()
                    .map(|&(s, e)| (e.min(w.span) - s).max(0.0))
                    .sum();
                -100.0 * f64_of(clash) - f64_of(events.len()) * (w.span - away).ln()
            }
        };
        (phone, score)
    });
    let scores: Vec<_> = scores.collect();
    best(rng, scores.into_iter())
}

/// Ce qu'un attaquant qui n'observe que les `days` premiers jours en voit.
fn first_days(w: &World, days: u32) -> World {
    let span = DAY * f64::from(days);
    let cut = |q: &Vec<Vec<f64>>| {
        q.iter()
            .map(|v| v.iter().copied().filter(|&t| t < span).collect())
            .collect()
    };
    World {
        deposits: cut(&w.deposits),
        polls: cut(&w.polls),
        gaps: w
            .gaps
            .iter()
            .map(|g| g.iter().copied().filter(|&(s, _)| s < span).collect())
            .collect(),
        span,
    }
}

/// Part des conversations reliées : relais seul, observateur global seul, les deux ensemble.
#[derive(Clone, Copy)]
struct Linked {
    relay: f64,
    global: f64,
    both: f64,
}

fn linked(w: &World, transport: Transport, seed: u64) -> Linked {
    let mut rng = StdRng::seed_from_u64(1000 + seed);
    let deposits = at_relay(&mut rng, &w.deposits, transport);
    let polls = at_relay(&mut rng, &w.polls, transport);
    let wire = on_the_wire(&mut rng, w, transport);
    let found = (0..PHONES)
        .filter(|&q| {
            origin(&mut rng, w, &wire.deposits, transport, &deposits[q]) == q
                && origin(&mut rng, w, &wire.polls, transport, &polls[q]) == q ^ 1
        })
        .count();
    Linked {
        relay: linked_by_timing(&mut rng, &deposits, w.span),
        global: linked_by_timing(&mut rng, &wire.deposits, w.span),
        both: f64_of(found) / f64_of(PHONES),
    }
}

/// Avant (Tor) et après (mixnet), moyenne sur les mondes simulés.
fn row(name: &str, worlds: &[World], days: u32) -> [Linked; 2] {
    let n = f64_of(worlds.len());
    let r = [Transport::Tor, Transport::Mixnet].map(|t| {
        let all: Vec<Linked> = (0u64..)
            .zip(worlds)
            .map(|(seed, w)| linked(&first_days(w, days), t, seed))
            .collect();
        let mean = |f: fn(&Linked) -> f64| all.iter().map(f).sum::<f64>() / n;
        Linked {
            relay: mean(|l| l.relay),
            global: mean(|l| l.global),
            both: mean(|l| l.both),
        }
    });
    println!(
        "RT-32 {name}, {days} j | relais {:.2} -> {:.2} | global {:.2} -> {:.2} | les deux {:.2} -> {:.2}",
        r[0].relay, r[1].relay, r[0].global, r[1].global, r[0].both, r[1].both
    );
    r
}

fn worlds(mode: Mode, outages: bool, days: u32) -> Vec<World> {
    (0..2)
        .map(|seed| world(mode, outages, days, seed))
        .collect()
}

/// Mode Rapide. Le relais seul : le mixnet ne change rien, il voit toujours l'heure de chaque dépôt.
/// L'observateur global seul : le mixnet lui cache la conversation.
#[test]
fn rt32_fast_mode_gains_against_a_global_observer_but_not_against_the_relay() {
    let [tor, mix] = row("Rapide, coupures", &worlds(Mode::Fast, true, 1), 1);
    assert!(tor.relay > 0.9 && mix.relay > 0.9, "relais");
    assert!(tor.global > 0.9 && mix.global < 0.1, "global");
}

/// Mode Discret (défaut). Relais seul ou observateur global seul : déjà au niveau du hasard avec Tor, le
/// mixnet n'apporte rien. Les deux ensemble : seul cas où le mixnet protège mieux que le rythme du
/// facteur ; ce qu'il en reste dépend des coupures accumulées.
#[test]
fn rt32_discreet_mode_only_gains_against_both_together() {
    let steady = worlds(Mode::Discreet, false, 3);
    let [tor, mix] = row("Discret, jamais hors ligne", &steady, 3);
    assert!(tor.both > 0.95 && mix.both < 0.1, "jamais hors ligne");
    let real = worlds(Mode::Discreet, true, 7);
    for days in [1, 2, 3, 7] {
        let [tor, mix] = row("Discret, coupures", &real, days);
        assert!(tor.relay < 0.1 && mix.relay < 0.1, "relais, {days} j");
        assert!(tor.global < 0.1 && mix.global < 0.1, "global, {days} j");
        assert!(tor.both > 0.95, "les deux, {days} j");
    }
}
