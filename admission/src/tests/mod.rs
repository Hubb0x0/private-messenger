// Code de test uniquement (politique de clippy.toml).
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::rc::{Rc, Weak};

use super::*;

/// Registre et témoins : le signal d'une connexion évincée ou fermée est lâché.
struct Bench {
    registry: Registry<u8, Rc<()>>,
    alive: BTreeMap<u64, Weak<()>>,
}

impl Bench {
    fn new(max: usize) -> Self {
        Self {
            registry: Registry::new(max),
            alive: BTreeMap::new(),
        }
    }

    fn admit(&mut self) -> u64 {
        let signal = Rc::new(());
        let weak = Rc::downgrade(&signal);
        let id = self.registry.admit(signal);
        self.alive.insert(id, weak);
        id
    }

    /// Nouvelle connexion dont une commande est acceptée pour la file `key`.
    fn proven(&mut self, key: u8) -> u64 {
        let id = self.admit();
        self.registry.accepted(id, Proof::Key(key));
        id
    }

    fn open(&self, id: u64) -> bool {
        self.alive.get(&id).unwrap().upgrade().is_some()
    }

    fn check(&self) {
        let r = &self.registry;
        let alive = self.alive.keys().filter(|id| self.open(**id)).count();
        assert_eq!(alive, r.conns.len(), "un signal par connexion ouverte");
        assert!(r.conns.len() <= r.max);
        assert_eq!(r.open.len() + r.protected.len(), r.conns.len());
        let keyed = r
            .conns
            .values()
            .filter(|c| matches!(c.shield, Some((Proof::Key(_), _))))
            .count();
        assert_eq!(r.held.values().sum::<usize>(), keyed);
        assert!(
            r.held
                .values()
                .all(|n| (1..=MAX_PROTECTED_PER_KEY).contains(n))
        );
    }
}

#[test]
fn a_full_registry_evicts_the_oldest_unproven_connection_and_never_refuses() {
    let mut b = Bench::new(3);
    let (x, y, z) = (b.admit(), b.admit(), b.admit());
    assert!(b.open(x) && b.open(y) && b.open(z), "pas encore plein");
    b.registry.accepted(x, Proof::Key(1));
    let new = b.admit();
    assert!(b.open(x), "protégée");
    assert!(!b.open(y), "la plus ancienne sans preuve cède");
    assert!(b.open(z) && b.open(new));
    b.check();
}

/// P1 : la troisième connexion d'une même file n'est pas protégée ; elle le devient à sa prochaine
/// commande acceptée si une protection s'est libérée.
#[test]
fn a_queue_protects_two_connections_at_most() {
    assert_eq!(MAX_PROTECTED_PER_KEY, 2);
    let mut b = Bench::new(8);
    let (x, y, surplus) = (b.proven(1), b.proven(1), b.proven(1));
    let other = b.proven(2);
    assert_eq!(b.registry.protected.len(), 3);
    assert_eq!(
        b.registry.open.iter().copied().collect::<Vec<_>>(),
        [surplus]
    );
    b.check();
    // Une connexion déjà protégée qui continue de servir ne consomme pas une seconde protection.
    for _ in 0..3 {
        b.registry.accepted(other, Proof::Key(2));
    }
    assert_eq!(b.registry.held.get(&2), Some(&1));
    // Et ne prend pas celle d'une autre file.
    b.registry.accepted(other, Proof::Key(3));
    assert_eq!(b.registry.held.get(&3), None);

    b.registry.close(x);
    b.registry.accepted(surplus, Proof::Key(1));
    assert!(b.registry.open.is_empty());
    b.check();
    b.registry.close(y);
    b.registry.close(surplus);
    assert_eq!(b.registry.held.get(&1), None, "file oubliée");
    b.check();
}

/// Une preuve de travail payée sans file protège sa seule connexion, sans plafond commun.
#[test]
fn paid_commands_protect_their_own_connection() {
    let mut b = Bench::new(8);
    for _ in 0..4 {
        let id = b.admit();
        b.registry.accepted(id, Proof::Paid);
    }
    assert_eq!(b.registry.protected.len(), 4);
    assert!(b.registry.held.is_empty());
    b.check();
    let first = *b.registry.conns.keys().next().unwrap();
    b.registry.close(first);
    b.check();
}

/// P2 : protégées au-delà de la moitié des places, la moins récemment active cède, quel que soit son
/// âge ; à la moitié exactement, ce sont de nouveau les autres.
#[test]
fn beyond_half_the_slots_the_longest_idle_protected_connection_yields() {
    let mut b = Bench::new(4);
    let ids: Vec<u64> = (0..4).map(|k| b.proven(k)).collect();
    // La plus ancienne vient de servir : c'est la deuxième qui est inactive depuis le plus longtemps.
    b.registry.accepted(ids[0], Proof::Key(0));
    let first = b.admit();
    assert!(b.open(ids[0]) && !b.open(ids[1]) && b.open(ids[2]) && b.open(ids[3]));
    let second = b.admit();
    assert!(!b.open(ids[2]), "encore plus de la moitié");
    b.check();
    // Deux protégées sur quatre : l'équilibre est atteint, elles ne cèdent plus.
    let third = b.admit();
    assert!(!b.open(first) && b.open(second) && b.open(third));
    assert!(b.open(ids[0]) && b.open(ids[3]));
    b.check();
}

/// Le relais entier protégé ou une seule place : le nouveau venu est admis quand même.
#[test]
fn a_single_slot_still_serves_the_latest_arrival() {
    for max in [0, 1] {
        let mut b = Bench::new(max);
        let x = b.admit();
        let y = b.admit();
        assert!(!b.open(x) && b.open(y));
        b.registry.accepted(y, Proof::Paid);
        let z = b.admit();
        assert!(!b.open(y) && b.open(z));
        b.check();
    }
}

/// Garantie donnée au client qui calcule sa preuve : quoi que détienne l'attaquant, il ne cède sa place
/// qu'à la `max / 2`-ième arrivée après la sienne, au plus tôt.
#[test]
fn a_newcomer_outlives_half_the_slots_of_arrivals_whatever_is_held() {
    for max in [2usize, 7, 8, 33] {
        for held in 0..=max {
            let mut b = Bench::new(max);
            for k in 0..max {
                let id = b.admit();
                if k < held {
                    b.registry.accepted(id, Proof::Paid);
                }
            }
            let newcomer = b.admit();
            for n in 1..max / 2 {
                b.admit();
                assert!(b.open(newcomer), "{max} places, {held} payées, arrivée {n}");
            }
            b.check();
        }
    }
    // Atteinte exactement quand l'attaquant a payé pour la moitié des places.
    let mut b = Bench::new(8);
    for _ in 0..4 {
        let id = b.admit();
        b.registry.accepted(id, Proof::Paid);
    }
    for _ in 0..4 {
        b.admit();
    }
    let newcomer = b.admit();
    for _ in 0..3 {
        b.admit();
    }
    assert!(b.open(newcomer));
    b.admit();
    assert!(!b.open(newcomer));
}

/// Course signalée par le propriétaire : une connexion évincée pendant qu'elle se termine ne rend pas
/// sa place une seconde fois, et ses commandes tardives ne comptent plus.
#[test]
fn an_eviction_racing_with_a_normal_end_frees_the_slot_once() {
    let mut b = Bench::new(2);
    let (x, y) = (b.admit(), b.admit());
    let z = b.admit();
    assert!(!b.open(x));
    b.registry.accepted(x, Proof::Key(1));
    assert!(b.registry.held.is_empty() && b.registry.protected.is_empty());
    b.registry.close(x);
    assert_eq!(b.registry.conns.len(), 2, "place rendue deux fois");
    b.registry.close(y);
    b.registry.close(z);
    assert!(b.registry.conns.is_empty() && b.registry.open.is_empty());
    b.check();
}

/// Suite longue d'événements quelconques : les compteurs restent justes à chaque pas.
#[test]
fn any_sequence_of_events_keeps_the_books_balanced() {
    let mut seed = 1u32;
    let mut roll = |n: u32| {
        // Générateur congruentiel : une suite fixe suffit ici.
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % n
    };
    let mut b = Bench::new(9);
    let mut ids = vec![b.admit()];
    for _ in 0..5_000 {
        let pick = ids[usize::try_from(roll(u32::try_from(ids.len()).unwrap())).unwrap()];
        match roll(8) {
            0..=2 => ids.push(b.admit()),
            3..=5 => {
                let key = u8::try_from(roll(4)).unwrap();
                b.registry.accepted(pick, Proof::Key(key));
            }
            6 => b.registry.accepted(pick, Proof::Paid),
            _ => b.registry.close(pick),
        }
        b.check();
        if ids.len() > 24 {
            ids.remove(0);
        }
    }
}

#[test]
fn slots_never_exceed_what_the_system_lets_us_open() {
    let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                  Max cpu time              unlimited            unlimited            seconds\n\
                  Max open files            1024                 524288               files\n";
    assert_eq!(usable_slots(16_384, Some(limits)), 960);
    assert_eq!(usable_slots(100, Some(limits)), 100);
    assert_eq!(
        usable_slots(16_384, Some("Max open files unlimited unlimited files")),
        16_384
    );
    assert_eq!(usable_slots(16_384, Some("Max open files 10 10 files")), 1);
    assert_eq!(usable_slots(16_384, None), 16_384);
    assert_eq!(usable_slots(16_384, Some("illisible")), 16_384);
}
