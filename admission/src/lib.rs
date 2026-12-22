//! Places de connexion d'un relais (red team RT-21), communes à `pm-relay` et `pm-wake`.
//!
//! Le relais ne refuse **jamais** un nouveau venu : quand il est plein, une connexion existante cède sa
//! place. Une commande acceptée protège sa connexion, dans deux limites :
//!
//! - **P1, au plus [`MAX_PROTECTED_PER_KEY`] connexions protégées par file** : posséder une file (donc
//!   avoir payé une preuve de travail) ne protège pas un nombre illimité de connexions ;
//! - **P2, même une connexion protégée peut céder** : quand les protégées occupent plus de la moitié des
//!   places, c'est la protégée inactive depuis le plus longtemps qui cède ; sinon, la plus ancienne des
//!   autres.
//!
//! La moitié des places reste donc toujours à ceux qui n'ont encore rien prouvé. C'est ce qui laisse à un
//! client le temps de calculer sa preuve de travail : il ne peut être évincé qu'après l'arrivée d'autant
//! de connexions qu'il y a de places dans cette moitié ([`Registry::admit`]).
//!
//! Le registre ne contient aucune donnée sur les clients : un numéro d'ordre local, l'identifiant de la
//! file déjà connu du relais, et de quoi fermer la connexion. Rien n'est horodaté ni journalisé.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;

/// Connexions protégées au plus pour une même file : une en service, une pour une reconnexion en cours.
pub const MAX_PROTECTED_PER_KEY: usize = 2;

/// Ce qui protège une connexion dont une commande vient d'être acceptée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof<K> {
    /// Commande qui a coûté une preuve de travail sans appartenir à une file du client.
    Paid,
    /// Commande signée pour cette file.
    Key(K),
}

struct Conn<K, S> {
    /// Lâché à l'éviction : c'est le signal de fermeture.
    _signal: S,
    /// Protection en cours et rang de sa dernière commande acceptée.
    shield: Option<(Proof<K>, u64)>,
}

/// Registre des connexions ouvertes. `K` : identifiant de file. `S` : signal que la connexion surveille ;
/// le registre le lâche pour la fermer.
pub struct Registry<K, S> {
    max: usize,
    /// Compteur commun aux numéros de connexion et aux rangs d'activité.
    clock: u64,
    conns: BTreeMap<u64, Conn<K, S>>,
    /// Connexions sans protection, par ordre d'arrivée.
    open: BTreeSet<u64>,
    /// Connexions protégées, par rang de dernière activité.
    protected: BTreeMap<u64, u64>,
    /// Connexions protégées par file.
    held: HashMap<K, usize>,
}

impl<K: Eq + Hash + Clone, S> Registry<K, S> {
    /// Registre de `max` places (au moins une).
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            clock: 0,
            conns: BTreeMap::new(),
            open: BTreeSet::new(),
            protected: BTreeMap::new(),
            held: HashMap::new(),
        }
    }

    /// Admet une connexion, toujours, et renvoie son numéro. Si le relais est plein, une autre cède sa
    /// place : son signal est lâché.
    pub fn admit(&mut self, signal: S) -> u64 {
        if self.conns.len() >= self.max
            && let Some(victim) = self.victim()
        {
            self.close(victim);
        }
        let id = self.tick();
        self.conns.insert(
            id,
            Conn {
                _signal: signal,
                shield: None,
            },
        );
        self.open.insert(id);
        id
    }

    /// Connexion qui cède sa place : voir la documentation du module.
    fn victim(&self) -> Option<u64> {
        let idle = self.protected.values().next().copied();
        let oldest = self.open.first().copied();
        if self.protected.len() > self.max / 2 {
            idle.or(oldest)
        } else {
            oldest.or(idle)
        }
    }

    /// Une commande de la connexion `id` vient d'être acceptée. Une connexion déjà protégée le reste, au
    /// titre de sa première file ; sinon elle le devient s'il reste une protection pour cette file.
    pub fn accepted(&mut self, id: u64, proof: Proof<K>) {
        let rank = self.tick();
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        if let Some((_, last)) = &mut conn.shield {
            self.protected.remove(last);
            *last = rank;
        } else {
            if let Proof::Key(key) = &proof {
                let held = self.held.entry(key.clone()).or_insert(0);
                if *held >= MAX_PROTECTED_PER_KEY {
                    return;
                }
                *held = held.saturating_add(1);
            }
            conn.shield = Some((proof, rank));
            self.open.remove(&id);
        }
        self.protected.insert(rank, id);
    }

    /// Fin d'une connexion. Sans effet si elle a déjà cédé sa place : une place n'est jamais rendue deux
    /// fois, même si l'éviction arrive pendant que la connexion se termine.
    pub fn close(&mut self, id: u64) {
        let Some(conn) = self.conns.remove(&id) else {
            return;
        };
        self.open.remove(&id);
        let Some((proof, rank)) = conn.shield else {
            return;
        };
        self.protected.remove(&rank);
        if let Proof::Key(key) = proof
            && let Some(held) = self.held.get_mut(&key)
        {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.held.remove(&key);
            }
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }
}

/// Descripteurs gardés pour autre chose que les connexions (écoute, sortie, marge).
const RESERVED_DESCRIPTORS: usize = 64;

/// Nombre de places réellement utilisables : jamais plus que ce que le système laisse ouvrir. Sinon les
/// descripteurs manqueraient avant que le relais se sache plein, et l'éviction ne se déclencherait pas.
/// `limits` : contenu de `/proc/self/limits`, s'il est lisible.
pub fn usable_slots(configured: usize, limits: Option<&str>) -> usize {
    let soft = limits.and_then(|text| {
        text.lines()
            .find_map(|l| l.strip_prefix("Max open files"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|v| v.parse::<usize>().ok())
    });
    match soft {
        Some(soft) => configured
            .min(soft.saturating_sub(RESERVED_DESCRIPTORS))
            .max(1),
        None => configured,
    }
}

#[cfg(test)]
mod tests;
