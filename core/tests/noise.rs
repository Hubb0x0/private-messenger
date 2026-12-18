//! Tests du bruit de trafic (tâche 13) : messages factices indiscernables des vrais pour le relais et pour
//! un observateur du réseau, jetés sans trace à la réception, à intervalles aléatoires réglables.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::as_conversions
)]

use std::collections::HashMap;
use std::time::Duration;

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::noise::{MAX_DELAY_FACTOR, MIN_DELAY, NoiseLevel};
use pm_core::session::ContactId;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";

/// Relais en mémoire qui enregistre chaque bloc tel qu'il partirait sur le réseau.
struct Local {
    state: RelayState,
    /// (commande, bloc encodé) pour chaque requête.
    wire: Vec<(Command, Vec<u8>)>,
}

impl Local {
    fn new() -> Self {
        Self {
            state: RelayState::new(Limits {
                pow_bits: 8,
                ..Limits::default()
            })
            .unwrap(),
            wire: Vec::new(),
        }
    }

    fn sends(&self) -> Vec<&(Command, Vec<u8>)> {
        self.wire
            .iter()
            .filter(|(c, _)| matches!(c, Command::Send { .. }))
            .collect()
    }
}

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if relay.as_str() != RELAY {
            return Err(Error::Network);
        }
        let nonce = self.state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command.clone(), k, &nonce),
            None => SignedCommand::unsigned(command.clone()),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.state.pow_bits()).unwrap();
        }
        self.wire.push((command, signed.encode().to_vec()));
        Ok(self.state.handle(&signed, &nonce, NOW / 3600))
    }
}

fn messenger() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

fn relay() -> RelayAddress {
    RelayAddress::new(RELAY).unwrap()
}

/// `owner` invite un nouveau contact ; renvoie (contact, son id chez `owner`, id de `owner` chez lui).
fn connect(owner: &mut Messenger, net: &mut Local) -> (Messenger, ContactId, ContactId) {
    let mut other = messenger();
    let inv = owner.create_invitation(net, &relay(), NOW).unwrap();
    let owner_at_other = other
        .accept_invitation(net, &inv, &relay(), "x", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact }) = owner.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!("demande de contact attendue")
    };
    other.poll(net, NOW).unwrap();
    owner.poll(net, NOW).unwrap();
    (other, contact, owner_at_other)
}

#[test]
fn noise_level_off_never_schedules_anything() {
    let mut rng = rand::rng();
    assert_eq!(NoiseLevel::Off.mean_interval(), None);
    assert_eq!(NoiseLevel::Off.next_delay(&mut rng), None);
    assert_eq!(
        NoiseLevel::default(),
        NoiseLevel::Off,
        "désactivé par défaut"
    );
}

#[test]
fn noise_delays_are_random_bounded_and_follow_the_level() {
    let mut rng = rand::rng();
    let mut previous_mean = Duration::MAX;
    for level in [NoiseLevel::Low, NoiseLevel::Normal, NoiseLevel::High] {
        let mean = level.mean_interval().unwrap();
        assert!(mean < previous_mean, "niveau plus élevé = plus fréquent");
        previous_mean = mean;
        let n = 20_000u32;
        let mut total = 0f64;
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..n {
            let d = level.next_delay(&mut rng).unwrap();
            assert!(d >= MIN_DELAY && d <= mean * MAX_DELAY_FACTOR, "{d:?}");
            total += d.as_secs_f64();
            distinct.insert(d.as_millis());
        }
        let avg = total / f64::from(n);
        let expected = mean.as_secs_f64();
        assert!(
            (avg - expected).abs() < expected * 0.05,
            "moyenne {avg} ≠ {expected}"
        );
        assert!(distinct.len() > (n as usize) / 2, "délais non aléatoires");
    }
}

#[test]
fn noise_reaches_a_ready_contact_and_is_dropped_without_trace() {
    let mut net = Local::new();
    let mut alice = messenger();
    let (mut bob, _, _) = connect(&mut alice, &mut net);
    let before = net.sends().len();

    assert!(alice.send_noise(&mut net).unwrap());
    assert_eq!(
        net.sends().len(),
        before + 1,
        "un dépôt par message factice"
    );
    assert_eq!(bob.poll(&mut net, NOW).unwrap(), vec![], "aucun événement");
}

#[test]
fn noise_is_indistinguishable_from_real_messages_on_the_wire() {
    let mut net = Local::new();
    let mut alice = messenger();
    let (_bob, b, _) = connect(&mut alice, &mut net);
    let start = net.wire.len();

    let short = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("a".into()),
    );
    let long = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("x".repeat(4000)),
    );
    alice.send(&mut net, &b, &short.unwrap()).unwrap();
    alice.send_noise(&mut net).unwrap();
    alice.send(&mut net, &b, &long.unwrap()).unwrap();

    let sent = &net.wire[start..];
    assert_eq!(sent.len(), 3);
    for (c, block) in sent {
        assert!(matches!(c, Command::Send { .. }));
        assert_eq!(block.len(), pm_proto::BLOCK_LEN);
    }
    // Même file, même taille, même structure : seul le contenu chiffré diffère.
    let ids: Vec<_> = sent
        .iter()
        .map(|(c, _)| match c {
            Command::Send { send_id, .. } => *send_id,
            _ => unreachable!(),
        })
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]));
}

#[test]
fn without_ready_contact_no_noise_is_sent() {
    let mut net = Local::new();
    let mut alice = messenger();
    assert!(!alice.send_noise(&mut net).unwrap());
    // Une invitation en attente n'est pas un contact prêt.
    alice.create_invitation(&mut net, &relay(), NOW).unwrap();
    let before = net.wire.len();
    assert!(!alice.send_noise(&mut net).unwrap());
    assert_eq!(net.wire.len(), before, "aucune requête");
}

#[test]
fn noise_is_spread_over_all_contacts() {
    let mut net = Local::new();
    let mut alice = messenger();
    let mut peers: Vec<(Messenger, ContactId)> = (0..3)
        .map(|_| {
            let (m, _, at_peer) = connect(&mut alice, &mut net);
            (m, at_peer)
        })
        .collect();
    let mut queue_counts: HashMap<pm_proto::SendId, usize> = HashMap::new();
    let start = net.wire.len();
    for _ in 0..60 {
        assert!(alice.send_noise(&mut net).unwrap());
    }
    for (c, _) in &net.wire[start..] {
        if let Command::Send { send_id, .. } = c {
            *queue_counts.entry(*send_id).or_default() += 1;
        }
    }
    assert_eq!(queue_counts.len(), 3, "chaque contact reçoit du bruit");
    for (peer, _) in &mut peers {
        assert_eq!(peer.poll(&mut net, NOW).unwrap(), vec![]);
    }
}
