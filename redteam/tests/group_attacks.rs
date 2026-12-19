//! Red team — attaques contre les groupes MLS (docs/REDTEAM.md, section « Cœur et protocole »).
//! Attaquant : ancien membre retiré, qui connaît encore la clé d'envoi des boîtes des autres membres
//! (elle est publiée dans la feuille MLS de chaque membre), ou toute situation de boîte pleine.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::{HashMap, HashSet};

use pm_core::Error;
use pm_core::group::GroupId;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::Identity;
use pm_core::session::ContactId;
use pm_proto::{AuthKey, Command, ErrorCode, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const R1: &str = "un.test:5223";
const R2: &str = "deux.test:5223";

/// Relais locaux ; `full` simule une boîte pleine (`Quota`) sur tout dépôt vers ce relais.
struct Net {
    relays: HashMap<String, RelayState>,
    full: HashSet<String>,
}

impl RelayLink for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if self.full.contains(relay.as_str()) && matches!(command, Command::Send { .. }) {
            return Ok(Response::Err(ErrorCode::Quota));
        }
        let state = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        let nonce = state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, state.pow_bits()).unwrap();
        }
        Ok(state.handle(&signed, &nonce, NOW / 3600))
    }
}

fn net() -> Net {
    let relay = || {
        RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .unwrap()
    };
    Net {
        relays: HashMap::from([(R1.to_owned(), relay()), (R2.to_owned(), relay())]),
        full: HashSet::new(),
    }
}

fn r(addr: &str) -> RelayAddress {
    RelayAddress::new(addr).unwrap()
}

fn user() -> Messenger {
    Messenger::new(&Identity::generate().unwrap()).unwrap()
}

fn connect(net: &mut Net, a: &mut Messenger, b: &mut Messenger) -> (ContactId, ContactId) {
    let inv = a.create_invitation(net, &r(R1), NOW).unwrap();
    let a_for_b = b.accept_invitation(net, &inv, &r(R1), "", NOW).unwrap();
    let ev = a.poll(net, NOW).unwrap();
    let Some(Event::ContactRequested { contact }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    b.poll(net, NOW).unwrap();
    a.poll(net, NOW).unwrap();
    (contact, a_for_b)
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

/// Alice (administratrice), Bob (boîte sur R2) et Carol (boîte sur R1).
fn world(net: &mut Net) -> (Messenger, Messenger, Messenger, GroupId) {
    let (mut alice, mut bob, mut carol) = (user(), user(), user());
    let (b, a_b) = connect(net, &mut alice, &mut bob);
    let (c, a_c) = connect(net, &mut alice, &mut carol);
    bob.share_key_package(net, &a_b, &r(R2), "Bob").unwrap();
    carol.share_key_package(net, &a_c, &r(R1), "Carol").unwrap();
    alice.poll(net, NOW).unwrap();
    let group = alice.create_group(net, &r(R1), "Alice").unwrap();
    alice.add_member(net, &group, &b).unwrap();
    bob.poll(net, NOW).unwrap();
    alice.add_member(net, &group, &c).unwrap();
    bob.poll(net, NOW).unwrap();
    carol.poll(net, NOW).unwrap();
    (alice, bob, carol, group)
}

/// RT-10 — Un commit perdu sur une boîte pleine exclut définitivement un membre. Un ancien membre (ou
/// n'importe quel afflux) remplit la boîte de Bob ; pendant ce temps Alice retire Carol. Le dépôt du
/// commit chez Bob reçoit `Quota` et était **ignoré** comme une boîte supprimée : Bob restait à
/// l'ancienne époque et ne pouvait plus jamais lire le groupe. Le dépôt doit être remis à plus tard.
#[test]
fn rt10_a_commit_refused_by_a_full_inbox_is_retried_not_dropped() {
    let mut net = net();
    let (mut alice, mut bob, mut carol, group) = world(&mut net);
    let carol_index = alice
        .group_members(&group)
        .unwrap()
        .into_iter()
        .find(|m| m.name == "Carol")
        .unwrap()
        .index;

    net.full.insert(R2.to_owned());
    alice.remove_member(&mut net, &group, carol_index).unwrap();
    assert!(alice.group_outbox_len(&group).unwrap() > 0, "commit gardé");
    assert!(
        carol
            .poll(&mut net, NOW)
            .unwrap()
            .contains(&Event::GroupRemoved {
                group: group.clone()
            })
    );

    // La boîte de Bob se vide ; Alice relève (renvoi des dépôts en attente) puis écrit.
    net.full.clear();
    alice.poll(&mut net, NOW).unwrap();
    alice
        .send_group(&mut net, &group, &text("sans Carol"))
        .unwrap();
    let mut events = bob.poll(&mut net, NOW).unwrap();
    events.extend(bob.poll(&mut net, NOW).unwrap());
    assert!(events.contains(&Event::GroupMembersChanged {
        group: group.clone()
    }));
    assert_eq!(
        bob.group_epoch(&group).unwrap(),
        alice.group_epoch(&group).unwrap()
    );
    assert!(events.iter().any(|e| matches!(
        e,
        Event::GroupMessage { message, .. } if matches!(message.body(), Body::Text(t) if t == "sans Carol")
    )));
}
