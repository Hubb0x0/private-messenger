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
///
/// Relais malveillant : `recorded` garde chaque blob relevé sur R2 (la boîte de groupe de Bob) ;
/// `replay` est servi en priorité aux relèves suivantes sur R2, comme si ces blobs venaient d'arriver.
struct Net {
    relays: HashMap<String, RelayState>,
    full: HashSet<String>,
    recorded: Vec<Response>,
    replay: Vec<Response>,
    acks_to_fake: usize,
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
        let on_r2_recv = relay.as_str() == R2 && matches!(command, Command::Recv { .. });
        if on_r2_recv && let Some(old) = self.replay.pop() {
            self.acks_to_fake += 1;
            return Ok(old);
        }
        // Le relais malveillant accepte l'acquittement des blobs rejoués, pour ne rien laisser voir.
        if relay.as_str() == R2 && matches!(command, Command::Ack { .. }) && self.acks_to_fake > 0 {
            self.acks_to_fake -= 1;
            return Ok(Response::Ok);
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
        let response = state.handle(&signed, &nonce, NOW / 3600);
        if on_r2_recv && matches!(response, Response::Msg { .. }) {
            self.recorded.push(response.clone());
        }
        Ok(response)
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
        recorded: Vec::new(),
        replay: Vec::new(),
        acks_to_fake: 0,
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

/// Rejeu d'anciennes époques et commits forgés par le relais : après le retrait de Carol, le relais de Bob lui resert
/// tout ce qu'il a déjà relevé (Welcome, commit d'ajout de Carol, message de l'époque précédente).
/// Rien ne doit être réaffiché ni changer l'état du groupe, et la conversation doit continuer.
#[test]
fn replayed_blobs_from_older_epochs_change_nothing() {
    let mut net = net();
    let (mut alice, mut bob, carol, group) = world(&mut net);
    alice
        .send_group(&mut net, &group, &text("ancienne époque"))
        .unwrap();
    assert_eq!(
        group_texts(&bob.poll(&mut net, NOW).unwrap()),
        ["ancienne époque"]
    );
    let carol_index = carol.group_members(&group).unwrap()[2].index;
    alice.remove_member(&mut net, &group, carol_index).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    let epoch = bob.group_epoch(&group).unwrap();
    let members = bob.group_members(&group).unwrap().len();
    assert_eq!(members, 2);
    assert!(net.recorded.len() >= 4, "{}", net.recorded.len());

    // Rejeu à l'identique, plus des copies falsifiées (commits et messages forgés par le relais : un
    // octet modifié à plusieurs positions du blob chiffré).
    let mut served = net.recorded.clone();
    for old in &net.recorded {
        let Response::Msg { blob_id, blob } = old else {
            unreachable!()
        };
        for at in [0usize, 30, 500, 5000] {
            let mut bytes = blob.as_bytes().to_vec();
            bytes[at] ^= 0x40;
            served.push(Response::Msg {
                blob_id: *blob_id,
                blob: pm_proto::Blob::from_bytes(&bytes).unwrap(),
            });
        }
    }
    net.replay = served;
    let events = bob.poll(&mut net, NOW).unwrap();
    assert!(
        net.replay.is_empty(),
        "tous les blobs rejoués ont été servis"
    );
    assert_eq!(events, vec![], "un rejeu ne produit aucun événement");
    assert_eq!(bob.group_epoch(&group).unwrap(), epoch);
    assert_eq!(bob.group_members(&group).unwrap().len(), members);

    alice
        .send_group(&mut net, &group, &text("après le rejeu"))
        .unwrap();
    assert_eq!(
        group_texts(&bob.poll(&mut net, NOW).unwrap()),
        ["après le rejeu"]
    );
}

fn group_texts(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::GroupMessage { message, .. } => match message.body() {
                Body::Text(t) => Some(t.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}
