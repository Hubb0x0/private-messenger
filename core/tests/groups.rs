//! Groupes MLS (tâche 18) : création, ajout et retrait par l'administrateur, rotation des clés, messages
//! entre membres qui ne sont pas contacts entre eux, et ce que voit le relais.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::{HashMap, HashSet};

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::group::{GroupId, MemberInfo};
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::session::ContactId;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const R1: &str = "un.test:5223";
const R2: &str = "deux.test:5223";

/// Deux relais locaux ; `offline` coupe l'un d'eux ; `sends` compte les dépôts par relais.
struct Net {
    relays: HashMap<String, RelayState>,
    offline: HashSet<String>,
    sends: HashMap<String, usize>,
}

impl RelayLink for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if self.offline.contains(relay.as_str()) {
            return Err(Error::Network);
        }
        let state = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        if matches!(command, Command::Send { .. }) {
            *self.sends.entry(relay.as_str().to_owned()).or_default() += 1;
        }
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
        offline: HashSet::new(),
        sends: HashMap::new(),
    }
}

fn r(addr: &str) -> RelayAddress {
    RelayAddress::new(addr).unwrap()
}

fn user() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

/// Met `a` et `b` en contact ; renvoie (b vu par a, a vu par b).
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

fn poll(net: &mut Net, m: &mut Messenger) -> Vec<Event> {
    m.poll(net, NOW).unwrap()
}

fn group_texts(events: &[Event], group: &GroupId) -> Vec<(u32, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::GroupMessage {
                group: g,
                sender,
                message,
            } if g == group => match message.body() {
                Body::Text(t) => Some((*sender, t.clone())),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Alice (administratrice) et ses contacts Bob et Carol, qui ne se connaissent pas entre eux. Bob a sa
/// boîte de groupe sur un autre relais.
struct World {
    net: Net,
    alice: Messenger,
    bob: Messenger,
    carol: Messenger,
    group: GroupId,
}

fn world() -> World {
    let mut net = net();
    let (mut alice, mut bob, mut carol) = (user(), user(), user());
    let (b, a_b) = connect(&mut net, &mut alice, &mut bob);
    let (c, a_c) = connect(&mut net, &mut alice, &mut carol);

    // Consentement explicite : chacun partage une clé de groupe avec Alice.
    bob.share_key_package(&mut net, &a_b, &r(R2), "Bob")
        .unwrap();
    carol
        .share_key_package(&mut net, &a_c, &r(R1), "Carol")
        .unwrap();
    let ev = poll(&mut net, &mut alice);
    assert!(ev.contains(&Event::KeyPackageReceived { contact: b.clone() }));
    assert!(ev.contains(&Event::KeyPackageReceived { contact: c.clone() }));

    let group = alice.create_group(&mut net, &r(R1), "Alice").unwrap();
    alice.add_member(&mut net, &group, &b).unwrap();
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![Event::GroupJoined {
            group: group.clone()
        }]
    );
    alice.add_member(&mut net, &group, &c).unwrap();
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![Event::GroupMembersChanged {
            group: group.clone()
        }]
    );
    assert_eq!(
        poll(&mut net, &mut carol),
        vec![Event::GroupJoined {
            group: group.clone()
        }]
    );
    World {
        net,
        alice,
        bob,
        carol,
        group,
    }
}

fn names(m: &Messenger, g: &GroupId) -> Vec<(String, bool)> {
    m.group_members(g)
        .unwrap()
        .into_iter()
        .map(|MemberInfo { name, admin, .. }| (name, admin))
        .collect()
}

#[test]
fn members_who_are_not_contacts_talk_through_the_group() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    let expected = vec![
        ("Alice".to_owned(), true),
        ("Bob".to_owned(), false),
        ("Carol".to_owned(), false),
    ];
    for m in [&alice, &bob, &carol] {
        assert_eq!(names(m, &group), expected);
        assert_eq!(m.groups(), vec![group.clone()]);
    }
    let epoch = alice.group_epoch(&group).unwrap();
    assert_eq!(bob.group_epoch(&group).unwrap(), epoch);
    assert_eq!(carol.group_epoch(&group).unwrap(), epoch);

    bob.send_group(&mut net, &group, &text("salut le groupe"))
        .unwrap();
    let bob_index = bob.group_members(&group).unwrap()[1].index;
    for m in [&mut alice, &mut carol] {
        assert_eq!(
            group_texts(&poll(&mut net, m), &group),
            vec![(bob_index, "salut le groupe".to_owned())]
        );
    }
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![],
        "pas d'écho à l'expéditeur"
    );
    carol
        .send_group(&mut net, &group, &text("bonjour Bob"))
        .unwrap();
    assert_eq!(group_texts(&poll(&mut net, &mut bob), &group).len(), 1);
}

#[test]
fn removal_rotates_the_keys_and_shuts_the_member_out() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    let before = alice.group_epoch(&group).unwrap();
    let carol_index = names(&alice, &group)
        .iter()
        .position(|(n, _)| n == "Carol")
        .unwrap();
    let carol_index = alice.group_members(&group).unwrap()[carol_index].index;
    alice.remove_member(&mut net, &group, carol_index).unwrap();
    assert!(
        alice.group_epoch(&group).unwrap() > before,
        "nouvelle époque"
    );
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![Event::GroupMembersChanged {
            group: group.clone()
        }]
    );
    assert_eq!(
        bob.group_epoch(&group).unwrap(),
        alice.group_epoch(&group).unwrap()
    );
    assert_eq!(
        poll(&mut net, &mut carol),
        vec![Event::GroupRemoved {
            group: group.clone()
        }]
    );
    assert!(carol.groups().is_empty());
    assert!(matches!(carol.group_members(&group), Err(Error::NotFound)));

    alice
        .send_group(&mut net, &group, &text("sans Carol"))
        .unwrap();
    assert_eq!(group_texts(&poll(&mut net, &mut bob), &group).len(), 1);
    assert_eq!(poll(&mut net, &mut carol), vec![]);
    assert_eq!(names(&bob, &group).len(), 2);
}

#[test]
fn only_the_administrator_changes_the_membership() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    let alice_index = alice.group_members(&group).unwrap()[0].index;
    assert!(matches!(
        bob.remove_member(&mut net, &group, alice_index),
        Err(Error::NotAdmin)
    ));
    let mut dave = user();
    let (d, a_d) = connect(&mut net, &mut alice, &mut dave);
    let (d_for_bob, b_d) = connect(&mut net, &mut bob, &mut dave);
    dave.share_key_package(&mut net, &b_d, &r(R1), "Dave")
        .unwrap();
    poll(&mut net, &mut bob);
    assert!(matches!(
        bob.add_member(&mut net, &group, &d_for_bob),
        Err(Error::NotAdmin)
    ));
    // L'administratrice ne peut ajouter Dave sans une clé de groupe partagée par Dave lui-même.
    assert!(matches!(
        alice.add_member(&mut net, &group, &d),
        Err(Error::NotFound)
    ));
    dave.share_key_package(&mut net, &a_d, &r(R1), "Dave")
        .unwrap();
    poll(&mut net, &mut alice);
    alice.add_member(&mut net, &group, &d).unwrap();
    // Une clé de groupe ne sert qu'une fois.
    assert!(matches!(
        alice.add_member(&mut net, &group, &d),
        Err(Error::NotFound)
    ));
    assert_eq!(
        poll(&mut net, &mut dave),
        vec![Event::GroupJoined {
            group: group.clone()
        }]
    );
    // L'administratrice ne peut se retirer elle-même.
    assert!(matches!(
        alice.remove_member(&mut net, &group, alice_index),
        Err(Error::InvalidParams)
    ));
}

#[test]
fn group_content_is_limited_to_conversation_messages() {
    let World {
        mut net,
        mut alice,
        group,
        ..
    } = world();
    let bad = [
        AppMessage::new(
            MessageId::random().unwrap(),
            None,
            300,
            Body::Text("x".into()),
        )
        .unwrap(),
        AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::SetEphemeral { seconds: 300 },
        )
        .unwrap(),
        AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Noise).unwrap(),
    ];
    let before = net.sends.values().sum::<usize>();
    for m in &bad {
        assert!(matches!(
            alice.send_group(&mut net, &group, m),
            Err(Error::InvalidParams)
        ));
    }
    assert_eq!(
        net.sends.values().sum::<usize>(),
        before,
        "rien n'est parti"
    );
    let unknown = alice.groups();
    assert_eq!(unknown.len(), 1);
}

#[test]
fn relay_sees_one_fixed_size_deposit_per_member_and_message() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    poll(&mut net, &mut bob);
    poll(&mut net, &mut carol);
    net.sends.clear();
    alice.send_group(&mut net, &group, &text("un")).unwrap();
    // Bob (relais 2) et Carol (relais 1) : un dépôt chacun ; aucun pour Alice elle-même.
    assert_eq!(net.sends.get(R1), Some(&1));
    assert_eq!(net.sends.get(R2), Some(&1));
    // Un changement de membres (plusieurs blocs) est arrondi à une puissance de deux de dépôts.
    net.sends.clear();
    let carol_index = alice.group_members(&group).unwrap()[2].index;
    alice.remove_member(&mut net, &group, carol_index).unwrap();
    for n in net.sends.values() {
        assert!(n.is_power_of_two(), "{n}");
    }
}

#[test]
fn undelivered_handshakes_are_retried_and_early_messages_wait_for_them() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    // Le relais de Bob est injoignable pendant le retrait de Carol puis le message suivant.
    net.offline.insert(R2.to_owned());
    let carol_index = alice.group_members(&group).unwrap()[2].index;
    assert!(matches!(
        alice.remove_member(&mut net, &group, carol_index),
        Err(Error::Network)
    ));
    // Le retrait a bien eu lieu (Carol l'apprend) ; l'envoi vers Bob reste en attente.
    assert_eq!(
        poll(&mut net, &mut carol),
        vec![Event::GroupRemoved {
            group: group.clone()
        }]
    );
    assert_eq!(alice.group_outbox_len(&group).unwrap(), 1);
    net.offline.clear();
    // Bob reçoit d'abord un message de la nouvelle époque (déposé directement par Alice)…
    alice.send_group(&mut net, &group, &text("après")).unwrap();
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![],
        "époque inconnue : mis de côté"
    );
    // … puis la relève suivante d'Alice renvoie le changement en attente, et Bob rattrape tout.
    poll(&mut net, &mut alice);
    assert_eq!(alice.group_outbox_len(&group).unwrap(), 0);
    let ev = poll(&mut net, &mut bob);
    assert_eq!(
        ev[0],
        Event::GroupMembersChanged {
            group: group.clone()
        }
    );
    assert_eq!(group_texts(&ev, &group), vec![(0, "après".to_owned())]);
}

#[test]
fn leaving_deletes_the_local_group_and_inbox() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    let queues = net.relays[R2].queue_count();
    bob.leave_group(&mut net, &group).unwrap();
    assert!(bob.groups().is_empty());
    assert_eq!(
        net.relays[R2].queue_count(),
        queues - 1,
        "boîte de groupe détruite"
    );
    // Les autres membres continuent ; le dépôt refusé vers l'ancienne boîte de Bob est ignoré.
    alice
        .send_group(&mut net, &group, &text("toujours là"))
        .unwrap();
    assert!(matches!(
        bob.send_group(&mut net, &group, &text("x")),
        Err(Error::NotFound)
    ));
}
