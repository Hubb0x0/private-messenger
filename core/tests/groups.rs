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
    /// Files détruites (`DEL` accepté par le relais).
    deleted: Vec<pm_proto::RecvId>,
    /// Demandes adressées à un relais coupé.
    unreachable: usize,
    /// Relais hostile : accepte les dépôts (`SEND`) puis les jette.
    swallow: Option<String>,
    /// Nombre de dépôts jetés.
    swallowed: usize,
    /// Relais hostile : accepte les dépôts puis les retient, pour les livrer plus tard.
    hold: Option<String>,
    held: Vec<(String, SignedCommand, pm_proto::SessionNonce)>,
    /// Se conduit comme le lien de l'application, qui garde les envois ([`RelayLink::keeps_unsent`]).
    keeps: bool,
}

impl Net {
    /// Livre maintenant les dépôts retenus.
    fn release(&mut self) {
        for (relay, signed, nonce) in std::mem::take(&mut self.held) {
            let state = self.relays.get_mut(&relay).unwrap();
            assert_eq!(state.handle(&signed, &nonce, NOW / 3600), Response::Ok);
        }
    }
}

impl RelayLink for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if self.offline.contains(relay.as_str()) {
            self.unreachable += 1;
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
        if matches!(signed.command(), Command::Send { .. }) {
            if self.swallow.as_deref() == Some(relay.as_str()) {
                self.swallowed += 1;
                return Ok(Response::Ok);
            }
            if self.hold.as_deref() == Some(relay.as_str()) {
                self.held.push((relay.as_str().to_owned(), signed, nonce));
                return Ok(Response::Ok);
            }
        }
        let deleting = match signed.command() {
            Command::Del { recv_id } => Some(*recv_id),
            _ => None,
        };
        let response = state.handle(&signed, &nonce, NOW / 3600);
        if let (Some(recv_id), Response::Ok) = (deleting, &response) {
            self.deleted.push(recv_id);
        }
        Ok(response)
    }

    fn keeps_unsent(&self) -> bool {
        self.keeps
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
        deleted: Vec::new(),
        unreachable: 0,
        swallow: None,
        swallowed: 0,
        hold: None,
        held: Vec::new(),
        keeps: false,
    }
}

/// Files que le facteur relève pour cet utilisateur (conversations et boîtes de groupe).
fn collected(m: &Messenger) -> Vec<pm_proto::RecvId> {
    m.courier_table(pm_core::courier::Mode::Discreet)
        .recv
        .iter()
        .map(|e| e.recv_id)
        .collect()
}

fn total_sends(net: &Net) -> usize {
    net.sends.values().sum()
}

/// Fin de la période pendant laquelle une ancienne file est encore relevée.
const AFTER_GRACE: u64 = NOW + pm_core::courier::RETIRE_GRACE_SECS + 1;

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

/// « Renouveler toutes mes files » remplace aussi la boîte de groupe : la table saisie avec le
/// téléphone ne permet plus de relever les messages du groupe.
#[test]
fn renewing_all_queues_moves_the_group_box_and_messages_keep_arriving() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    // Rotation automatique coupée : seul le renouvellement demandé change la table dans ce test.
    bob.set_rotation(None).unwrap();
    let seized = collected(&bob);
    // Bob a une conversation (Alice) et un groupe : deux files renouvelées.
    assert_eq!(bob.renew_all_queues(&mut net, NOW).unwrap(), 2);

    // Carol n'a pas encore relevé l'annonce : son message part vers l'ancienne boîte, encore relevée.
    carol.send_group(&mut net, &group, &text("avant")).unwrap();
    assert_eq!(
        group_texts(&poll(&mut net, &mut bob), &group),
        [(2, "avant".to_owned())]
    );
    // Recevoir l'annonce ne déclenche aucun envoi (règle A4), et rien n'apparaît à l'écran.
    let sends = total_sends(&net);
    assert!(poll(&mut net, &mut carol).is_empty());
    assert_eq!(total_sends(&net), sends);
    poll(&mut net, &mut alice);

    // Fin de la grâce : les anciennes files sont détruites et sorties de la table du facteur.
    bob.poll(&mut net, AFTER_GRACE).unwrap();
    bob.maintain(&mut net, AFTER_GRACE);
    let now = collected(&bob);
    assert_eq!(now.len(), seized.len());
    for old in &seized {
        assert!(!now.contains(old));
        assert!(
            net.deleted.contains(old),
            "ancienne file détruite sur le relais"
        );
    }

    // Les deux autres membres écrivent maintenant dans la nouvelle boîte.
    alice.send_group(&mut net, &group, &text("un")).unwrap();
    carol.send_group(&mut net, &group, &text("deux")).unwrap();
    assert_eq!(
        group_texts(&bob.poll(&mut net, AFTER_GRACE).unwrap(), &group),
        [(0, "un".to_owned()), (2, "deux".to_owned())]
    );
    // Et Bob écrit toujours au groupe.
    bob.send_group(&mut net, &group, &text("trois")).unwrap();
    assert_eq!(
        group_texts(&poll(&mut net, &mut alice), &group),
        [(2, "deux".to_owned()), (1, "trois".to_owned())]
    );
    assert_eq!(
        group_texts(&poll(&mut net, &mut carol), &group),
        [(0, "un".to_owned()), (1, "trois".to_owned())]
    );
}

/// Un membre qui relève l'annonce après la destruction de l'ancienne boîte ne perd pas ses messages :
/// ses dépôts refusés sont redirigés vers la nouvelle boîte dès qu'il l'apprend.
#[test]
fn a_late_member_redirects_its_waiting_deposits_to_the_new_box() {
    let World {
        mut net,
        mut bob,
        mut carol,
        group,
        ..
    } = world();
    bob.renew_all_queues(&mut net, NOW).unwrap();
    bob.poll(&mut net, AFTER_GRACE).unwrap();
    bob.maintain(&mut net, AFTER_GRACE);

    // Carol n'a rien relevé : elle dépose dans l'ancienne boîte, qui n'existe plus.
    carol.send_group(&mut net, &group, &text("tard")).unwrap();
    assert_eq!(carol.group_outbox_len(&group).unwrap(), 1);
    assert!(bob.poll(&mut net, AFTER_GRACE).unwrap().is_empty());
    // Elle relève l'annonce, puis son dépôt en attente repart vers la nouvelle boîte.
    poll(&mut net, &mut carol);
    poll(&mut net, &mut carol);
    assert_eq!(carol.group_outbox_len(&group).unwrap(), 0);
    assert_eq!(
        group_texts(&bob.poll(&mut net, AFTER_GRACE).unwrap(), &group),
        [(2, "tard".to_owned())]
    );
}

/// Un membre ajouté après le déplacement d'une boîte l'apprend : le membre déplacé ré-annonce sa boîte
/// à son entretien suivant (jamais en réponse à un message).
#[test]
fn a_member_added_later_learns_the_moved_box() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    bob.renew_all_queues(&mut net, NOW).unwrap();
    poll(&mut net, &mut alice);
    bob.poll(&mut net, AFTER_GRACE).unwrap();
    bob.maintain(&mut net, AFTER_GRACE);

    let mut dave = user();
    let (d, a_d) = connect(&mut net, &mut alice, &mut dave);
    dave.share_key_package(&mut net, &a_d, &r(R1), "Dave")
        .unwrap();
    poll(&mut net, &mut alice);
    alice.add_member(&mut net, &group, &d).unwrap();
    poll(&mut net, &mut dave);

    // Bob relève le commit : cela seul n'envoie rien au groupe (A4)…
    let sends = total_sends(&net);
    bob.poll(&mut net, AFTER_GRACE).unwrap();
    assert_eq!(total_sends(&net), sends);
    // … c'est l'entretien, lancé par l'application, qui ré-annonce la boîte, une seule fois.
    bob.maintain(&mut net, AFTER_GRACE);
    let after = total_sends(&net);
    assert!(after > sends);
    bob.maintain(&mut net, AFTER_GRACE);
    assert_eq!(total_sends(&net), after);

    poll(&mut net, &mut dave);
    dave.send_group(&mut net, &group, &text("salut")).unwrap();
    assert_eq!(
        group_texts(&bob.poll(&mut net, AFTER_GRACE).unwrap(), &group),
        [(3, "salut".to_owned())]
    );
}

/// L'administratrice aussi peut déplacer sa boîte.
#[test]
fn the_administrator_moves_its_own_box_too() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    // Deux conversations (Bob, Carol) et un groupe.
    assert_eq!(alice.renew_all_queues(&mut net, NOW).unwrap(), 3);
    poll(&mut net, &mut bob);
    poll(&mut net, &mut carol);
    alice.poll(&mut net, AFTER_GRACE).unwrap();
    alice.maintain(&mut net, AFTER_GRACE);
    bob.send_group(&mut net, &group, &text("pour alice"))
        .unwrap();
    assert_eq!(
        group_texts(&alice.poll(&mut net, AFTER_GRACE).unwrap(), &group),
        [(1, "pour alice".to_owned())]
    );
    // Elle administre toujours le groupe depuis sa nouvelle boîte.
    alice.remove_member(&mut net, &group, 2).unwrap();
    assert!(
        carol
            .poll(&mut net, AFTER_GRACE)
            .unwrap()
            .contains(&Event::GroupRemoved {
                group: group.clone()
            })
    );
}

/// Une annonce de boîte n'a de sens que dans un groupe : dans une conversation, elle est ignorée ; et
/// l'interface d'envoi au groupe la refuse (seul le renouvellement la produit).
#[test]
fn a_box_notice_is_refused_outside_its_only_use() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    // Carte de membre bien formée (PROTOCOL §8) : version, relais, identifiant, clé de file, graine, nom.
    let mut card = vec![1u8, u8::try_from(R1.len()).unwrap()];
    card.extend_from_slice(R1.as_bytes());
    card.extend_from_slice(&[7u8; 96]);
    card.push(3);
    card.extend_from_slice(b"Bob");
    let notice = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::GroupBox {
            leaf: 1,
            seq: 1,
            card,
        },
    )
    .unwrap();
    assert!(matches!(
        bob.send_group(&mut net, &group, &notice),
        Err(Error::InvalidParams)
    ));
    let alice_at_bob = bob.contacts().first().cloned().unwrap();
    bob.send(&mut net, &alice_at_bob, &notice).unwrap();
    assert!(poll(&mut net, &mut alice).is_empty());
}

/// Relecture indépendante, G2 : Bob, ajouté au groupe, n'a pas encore relevé son invitation quand
/// l'administratrice ajoute Carol. Le commit de ce second changement doit lui parvenir, même si son
/// téléphone ne se réveille que bien après (40 relèves de l'administratrice).
#[test]
fn g2_a_member_two_epochs_behind_still_gets_the_commit() {
    let mut net = net();
    let (mut alice, mut bob, mut carol) = (user(), user(), user());
    let (b, a_b) = connect(&mut net, &mut alice, &mut bob);
    let (c, a_c) = connect(&mut net, &mut alice, &mut carol);
    bob.share_key_package(&mut net, &a_b, &r(R2), "Bob")
        .unwrap();
    carol
        .share_key_package(&mut net, &a_c, &r(R1), "Carol")
        .unwrap();
    poll(&mut net, &mut alice);
    let group = alice.create_group(&mut net, &r(R1), "Alice").unwrap();
    alice.add_member(&mut net, &group, &b).unwrap();
    // Bob ne relève rien entre les deux ajouts.
    alice.add_member(&mut net, &group, &c).unwrap();
    for _ in 0..40 {
        poll(&mut net, &mut alice);
    }
    let ev = poll(&mut net, &mut bob);
    assert!(ev.contains(&Event::GroupJoined {
        group: group.clone()
    }));
    alice
        .send_group(&mut net, &group, &text("à trois"))
        .unwrap();
    poll(&mut net, &mut alice);
    let mut ev2 = ev;
    ev2.extend(poll(&mut net, &mut bob));
    assert!(
        ev2.contains(&Event::GroupMembersChanged {
            group: group.clone()
        }),
        "{ev2:?}"
    );
    assert_eq!(group_texts(&ev2, &group), vec![(0, "à trois".to_owned())]);
}

/// Relecture indépendante, G3 : la boîte de Bob est sur un relais injoignable. Les dépôts en attente
/// pour lui ne sont pas retentés un par un à chaque relève (chacun coûterait une tentative de connexion
/// par Tor, jusqu'à une minute) : après un échec de réseau, ce relais est laissé de côté jusqu'à la
/// relève suivante.
#[test]
fn g3_an_unreachable_box_costs_one_attempt_per_poll() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    net.offline.insert(R2.to_owned());
    for i in 0..6 {
        let sent = alice.send_group(&mut net, &group, &text(&format!("m{i}")));
        assert!(matches!(sent, Err(Error::Network)));
    }
    assert_eq!(alice.group_outbox_len(&group).unwrap(), 6);
    net.unreachable = 0;
    poll(&mut net, &mut alice);
    assert!(net.unreachable <= 1, "{} tentatives", net.unreachable);
    // Carol, joignable, a tout reçu ; Bob rattrape quand son relais revient.
    assert_eq!(group_texts(&poll(&mut net, &mut carol), &group).len(), 6);
    net.offline.clear();
    poll(&mut net, &mut alice);
    assert_eq!(alice.group_outbox_len(&group).unwrap(), 0);
    assert_eq!(group_texts(&poll(&mut net, &mut bob), &group).len(), 6);
}

/// RT-39 : longtemps hors ligne, les textes sont acceptés jusqu'à une borne, puis refusés franchement sans
/// consommer de clé. Aucun texte accepté n'est écarté, même par un changement de membres fait ensuite.
#[test]
fn rt39_offline_texts_are_bounded_and_none_is_dropped() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    net.keeps = true;
    net.offline.extend([R1.to_owned(), R2.to_owned()]);
    let mut accepted = 0;
    let refused = loop {
        match alice.send_group(&mut net, &group, &text(&format!("m{accepted}"))) {
            Ok(()) => accepted += 1,
            Err(e) => break e,
        }
        assert!(accepted < 1000, "sans borne");
    };
    assert!(matches!(refused, Error::TooManyPending));
    let waiting = alice.group_outbox_len(&group).unwrap();
    assert_eq!(waiting, 2 * accepted, "un dépôt par texte et par membre");
    assert!(alice.has_unsent());
    for _ in 0..1100 {
        // Au-delà de ce que MLS laisse sauter : les refus n'avancent donc pas la clé.
        assert!(alice.send_group(&mut net, &group, &text("trop")).is_err());
    }
    let leaf = alice.group_members(&group).unwrap().last().unwrap().index;
    let _ = alice.remove_member(&mut net, &group, leaf);
    assert!(alice.group_outbox_len(&group).unwrap() > waiting);
    net.offline.clear();
    poll(&mut net, &mut alice);
    let sent: Vec<String> = (0..accepted).map(|i| format!("m{i}")).collect();
    for m in [&mut bob, &mut carol] {
        let got = group_texts(&poll(&mut net, m), &group);
        assert_eq!(got.into_iter().map(|(_, t)| t).collect::<Vec<_>>(), sent);
    }
    assert!(!alice.has_unsent());
}

const DAY: u64 = 86_400;

/// Relecture indépendante, G6 (première moitié) : le relais de Bob accepte l'annonce de la nouvelle
/// boîte de Carol puis la jette. Sans réparation, Bob dépose dans l'ancienne boîte, détruite à la fin
/// du délai de grâce, et ses messages n'arrivent plus à Carol. Carol ré-annonce sa boîte une fois par
/// jour tant que l'ancienne est encore relevée, à son entretien (jamais en réponse à un message).
#[test]
fn g6_a_lost_box_notice_is_repaired_during_the_grace_period() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    carol.set_rotation(None).unwrap();
    net.swallow = Some(R2.to_owned());
    carol.renew_all_queues(&mut net, NOW).unwrap();
    net.swallow = None;
    assert_eq!(net.swallowed, 1, "seule l'annonce destinée à Bob est jetée");
    poll(&mut net, &mut alice);
    assert!(poll(&mut net, &mut bob).is_empty());

    // Le même jour : pas de nouvelle annonce (une par jour au plus).
    let sends = total_sends(&net);
    carol.maintain(&mut net, NOW + 3600);
    assert_eq!(total_sends(&net), sends);
    // Le lendemain : une nouvelle annonce, une seule (plus le signe de vie quotidien à Alice).
    carol.maintain(&mut net, NOW + DAY + 1);
    let after = total_sends(&net);
    assert_eq!(
        after,
        sends + 3,
        "une annonce par membre et un signe de vie"
    );
    carol.maintain(&mut net, NOW + DAY + 2);
    assert_eq!(total_sends(&net), after);
    assert!(bob.poll(&mut net, NOW + DAY + 2).unwrap().is_empty());
    // Alice, qui la connaissait déjà, n'en fait rien non plus.
    assert!(alice.poll(&mut net, NOW + DAY + 2).unwrap().is_empty());

    // Fin de la grâce : l'ancienne boîte est détruite ; Bob écrit dans la nouvelle.
    carol.poll(&mut net, AFTER_GRACE).unwrap();
    carol.maintain(&mut net, AFTER_GRACE);
    let sends = total_sends(&net);
    carol.maintain(&mut net, AFTER_GRACE + DAY + 1);
    assert!(
        total_sends(&net) <= sends + 1,
        "plus d'annonce après la grâce (seulement le signe de vie)"
    );
    bob.send_group(&mut net, &group, &text("toujours là"))
        .unwrap();
    assert_eq!(
        group_texts(&carol.poll(&mut net, AFTER_GRACE).unwrap(), &group),
        [(1, "toujours là".to_owned())]
    );
}

/// Relecture indépendante, G6 (seconde moitié) : le relais de Bob retient la première annonce de Carol
/// et la livre après la seconde. Sans fraîcheur, Bob reviendrait à la première boîte, que Carol détruit
/// ensuite. Chaque annonce porte un numéro croissant ; une annonce plus ancienne est ignorée.
#[test]
fn g6_an_older_box_notice_delivered_late_is_ignored() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    carol.set_rotation(None).unwrap();
    net.hold = Some(R2.to_owned());
    carol.renew_all_queues(&mut net, NOW).unwrap();
    net.hold = None;
    assert_eq!(net.held.len(), 1);
    poll(&mut net, &mut alice);

    // Fin de la première grâce, second déplacement : cette annonce-là arrive.
    carol.poll(&mut net, AFTER_GRACE).unwrap();
    carol.maintain(&mut net, AFTER_GRACE);
    carol.renew_all_queues(&mut net, AFTER_GRACE).unwrap();
    assert!(bob.poll(&mut net, AFTER_GRACE).unwrap().is_empty());
    alice.poll(&mut net, AFTER_GRACE).unwrap();
    // Puis le relais livre l'ancienne.
    net.release();
    assert!(bob.poll(&mut net, AFTER_GRACE).unwrap().is_empty());

    // Fin de la seconde grâce : la première des nouvelles boîtes est détruite.
    let later = AFTER_GRACE + pm_core::courier::RETIRE_GRACE_SECS + 1;
    carol.poll(&mut net, later).unwrap();
    carol.maintain(&mut net, later);
    bob.send_group(&mut net, &group, &text("au bon endroit"))
        .unwrap();
    assert_eq!(
        group_texts(&carol.poll(&mut net, later).unwrap(), &group),
        [(1, "au bon endroit".to_owned())]
    );
}
