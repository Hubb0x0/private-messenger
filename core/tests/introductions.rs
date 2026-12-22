//! Présentations de contacts (B1) : parcours complet à trois, gestes obligatoires, limites, et test
//! d'attaque (celui qui présente s'interpose : la vérification par QR le révèle, et rien ne donne
//! jamais l'apparence d'un contact vérifié). Réseau : relais en mémoire.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashMap;

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::invitation::INVITATION_TTL_SECS;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, IntroId, MessageId};
use pm_core::messenger::{
    Event, Introduction, MAX_INTRODUCTIONS, MAX_PROPOSALS_PER_CONTACT, Messenger, ReceivedState,
    RelayAddress, RelayLink,
};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::{ContactId, Trust};
use pm_core::store::Store;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY_A: &str = "relais-a.test:5223";
const RELAY_B: &str = "relais-b.test:5223";

/// Relais en mémoire, avec le journal de toutes les commandes reçues.
struct Local {
    relays: HashMap<String, RelayState>,
    log: Vec<Command>,
}

impl Local {
    fn new() -> Self {
        let mut relays = HashMap::new();
        for name in [RELAY_A, RELAY_B] {
            let limits = Limits {
                pow_bits: 4,
                ..Limits::default()
            };
            relays.insert(name.to_owned(), RelayState::new(limits).unwrap());
        }
        Self {
            relays,
            log: Vec::new(),
        }
    }

    /// Nombre de commandes qui créent une file ou déposent un blob depuis `mark`.
    fn writes_since(&self, mark: usize) -> usize {
        self.log[mark..]
            .iter()
            .filter(|c| matches!(c, Command::New { .. } | Command::Send { .. }))
            .count()
    }
}

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let st = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        self.log.push(command.clone());
        let nonce = st.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        Ok(st.handle(&signed, &nonce, NOW / 3600))
    }
}

fn messenger() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

fn relay(s: &str) -> RelayAddress {
    RelayAddress::new(s).unwrap()
}

/// `x` invite `y` ; renvoie (contact `y` chez `x`, contact `x` chez `y`), tous deux connectés.
fn connect(
    net: &mut Local,
    x: &mut Messenger,
    y: &mut Messenger,
    y_at_x: &str,
    x_at_y: &str,
) -> (ContactId, ContactId) {
    let inv = x.create_invitation(net, &relay(RELAY_A), NOW).unwrap();
    let x_id = y
        .accept_invitation(net, &inv, &relay(RELAY_B), x_at_y, NOW)
        .unwrap();
    let ev = x.poll(net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: y_id }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    x.set_name(&y_id, y_at_x).unwrap();
    y.poll(net, NOW).unwrap();
    x.poll(net, NOW).unwrap();
    assert!(x.is_connected(&y_id).unwrap() && y.is_connected(&x_id).unwrap());
    (y_id, x_id)
}

/// Alice connaît Bob et Carol. Renvoie (alice, bob, carol, Bob chez Alice, Carol chez Alice, Alice
/// chez Bob, Alice chez Carol).
struct Trio {
    alice: Messenger,
    bob: Messenger,
    carol: Messenger,
    bob_at_alice: ContactId,
    carol_at_alice: ContactId,
    alice_at_bob: ContactId,
    alice_at_carol: ContactId,
}

fn trio(net: &mut Local) -> Trio {
    let (mut alice, mut bob, mut carol) = (messenger(), messenger(), messenger());
    let (bob_at_alice, alice_at_bob) = connect(net, &mut alice, &mut bob, "Bob", "Alice");
    let (carol_at_alice, alice_at_carol) = connect(net, &mut alice, &mut carol, "Carol", "Alice");
    Trio {
        alice,
        bob,
        carol,
        bob_at_alice,
        carol_at_alice,
        alice_at_bob,
        alice_at_carol,
    }
}

fn received(m: &Messenger) -> Vec<(IntroId, String, ReceivedState)> {
    m.introductions(NOW)
        .into_iter()
        .filter_map(|i| match i {
            Introduction::Received {
                id, name, state, ..
            } => Some((id, name, state)),
            Introduction::Made { .. } => None,
        })
        .collect()
}

fn made_ready(m: &Messenger, id: &IntroId) -> Option<bool> {
    m.introductions(NOW).into_iter().find_map(|i| match i {
        Introduction::Made { id: i, ready, .. } if i == *id => Some(ready),
        _ => None,
    })
}

fn step(body: Body) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, body).unwrap()
}

/// Déroule une présentation honnête jusqu'au bout ; renvoie (Carol chez Bob, Bob chez Carol).
fn introduce_fully(net: &mut Local, t: &mut Trio) -> (ContactId, ContactId) {
    let id = t
        .alice
        .introduce(net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    t.bob.poll(net, NOW).unwrap();
    t.carol.poll(net, NOW).unwrap();
    t.bob
        .accept_introduction(net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    t.carol
        .accept_introduction(net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    t.alice.poll(net, NOW).unwrap();
    t.alice.forward_introduction(net, &id).unwrap();
    t.carol.poll(net, NOW).unwrap();
    let bob_at_carol = t.carol.finish_introduction(net, &id, NOW).unwrap();
    let ev = t.bob.poll(net, NOW).unwrap();
    let Some(Event::ContactRequested {
        contact: carol_at_bob,
    }) = ev.first().cloned()
    else {
        panic!("{ev:?}")
    };
    t.carol.poll(net, NOW).unwrap();
    t.bob.poll(net, NOW).unwrap();
    (carol_at_bob, bob_at_carol)
}

#[test]
fn an_introduction_ends_in_a_direct_unverified_conversation_marked_introduced_by() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    assert_eq!(made_ready(&t.alice, &id), Some(false));

    // Chacun voit la proposition, avec le nom que donne Alice à l'autre personne.
    let ev = t.bob.poll(&mut net, NOW).unwrap();
    assert_eq!(
        ev,
        vec![Event::Introduction {
            contact: t.alice_at_bob.clone()
        }]
    );
    assert_eq!(
        received(&t.bob),
        vec![(id, "Carol".to_owned(), ReceivedState::Proposed)]
    );
    t.carol.poll(&mut net, NOW).unwrap();
    assert_eq!(
        received(&t.carol),
        vec![(id, "Bob".to_owned(), ReceivedState::Proposed)]
    );

    // Bob accepte : son invitation part chez Alice, sa proposition est close.
    t.bob
        .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    assert!(received(&t.bob).is_empty());
    assert_eq!(t.bob.pending_invitations(), 1);
    assert!(t.alice.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(made_ready(&t.alice, &id), Some(false));
    // Transmettre avant l'accord de Carol est refusé.
    assert!(matches!(
        t.alice.forward_introduction(&mut net, &id),
        Err(Error::NotReady)
    ));

    // Carol accepte : Alice peut transmettre.
    t.carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    assert_eq!(
        received(&t.carol),
        vec![(id, "Bob".to_owned(), ReceivedState::Waiting)]
    );
    let ev = t.alice.poll(&mut net, NOW).unwrap();
    assert_eq!(
        ev,
        vec![Event::Introduction {
            contact: t.carol_at_alice.clone()
        }]
    );
    assert_eq!(made_ready(&t.alice, &id), Some(true));
    t.alice.forward_introduction(&mut net, &id).unwrap();
    assert!(t.alice.introductions(NOW).is_empty());

    // Carol reçoit l'invitation et l'utilise.
    t.carol.poll(&mut net, NOW).unwrap();
    assert_eq!(
        received(&t.carol),
        vec![(id, "Bob".to_owned(), ReceivedState::Ready)]
    );
    let bob_at_carol = t.carol.finish_introduction(&mut net, &id, NOW).unwrap();
    assert!(t.carol.introductions(NOW).is_empty());
    let ev = t.bob.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested {
        contact: carol_at_bob,
    }) = ev.first().cloned()
    else {
        panic!("{ev:?}")
    };
    t.carol.poll(&mut net, NOW).unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    assert!(t.bob.is_connected(&carol_at_bob).unwrap());
    assert!(t.carol.is_connected(&bob_at_carol).unwrap());

    // Noms donnés par Alice, mention « présenté par Alice », et jamais « vérifié ».
    assert_eq!(t.bob.name(&carol_at_bob).unwrap(), "Carol");
    assert_eq!(t.carol.name(&bob_at_carol).unwrap(), "Bob");
    assert_eq!(t.bob.introduced_by(&carol_at_bob).unwrap(), Some("Alice"));
    assert_eq!(t.carol.introduced_by(&bob_at_carol).unwrap(), Some("Alice"));
    assert_eq!(t.bob.introduced_by(&t.alice_at_bob).unwrap(), None);
    assert_eq!(
        t.bob.client_mut().trust(&carol_at_bob).unwrap(),
        Trust::Unverified
    );
    assert_eq!(
        t.carol.client_mut().trust(&bob_at_carol).unwrap(),
        Trust::Unverified
    );

    // La conversation est directe : Alice n'en reçoit rien.
    let hello = step(Body::Text("bonjour Carol".into()));
    t.bob.send(&mut net, &carol_at_bob, &hello).unwrap();
    assert!(t.alice.poll(&mut net, NOW).unwrap().is_empty());
    let ev = t.carol.poll(&mut net, NOW).unwrap();
    assert!(matches!(&ev[..], [Event::Message { contact, .. }] if *contact == bob_at_carol));

    // Présentation honnête : les numéros de sécurité concordent, le QR vérifie.
    let qr = t
        .bob
        .client_mut()
        .safety_number(&carol_at_bob)
        .unwrap()
        .scannable()
        .to_vec();
    assert!(
        t.carol
            .client_mut()
            .verify_scanned(&bob_at_carol, &qr)
            .unwrap()
    );
    assert_eq!(
        t.carol.client_mut().trust(&bob_at_carol).unwrap(),
        Trust::Verified
    );
}

/// ATTAQUE (limite documentée, docs/studies/C1_PRESENTATIONS.md) : Mallory « présente » Bob et Carol
/// mais s'interpose, en faisant aboutir chaque présentation chez une identité qu'elle contrôle. Bob
/// croit parler à Carol, Carol à Bob. Rien ne l'empêche sans second canal. Ce que le test garantit :
/// les deux contacts restent marqués « présenté par Mallory », jamais vérifiés, et la comparaison des
/// numéros de sécurité entre Bob et Carol échoue.
#[test]
fn an_introducer_who_interposes_is_revealed_by_qr_and_never_looks_verified() {
    let mut net = Local::new();
    let (mut mallory, mut bob, mut carol) = (messenger(), messenger(), messenger());
    // Deux identités de paille tenues par Mallory.
    let (mut fake_carol, mut fake_bob) = (messenger(), messenger());
    let (bob_at_m, m_at_bob) = connect(&mut net, &mut mallory, &mut bob, "Bob", "Mallory");
    let (carol_at_m, m_at_carol) = connect(&mut net, &mut mallory, &mut carol, "Carol", "Mallory");
    let (fc_at_m, m_at_fc) = connect(&mut net, &mut mallory, &mut fake_carol, "Carol", "M");
    let (fb_at_m, m_at_fb) = connect(&mut net, &mut mallory, &mut fake_bob, "Bob", "M");

    // Mallory présente Bob à « Carol » (sa paille) et Carol à « Bob » (son autre paille).
    let run = |net: &mut Local,
               mallory: &mut Messenger,
               victim: &mut Messenger,
               puppet: &mut Messenger,
               victim_at_m: &ContactId,
               puppet_at_m: &ContactId|
     -> ContactId {
        let id = mallory
            .introduce(net, puppet_at_m, victim_at_m, NOW)
            .unwrap();
        victim.poll(net, NOW).unwrap();
        puppet.poll(net, NOW).unwrap();
        puppet
            .accept_introduction(net, &id, &relay(RELAY_B), NOW)
            .unwrap();
        victim
            .accept_introduction(net, &id, &relay(RELAY_A), NOW)
            .unwrap();
        mallory.poll(net, NOW).unwrap();
        mallory.forward_introduction(net, &id).unwrap();
        victim.poll(net, NOW).unwrap();
        let contact = victim.finish_introduction(net, &id, NOW).unwrap();
        puppet.poll(net, NOW).unwrap();
        victim.poll(net, NOW).unwrap();
        puppet.poll(net, NOW).unwrap();
        contact
    };
    let carol_at_bob = run(
        &mut net,
        &mut mallory,
        &mut bob,
        &mut fake_carol,
        &bob_at_m,
        &fc_at_m,
    );
    let bob_at_carol = run(
        &mut net,
        &mut mallory,
        &mut carol,
        &mut fake_bob,
        &carol_at_m,
        &fb_at_m,
    );
    let _ = (m_at_bob, m_at_carol, m_at_fc, m_at_fb);

    // L'attaque « réussit » : Bob a un contact nommé Carol, connecté, qui est en réalité Mallory.
    assert_eq!(bob.name(&carol_at_bob).unwrap(), "Carol");
    assert_eq!(carol.name(&bob_at_carol).unwrap(), "Bob");
    assert!(bob.is_connected(&carol_at_bob).unwrap());
    assert!(carol.is_connected(&bob_at_carol).unwrap());

    // Mais la mention reste, et aucun des deux n'est vérifié.
    assert_eq!(bob.introduced_by(&carol_at_bob).unwrap(), Some("Mallory"));
    assert_eq!(carol.introduced_by(&bob_at_carol).unwrap(), Some("Mallory"));
    assert_eq!(
        bob.client_mut().trust(&carol_at_bob).unwrap(),
        Trust::Unverified
    );
    assert_eq!(
        carol.client_mut().trust(&bob_at_carol).unwrap(),
        Trust::Unverified
    );

    // Bob et Carol comparent leurs numéros de sécurité en personne : ils diffèrent, le QR échoue
    // dans les deux sens, et l'état reste « non vérifié ».
    let bob_number = bob.client_mut().safety_number(&carol_at_bob).unwrap();
    let carol_number = carol.client_mut().safety_number(&bob_at_carol).unwrap();
    assert_ne!(bob_number.displayable(), carol_number.displayable());
    let (bob_qr, carol_qr) = (
        bob_number.scannable().to_vec(),
        carol_number.scannable().to_vec(),
    );
    assert!(
        !carol
            .client_mut()
            .verify_scanned(&bob_at_carol, &bob_qr)
            .unwrap()
    );
    assert!(
        !bob.client_mut()
            .verify_scanned(&carol_at_bob, &carol_qr)
            .unwrap()
    );
    assert_eq!(
        bob.client_mut().trust(&carol_at_bob).unwrap(),
        Trust::Unverified
    );
    assert_eq!(
        carol.client_mut().trust(&bob_at_carol).unwrap(),
        Trust::Unverified
    );
}

/// Règle A4 : recevoir un message de présentation ne crée ni file, ni contact, ni réponse.
#[test]
fn a_received_introduction_message_never_triggers_a_network_write() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    let contacts = t.bob.contacts().len();

    // Proposition reçue : rien d'écrit sur le réseau, rien de créé.
    let mark = net.log.len();
    t.bob.poll(&mut net, NOW).unwrap();
    t.carol.poll(&mut net, NOW).unwrap();
    assert_eq!(net.writes_since(mark), 0);
    assert_eq!(t.bob.pending_invitations(), 0);
    assert_eq!(t.bob.contacts().len(), contacts);

    // Réponses reçues par Alice : rien n'est transmis sans son geste.
    t.bob
        .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    t.carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    let mark = net.log.len();
    t.alice.poll(&mut net, NOW).unwrap();
    assert_eq!(net.writes_since(mark), 0);
    assert_eq!(made_ready(&t.alice, &id), Some(true));

    // Invitation reçue par Carol : aucune file créée, aucun contact, tant qu'elle ne termine pas.
    t.alice.forward_introduction(&mut net, &id).unwrap();
    let (mark, contacts) = (net.log.len(), t.carol.contacts().len());
    t.carol.poll(&mut net, NOW).unwrap();
    assert_eq!(net.writes_since(mark), 0);
    assert_eq!(t.carol.contacts().len(), contacts);
}

/// Refus et silence : rien n'est envoyé, et la proposition s'éteint d'elle-même.
#[test]
fn declining_or_ignoring_sends_nothing_and_the_proposal_expires() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    t.carol.poll(&mut net, NOW).unwrap();

    let mark = net.log.len();
    t.bob.decline_introduction(&id).unwrap();
    assert_eq!(net.log.len(), mark);
    assert!(received(&t.bob).is_empty());
    assert!(matches!(
        t.bob
            .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        t.bob.decline_introduction(&id),
        Err(Error::NotFound)
    ));

    // Carol accepte, Bob a refusé : Alice ne peut jamais transmettre, et ne sait pas qui a refusé
    // autrement que par l'absence de réponse.
    t.carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    t.alice.poll(&mut net, NOW).unwrap();
    assert_eq!(made_ready(&t.alice, &id), Some(false));
    assert!(matches!(
        t.alice.forward_introduction(&mut net, &id),
        Err(Error::NotReady)
    ));

    // Passé la durée de vie d'une invitation, tout est oublié des deux côtés.
    let later = NOW + INVITATION_TTL_SECS;
    assert!(t.alice.introductions(later).is_empty());
    assert!(t.carol.introductions(later).is_empty());
    t.alice.maintain(&mut net, later);
    assert!(matches!(
        t.alice.forward_introduction(&mut net, &id),
        Err(Error::NotFound)
    ));
}

/// Un message de présentation qui ne correspond pas à une étape attendue **de ce contact** est ignoré.
#[test]
fn unexpected_or_forged_introduction_steps_are_ignored() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    // Dave, autre contact de Carol, tente de s'immiscer.
    let mut dave = messenger();
    let (dave_at_carol, carol_at_dave) =
        connect(&mut net, &mut t.carol, &mut dave, "Dave", "Carol");
    let _ = dave_at_carol;
    let bogus = vec![7u8; 200];

    // Transmission sans proposition : ignorée.
    let forward = |id: IntroId| {
        step(Body::IntroForward {
            intro: id,
            invitation: bogus.clone(),
        })
    };
    t.alice
        .send(
            &mut net,
            &t.carol_at_alice,
            &forward(IntroId::random().unwrap()),
        )
        .unwrap();
    assert!(t.carol.poll(&mut net, NOW).unwrap().is_empty());
    assert!(t.carol.introductions(NOW).is_empty());

    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    t.carol.poll(&mut net, NOW).unwrap();

    // Transmission avant que Carol ait accepté : ignorée.
    t.alice
        .send(&mut net, &t.carol_at_alice, &forward(id))
        .unwrap();
    assert!(t.carol.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(received(&t.carol)[0].2, ReceivedState::Proposed);

    // Carol accepte ; la transmission venant d'un autre contact que celui qui présente est ignorée.
    t.carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    dave.send(&mut net, &carol_at_dave, &forward(id)).unwrap();
    assert!(t.carol.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(received(&t.carol)[0].2, ReceivedState::Waiting);
    assert!(matches!(
        t.carol.finish_introduction(&mut net, &id, NOW),
        Err(Error::NotReady)
    ));

    // Côté Alice : une « invitation » venant du mauvais côté, ou un accord venant du côté qui doit
    // fournir l'invitation, ne comptent pas ; une réponse à une présentation inconnue non plus.
    let reply = |id: IntroId, invitation: Vec<u8>| {
        step(Body::IntroReply {
            intro: id,
            invitation,
        })
    };
    t.carol
        .send(&mut net, &t.alice_at_carol, &reply(id, bogus.clone()))
        .unwrap();
    t.bob
        .send(&mut net, &t.alice_at_bob, &reply(id, Vec::new()))
        .unwrap();
    t.bob
        .send(
            &mut net,
            &t.alice_at_bob,
            &reply(IntroId::random().unwrap(), bogus.clone()),
        )
        .unwrap();
    // Seul l'accord de Carol (envoyé par `accept_introduction`) a compté.
    t.alice.poll(&mut net, NOW).unwrap();
    assert_eq!(made_ready(&t.alice, &id), Some(false));

    // Une invitation transmise illisible met fin à la présentation, sans contact ni file.
    t.alice
        .send(&mut net, &t.carol_at_alice, &forward(id))
        .unwrap();
    t.carol.poll(&mut net, NOW).unwrap();
    assert_eq!(received(&t.carol)[0].2, ReceivedState::Ready);
    let (mark, contacts) = (net.log.len(), t.carol.contacts().len());
    assert!(t.carol.finish_introduction(&mut net, &id, NOW).is_err());
    assert_eq!(net.writes_since(mark), 0);
    assert_eq!(t.carol.contacts().len(), contacts);
    assert!(t.carol.introductions(NOW).is_empty());
}

/// Un contact ne peut pas remplir la liste : propositions bornées par contact, doublons ignorés.
#[test]
fn proposals_are_bounded_per_contact_and_duplicates_are_ignored() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let propose = |id: IntroId, name: &str| {
        step(Body::IntroPropose {
            intro: id,
            name: name.to_owned(),
            host: true,
        })
    };
    let first = IntroId::random().unwrap();
    for i in 0..MAX_PROPOSALS_PER_CONTACT + 3 {
        let id = if i == 0 {
            first
        } else {
            IntroId::random().unwrap()
        };
        t.alice
            .send(&mut net, &t.bob_at_alice, &propose(id, "X"))
            .unwrap();
    }
    // Même identifiant, autre nom : ignoré (le nom affiché ne change pas après coup).
    t.alice
        .send(&mut net, &t.bob_at_alice, &propose(first, "Autre"))
        .unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    let got = received(&t.bob);
    assert_eq!(got.len(), MAX_PROPOSALS_PER_CONTACT);
    assert!(got.iter().all(|(_, name, _)| name == "X"));
    const { assert!(MAX_PROPOSALS_PER_CONTACT < MAX_INTRODUCTIONS) };

    // Formats refusés à la construction : nom vide ou trop long, invitation trop longue ou vide.
    let bad = |body: Body| AppMessage::new(MessageId::random().unwrap(), None, 0, body).is_err();
    assert!(bad(Body::IntroPropose {
        intro: first,
        name: String::new(),
        host: false
    }));
    assert!(bad(Body::IntroPropose {
        intro: first,
        name: "n".repeat(257),
        host: false
    }));
    assert!(bad(Body::IntroForward {
        intro: first,
        invitation: Vec::new()
    }));
    assert!(bad(Body::IntroReply {
        intro: first,
        invitation: vec![0; 3073]
    }));
}

/// Une présentation en cours survit à la fermeture du coffre ; supprimer celui qui présente l'efface.
#[test]
fn introductions_are_saved_in_the_vault_and_die_with_the_introducer() {
    let mut net = Local::new();
    let dir = tempfile::tempdir().unwrap();
    let passphrase = Passphrase::new(b"phrase").unwrap();
    let device = DeviceSecret::from_bytes(&mut [3; 32]);
    let store = Store::create(
        dir.path(),
        &passphrase,
        &device,
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let mut carol = Messenger::load(&store).unwrap();
    let (mut alice, mut bob) = (messenger(), messenger());
    let (bob_at_alice, _) = connect(&mut net, &mut alice, &mut bob, "Bob", "Alice");
    let (carol_at_alice, alice_at_carol) =
        connect(&mut net, &mut alice, &mut carol, "Carol", "Alice");

    let id = alice
        .introduce(&mut net, &bob_at_alice, &carol_at_alice, NOW)
        .unwrap();
    bob.poll(&mut net, NOW).unwrap();
    carol.poll(&mut net, NOW).unwrap();
    bob.accept_introduction(&mut net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    alice.poll(&mut net, NOW).unwrap();
    alice.forward_introduction(&mut net, &id).unwrap();
    carol.poll(&mut net, NOW).unwrap();

    // Fermeture et réouverture du coffre de Carol : l'invitation transmise est toujours là.
    carol.save(&store).unwrap();
    drop(carol);
    drop(store);
    let store = Store::open(dir.path(), &passphrase, &device).unwrap();
    let mut carol = Messenger::load(&store).unwrap();
    assert_eq!(
        received(&carol),
        vec![(id, "Bob".to_owned(), ReceivedState::Ready)]
    );
    let bob_at_carol = carol.finish_introduction(&mut net, &id, NOW).unwrap();
    carol.save(&store).unwrap();
    let carol = Messenger::load(&store).unwrap();
    assert_eq!(carol.introduced_by(&bob_at_carol).unwrap(), Some("Alice"));

    // Supprimer le contact qui présente efface ses propositions en attente.
    let mut dave = messenger();
    let mut erin = messenger();
    let (dave_at_alice, alice_at_dave) = connect(&mut net, &mut alice, &mut dave, "Dave", "Alice");
    let (erin_at_alice, _) = connect(&mut net, &mut alice, &mut erin, "Erin", "Alice");
    alice
        .introduce(&mut net, &dave_at_alice, &erin_at_alice, NOW)
        .unwrap();
    dave.poll(&mut net, NOW).unwrap();
    assert_eq!(dave.introductions(NOW).len(), 1);
    dave.delete_contact(&mut net, &alice_at_dave).unwrap();
    assert!(dave.introductions(NOW).is_empty());
    // Et chez Alice, supprimer l'une des deux personnes annule la présentation.
    alice.delete_contact(&mut net, &erin_at_alice).unwrap();
    assert!(alice.introductions(NOW).is_empty());
    let _ = alice_at_carol;
}

/// Si l'invitation créée ne peut pas partir chez celui qui présente, elle est retirée : rien ne
/// traîne, et la proposition reste à accepter.
#[test]
fn an_invitation_that_could_not_be_sent_is_withdrawn() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    // Le relais de la file d'Alice (A) disparaît : l'invitation, créée sur B, ne peut pas partir.
    let gone = net.relays.remove(RELAY_A).unwrap();
    assert!(matches!(
        t.bob
            .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW),
        Err(Error::Network)
    ));
    assert_eq!(t.bob.pending_invitations(), 0);
    assert_eq!(received(&t.bob)[0].2, ReceivedState::Proposed);
    net.relays.insert(RELAY_A.to_owned(), gone);
    t.bob
        .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    assert_eq!(t.bob.pending_invitations(), 1);
}

/// Réseau coupé au moment d'utiliser l'invitation transmise : rien n'est perdu, on peut réessayer.
/// Accepter deux fois, ou accepter un identifiant inconnu pendant qu'une autre proposition attend,
/// est refusé.
#[test]
fn finishing_can_be_retried_and_accepting_applies_to_one_proposal_once() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    let id = t
        .alice
        .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW)
        .unwrap();
    t.bob.poll(&mut net, NOW).unwrap();
    t.carol.poll(&mut net, NOW).unwrap();
    let unknown = IntroId::random().unwrap();
    for m in [&mut t.bob, &mut t.carol] {
        assert!(matches!(
            m.accept_introduction(&mut net, &unknown, &relay(RELAY_B), NOW),
            Err(Error::NotFound)
        ));
        assert_eq!(received(m)[0].2, ReceivedState::Proposed);
    }
    t.bob
        .accept_introduction(&mut net, &id, &relay(RELAY_B), NOW)
        .unwrap();
    t.carol
        .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW)
        .unwrap();
    assert!(matches!(
        t.carol
            .accept_introduction(&mut net, &id, &relay(RELAY_A), NOW),
        Err(Error::NotFound)
    ));
    t.alice.poll(&mut net, NOW).unwrap();
    t.alice.forward_introduction(&mut net, &id).unwrap();
    t.carol.poll(&mut net, NOW).unwrap();

    let relays = std::mem::take(&mut net.relays);
    assert!(matches!(
        t.carol.finish_introduction(&mut net, &id, NOW),
        Err(Error::Network)
    ));
    assert_eq!(received(&t.carol)[0].2, ReceivedState::Ready);
    net.relays = relays;
    t.carol.finish_introduction(&mut net, &id, NOW).unwrap();
    assert!(received(&t.carol).is_empty());
}

/// Présenter exige deux contacts connectés et distincts.
#[test]
fn only_two_distinct_connected_contacts_can_be_introduced() {
    let mut net = Local::new();
    let mut t = trio(&mut net);
    assert!(matches!(
        t.alice
            .introduce(&mut net, &t.bob_at_alice, &t.bob_at_alice, NOW),
        Err(Error::InvalidParams)
    ));
    let unknown = ContactId::random().unwrap();
    assert!(
        t.alice
            .introduce(&mut net, &t.bob_at_alice, &unknown, NOW)
            .is_err()
    );
    // Un contact sans nom ne peut pas être présenté (chacun reçoit le nom de l'autre).
    t.alice.set_name(&t.carol_at_alice, "").unwrap();
    let mark = net.log.len();
    assert!(matches!(
        t.alice
            .introduce(&mut net, &t.bob_at_alice, &t.carol_at_alice, NOW),
        Err(Error::InvalidParams)
    ));
    assert_eq!(net.log.len(), mark);
    t.alice.set_name(&t.carol_at_alice, "Carol").unwrap();
    assert!(t.alice.introductions(NOW).is_empty());
    // Un parcours complet reste possible ensuite.
    let (carol_at_bob, bob_at_carol) = introduce_fully(&mut net, &mut t);
    assert!(t.bob.is_connected(&carol_at_bob).unwrap());
    assert!(t.carol.is_connected(&bob_at_carol).unwrap());
}
