//! Reprise d'une poignée de main interrompue : une coupure réseau à n'importe quelle requête (perdue
//! avant d'atteindre le relais, ou appliquée par le relais mais réponse perdue) ne doit jamais laisser
//! la mise en relation dans un état sans issue.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashMap;
use std::path::Path;

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000; // secondes Unix
const RELAY_A: &str = "relais-a.test:5223";
const RELAY_B: &str = "relais-b.test:5223";

/// Coupure simulée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// La requête n'atteint pas le relais.
    Before,
    /// Le relais applique la requête, la réponse se perd.
    After,
}

/// Relais en mémoire avec une coupure programmée sur la n-ième requête.
struct Net {
    relays: HashMap<String, RelayState>,
    /// Nombre de requêtes émises.
    count: usize,
    fault: Option<(usize, Cut)>,
    /// Commandes émises (relais, commande).
    log: Vec<(String, Command)>,
}

impl Net {
    fn new(fault: Option<(usize, Cut)>) -> Self {
        let mut relays = HashMap::new();
        for name in [RELAY_A, RELAY_B] {
            let limits = Limits {
                pow_bits: 8,
                ..Limits::default()
            };
            relays.insert(name.to_owned(), RelayState::new(limits).unwrap());
        }
        Self {
            relays,
            count: 0,
            fault,
            log: Vec::new(),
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
        let index = self.count;
        self.count += 1;
        let cut = self.fault.filter(|(at, _)| *at == index).map(|(_, c)| c);
        if cut == Some(Cut::Before) {
            return Err(Error::Network);
        }
        self.log.push((relay.as_str().to_owned(), command.clone()));
        let st = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        let nonce = st.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        let response = st.handle(&signed, &nonce, NOW / 3600);
        if cut == Some(Cut::After) {
            return Err(Error::Network);
        }
        Ok(response)
    }
}

fn messenger() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}
fn relay(s: &str) -> RelayAddress {
    RelayAddress::new(s).unwrap()
}
fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}
fn texts(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message { message, .. } => match message.body() {
                Body::Text(t) => Some(t.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Une opération lancée par l'utilisateur : en cas d'erreur réseau, il la relance une fois.
fn retry<T>(mut op: impl FnMut() -> pm_core::Result<T>) -> T {
    match op() {
        Ok(v) => v,
        Err(Error::Network) => op().unwrap(),
        Err(e) => panic!("{e:?}"),
    }
}

/// Résultat d'une mise en relation.
struct Outcome {
    alice: Messenger,
    bob: Messenger,
    alice_events: Vec<Event>,
    bob_events: Vec<Event>,
    alice_at_bob: ContactId,
    /// Requêtes émises jusqu'à ce que les deux côtés soient connectés.
    requests: usize,
}

/// Mise en relation complète avec la coupure demandée ; chaque côté relève au plus `rounds` fois.
fn handshake(net: &mut Net, rounds: usize) -> Outcome {
    let (mut alice, mut bob) = (messenger(), messenger());
    let inv = retry(|| alice.create_invitation(net, &relay(RELAY_A), NOW));
    let inv = Invitation::from_link(&inv.to_link()).unwrap();
    let alice_at_bob = retry(|| bob.accept_invitation(net, &inv, &relay(RELAY_B), "Alice", NOW));
    let (mut alice_events, mut bob_events) = (Vec::new(), Vec::new());
    let mut requests = 0;
    for _ in 0..rounds {
        // Une relève interrompue par le réseau est simplement refaite plus tard.
        if let Ok(ev) = alice.poll(net, NOW) {
            alice_events.extend(ev);
        }
        if let Ok(ev) = bob.poll(net, NOW) {
            bob_events.extend(ev);
        }
        let done = bob.is_connected(&alice_at_bob).unwrap()
            && alice
                .contacts()
                .first()
                .is_some_and(|c| alice.is_connected(c).unwrap());
        if done && requests == 0 {
            requests = net.count;
        }
    }
    Outcome {
        alice,
        bob,
        alice_events,
        bob_events,
        alice_at_bob,
        requests,
    }
}

/// Vérifie qu'une mise en relation a abouti normalement et que la conversation fonctionne.
fn assert_established(net: &mut Net, o: &mut Outcome, context: &str) {
    let Some(bob_at_alice) = o.alice.contacts().first().cloned() else {
        panic!("{context}")
    };
    assert_eq!(o.alice.contacts().len(), 1, "{context}");
    assert_eq!(o.bob.contacts(), vec![o.alice_at_bob.clone()], "{context}");
    assert!(o.alice.is_connected(&bob_at_alice).unwrap(), "{context}");
    assert!(o.bob.is_connected(&o.alice_at_bob).unwrap(), "{context}");
    // Chaque événement est annoncé une fois, pas plus.
    assert_eq!(
        o.alice_events,
        vec![
            Event::ContactRequested {
                contact: bob_at_alice.clone()
            },
            Event::ContactConnected {
                contact: bob_at_alice.clone()
            }
        ],
        "{context}"
    );
    assert_eq!(
        o.bob_events,
        vec![Event::ContactConnected {
            contact: o.alice_at_bob.clone()
        }],
        "{context}"
    );
    o.alice.send(net, &bob_at_alice, &text("de alice")).unwrap();
    o.bob.send(net, &o.alice_at_bob, &text("de bob")).unwrap();
    assert_eq!(
        texts(&o.bob.poll(net, NOW).unwrap()),
        ["de alice"],
        "{context}"
    );
    assert_eq!(
        texts(&o.alice.poll(net, NOW).unwrap()),
        ["de bob"],
        "{context}"
    );
}

#[test]
fn a_cut_at_any_request_never_leaves_the_handshake_stuck() {
    // Référence sans coupure : nombre de requêtes d'une mise en relation.
    let mut net = Net::new(None);
    let mut reference = handshake(&mut net, 3);
    assert_established(&mut net, &mut reference, "sans coupure");
    let total = reference.requests;
    assert!(total >= 8, "{total}");

    for at in 0..total {
        for cut in [Cut::Before, Cut::After] {
            let mut net = Net::new(Some((at, cut)));
            let mut o = handshake(&mut net, 6);
            assert_established(
                &mut net,
                &mut o,
                &format!("coupure {cut:?} à la requête {at}"),
            );
        }
    }
}

/// Indice de la première requête qui satisfait `pick` dans une mise en relation sans coupure.
fn index_of(pick: impl Fn(&str, &Command) -> bool) -> usize {
    let mut net = Net::new(None);
    let _ = handshake(&mut net, 3);
    net.log
        .iter()
        .position(|(relay, command)| pick(relay, command))
        .unwrap()
}

/// Dépôt de la demande de Bob dans la file de l'invitation.
fn request_deposit() -> usize {
    index_of(|relay, c| relay == RELAY_A && matches!(c, Command::Send { .. }))
}

#[test]
fn an_unconfirmed_request_is_kept_and_sent_again() {
    for cut in [Cut::Before, Cut::After] {
        let mut net = Net::new(Some((request_deposit(), cut)));
        let (mut alice, mut bob) = (messenger(), messenger());
        let inv = alice
            .create_invitation(&mut net, &relay(RELAY_A), NOW)
            .unwrap();
        // La coupure tombe sur le dépôt de la demande : l'acceptation est gardée, pas abandonnée.
        let alice_at_bob = bob
            .accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW)
            .unwrap();
        assert_eq!(bob.contacts(), vec![alice_at_bob.clone()]);
        assert!(!bob.is_connected(&alice_at_bob).unwrap());
        // Rien ne peut être envoyé tant que la mise en relation n'est pas finie.
        assert!(matches!(
            bob.send(&mut net, &alice_at_bob, &text("trop tôt")),
            Err(Error::NotReady)
        ));
        let deposits = |net: &Net| {
            net.log
                .iter()
                .filter(|(r, c)| r == RELAY_A && matches!(c, Command::Send { .. }))
                .count()
        };
        let before = deposits(&net);
        bob.poll(&mut net, NOW).unwrap();
        // Une seule nouvelle tentative par relève, vers la file de l'invitation et nulle part ailleurs.
        assert_eq!(deposits(&net), before + 1, "{cut:?}");
        alice.poll(&mut net, NOW).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        alice.poll(&mut net, NOW).unwrap();
        assert!(bob.is_connected(&alice_at_bob).unwrap(), "{cut:?}");
        // Une fois confirmée, la demande n'est plus jamais redéposée.
        let after = deposits(&net);
        bob.poll(&mut net, NOW).unwrap();
        bob.poll(&mut net, NOW).unwrap();
        assert_eq!(deposits(&net), after, "{cut:?}");
    }
}

#[test]
fn an_invitation_taken_by_someone_else_is_still_refused_at_once() {
    // Sans coupure, une invitation déjà utilisée reste une erreur immédiate, sans contact fantôme.
    let mut net = Net::new(None);
    let (mut alice, mut bob, mut carol) = (messenger(), messenger(), messenger());
    let inv = alice
        .create_invitation(&mut net, &relay(RELAY_A), NOW)
        .unwrap();
    carol
        .accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW)
        .unwrap();
    assert!(matches!(
        bob.accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW),
        Err(Error::Relay)
    ));
    assert!(bob.contacts().is_empty());
}

#[test]
fn a_request_that_lost_the_race_waits_without_ever_connecting() {
    // La demande de Bob n'atteint pas le relais ; Carol utilise l'invitation entre-temps. La nouvelle
    // tentative de Bob est refusée par le relais : il attend, ne se connecte jamais, n'envoie plus rien.
    let mut net = Net::new(None);
    let (mut alice, mut bob, mut carol) = (messenger(), messenger(), messenger());
    let inv = alice
        .create_invitation(&mut net, &relay(RELAY_A), NOW)
        .unwrap();
    net.fault = Some((net.count + 1, Cut::Before)); // création de sa file, puis dépôt de la demande
    let alice_at_bob = bob
        .accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW)
        .unwrap();
    assert!(
        !net.log
            .iter()
            .any(|(r, c)| r == RELAY_A && matches!(c, Command::Send { .. }))
    );
    let alice_at_carol = carol
        .accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW)
        .unwrap();
    for _ in 0..3 {
        alice.poll(&mut net, NOW).unwrap();
        carol.poll(&mut net, NOW).unwrap();
        assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
    }
    assert!(carol.is_connected(&alice_at_carol).unwrap());
    assert!(!bob.is_connected(&alice_at_bob).unwrap());
    assert_eq!(alice.contacts().len(), 1);
    // Après le refus, Bob ne dépose plus rien dans la file de l'invitation.
    let deposits = net
        .log
        .iter()
        .filter(|(r, c)| r == RELAY_A && matches!(c, Command::Send { .. }))
        .count();
    bob.poll(&mut net, NOW).unwrap();
    let again = net
        .log
        .iter()
        .filter(|(r, c)| r == RELAY_A && matches!(c, Command::Send { .. }))
        .count();
    assert_eq!(deposits, again);
}

fn passphrase() -> Passphrase {
    Passphrase::new(b"phrase").unwrap()
}
fn device() -> DeviceSecret {
    DeviceSecret::from_bytes(&mut [3; 32])
}

/// Coffre neuf et messagerie chargée depuis lui.
fn create(dir: &Path) -> (Store, Messenger) {
    let params = KdfParams::new(256, 1, 1).unwrap();
    let store = Store::create(dir, &passphrase(), &device(), params).unwrap();
    let m = Messenger::load(&store).unwrap();
    (store, m)
}

/// Enregistre, ferme tout, rouvre le coffre et recharge l'état (redémarrage de l'application).
fn restart(dir: &Path, store: Store, m: Messenger) -> (Store, Messenger) {
    m.save(&store).unwrap();
    drop(m);
    drop(store);
    let store = Store::open(dir, &passphrase(), &device()).unwrap();
    let m = Messenger::load(&store).unwrap();
    (store, m)
}

fn connections(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, Event::ContactConnected { .. }))
        .count()
}

#[test]
fn an_interrupted_step_survives_a_restart_at_every_cut() {
    let mut net = Net::new(None);
    let total = handshake(&mut net, 3).requests;
    for at in 0..total {
        let mut net = Net::new(Some((at, Cut::Before)));
        let dir = tempfile::tempdir().unwrap();
        let (dir_a, dir_b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();
        let (mut store_a, mut alice) = create(&dir_a);
        let (mut store_b, mut bob) = create(&dir_b);
        let inv = retry(|| alice.create_invitation(&mut net, &relay(RELAY_A), NOW));
        let alice_at_bob =
            retry(|| bob.accept_invitation(&mut net, &inv, &relay(RELAY_B), "Alice", NOW));
        let mut connected = 0;
        for _ in 0..6 {
            // Les deux appareils redémarrent après chaque relève, interrompue ou non.
            connected += connections(&alice.poll(&mut net, NOW).unwrap_or_default());
            (store_a, alice) = restart(&dir_a, store_a, alice);
            connected += connections(&bob.poll(&mut net, NOW).unwrap_or_default());
            (store_b, bob) = restart(&dir_b, store_b, bob);
        }
        assert_eq!(connected, 2, "coupure à la requête {at}");
        let bob_at_alice = alice.contacts().first().cloned().unwrap();
        alice
            .send(&mut net, &bob_at_alice, &text("après redémarrage"))
            .unwrap();
        assert_eq!(
            texts(&bob.poll(&mut net, NOW).unwrap()),
            ["après redémarrage"]
        );
        assert!(bob.is_connected(&alice_at_bob).unwrap());
    }
}

/// Lien dont l'enregistrement avant acquittement (`deliver`) peut échouer.
struct Recording<'a> {
    net: &'a mut Net,
    broken: bool,
    /// Événements reçus par `deliver` au moment de chaque acquittement envoyé.
    seen_before_ack: Vec<usize>,
    delivered: usize,
}

impl RelayLink for Recording<'_> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if matches!(command, Command::Recv { ack: Some(_), .. }) {
            self.seen_before_ack.push(self.delivered);
        }
        self.net.request(relay, command, key)
    }

    fn deliver(&mut self, _: &Messenger, events: &mut Vec<Event>) -> pm_core::Result<()> {
        if self.broken {
            return Err(Error::Storage);
        }
        self.delivered += texts(events).len();
        Ok(())
    }
}

/// Relecture indépendante, M1 : un message reçu est remis au lien (`deliver`) avant que son blob soit
/// acquitté ; si l'enregistrement échoue, aucun acquittement ne part, et le message est quand même
/// rendu une fois à l'appelant.
#[test]
fn m1_a_received_message_is_delivered_before_its_blob_is_acknowledged() {
    let mut net = Net::new(None);
    let Outcome {
        mut alice,
        mut bob,
        alice_at_bob,
        ..
    } = handshake(&mut net, 4);
    bob.send(&mut net, &alice_at_bob, &text("un")).unwrap();
    bob.send(&mut net, &alice_at_bob, &text("deux")).unwrap();

    // Enregistrement en panne : rien n'est acquitté, le premier message est rendu quand même.
    let mut link = Recording {
        net: &mut net,
        broken: true,
        seen_before_ack: Vec::new(),
        delivered: 0,
    };
    let events = alice.poll(&mut link, NOW).unwrap();
    assert_eq!(texts(&events), ["un"]);
    assert!(
        link.seen_before_ack.is_empty(),
        "blob acquitté sans enregistrement"
    );

    // Enregistrement rétabli : chaque acquittement part après la remise du message correspondant.
    let mut link = Recording {
        net: &mut net,
        broken: false,
        seen_before_ack: Vec::new(),
        delivered: 0,
    };
    let events = alice.poll(&mut link, NOW).unwrap();
    // « un » est relu (doublon rejeté par libsignal) puis acquitté ; « deux » est rendu une fois.
    assert_eq!(texts(&events), ["deux"]);
    assert!(!link.seen_before_ack.is_empty());
    assert_eq!(
        link.seen_before_ack.last(),
        Some(&1),
        "« deux » remis avant son acquittement"
    );
}

/// Renouvelle les files d'Alice avec une coupure sur le dépôt de l'annonce `Move` (ou sans coupure si
/// `cut` vaut `None`) ; rend le rang de ce dépôt parmi les requêtes du renouvellement et ce qu'Alice
/// reçoit ensuite de Bob.
fn renew_with_cut(cut: Option<(usize, Cut)>) -> (usize, Vec<String>) {
    let mut net = Net::new(None);
    let mut o = handshake(&mut net, 4);
    assert_established(&mut net, &mut o, "avant le renouvellement");
    let start = net.count;
    net.fault = cut.map(|(offset, c)| (start + offset, c));
    // L'utilisateur voit au pire une erreur réseau ; il ne relance pas forcément.
    let _ = o.alice.renew_all_queues(&mut net, NOW);
    let offset = net.log[start.min(net.log.len())..]
        .iter()
        .position(|(_, c)| matches!(c, Command::Send { .. }))
        .unwrap_or(0);
    net.fault = None;
    // Chacun relève (et entretient) ; Bob applique l'annonce si le relais l'a gardée.
    for _ in 0..2 {
        let _ = o.alice.poll(&mut net, NOW);
        o.alice.maintain(&mut net, NOW);
        let _ = o.bob.poll(&mut net, NOW);
    }
    let _ = o.bob.send(&mut net, &o.alice_at_bob, &text("après"));
    let mut got = Vec::new();
    for _ in 0..2 {
        if let Ok(ev) = o.alice.poll(&mut net, NOW) {
            got.extend(texts(&ev));
        }
    }
    (offset, got)
}

/// Relecture indépendante, M6 : le relais du contact garde l'annonce `Move` mais la réponse se perd (ou
/// le dépôt n'arrive pas). Alice ne doit jamais revenir à l'ancienne file en détruisant la nouvelle : le
/// contact, qui a peut-être lu l'annonce, écrirait dans une file détruite.
#[test]
fn m6_an_ambiguous_failure_on_the_move_announcement_never_cuts_the_contact_off() {
    let (offset, got) = renew_with_cut(None);
    assert_eq!(got, ["après"], "sans coupure");
    assert!(
        offset > 0,
        "le dépôt de l'annonce suit la création de la file"
    );
    for cut in [Cut::After, Cut::Before] {
        let (_, got) = renew_with_cut(Some((offset, cut)));
        assert_eq!(got, ["après"], "coupure {cut:?} sur le dépôt de l'annonce");
    }
}
