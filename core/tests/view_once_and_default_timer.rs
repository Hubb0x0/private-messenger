//! Reprises de Signal (plan de travail, partie 3, point 6) : médias à vue unique, et durée éphémère par
//! défaut appliquée à toute nouvelle conversation.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::message::{
    AppMessage, AttachmentInfo, AttachmentKind, Body, MAX_EXPIRY_SECS, MIN_EXPIRY_SECS, MessageId,
};
use pm_core::messenger::{Event, Messenger, OutgoingAttachment, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::{DB_FILE, Store, StoredMessage};
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";
const GPS_JPG: &[u8] = include_bytes!("fixtures/gps.jpg");
const TONE: &[u8] = include_bytes!("data/tone-440hz.pmv");
const HOUR: u32 = 3600;
const DAY: u32 = 24 * 3600;

struct Local {
    state: RelayState,
    sends: usize,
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
        if matches!(command, Command::Send { .. }) {
            self.sends += 1;
        }
        let nonce = self.state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.state.pow_bits()).unwrap();
        }
        Ok(self.state.handle(&signed, &nonce, NOW / 3600))
    }
}

fn net() -> Local {
    Local {
        state: RelayState::new(Limits {
            pow_bits: 8,
            ..Limits::default()
        })
        .unwrap(),
        sends: 0,
    }
}

fn user(default_timer: u32) -> Messenger {
    let mut m = Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();
    m.set_default_ephemeral(default_timer).unwrap();
    m
}

/// Établit la conversation sans relever les messages qui suivent la poignée de main : Alice invite,
/// Bob accepte. Renvoie les événements de la dernière relève d'Alice (celle qui la rend prête).
fn handshake(
    net: &mut Local,
    alice: &mut Messenger,
    bob: &mut Messenger,
) -> (ContactId, ContactId, Vec<Event>) {
    let relay = RelayAddress::new(RELAY).unwrap();
    let inv = alice.create_invitation(net, &relay, NOW).unwrap();
    let a = bob
        .accept_invitation(net, &inv, &relay, "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.poll(net, NOW).unwrap();
    let events = alice.poll(net, NOW).unwrap();
    (b, a, events)
}

fn vault(dir: &std::path::Path) -> Store {
    Store::create(
        dir,
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut [3; 32]),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap()
}

fn header(kind: AttachmentKind, once: bool) -> AppMessage {
    let info = AttachmentInfo::new(kind, 10, "image/jpeg", None).unwrap();
    let info = if once { info.once().unwrap() } else { info };
    AppMessage::new(
        MessageId::from_bytes([7; 16]),
        None,
        0,
        Body::Attachment(info),
    )
    .unwrap()
}

fn once(kind: AttachmentKind, data: &[u8]) -> OutgoingAttachment<'_> {
    OutgoingAttachment {
        kind,
        mime: "image/jpeg",
        name: None,
        data,
        reply_to: None,
        view_once: true,
    }
}

#[test]
fn view_once_is_one_bit_of_the_header_and_never_applies_to_a_file() {
    for kind in [AttachmentKind::Image, AttachmentKind::Voice] {
        let plain = header(kind, false).encode().unwrap();
        let marked = header(kind, true).encode().unwrap();
        let differing: Vec<usize> = (0..plain.len())
            .filter(|&i| plain[i] != marked[i])
            .collect();
        assert_eq!(differing.len(), 1, "un seul octet change");
        assert_eq!(plain[differing[0]] | 0x80, marked[differing[0]]);
        assert_eq!(plain.len(), marked.len(), "taille fixe inchangée");

        let decoded = AppMessage::decode(&marked).unwrap();
        let Body::Attachment(info) = decoded.body() else {
            panic!()
        };
        assert!(info.view_once());
        assert_eq!(info.kind(), kind);
        let Body::Attachment(info) = AppMessage::decode(&plain).unwrap().body().clone() else {
            panic!()
        };
        assert!(!info.view_once());
    }

    // Un fichier à vue unique n'existe pas : refusé à la construction comme au décodage.
    let file = AttachmentInfo::new(AttachmentKind::File, 10, "a/b", None).unwrap();
    assert!(matches!(file.once(), Err(Error::Malformed)));
    let image = header(AttachmentKind::Image, false).encode().unwrap();
    let marked = header(AttachmentKind::Image, true).encode().unwrap();
    let at = (0..image.len()).find(|&i| image[i] != marked[i]).unwrap();
    let mut forged = header(AttachmentKind::File, false)
        .encode()
        .unwrap()
        .to_vec();
    forged[at] |= 0x80;
    assert!(matches!(AppMessage::decode(&forged), Err(Error::Malformed)));
    // Tout autre bit de l'octet de genre reste refusé.
    let mut forged = image.to_vec();
    forged[at] |= 0x40;
    assert!(matches!(AppMessage::decode(&forged), Err(Error::Malformed)));
}

#[test]
fn view_once_media_travels_marked_and_a_file_is_refused_before_anything_is_sent() {
    let mut net = net();
    let (mut alice, mut bob) = (user(0), user(0));
    let (b, _, _) = handshake(&mut net, &mut alice, &mut bob);
    bob.poll(&mut net, NOW).unwrap();

    for (kind, data) in [
        (AttachmentKind::Image, GPS_JPG),
        (AttachmentKind::Voice, TONE),
    ] {
        let sent = alice
            .send_attachment(&mut net, &b, &once(kind, data))
            .unwrap();
        let ev = bob.poll(&mut net, NOW).unwrap();
        let [Event::Attachment { header, data, .. }] = &ev[..] else {
            panic!("{ev:?}")
        };
        let Body::Attachment(info) = header.body() else {
            panic!()
        };
        assert!(info.view_once());
        assert_eq!(header.id(), sent.header.id());
        assert_eq!(data, &sent.data);
    }

    let before = net.sends;
    assert!(matches!(
        alice.send_attachment(&mut net, &b, &once(AttachmentKind::File, b"contenu")),
        Err(Error::InvalidParams)
    ));
    assert_eq!(net.sends, before, "rien n'est parti");
}

#[test]
fn a_view_once_attachment_leaves_the_vault_the_first_time_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let store = vault(dir.path());
    let contact = ContactId::from_bytes([1; 16]);
    let secret = b"CONTENU-VUE-UNIQUE-0123456789-CONTENU-VUE-UNIQUE".repeat(64);
    let save = |id: u8, outgoing: bool, once: bool, expires_at: Option<u64>| {
        let info = AttachmentInfo::new(AttachmentKind::Image, 10, "image/jpeg", None).unwrap();
        let info = if once { info.once().unwrap() } else { info };
        let message = AppMessage::new(
            MessageId::from_bytes([id; 16]),
            None,
            0,
            Body::Attachment(info),
        )
        .unwrap();
        store
            .save_message(&StoredMessage {
                contact: contact.clone(),
                outgoing,
                at: NOW,
                expires_at,
                message,
                attachment: Some(secret.clone()),
            })
            .unwrap();
        MessageId::from_bytes([id; 16])
    };
    let received = save(1, false, true, None);
    let ordinary = save(2, false, false, None);
    let ours = save(3, true, true, None);
    let expired = save(4, false, true, Some(NOW - 1));

    // Ni une pièce jointe ordinaire, ni la nôtre, ni une échue, ni une inconnue, ni celle d'un autre
    // contact ne s'ouvrent par cette voie.
    for id in [ordinary, ours, expired, MessageId::from_bytes([9; 16])] {
        assert_eq!(store.take_attachment(&contact, &id, NOW).unwrap(), None);
    }
    let other = ContactId::from_bytes([2; 16]);
    assert_eq!(store.take_attachment(&other, &received, NOW).unwrap(), None);

    assert_eq!(
        store.take_attachment(&contact, &received, NOW).unwrap(),
        Some(secret.clone())
    );
    assert_eq!(
        store.take_attachment(&contact, &received, NOW).unwrap(),
        None,
        "une seule ouverture"
    );
    // Le message reste dans l'historique, sans contenu ; les autres sont intacts.
    let history = store.messages(&contact, NOW).unwrap();
    let find = |id: MessageId| history.iter().find(|m| m.message.id() == id).unwrap();
    assert_eq!(find(received).attachment, None);
    assert_eq!(find(ordinary).attachment.as_ref(), Some(&secret));

    // Après réouverture du coffre, toujours rien.
    drop(history);
    drop(store);
    let store = Store::open(
        dir.path(),
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut [3; 32]),
    )
    .unwrap();
    assert_eq!(
        store.take_attachment(&contact, &received, NOW).unwrap(),
        None
    );
    assert!(std::fs::metadata(dir.path().join(DB_FILE)).unwrap().len() > 0);
}

#[test]
fn the_timer_proposal_is_a_bounded_protocol_step_that_is_not_content() {
    let propose = |seconds, expire, reply| {
        AppMessage::new(
            MessageId::from_bytes([5; 16]),
            reply,
            expire,
            Body::ProposeEphemeral { seconds },
        )
    };
    for seconds in [0, MIN_EXPIRY_SECS, HOUR, MAX_EXPIRY_SECS] {
        let m = propose(seconds, 0, None).unwrap();
        assert!(!m.is_content());
        // Jamais confondu avec une étape de poignée de main (familles de codes disjointes).
        assert!(!pm_core::handshake::is_handshake(&m.encode().unwrap()));
        assert_eq!(AppMessage::decode(&m.encode().unwrap()).unwrap(), m);
    }
    for seconds in [1, MIN_EXPIRY_SECS - 1, MAX_EXPIRY_SECS + 1, u32::MAX] {
        assert!(matches!(propose(seconds, 0, None), Err(Error::Malformed)));
    }
    assert!(matches!(propose(HOUR, HOUR, None), Err(Error::Malformed)));
    assert!(matches!(
        propose(HOUR, 0, Some(MessageId::from_bytes([6; 16]))),
        Err(Error::Malformed)
    ));
    // Charge utile de mauvaise longueur : refusée.
    let good = propose(HOUR, 0, None).unwrap().encode().unwrap();
    let set = AppMessage::new(
        MessageId::from_bytes([5; 16]),
        None,
        0,
        Body::SetEphemeral { seconds: HOUR },
    )
    .unwrap()
    .encode()
    .unwrap();
    let kind_at = (0..good.len()).find(|&i| good[i] != set[i]).unwrap();
    let text = AppMessage::new(
        MessageId::from_bytes([5; 16]),
        None,
        0,
        Body::Text("abc".into()),
    )
    .unwrap()
    .encode()
    .unwrap();
    let mut forged = text.to_vec();
    forged[kind_at] = good[kind_at];
    assert!(matches!(AppMessage::decode(&forged), Err(Error::Malformed)));
}

#[test]
fn the_default_timer_is_a_bounded_setting_that_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = vault(dir.path());
    let mut m = Messenger::new(&store.identity().unwrap()).unwrap();
    assert_eq!(m.default_ephemeral(), 0, "désactivée par défaut");
    for bad in [1, MIN_EXPIRY_SECS - 1, MAX_EXPIRY_SECS + 1] {
        assert!(matches!(
            m.set_default_ephemeral(bad),
            Err(Error::InvalidParams)
        ));
    }
    assert_eq!(m.default_ephemeral(), 0);
    m.set_default_ephemeral(DAY).unwrap();
    m.save(&store).unwrap();
    assert_eq!(Messenger::load(&store).unwrap().default_ephemeral(), DAY);
}

#[test]
fn every_new_conversation_gets_the_shortest_non_zero_default_on_both_sides() {
    for (da, db, expected) in [
        (0, 0, 0),
        (HOUR, 0, HOUR),
        (0, HOUR, HOUR),
        (HOUR, DAY, HOUR),
        (DAY, HOUR, HOUR),
        (DAY, DAY, DAY),
    ] {
        let mut net = net();
        let (mut alice, mut bob) = (user(da), user(db));
        let before = net.sends;
        let (b, a, _) = handshake(&mut net, &mut alice, &mut bob);
        let handshake_sends = net.sends - before;
        bob.poll(&mut net, NOW).unwrap();
        alice.poll(&mut net, NOW).unwrap();
        assert_eq!(alice.ephemeral(&b).unwrap(), expected, "Alice ({da}, {db})");
        assert_eq!(bob.ephemeral(&a).unwrap(), expected, "Bob ({da}, {db})");

        // Une proposition par côté qui a un défaut, et aucune réponse à une proposition (A4).
        let proposals = usize::from(da != 0) + usize::from(db != 0);
        let quiet = baseline();
        assert_eq!(handshake_sends, quiet + proposals, "({da}, {db})");
        let after = net.sends;
        bob.poll(&mut net, NOW).unwrap();
        alice.poll(&mut net, NOW).unwrap();
        assert_eq!(net.sends, after, "aucun envoi déclenché");

        // Les messages portent la durée commune : l'envoi est accepté des deux côtés.
        let m = alice.compose(&b, Body::Text("salut".into()), None).unwrap();
        assert_eq!(m.expire_secs(), expected);
        alice.send(&mut net, &b, &m).unwrap();
        let ev = bob.poll(&mut net, NOW).unwrap();
        assert!(matches!(&ev[..], [Event::Message { message, .. }] if *message == m));
    }
}

/// Nombre d'envois d'une poignée de main sans aucun défaut.
fn baseline() -> usize {
    let mut net = net();
    let (mut alice, mut bob) = (user(0), user(0));
    handshake(&mut net, &mut alice, &mut bob);
    net.sends
}

#[test]
fn the_change_made_by_a_proposal_is_reported_like_an_ordinary_setting() {
    let mut net = net();
    let (mut alice, mut bob) = (user(DAY), user(HOUR));
    // Alice devient prête puis lit la proposition de Bob dans la même relève : plus courte, donc
    // signalée ; celle d'Alice, plus longue, ne change rien chez Bob et n'est pas signalée.
    let (b, a, events) = handshake(&mut net, &mut alice, &mut bob);
    assert!(matches!(
        &events[..],
        [
            Event::ContactConnected { .. },
            Event::Message { contact, message },
        ] if *contact == b && *message.body() == Body::SetEphemeral { seconds: HOUR }
    ));
    assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(bob.ephemeral(&a).unwrap(), HOUR);
}

#[test]
fn an_explicit_setting_wins_over_a_late_proposal_and_a_second_proposal_is_ignored() {
    // Bob règle la conversation à la main avant d'avoir lu la proposition d'Alice : son réglage tient
    // des deux côtés.
    let mut net = net();
    let (mut alice, mut bob) = (user(HOUR), user(0));
    let (b, a, _) = handshake(&mut net, &mut alice, &mut bob);
    assert_eq!(alice.ephemeral(&b).unwrap(), HOUR);
    bob.set_ephemeral(&mut net, &a, DAY).unwrap();
    assert!(
        bob.poll(&mut net, NOW).unwrap().is_empty(),
        "proposition ignorée"
    );
    alice.poll(&mut net, NOW).unwrap();
    assert_eq!(alice.ephemeral(&b).unwrap(), DAY);
    assert_eq!(bob.ephemeral(&a).unwrap(), DAY);

    // Désactivation explicite, puis proposition tardive ou répétée d'un contact : sans effet.
    bob.set_ephemeral(&mut net, &a, 0).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    for _ in 0..2 {
        let again = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::ProposeEphemeral {
                seconds: MIN_EXPIRY_SECS,
            },
        )
        .unwrap();
        alice.send(&mut net, &b, &again).unwrap();
        assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
        assert_eq!(bob.ephemeral(&a).unwrap(), 0);
    }

    // Une seule proposition compte, même sans réglage explicite.
    let mut net = Local { sends: 0, ..net };
    let (mut alice, mut bob) = (user(DAY), user(0));
    let (b, a, _) = handshake(&mut net, &mut alice, &mut bob);
    bob.poll(&mut net, NOW).unwrap();
    assert_eq!(bob.ephemeral(&a).unwrap(), DAY);
    let shorter = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::ProposeEphemeral { seconds: HOUR },
    )
    .unwrap();
    alice.send(&mut net, &b, &shorter).unwrap();
    assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(bob.ephemeral(&a).unwrap(), DAY);
}

#[test]
fn changing_the_default_leaves_existing_conversations_alone() {
    let mut net = net();
    let (mut alice, mut bob) = (user(0), user(0));
    let (b, a, _) = handshake(&mut net, &mut alice, &mut bob);
    alice.set_default_ephemeral(HOUR).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    assert_eq!(alice.ephemeral(&b).unwrap(), 0);
    assert_eq!(bob.ephemeral(&a).unwrap(), 0);
}

#[test]
fn an_open_proposal_window_survives_a_restart_and_a_closed_one_stays_closed() {
    let dir = tempfile::tempdir().unwrap();
    let store = vault(dir.path());
    let mut net = net();
    let mut alice = user(HOUR);
    let mut bob = Messenger::new(&store.identity().unwrap()).unwrap();
    let (b, a, _) = handshake(&mut net, &mut alice, &mut bob);

    // Bob redémarre avant d'avoir lu la proposition d'Alice : elle s'applique encore.
    bob.save(&store).unwrap();
    let mut bob = Messenger::load(&store).unwrap();
    assert_eq!(bob.ephemeral(&a).unwrap(), 0);
    bob.poll(&mut net, NOW).unwrap();
    assert_eq!(bob.ephemeral(&a).unwrap(), HOUR);

    // Il redémarre encore : une seconde proposition reste sans effet.
    bob.save(&store).unwrap();
    let mut bob = Messenger::load(&store).unwrap();
    let again = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::ProposeEphemeral {
            seconds: MIN_EXPIRY_SECS,
        },
    )
    .unwrap();
    alice.send(&mut net, &b, &again).unwrap();
    assert!(bob.poll(&mut net, NOW).unwrap().is_empty());
    assert_eq!(bob.ephemeral(&a).unwrap(), HOUR);
}
