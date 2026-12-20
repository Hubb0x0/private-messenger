//! Messages éphémères (tâche 16) : réglage par conversation propagé au contact, imposé à l'envoi, et
//! effacement à l'échéance de l'historique local chiffré (messages et pièces jointes).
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
use pm_core::message::{AppMessage, AttachmentKind, Body, MAX_EXPIRY_SECS, MessageId};
use pm_core::messenger::{Event, Messenger, OutgoingAttachment, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::{DB_FILE, Store, StoredMessage};
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";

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

fn pair(net: &mut Local) -> (Messenger, Messenger, ContactId, ContactId) {
    let new = || Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap();
    let (mut alice, mut bob) = (new(), new());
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
    alice.poll(net, NOW).unwrap();
    (alice, bob, b, a)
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

fn text(t: &str, expire: u32) -> AppMessage {
    AppMessage::new(
        MessageId::random().unwrap(),
        None,
        expire,
        Body::Text(t.into()),
    )
    .unwrap()
}

fn stored(contact: &ContactId, m: AppMessage, expires_at: Option<u64>) -> StoredMessage {
    StoredMessage {
        contact: contact.clone(),
        outgoing: false,
        at: NOW,
        expires_at,
        message: m,
        attachment: None,
    }
}

#[test]
fn conversation_timer_is_shared_and_enforced_on_sending() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = pair(&mut net);
    assert_eq!(alice.ephemeral(&b).unwrap(), 0, "désactivé par défaut");

    let change = alice.set_ephemeral(&mut net, &b, 300).unwrap();
    assert_eq!(alice.ephemeral(&b).unwrap(), 300);
    assert_eq!(
        bob.poll(&mut net, NOW).unwrap(),
        vec![Event::Message {
            contact: a.clone(),
            message: change
        }]
    );
    assert_eq!(
        bob.ephemeral(&a).unwrap(),
        300,
        "réglage appliqué chez le contact"
    );

    // Les messages composés portent la durée de la conversation ; un contenu qui ne la porte pas est
    // refusé avant tout envoi (un bogue de l'application ne doit pas rendre un message durable).
    let m = bob
        .compose(&a, Body::Text("éphémère".into()), None)
        .unwrap();
    assert_eq!(m.expire_secs(), 300);
    let before = net.sends;
    assert!(matches!(
        bob.send(&mut net, &a, &text("durable", 0)),
        Err(Error::InvalidParams)
    ));
    assert!(matches!(
        bob.send(&mut net, &a, &text("autre durée", 600)),
        Err(Error::InvalidParams)
    ));
    assert_eq!(net.sends, before, "rien n'est parti");
    bob.send(&mut net, &a, &m).unwrap();
    assert_eq!(alice.poll(&mut net, NOW).unwrap().len(), 1);

    // Les pièces jointes suivent la même durée (en-tête et blocs).
    let out = OutgoingAttachment {
        kind: AttachmentKind::File,
        mime: "text/plain",
        name: None,
        data: b"note",
        reply_to: None,
        view_once: false,
    };
    alice.send_attachment(&mut net, &b, &out).unwrap();
    let ev = bob.poll(&mut net, NOW).unwrap();
    let [Event::Attachment { header, .. }] = &ev[..] else {
        panic!("{ev:?}")
    };
    assert_eq!(header.expire_secs(), 300);

    // Désactivation, et valeurs hors bornes refusées sans envoi.
    alice.set_ephemeral(&mut net, &b, 0).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    assert_eq!(bob.ephemeral(&a).unwrap(), 0);
    let before = net.sends;
    for bad in [1, 299, MAX_EXPIRY_SECS + 1] {
        assert!(alice.set_ephemeral(&mut net, &b, bad).is_err());
    }
    assert_eq!(net.sends, before);
    assert_eq!(alice.ephemeral(&b).unwrap(), 0);
}

#[test]
fn deadline_is_the_one_carried_by_the_message() {
    // Fixée par l'expéditeur au moment de l'envoi (imposée par la conversation) ; décomptée à partir de
    // l'envoi chez lui, de la réception chez le destinataire.
    assert_eq!(text("x", 0).expires_at(NOW), None);
    assert_eq!(text("x", 300).expires_at(NOW), Some(NOW + 300));
    assert_eq!(
        text("x", MAX_EXPIRY_SECS).expires_at(u64::MAX),
        Some(u64::MAX)
    );
}

#[test]
fn expired_messages_and_attachments_are_erased_from_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let store = vault(dir.path());
    let c = ContactId::random().unwrap();
    let other = ContactId::random().unwrap();
    let durable = text("durable", 0);
    let short = text("cinq minutes", 300);
    let mut photo = stored(&c, text("photo", 600), Some(NOW + 600));
    photo.attachment = Some(b"OCTETS-DE-LA-PIECE-JOINTE".to_vec());
    store
        .save_message(&stored(&c, durable.clone(), None))
        .unwrap();
    store
        .save_message(&stored(&c, short.clone(), Some(NOW + 300)))
        .unwrap();
    store.save_message(&photo).unwrap();
    store
        .save_message(&stored(&other, text("ailleurs", 0), None))
        .unwrap();

    let ids =
        |list: Vec<StoredMessage>| list.into_iter().map(|m| m.message.id()).collect::<Vec<_>>();
    assert_eq!(
        ids(store.messages(&c, NOW).unwrap()),
        [durable.id(), short.id(), photo.message.id()]
    );
    let got = store.messages(&c, NOW).unwrap();
    assert_eq!(
        got[2].attachment.as_deref(),
        Some(&b"OCTETS-DE-LA-PIECE-JOINTE"[..])
    );
    // Un message échu n'est plus jamais rendu, même avant la purge.
    assert_eq!(
        ids(store.messages(&c, NOW + 300).unwrap()),
        [durable.id(), photo.message.id()]
    );
    assert_eq!(store.purge_expired(NOW + 299).unwrap(), 0);
    assert_eq!(store.purge_expired(NOW + 600).unwrap(), 2);
    drop(store);

    // Après réouverture : l'effacement est définitif, le reste est conservé.
    let store = Store::open(
        dir.path(),
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut [3; 32]),
    )
    .unwrap();
    assert_eq!(ids(store.messages(&c, NOW).unwrap()), [durable.id()]);
    assert_eq!(store.delete_conversation(&c).unwrap(), 1);
    assert_eq!(store.messages(&c, NOW).unwrap().len(), 0);
    assert_eq!(store.messages(&other, NOW).unwrap().len(), 1);
    // Le fichier de la base ne contient jamais le contenu en clair.
    let raw = std::fs::read(dir.path().join(DB_FILE)).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"OCTETS"));
}

#[test]
fn outgoing_and_incoming_ephemeral_history_disappears_on_both_devices() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = pair(&mut net);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (va, vb) = (vault(da.path()), vault(db.path()));

    let keep = alice.compose(&b, Body::Text("avant".into()), None).unwrap();
    alice.send(&mut net, &b, &keep).unwrap();
    alice.set_ephemeral(&mut net, &b, 300).unwrap();
    let gone = alice
        .compose(&b, Body::Text("éphémère".into()), None)
        .unwrap();
    alice.send(&mut net, &b, &gone).unwrap();
    for m in [&keep, &gone] {
        let entry = StoredMessage {
            contact: b.clone(),
            outgoing: true,
            at: NOW,
            expires_at: m.expires_at(NOW),
            message: m.clone(),
            attachment: None,
        };
        va.save_message(&entry).unwrap();
    }
    for ev in bob.poll(&mut net, NOW + 10).unwrap() {
        let Event::Message { message, .. } = ev else {
            panic!()
        };
        let entry = StoredMessage {
            contact: a.clone(),
            outgoing: false,
            at: NOW + 10,
            expires_at: message.expires_at(NOW + 10),
            message,
            attachment: None,
        };
        vb.save_message(&entry).unwrap();
    }
    // Échéance : à partir de l'envoi chez Alice, de la réception chez Bob.
    va.purge_expired(NOW + 300).unwrap();
    vb.purge_expired(NOW + 310).unwrap();
    let texts = |v: &Store, c: &ContactId| {
        v.messages(c, NOW + 310)
            .unwrap()
            .into_iter()
            .filter_map(|m| match m.message.body() {
                Body::Text(t) => Some(t.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(texts(&va, &b), ["avant"]);
    assert_eq!(texts(&vb, &a), ["avant"]);
}
