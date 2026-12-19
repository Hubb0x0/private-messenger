//! Red team — coffre et stockage (docs/REDTEAM.md, section « Coffre et stockage »).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::path::Path;
use std::sync::Arc;

use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::{Store, StoredMessage};
use pm_ffi::{InProcessRelay, MessengerEvent, PrivateMessenger};

const RELAY: &str = "relais.test:5223";
const DEVICE: [u8; 32] = [7; 32];

fn user(dir: &Path, relay: &Arc<InProcessRelay>) -> Arc<PrivateMessenger> {
    PrivateMessenger::create_in_process(
        dir.to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(relay),
    )
    .unwrap()
}

fn reopen(dir: &Path, relay: &Arc<InProcessRelay>) -> Arc<PrivateMessenger> {
    PrivateMessenger::open_in_process(
        dir.to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(relay),
    )
    .unwrap()
}

/// Ouvre le coffre directement, comme un adversaire qui connaît la phrase de passe (A3, phrase obtenue
/// plus tard) : ce qui y reste est lisible.
fn raw_store(dir: &Path) -> Store {
    let mut d = DEVICE;
    Store::open(
        dir,
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut d),
    )
    .unwrap()
}

fn connect(a: &PrivateMessenger, b: &PrivateMessenger) -> (String, String) {
    let link = a.invite(RELAY.into()).unwrap();
    let a_for_b = b.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact: b_for_a }] = &a.poll().unwrap()[..] else {
        panic!()
    };
    b.poll().unwrap();
    a.poll().unwrap();
    (b_for_a.clone(), a_for_b)
}

fn contact_id(hex: &str) -> ContactId {
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    ContactId::from_bytes(b)
}

/// RT-03 — Supprimer un contact pendant que le relais est injoignable : la suppression locale doit
/// quand même détruire l'historique (sinon il reste dans le coffre, invisible et ineffaçable).
#[test]
fn rt03_deleting_a_contact_offline_still_erases_its_history() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, _) = connect(&a, &b);
    a.send_text(bob.clone(), "secret".into(), None).unwrap();
    assert_eq!(a.history(bob.clone()).unwrap().len(), 1);

    relay.set_reachable(false);
    let _ = a.delete_contact(bob.clone());
    drop(a);
    let store = raw_store(da.path());
    assert!(
        store.messages(&contact_id(&bob), 0).unwrap().is_empty(),
        "historique resté dans le coffre après suppression hors ligne"
    );
}

/// RT-03 (éphémères) — un message éphémère échu doit être effacé du coffre même si aucune relève ne
/// réussit (relais injoignable) : purge à l'ouverture et après chaque opération.
#[test]
fn rt03_expired_messages_are_purged_even_when_relays_are_unreachable() {
    let relay = InProcessRelay::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    drop(user(dir.path(), &relay));
    {
        let store = raw_store(dir.path());
        let msg = AppMessage::new(
            MessageId::from_bytes([1; 16]),
            None,
            300,
            Body::Text("éphémère".into()),
        )
        .unwrap();
        store
            .save_message(&StoredMessage {
                contact: ContactId::from_bytes([2; 16]),
                outgoing: false,
                at: 1,
                expires_at: Some(301),
                message: msg,
                attachment: None,
            })
            .unwrap();
    }
    relay.set_reachable(false);
    let a = reopen(dir.path(), &relay);
    assert!(a.invite(RELAY.into()).is_err());
    drop(a);
    assert_eq!(
        raw_store(dir.path()).purge_expired(u64::MAX / 2).unwrap(),
        0,
        "message échu resté dans le coffre"
    );
}

/// RT-11 — Arrêt brutal juste après un envoi. L'état (ratchet avancé) n'était enregistré qu'après
/// l'opération : un plantage entre le dépôt accepté par le relais et l'enregistrement faisait repartir
/// de l'ancien état au redémarrage, et le message suivant réutilisait **la même clé de message** pour un
/// autre contenu (deux chiffrés sous la même clé et le même IV, observables par le relais) ; le
/// destinataire le rejetait comme un doublon et le perdait.
#[test]
fn rt11_a_crash_after_sending_never_reuses_a_message_key() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, _) = connect(&a, &b);

    relay.crash_after_next_send();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = a.send_text(bob.clone(), "premier".into(), None);
    }));
    assert!(crashed.is_err(), "arrêt brutal simulé");
    drop(a);

    let a = reopen(da.path(), &relay);
    a.send_text(bob, "second".into(), None).unwrap();
    let texts: Vec<String> = b
        .poll()
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            MessengerEvent::Message {
                message:
                    pm_ffi::MessageView {
                        content: pm_ffi::Content::Text { text },
                        ..
                    },
                ..
            } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["premier", "second"]);
}
