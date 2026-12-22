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
use pm_core::slots::SLOT_FILES;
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
    pm_core::slots::open(
        dir,
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut d),
    )
    .unwrap()
    .0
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

fn texts_of(history: &[pm_ffi::MessageView]) -> Vec<String> {
    history
        .iter()
        .filter_map(|m| match &m.content {
            pm_ffi::Content::Text { text } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

/// Relecture indépendante, M1 — L'application est tuée juste après avoir acquitté un message reçu.
/// Avant la correction, l'historique n'était écrit qu'à la fin de la relève : un message déchiffré et
/// acquitté pendant la relève disparaissait du relais sans jamais entrer dans le coffre. Chaque message
/// doit être dans l'historique après le redémarrage, une seule fois.
#[test]
fn m1_a_crash_right_after_an_acknowledgement_loses_no_message() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, alice) = connect(&a, &b);
    for t in ["un", "deux", "trois"] {
        a.send_text(bob.clone(), t.into(), None).unwrap();
    }
    relay.crash_after_next_ack();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = b.poll();
    }));
    assert!(crashed.is_err(), "arrêt brutal simulé");
    drop(b);

    let b = reopen(db.path(), &relay);
    let _ = b.poll();
    assert_eq!(
        texts_of(&b.history(alice.clone()).unwrap()),
        ["un", "deux", "trois"]
    );
    // Et la conversation continue normalement dans les deux sens.
    a.send_text(bob, "quatre".into(), None).unwrap();
    b.poll().unwrap();
    b.send_text(alice.clone(), "reçu".into(), None).unwrap();
    assert_eq!(a.poll().unwrap().len(), 1);
    assert_eq!(texts_of(&b.history(alice).unwrap()).len(), 5);
}

/// M1, groupes : même garantie pour un message de groupe.
#[test]
fn m1_a_crash_right_after_an_acknowledgement_loses_no_group_message() {
    const RELAY: &str = "relais.test:5223";
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, alice) = connect(&a, &b);
    b.share_group_key(alice, RELAY.into(), "Bob".into())
        .unwrap();
    a.poll().unwrap();
    let g = a.create_group(RELAY.into(), "Alice".into()).unwrap();
    a.add_member(g.clone(), bob).unwrap();
    assert!(
        b.poll()
            .unwrap()
            .contains(&MessengerEvent::GroupJoined { group: g.clone() })
    );
    a.poll().unwrap();
    for t in ["un", "deux", "trois"] {
        a.send_group_text(g.clone(), t.into(), None).unwrap();
    }
    relay.crash_after_next_ack();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = b.poll();
    }));
    assert!(crashed.is_err(), "arrêt brutal simulé");
    drop(b);
    let b = reopen(db.path(), &relay);
    let _ = b.poll();
    let texts: Vec<String> = b
        .group_history(g)
        .unwrap()
        .into_iter()
        .filter_map(|m| match m.message.content {
            pm_ffi::Content::Text { text } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["un", "deux", "trois"]);
}

/// RT-27 — Le stockage refuse les écritures (téléphone plein) pendant une relève. L'état de déchiffrement
/// avançait quand même en mémoire : à la relève suivante, le message, pris pour un doublon, était
/// acquitté et perdu. Rien ne doit se perdre, dans une conversation comme dans un groupe.
#[test]
fn rt27_a_storage_failure_during_a_poll_loses_no_message() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, alice) = connect(&a, &b);
    b.share_group_key(alice.clone(), RELAY.into(), "Bob".into())
        .unwrap();
    a.poll().unwrap();
    let g = a.create_group(RELAY.into(), "Alice".into()).unwrap();
    a.add_member(g.clone(), bob.clone()).unwrap();
    b.poll().unwrap();
    a.poll().unwrap();
    // Un dossier à la place du journal de la base : plus aucune écriture n'est possible.
    let file = SLOT_FILES[usize::from(b.slot().unwrap())];
    let journal = db.path().join(format!("{file}-journal"));
    for round in ["un", "deux"] {
        a.send_text(bob.clone(), round.into(), None).unwrap();
        a.send_group_text(g.clone(), round.into(), None).unwrap();
        std::fs::create_dir(&journal).unwrap();
        for _ in 0..2 {
            assert!(b.poll().is_err());
        }
        assert!(b.handle_wake().is_err());
        std::fs::remove_dir(&journal).unwrap();
        b.poll().unwrap();
    }
    assert_eq!(texts_of(&b.history(alice.clone()).unwrap()), ["un", "deux"]);
    let in_group: Vec<_> = b
        .group_history(g.clone())
        .unwrap()
        .into_iter()
        .map(|m| m.message)
        .collect();
    assert_eq!(texts_of(&in_group), ["un", "deux"]);
    // La conversation continue dans les deux sens.
    b.send_text(alice, "reçu".into(), None).unwrap();
    b.send_group_text(g, "reçu".into(), None).unwrap();
    assert_eq!(a.poll().unwrap().len(), 2);
}

/// Coffre altéré hors ligne (adversaire qui a accès aux fichiers, A3) : un octet modifié n'importe où
/// dans la base, ou une base tronquée, ne donne jamais un état **différent** accepté (ni panique) :
/// SQLCipher authentifie chaque page lue, l'instantané a sa propre empreinte. Une page jamais lue (page
/// libre) peut être altérée sans effet : l'état chargé est alors strictement identique.
#[test]
fn tampered_or_truncated_vault_never_yields_a_different_state() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, _) = connect(&a, &b);
    a.send_text(bob.clone(), "secret".into(), None).unwrap();
    let expected = (a.contacts().unwrap(), a.history(bob.clone()).unwrap());
    let path = da.path().join(SLOT_FILES[usize::from(a.slot().unwrap())]);
    drop(a);
    let original = std::fs::read(&path).unwrap();
    let observe = || {
        PrivateMessenger::open_in_process(
            da.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            DEVICE.to_vec(),
            Arc::clone(&relay),
        )
        .and_then(|m| Ok((m.contacts()?, m.history(bob.clone())?)))
    };
    let page = 4096;
    // Deux octets par page (en-tête de page, milieu), plus le dernier octet. Le fichier a une taille fixe
    // et beaucoup de pages libres : les 64 premières pages, puis une sur 61.
    let mut positions: Vec<usize> = (0..original.len())
        .step_by(page)
        .filter(|p| *p < 64 * page || (p / page).is_multiple_of(61))
        .flat_map(|p| [p + 17, p + page / 2])
        .collect();
    positions.push(original.len() - 1);
    let mut refused = 0;
    for pos in positions.into_iter().filter(|&p| p < original.len()) {
        let mut bytes = original.clone();
        bytes[pos] ^= 0x40;
        std::fs::write(&path, &bytes).unwrap();
        match observe() {
            Err(_) => refused += 1,
            Ok(state) => assert_eq!(
                state, expected,
                "octet {pos} modifié : état différent accepté"
            ),
        }
    }
    assert!(refused > 0);
    for len in [0, 100, page, original.len() / 2, original.len() - page] {
        std::fs::write(&path, &original[..len]).unwrap();
        match observe() {
            Err(_) => {}
            Ok(state) => assert_eq!(state, expected, "coffre tronqué à {len} : état différent"),
        }
    }
    std::fs::write(&path, &original).unwrap();
    assert_eq!(observe().unwrap(), expected);
}

/// RT-14 — Retour arrière du coffre (copie ancienne remise en place). Le coffre s'ouvre toujours (état
/// légitime, simplement ancien) et le contact supprimé y réapparaît ; mais la suppression a fait avancer
/// l'**époque** du coffre, que l'appareil retient de son côté : l'ancienne copie porte une époque plus
/// petite que celle que l'appareil a vue. C'est ce que l'application compare à l'ouverture pour avertir
/// (`EpochGuard`, tests Robolectric). Ce test affirmait jusqu'ici que l'attaque passait inaperçue
/// (`rt14_open_finding_*`) : changement noté dans DECISIONS.md (règle 6).
#[test]
fn rt14_a_rolled_back_vault_carries_an_older_epoch() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(da.path(), &relay), user(db.path(), &relay));
    let (bob, _) = connect(&a, &b);
    let path = da.path().join(SLOT_FILES[usize::from(a.slot().unwrap())]);
    drop(a);
    let old = std::fs::read(&path).unwrap();
    let a = reopen(da.path(), &relay);
    a.delete_contact(bob).unwrap();
    // Ce que l'appareil retient, hors du coffre.
    let seen_by_device = a.vault_epoch().unwrap();
    drop(a);
    std::fs::write(&path, &old).unwrap();
    let a = reopen(da.path(), &relay);
    assert_eq!(a.contacts().unwrap().len(), 1, "l'ancien état revient");
    assert!(
        a.vault_epoch().unwrap() < seen_by_device,
        "retour arrière indétectable : même époque"
    );
}

/// Coût de la force brute sur la phrase de passe : paramètres Argon2id par défaut au moins égaux à la
/// deuxième recommandation de la RFC 9106 (64 Mio, 3 passes) et au-delà du minimum OWASP (19 Mio,
/// 2 passes). Estimations chiffrées dans REDTEAM.md.
#[test]
fn argon2id_defaults_meet_the_recommendations() {
    let p = pm_core::keys::KdfParams::default();
    assert!(p.m_cost_kib() >= 64 * 1024);
    assert!(p.t_cost() >= 3);
    assert!(u64::from(p.m_cost_kib()) * u64::from(p.t_cost()) >= 19 * 1024 * 2);
}
