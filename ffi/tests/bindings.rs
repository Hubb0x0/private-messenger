//! Interface exposée aux applications (tâche 19), exercée de bout en bout sur le relais en mémoire :
//! conversation, historique (modification, suppression pour tous, éphémère), redémarrage, groupes.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::sync::Arc;

use pm_ffi::{
    AttachmentType, Content, CourierChannel, CourierMode, CourierService, InProcessRelay,
    IntroductionState, IntroductionView, MessengerError, MessengerEvent, PrivateMessenger,
    QueueExpiry,
};

const RELAY: &str = "relais.test:5223";
const DEVICE: [u8; 32] = [7; 32];

fn user(dir: &tempfile::TempDir, relay: &Arc<InProcessRelay>) -> Arc<PrivateMessenger> {
    PrivateMessenger::create_in_process(
        dir.path().to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(relay),
    )
    .unwrap()
}

fn connect(a: &PrivateMessenger, b: &PrivateMessenger) -> (String, String) {
    let link = a.invite(RELAY.into()).unwrap();
    assert!(link.starts_with("pm://invite/"));
    let a_for_b = b.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact: b_for_a }] = &a.poll().unwrap()[..] else {
        panic!()
    };
    assert!(matches!(
        &b.poll().unwrap()[..],
        [MessengerEvent::ContactConnected { .. }]
    ));
    a.poll().unwrap();
    (b_for_a.clone(), a_for_b)
}

fn text(c: &Content) -> &str {
    match c {
        Content::Text { text } => text,
        other => panic!("{other:?}"),
    }
}

#[test]
fn conversation_history_and_restart_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    let (b, a) = connect(&alice, &bob);

    let contacts = alice.contacts().unwrap();
    assert_eq!(contacts.len(), 1);
    assert!(contacts[0].connected && !contacts[0].verified);
    assert_eq!(
        alice.safety_number(b.clone()).unwrap().digits,
        bob.safety_number(a.clone()).unwrap().digits
    );
    let qr = bob.safety_number(a.clone()).unwrap().qr;
    assert!(alice.verify_scanned(b.clone(), qr).unwrap());
    assert!(alice.contacts().unwrap()[0].verified);

    let first = alice.send_text(b.clone(), "bonjour".into(), None).unwrap();
    let second = alice
        .send_text(b.clone(), "à effacer".into(), None)
        .unwrap();
    let events = bob.poll().unwrap();
    assert_eq!(events.len(), 2);
    let MessengerEvent::Message { message, .. } = &events[0] else {
        panic!()
    };
    assert_eq!(message.id, first);
    assert_eq!(text(&message.content), "bonjour");

    alice
        .edit_text(b.clone(), first.clone(), "bonjour !".into())
        .unwrap();
    alice
        .delete_for_everyone(b.clone(), second.clone())
        .unwrap();
    let events = bob.poll().unwrap();
    assert_eq!(
        events,
        vec![
            MessengerEvent::MessageEdited {
                contact: a.clone(),
                target: first.clone()
            },
            MessengerEvent::MessageDeleted {
                contact: a.clone(),
                target: second.clone()
            }
        ]
    );
    for h in [
        alice.history(b.clone()).unwrap(),
        bob.history(a.clone()).unwrap(),
    ] {
        assert_eq!(h.len(), 1, "message effacé des deux côtés");
        assert_eq!(text(&h[0].content), "bonjour !");
    }
    assert!(alice.history(b.clone()).unwrap()[0].outgoing);
    assert!(!bob.history(a.clone()).unwrap()[0].outgoing);

    // Bob répond en citant ; ce qu'il tente de modifier chez Alice ne touche que ses propres messages.
    let reply = bob
        .send_text(a.clone(), "salut".into(), Some(first.clone()))
        .unwrap();
    bob.edit_text(a.clone(), first.clone(), "piraté".into())
        .unwrap();
    alice.poll().unwrap();
    let h = alice.history(b.clone()).unwrap();
    assert_eq!(text(&h[0].content), "bonjour !", "message d'Alice intact");
    assert_eq!(h[1].id, reply);
    assert_eq!(h[1].reply_to.as_deref(), Some(first.as_str()));

    // Redémarrage : même coffre, même état, mêmes historiques.
    drop(alice);
    let alice = PrivateMessenger::open_in_process(
        da.path().to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(&relay),
    )
    .unwrap();
    assert_eq!(alice.history(b.clone()).unwrap().len(), 2);
    assert!(alice.contacts().unwrap()[0].verified);
    alice.send_text(b.clone(), "après".into(), None).unwrap();
    let events = bob.poll().unwrap();
    let [MessengerEvent::Message { message, .. }] = &events[..] else {
        panic!()
    };
    assert_eq!(text(&message.content), "après");

    // Mauvaise phrase de passe : refus sans détail.
    assert!(matches!(
        PrivateMessenger::open_in_process(
            db.path().to_str().unwrap().to_owned(),
            b"autre".to_vec(),
            DEVICE.to_vec(),
            Arc::clone(&relay),
        ),
        Err(MessengerError::WrongCredentials)
    ));

    // Coffre absent : erreur `Vault` documentée (trouvé par un test de liaison de la tâche 22).
    let empty = tempfile::tempdir().unwrap();
    assert!(matches!(
        PrivateMessenger::open_in_process(
            empty.path().join("absent").to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            DEVICE.to_vec(),
            Arc::clone(&relay),
        ),
        Err(MessengerError::Vault)
    ));

    alice
        .send_text(b.clone(), "après réouverture".into(), None)
        .unwrap();
}

#[test]
fn ephemeral_settings_and_deletion_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    let (b, a) = connect(&alice, &bob);

    alice.set_ephemeral(b.clone(), 300).unwrap();
    let events = bob.poll().unwrap();
    let [MessengerEvent::Message { message, .. }] = &events[..] else {
        panic!()
    };
    assert_eq!(message.content, Content::EphemeralTimer { seconds: 300 });
    assert_eq!(bob.contacts().unwrap()[0].ephemeral_secs, 300);
    bob.send_text(a.clone(), "éphémère".into(), None).unwrap();
    let events = alice.poll().unwrap();
    let [MessengerEvent::Message { message, .. }] = &events[..] else {
        panic!()
    };
    assert_eq!(message.expires_at, Some(message.at + 300));

    alice.set_inactivity_limit(Some(30)).unwrap();
    assert_eq!(alice.inactivity_limit().unwrap(), Some(30));
    assert!(matches!(
        alice.set_inactivity_limit(Some(3)),
        Err(MessengerError::InvalidInput)
    ));
    alice.set_queue_expiry(QueueExpiry::Week).unwrap();
    alice
        .set_preference("relais".into(), Some(RELAY.into()))
        .unwrap();
    assert_eq!(
        alice.preference("relais".into()).unwrap().as_deref(),
        Some(RELAY)
    );
    assert!(matches!(
        alice.set_preference(String::new(), None),
        Err(MessengerError::InvalidInput)
    ));

    assert!(matches!(
        alice.send_text("00".into(), "x".into(), None),
        Err(MessengerError::NotFound)
    ));
    alice.delete_contact(b.clone()).unwrap();
    assert!(alice.contacts().unwrap().is_empty());
    assert!(alice.history(b.clone()).unwrap().is_empty());
}

/// Rythme par conversation : réglage local (rien n'est envoyé au contact), visible dans la liste des
/// contacts, refusé pour un contact inconnu.
#[test]
fn a_conversation_can_be_set_to_fast_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    let (b, a) = connect(&alice, &bob);
    assert!(!alice.contacts().unwrap()[0].fast);
    alice.set_contact_fast(b.clone(), true).unwrap();
    assert!(alice.contacts().unwrap()[0].fast);
    assert!(
        bob.poll().unwrap().is_empty(),
        "réglage local : rien n'est envoyé"
    );
    assert!(
        !bob.contacts().unwrap()[0].fast,
        "le contact n'en sait rien"
    );
    // La conversation fonctionne toujours dans les deux sens.
    alice.send_text(b.clone(), "vite".into(), None).unwrap();
    assert_eq!(bob.poll().unwrap().len(), 1);
    bob.send_text(a, "reçu".into(), None).unwrap();
    assert_eq!(alice.poll().unwrap().len(), 1);
    alice.set_contact_fast(b, false).unwrap();
    assert!(!alice.contacts().unwrap()[0].fast);
    assert!(alice.set_contact_fast("00".repeat(16), true).is_err());
}

/// B6 (RT-14) : l'époque du coffre avance à chaque effacement volontaire (contact supprimé, « renouveler
/// toutes mes files »), survit à la fermeture, et n'est pas une préférence que l'application peut écrire.
#[test]
fn the_vault_epoch_advances_on_deletions_and_is_not_a_preference() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let alice = user(&dirs[0], &relay);
    let bob = user(&dirs[1], &relay);
    // Départ tiré au sort (module « coffre leurre ») : le nombre ne dit rien de l'âge du coffre.
    let start = alice.vault_epoch().unwrap();
    assert!(start >= 1 << 32);
    let (b, _) = connect(&alice, &bob);
    assert_eq!(alice.vault_epoch().unwrap(), start);

    alice.renew_all_queues().unwrap();
    assert_eq!(alice.vault_epoch().unwrap(), start + 1);
    alice.delete_contact(b).unwrap();
    assert_eq!(alice.vault_epoch().unwrap(), start + 2);

    // Une fois par jour au plus : vient d'avancer, donc rien.
    assert_eq!(alice.touch_vault_epoch().unwrap(), start + 2);
    // Reprise après un avertissement : au-delà de l'époque connue de l'appareil.
    assert_eq!(alice.advance_vault_epoch(start + 7).unwrap(), start + 8);
    assert_eq!(alice.advance_vault_epoch(0).unwrap(), start + 9);

    assert!(
        alice
            .set_preference("vault.epoch".into(), Some("0".into()))
            .is_err()
    );
    assert!(alice.preference("vault.epoch".into()).is_err());
    assert_eq!(alice.vault_epoch().unwrap(), start + 9);

    drop(alice);
    let alice = PrivateMessenger::open_in_process(
        dirs[0].path().to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(&relay),
    )
    .unwrap();
    assert_eq!(alice.vault_epoch().unwrap(), start + 9);
}

/// Sauvegarde chiffrée par la liaison : l'historique durable sort dans un fichier illisible sans la
/// phrase, et se restaure ailleurs en conversation archivée, sans contact ni clé.
#[test]
fn a_backup_goes_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let alice = user(&dirs[0], &relay);
    let bob = user(&dirs[1], &relay);
    let (b, a) = connect(&alice, &bob);
    alice.rename(b.clone(), "Bob".into()).unwrap();
    alice.send_text(b.clone(), "à garder".into(), None).unwrap();
    bob.poll().unwrap();
    bob.send_text(a, "réponse".into(), None).unwrap();
    alice.poll().unwrap();

    let export = alice.export_backup(true).unwrap();
    assert_eq!(export.phrase.split(' ').count(), 6);
    for needle in ["à garder".as_bytes(), b"Bob"] {
        assert!(!export.file.windows(needle.len()).any(|w| w == needle));
    }
    // Chaque export a sa propre phrase.
    assert_ne!(alice.export_backup(false).unwrap().phrase, export.phrase);

    // Restauration dans une installation neuve.
    let fresh = user(&dirs[2], &relay);
    assert!(matches!(
        fresh.import_backup(
            export.file.clone(),
            "abacus zoom abacus zoom abacus zoom".into()
        ),
        Err(MessengerError::WrongCredentials)
    ));
    assert!(matches!(
        fresh.import_backup(export.file.clone(), "pas une phrase".into()),
        Err(MessengerError::InvalidInput)
    ));
    assert!(matches!(
        fresh.import_backup(b"pas une sauvegarde".to_vec(), export.phrase.clone()),
        Err(MessengerError::InvalidInput)
    ));
    assert!(fresh.archives().unwrap().is_empty());
    assert_eq!(fresh.import_backup(export.file, export.phrase).unwrap(), 1);
    let archives = fresh.archives().unwrap();
    assert_eq!(archives.len(), 1);
    assert_eq!(archives[0].name, "Bob");
    let history = fresh.history(archives[0].id.clone()).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(text(&history[0].content), "à garder");
    assert!(history[0].outgoing);
    assert_eq!(text(&history[1].content), "réponse");
    // Aucun contact n'est créé, et l'archive ne sert pas à écrire.
    assert!(fresh.contacts().unwrap().is_empty());
    assert!(
        fresh
            .send_text(archives[0].id.clone(), "x".into(), None)
            .is_err()
    );
    fresh.delete_archive(archives[0].id.clone()).unwrap();
    assert!(fresh.archives().unwrap().is_empty());
    assert!(fresh.history(archives[0].id.clone()).unwrap().is_empty());
    // Un contact ne s'efface pas par ce chemin.
    assert!(matches!(
        alice.delete_archive(b),
        Err(MessengerError::NotFound)
    ));
}

/// Présentation de contacts par la liaison : gestes explicites à chaque étape, contact final marqué
/// « présenté par », non vérifié, conversation directe.
#[test]
fn an_introduction_goes_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let alice = user(&dirs[0], &relay);
    let bob = user(&dirs[1], &relay);
    let carol = user(&dirs[2], &relay);
    let (b, a_b) = connect(&alice, &bob);
    let (c, _a_c) = connect(&alice, &carol);
    // Un contact sans nom ne peut pas être présenté.
    assert!(alice.introduce(b.clone(), c.clone()).is_err());
    alice.rename(b.clone(), "Bob".into()).unwrap();
    alice.rename(c.clone(), "Carol".into()).unwrap();
    let id = alice.introduce(b.clone(), c.clone()).unwrap();
    assert_eq!(
        alice.introductions().unwrap(),
        vec![IntroductionView {
            id: id.clone(),
            state: IntroductionState::Sent,
            contact: b.clone(),
            other: Some(c.clone()),
            name: String::new(),
        }]
    );

    assert_eq!(
        bob.poll().unwrap(),
        vec![MessengerEvent::Introduction {
            contact: a_b.clone()
        }]
    );
    let seen = bob.introductions().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (
            seen[0].state,
            seen[0].name.as_str(),
            seen[0].contact.clone()
        ),
        (IntroductionState::Proposed, "Carol", a_b.clone())
    );
    carol.poll().unwrap();
    bob.accept_introduction(id.clone(), RELAY.into()).unwrap();
    carol.accept_introduction(id.clone(), RELAY.into()).unwrap();
    assert_eq!(
        carol.introductions().unwrap()[0].state,
        IntroductionState::Waiting
    );
    alice.poll().unwrap();
    assert_eq!(
        alice.introductions().unwrap()[0].state,
        IntroductionState::ReadyToForward
    );
    alice.forward_introduction(id.clone()).unwrap();
    assert!(alice.introductions().unwrap().is_empty());
    carol.poll().unwrap();
    assert_eq!(
        carol.introductions().unwrap()[0].state,
        IntroductionState::ReadyToFinish
    );
    let bob_at_carol = carol.finish_introduction(id.clone()).unwrap();
    bob.poll().unwrap();
    carol.poll().unwrap();
    bob.poll().unwrap();

    let view = |m: &PrivateMessenger, name: &str| {
        m.contacts()
            .unwrap()
            .into_iter()
            .find(|c| c.name == name)
            .unwrap()
    };
    let (at_bob, at_carol) = (view(&bob, "Carol"), view(&carol, "Bob"));
    assert_eq!(at_carol.id, bob_at_carol);
    for contact in [&at_bob, &at_carol] {
        assert!(contact.connected && !contact.verified);
        assert_eq!(contact.introduced_by.as_deref(), Some("Alice"));
    }
    assert_eq!(view(&bob, "Alice").introduced_by, None);
    // Conversation directe ; la vérification par QR fonctionne comme pour tout contact.
    bob.send_text(at_bob.id.clone(), "bonjour".into(), None)
        .unwrap();
    assert!(alice.poll().unwrap().is_empty());
    assert_eq!(carol.poll().unwrap().len(), 1);
    let qr = bob.safety_number(at_bob.id.clone()).unwrap().qr;
    assert!(carol.verify_scanned(bob_at_carol, qr).unwrap());
    assert!(view(&carol, "Bob").verified);
    // Refus et identifiants inconnus.
    assert!(bob.decline_introduction(id.clone()).is_err());
    assert!(carol.finish_introduction(id).is_err());
    assert!(alice.forward_introduction("zz".into()).is_err());
}

#[test]
fn groups_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let alice = user(&dirs[0], &relay);
    let bob = user(&dirs[1], &relay);
    let carol = user(&dirs[2], &relay);
    let (b, a_b) = connect(&alice, &bob);
    let (c, a_c) = connect(&alice, &carol);
    bob.share_group_key(a_b, RELAY.into(), "Bob".into())
        .unwrap();
    carol
        .share_group_key(a_c, RELAY.into(), "Carol".into())
        .unwrap();
    let keys = alice.poll().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .all(|e| matches!(e, MessengerEvent::GroupKeyReceived { .. }))
    );

    let g = alice.create_group(RELAY.into(), "Alice".into()).unwrap();
    alice.add_member(g.clone(), b).unwrap();
    bob.poll().unwrap();
    alice.add_member(g.clone(), c).unwrap();
    bob.poll().unwrap();
    assert!(
        carol
            .poll()
            .unwrap()
            .contains(&MessengerEvent::GroupJoined { group: g.clone() })
    );
    let members = carol.group_members(g.clone()).unwrap();
    let names: Vec<_> = members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["Alice", "Bob", "Carol"]);
    assert!(members[0].admin && members[2].me);

    bob.send_group_text(g.clone(), "à tous".into(), None)
        .unwrap();
    for user in [&alice, &carol] {
        let events = user.poll().unwrap();
        let [
            MessengerEvent::GroupMessage {
                sender, message, ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}")
        };
        assert_eq!(*sender, 1);
        assert_eq!(text(&message.content), "à tous");
    }
    assert!(matches!(
        bob.remove_member(g.clone(), 2),
        Err(MessengerError::NotAdmin)
    ));
    alice.remove_member(g.clone(), 2).unwrap();
    assert!(
        carol
            .poll()
            .unwrap()
            .contains(&MessengerEvent::GroupRemoved { group: g.clone() })
    );
    assert!(carol.groups().unwrap().is_empty());
    assert_eq!(alice.groups().unwrap(), vec![g.clone()]);

    // Historique du groupe : chacun garde ce qu'il a reçu (avec le nom affiché par l'expéditeur) et ce
    // qu'il a envoyé ; il disparaît quand on est retiré du groupe ou qu'on le quitte.
    let history = alice.group_history(g.clone()).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sender, "Bob");
    assert!(!history[0].message.outgoing);
    assert_eq!(text(&history[0].message.content), "à tous");
    let history = bob.group_history(g.clone()).unwrap();
    assert_eq!(history.len(), 1);
    assert!(history[0].message.outgoing && history[0].sender.is_empty());
    assert!(
        carol.group_history(g.clone()).unwrap().is_empty(),
        "retirée : plus d'historique"
    );
    alice
        .send_group_text(g.clone(), "réponse".into(), None)
        .unwrap();
    bob.poll().unwrap();
    let history = bob.group_history(g.clone()).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].sender, "Alice");
    bob.leave_group(g.clone()).unwrap();
    assert!(bob.group_history(g.clone()).unwrap().is_empty());
    assert_eq!(alice.group_history(g).unwrap().len(), 2);
}

#[test]
fn only_contacts_who_shared_their_group_key_can_be_added() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let alice = user(&dirs[0], &relay);
    let bob = user(&dirs[1], &relay);
    let carol = user(&dirs[2], &relay);
    let (b, a_b) = connect(&alice, &bob);
    let (c, _) = connect(&alice, &carol);
    assert!(alice.group_candidates().unwrap().is_empty());
    bob.share_group_key(a_b, RELAY.into(), "Bob".into())
        .unwrap();
    alice.poll().unwrap();
    assert_eq!(alice.group_candidates().unwrap(), vec![b.clone()]);

    let g = alice.create_group(RELAY.into(), "Alice".into()).unwrap();
    // Carol n'a pas consenti : refusé.
    assert!(alice.add_member(g.clone(), c).is_err());
    alice.add_member(g, b).unwrap();
    // La clé a servi : Bob n'est plus proposé.
    assert!(alice.group_candidates().unwrap().is_empty());
}

#[test]
fn wakes_through_the_binding() {
    use pm_ffi::{CoverWakes, PushService};
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    let (b, _a) = connect(&alice, &bob);
    // Désactivés par défaut : aucun réveil.
    assert_eq!(bob.wake_relay().unwrap(), None);
    alice.send_text(b.clone(), "un".into(), None).unwrap();
    assert_eq!(relay.pushes_within_an_hour().unwrap(), 0);
    bob.poll().unwrap();

    let service = PushService::UnifiedPush {
        endpoint: "https://push.example/up/bob".into(),
    };
    // Le relais de messages ne peut pas servir de relais de réveil.
    assert!(matches!(
        bob.enable_wake(RELAY.into(), service.clone(), CoverWakes::Off, RELAY.into()),
        Err(MessengerError::InvalidInput)
    ));
    assert!(matches!(
        bob.enable_wake(
            "reveil.test:5224".into(),
            PushService::UnifiedPush {
                endpoint: "http://pas-https.example".into()
            },
            CoverWakes::Off,
            RELAY.into()
        ),
        Err(MessengerError::InvalidInput)
    ));
    bob.enable_wake(
        "reveil.test:5224".into(),
        service,
        CoverWakes::Off,
        RELAY.into(),
    )
    .unwrap();
    assert_eq!(
        bob.wake_relay().unwrap().as_deref(),
        Some("reveil.test:5224")
    );
    assert!(
        alice.poll().unwrap().is_empty(),
        "l'adresse n'est pas un message"
    );

    // Deux messages proches : un seul push, sans contenu ; le réveil = une relève normale.
    alice.send_text(b.clone(), "deux".into(), None).unwrap();
    alice.send_text(b.clone(), "trois".into(), None).unwrap();
    assert_eq!(relay.pushes_within_an_hour().unwrap(), 1);
    let events = bob.handle_wake().unwrap();
    let texts: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            MessengerEvent::Message { message, .. } => Some(text(&message.content).to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["deux", "trois"]);
    // Un réveil sans message (factice) : relève vide, rien d'autre.
    assert!(bob.handle_wake().unwrap().is_empty());

    bob.disable_wake().unwrap();
    assert_eq!(bob.wake_relay().unwrap(), None);
    alice.poll().unwrap();
    alice.send_text(b, "quatre".into(), None).unwrap();
    assert_eq!(relay.pushes_within_an_hour().unwrap(), 0);
}

/// Canal de test : appelle directement le facteur (sur Android : appel Binder vers le processus
/// `:facteur`).
struct Direct(Arc<CourierService>, Arc<std::sync::atomic::AtomicU64>);

impl CourierChannel for Direct {
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        self.0
            .handle(request, self.1.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// Chemin de l'application : la messagerie (processus principal) ne parle qu'au facteur, qui dépose
/// aux créneaux, relève et garde les blobs jusqu'au déverrouillage. L'état du facteur se recharge sans
/// la messagerie (application verrouillée, processus du facteur redémarré).
#[test]
fn messages_go_through_the_courier_service() {
    let relay = InProcessRelay::new().unwrap();
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (ca, cb) = (relay.courier(None, 0), relay.courier(None, 0));
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let open = |d: &tempfile::TempDir, c: &Arc<CourierService>| {
        PrivateMessenger::create(
            d.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            DEVICE.to_vec(),
            Arc::new(Direct(Arc::clone(c), Arc::clone(&clock))),
        )
        .unwrap()
    };
    let (alice, bob) = (open(&da, &ca), open(&db, &cb));
    let (b, _a) = connect(&alice, &bob);
    alice.sync_courier(CourierMode::Balanced).unwrap();
    bob.sync_courier(CourierMode::Balanced).unwrap();
    assert_eq!(ca.mode().unwrap(), CourierMode::Balanced);

    alice.send_text(b, "par le facteur".into(), None).unwrap();
    // Alice se verrouille : seul son facteur reste ; son état est rechargé (processus redémarré).
    let saved = ca.take_state().unwrap().unwrap();
    drop(alice);
    drop(ca);
    let ca = relay.courier(Some(saved), 0);
    // Dix minutes de créneaux (rythme Équilibré : un dépôt par minute, une relève par demi-minute en
    // moyenne). Un appel à `tick` ne fait qu'un échange : on compte en temps, pas en appels.
    let run = |c: &Arc<CourierService>| {
        let mut now = 0u64;
        while now < 600_000 {
            let Some(wait) = c.next_in_ms(now).unwrap() else {
                return;
            };
            now += wait;
            c.tick(now).unwrap();
        }
    };
    run(&ca);
    run(&cb);
    assert!(cb.inbox_len().unwrap() > 0);
    let got = bob.poll().unwrap();
    assert!(
        got.iter()
            .any(|e| matches!(e, MessengerEvent::Message { message, .. }
            if text(&message.content) == "par le facteur")),
        "{got:?}"
    );
}

/// RT-17 par la couche FFI : l'entretien ne crée aucune file lui-même ; il demande une réserve au
/// facteur, qui la crée à un instant aléatoire ; l'entretien suivant l'adopte (nouvelle file relevée en
/// plus de l'ancienne, pendant la transition). Réglages relais et pauses leurres exposés.
#[test]
fn queue_renewal_goes_through_the_courier_service() {
    let relay = InProcessRelay::new().unwrap();
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (ca, cb) = (relay.courier(None, 0), relay.courier(None, 0));
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let open = |d: &tempfile::TempDir, c: &Arc<CourierService>| {
        PrivateMessenger::create(
            d.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            DEVICE.to_vec(),
            Arc::new(Direct(Arc::clone(c), Arc::clone(&clock))),
        )
        .unwrap()
    };
    let (alice, bob) = (open(&da, &ca), open(&db, &cb));
    let (_b, _a) = connect(&alice, &bob);
    assert!(alice.relay_warning().unwrap());
    alice
        .set_relays(vec![RELAY.into(), "autre.onion:5223".into()])
        .unwrap();
    assert_eq!(alice.relays().unwrap().len(), 2);
    assert_eq!(alice.decoy_pauses().unwrap(), 0);
    assert!(alice.set_decoy_pauses(4).is_err());
    assert_eq!(alice.rotation().unwrap(), Some(1));
    alice.sync_courier(CourierMode::Balanced).unwrap();
    let before = ca.expected_slots_per_hour().unwrap();
    alice.maintain().unwrap();
    alice.sync_courier(CourierMode::Balanced).unwrap();
    assert_eq!(
        ca.expected_slots_per_hour().unwrap(),
        before,
        "rien d'adopté"
    );
    // Application fermée 25 jours : le facteur crée la réserve à son heure.
    let now =
        clock.fetch_add(25 * 86_400_000, std::sync::atomic::Ordering::SeqCst) + 25 * 86_400_000;
    for _ in 0..1_000 {
        if ca.next_in_ms(now).unwrap() != Some(0) {
            break;
        }
        ca.tick(now).unwrap();
    }
    alice.maintain().unwrap();
    alice.sync_courier(CourierMode::Balanced).unwrap();
    assert!(
        ca.expected_slots_per_hour().unwrap() > before,
        "réserve adoptée : une file relevée de plus pendant la transition"
    );
}

/// Durcissement du scan QR (partie A, point 4) : deux types seulement, taille bornée, aucun effet avant
/// confirmation ; l'aperçu d'une invitation montre l'empreinte et le relais du contact.
#[test]
fn scanned_qr_codes_are_classified_without_any_effect() {
    use pm_ffi::{MAX_QR_BYTES, ScannedQr};
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (user(&da, &relay), user(&db, &relay));
    let link = a.invite(RELAY.into()).unwrap();
    let ScannedQr::Invitation {
        link: l,
        fingerprint,
        relay: r,
        expires_at,
    } = b.scan_qr(link.clone().into_bytes())
    else {
        panic!("invitation non reconnue")
    };
    assert_eq!(l, link);
    assert_eq!(fingerprint, a.own_fingerprint().unwrap());
    assert_eq!(fingerprint.len(), 32 * 2 + 15, "16 groupes de 4 caractères");
    assert_eq!(r, RELAY);
    assert!(expires_at > 0);
    // Aucun effet : pas de contact créé, rien déposé chez l'invitant.
    assert!(b.contacts().unwrap().is_empty());
    assert!(a.poll().unwrap().is_empty());

    // QR de vérification d'une conversation établie.
    let (b_for_a, _) = connect(&a, &b);
    let qr = a.safety_number(b_for_a).unwrap().qr;
    assert_eq!(b.scan_qr(qr.clone()), ScannedQr::Verification { code: qr });

    // Tout le reste est ignoré, sans détail.
    let too_long = format!(
        "{link}{}",
        "A".repeat(usize::try_from(MAX_QR_BYTES).unwrap())
    );
    for junk in [
        Vec::new(),
        b"https://exemple.org/".to_vec(),
        b"pm://invite/".to_vec(),
        b"pm://invite/pas-une-invitation".to_vec(),
        b"bonjour".to_vec(),
        vec![0x08; 64],
        too_long.into_bytes(),
        vec![0u8; usize::try_from(MAX_QR_BYTES).unwrap() + 1],
    ] {
        assert_eq!(b.scan_qr(junk), ScannedQr::Ignored);
    }
}

/// Photo de référence du dépôt (JPEG avec métadonnées, retirées à l'envoi).
const JPEG: &[u8] = include_bytes!("../../core/tests/fixtures/gps.jpg");

fn attachment(c: &Content) -> (&[u8], bool, bool) {
    match c {
        Content::Attachment {
            data,
            view_once,
            opened,
            ..
        } => (data, *view_once, *opened),
        other => panic!("{other:?}"),
    }
}

#[test]
fn view_once_media_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    let (b, a) = connect(&alice, &bob);

    // Envoi ordinaire : l'expéditeur garde ce qu'il a envoyé dans son historique.
    let kept = alice
        .send_attachment(
            b.clone(),
            AttachmentType::Image,
            "image/jpeg".into(),
            None,
            JPEG.to_vec(),
            false,
        )
        .unwrap();
    // Vue unique : l'expéditeur ne garde aucune copie.
    let once = alice
        .send_attachment(
            b.clone(),
            AttachmentType::Image,
            "image/jpeg".into(),
            None,
            JPEG.to_vec(),
            true,
        )
        .unwrap();
    let history = alice.history(b.clone()).unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|m| m.outgoing));
    assert_eq!(history[0].id, kept);
    let (data, view_once, opened) = attachment(&history[0].content);
    assert!(!data.is_empty() && !view_once && !opened);
    assert_eq!(history[1].id, once);
    assert_eq!(attachment(&history[1].content), (&[][..], true, true));
    // L'expéditeur ne peut pas la rouvrir, ni ouvrir par cette voie une pièce jointe ordinaire.
    for id in [&once, &kept] {
        assert!(matches!(
            alice.open_once(b.clone(), id.clone()),
            Err(MessengerError::NotFound)
        ));
    }
    // Un fichier à vue unique est refusé.
    assert!(matches!(
        alice.send_attachment(
            b.clone(),
            AttachmentType::File,
            "a/b".into(),
            None,
            vec![1, 2, 3],
            true
        ),
        Err(MessengerError::InvalidInput)
    ));

    // Chez le destinataire : ni l'événement ni l'historique ne portent le contenu.
    let events = bob.poll().unwrap();
    let [
        MessengerEvent::Message { message: first, .. },
        MessengerEvent::Message {
            message: second, ..
        },
    ] = &events[..]
    else {
        panic!("{events:?}")
    };
    assert!(!attachment(&first.content).0.is_empty());
    assert_eq!(attachment(&second.content), (&[][..], true, false));
    let entry = &bob.history(a.clone()).unwrap()[1];
    assert_eq!(attachment(&entry.content), (&[][..], true, false));

    // Une seule ouverture ; ensuite l'entrée reste, marquée ouverte, y compris après redémarrage.
    let opened = bob.open_once(a.clone(), once.clone()).unwrap();
    assert!(opened.starts_with(&JPEG[..2]));
    assert!(matches!(
        bob.open_once(a.clone(), once.clone()),
        Err(MessengerError::NotFound)
    ));
    assert!(matches!(
        bob.open_once(a.clone(), kept.clone()),
        Err(MessengerError::NotFound)
    ));
    drop(bob);
    let bob = PrivateMessenger::open_in_process(
        db.path().to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        DEVICE.to_vec(),
        Arc::clone(&relay),
    )
    .unwrap();
    let history = bob.history(a.clone()).unwrap();
    assert!(!attachment(&history[0].content).0.is_empty());
    assert_eq!(attachment(&history[1].content), (&[][..], true, true));
    assert!(matches!(
        bob.open_once(a, once),
        Err(MessengerError::NotFound)
    ));
}

#[test]
fn default_timer_through_the_binding() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = user(&da, &relay);
    let bob = user(&db, &relay);
    assert_eq!(alice.default_ephemeral().unwrap(), 0);
    assert!(matches!(
        alice.set_default_ephemeral(10),
        Err(MessengerError::InvalidInput)
    ));
    alice.set_default_ephemeral(3600).unwrap();
    assert_eq!(alice.default_ephemeral().unwrap(), 3600);

    let (b, a) = connect(&alice, &bob);
    // Chez Alice : appliquée dès l'établissement et visible dans l'historique.
    assert_eq!(alice.contacts().unwrap()[0].ephemeral_secs, 3600);
    let history = alice.history(b.clone()).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].content,
        Content::EphemeralTimer { seconds: 3600 }
    );
    // Chez Bob (aucun défaut) : la proposition d'Alice s'applique et apparaît comme un réglage.
    let events = bob.poll().unwrap();
    let [MessengerEvent::Message { message, .. }] = &events[..] else {
        panic!("{events:?}")
    };
    assert_eq!(message.content, Content::EphemeralTimer { seconds: 3600 });
    assert_eq!(bob.contacts().unwrap()[0].ephemeral_secs, 3600);

    bob.send_text(a, "bonjour".into(), None).unwrap();
    let events = alice.poll().unwrap();
    let [MessengerEvent::Message { message, .. }] = &events[..] else {
        panic!()
    };
    assert_eq!(message.expires_at, Some(message.at + 3600));
    let _ = b;
}
