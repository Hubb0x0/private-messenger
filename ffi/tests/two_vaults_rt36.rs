//! Relecture indépendante du module « coffre leurre », à travers la liaison et le vrai facteur : pertes et
//! blocages. Les tests `rt36_*` échouaient avant la correction (`docs/REDTEAM.md`, RT-36).
#![cfg(feature = "in-process-relay")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::print_stdout
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pm_ffi::{
    Content, CourierChannel, CourierMode, CourierService, InProcessRelay, MessengerError,
    MessengerEvent, PrivateMessenger,
};

const RELAY: &str = "relais.test:5223";

struct Direct(Arc<CourierService>, Arc<AtomicU64>);

impl CourierChannel for Direct {
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        self.0.handle(request, self.1.load(Ordering::SeqCst))
    }
}

struct Unreachable;

impl CourierChannel for Unreachable {
    fn call(&self, _: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        Err(MessengerError::Network)
    }
}

struct Phone {
    courier: Arc<CourierService>,
    clock: Arc<AtomicU64>,
    vault: tempfile::TempDir,
    boxes: tempfile::TempDir,
}

fn path(d: &Path) -> String {
    d.to_str().unwrap().to_owned()
}

impl Phone {
    fn new(relay: &Arc<InProcessRelay>) -> Self {
        let boxes = tempfile::tempdir().unwrap();
        Self {
            courier: relay.courier_with_boxes(None, Some(path(boxes.path())), 0),
            clock: Arc::new(AtomicU64::new(0)),
            vault: tempfile::tempdir().unwrap(),
            boxes,
        }
    }

    fn channel(&self) -> Arc<Direct> {
        Arc::new(Direct(Arc::clone(&self.courier), Arc::clone(&self.clock)))
    }

    fn create(&self, second: Option<&[u8]>) -> Arc<PrivateMessenger> {
        self.try_create(second).unwrap()
    }

    fn try_create(&self, second: Option<&[u8]>) -> Result<Arc<PrivateMessenger>, MessengerError> {
        let dir = path(self.vault.path());
        let (p, d) = (b"premier".to_vec(), vec![7; 32]);
        match second {
            None => PrivateMessenger::create(dir, p, d, self.channel()),
            Some(s) => PrivateMessenger::create_two(dir, p, s.to_vec(), d, self.channel()),
        }
    }

    fn open(&self, p: &[u8]) -> Result<Arc<PrivateMessenger>, MessengerError> {
        let app = PrivateMessenger::open(
            path(self.vault.path()),
            p.to_vec(),
            vec![7; 32],
            self.channel(),
        )?;
        // Comme l'application, dès l'ouverture.
        app.sync_courier(CourierMode::Balanced)?;
        Ok(app)
    }

    fn run(&self, minutes: u64) {
        let end = self.clock.load(Ordering::SeqCst) + minutes * 60_000;
        loop {
            let now = self.clock.load(Ordering::SeqCst);
            match self.courier.next_in_ms(now).unwrap() {
                Some(wait) if now + wait < end => {
                    self.clock.store(now + wait, Ordering::SeqCst);
                    self.courier.tick(now + wait).unwrap();
                    self.courier.take_state().unwrap();
                }
                _ => break,
            }
        }
        self.clock.store(end, Ordering::SeqCst);
    }
}

fn texts(app: &PrivateMessenger, contact: &str) -> Vec<String> {
    app.history(contact.to_owned())
        .unwrap()
        .into_iter()
        .filter_map(|m| match m.content {
            Content::Text { text } => Some(text),
            _ => None,
        })
        .collect()
}

/// Relie deux coffres ouverts ; rend le contact vu de chacun.
fn connect(a: &PrivateMessenger, b: &PrivateMessenger) -> (String, String) {
    let link = a.invite(RELAY.into()).unwrap();
    let a_for_b = b.accept(link, RELAY.into(), "A".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact }] = &a.poll().unwrap()[..] else {
        panic!()
    };
    b.poll().unwrap();
    a.poll().unwrap();
    (contact.clone(), a_for_b)
}

/// Le premier coffre confie un message au facteur, le second s'ouvre, le premier revient, puis le facteur
/// redémarre. `saved` : l'écriture de l'état repris réussit-elle ? Rend ce que Bob finit par recevoir.
fn sent_before_a_vault_change(saved: bool) -> Vec<String> {
    let relay = InProcessRelay::new().unwrap();
    let (mut alice, bob) = (Phone::new(&relay), Phone::new(&relay));
    let a = alice.create(Some(b"second"));
    let b = bob.create(None);
    let (b_for_a, a_for_b) = connect(&a, &b);
    a.sync_courier(CourierMode::Balanced).unwrap();
    b.sync_courier(CourierMode::Balanced).unwrap();
    a.send_text(b_for_a, "important".into(), None).unwrap();
    alice.courier.take_state().unwrap().unwrap();
    drop(a);
    drop(alice.open(b"second").unwrap());
    // Dernier état écrit avec succès sur le disque : celui du second.
    let mut on_disk = alice.courier.take_state().unwrap().unwrap();

    drop(alice.open(b"premier").unwrap());
    // `FacteurService.persist`, appelé après chaque demande et chaque créneau.
    for _ in 0..3 {
        if let Some(bytes) = alice.courier.take_state().unwrap() {
            if saved {
                on_disk = bytes;
            }
            alice.courier.state_saved(saved).unwrap();
        }
    }
    // Le facteur meurt, puis redémarre sur ce que le disque contient.
    let boxes = path(alice.boxes.path());
    alice.clock.store(0, Ordering::SeqCst);
    alice.courier = relay.courier_with_boxes(Some(on_disk), Some(boxes), 0);
    drop(alice.open(b"premier").unwrap());
    alice.run(120);
    bob.run(120);
    b.poll().unwrap();
    texts(&b, &a_for_b)
}

/// Contrôle (doit réussir) : même scénario, écritures réussies.
#[test]
fn control_a_message_given_to_the_courier_survives_a_vault_change_and_a_restart() {
    assert_eq!(sent_before_a_vault_change(true), ["important"]);
}

/// Stockage plein (hors du coffre) au moment où le premier coffre revient : `SealedFile.write` échoue, l'état
/// repris n'est donc pas sur le disque. Le facteur efface quand même la boîte à l'appel suivant (« l'état
/// repris au premier est écrit »). S'il redémarre alors, il repart de l'état du second : les messages que le
/// premier lui avait confiés n'existent plus nulle part, et rien ne le dit.
#[test]
fn rt36_a_failed_save_after_a_vault_change_loses_no_pending_message() {
    assert_eq!(sent_before_a_vault_change(false), ["important"]);
}

/// La réserve d'un huitième n'arrête que les pièces jointes. Coffre rempli jusqu'à elle (par des photos), un
/// seul contact la consomme avec des textes ; ensuite plus rien n'arrive, de personne.
#[test]
fn rt36_one_contact_cannot_silence_the_others_with_texts() {
    let relay = InProcessRelay::new().unwrap();
    let (alice, bob, carol) = (Phone::new(&relay), Phone::new(&relay), Phone::new(&relay));
    let (a, b, c) = (alice.create(None), bob.create(None), carol.create(None));
    let (b_for_a, a_for_b) = connect(&a, &b);
    let (b_for_c, c_for_b) = connect(&c, &b);
    for i in 0..5_300 {
        b.set_preference(format!("remplissage-{i}"), Some("x".repeat(1_000)))
            .unwrap();
    }
    let (mut sent, mut dropped) = (0, 0);
    let full = loop {
        // Le relais accepte 256 dépôts par file et par heure.
        if sent == 250 {
            break false;
        }
        for _ in 0..25 {
            a.send_text(b_for_a.clone(), "z".repeat(6_000), None)
                .unwrap();
        }
        sent += 25;
        match b.poll() {
            Err(MessengerError::StorageFull) => break true,
            Err(e) => panic!("{e}"),
            Ok(events) => {
                dropped += events
                    .iter()
                    .filter(|e| matches!(e, MessengerEvent::NotKept))
                    .count();
            }
        }
    };
    println!("coffre plein : {full}, après {sent} textes de 6 000 octets");
    c.send_text(b_for_c, "bonjour".into(), None).unwrap();
    for _ in 0..4 {
        let _ = b.poll();
    }
    assert_eq!(texts(&b, &c_for_b), ["bonjour"]);
    // Ce qui n'est pas gardé est dit, et ce qui l'est n'est pas perdu.
    let kept = texts(&b, &a_for_b).len();
    assert!(!full && dropped > 0);
    assert_eq!(kept + dropped, sent);
}

/// Les deux boîtes (152 Mio) ne sont créées qu'à la première ouverture, et leur échec est ignoré tant qu'un
/// seul coffre sert. Le second ne pourra alors jamais recevoir ni envoyer : le facteur garde le premier, et
/// son état, lisible avec le keystore, est celui du coffre que l'on cache.
#[test]
fn rt36_boxes_that_cannot_be_created_are_reported_before_the_second_vault_is_relied_on() {
    let relay = InProcessRelay::new().unwrap();
    let mut alice = Phone::new(&relay);
    // Création impossible (stockage plein) : ici, un fichier à la place du dossier.
    let blocked = alice.boxes.path().join("fichier");
    std::fs::write(&blocked, b"x").unwrap();
    alice.courier = relay.courier_with_boxes(None, Some(path(&blocked)), 0);
    // RT-36 : dit dès la création, pour tout le monde, avec ou sans second coffre.
    for second in [None, Some(&b"second"[..])] {
        let refused = alice.try_create(second);
        assert!(matches!(refused, Err(MessengerError::DeviceFull)));
        alice.vault = tempfile::tempdir().unwrap();
    }
    // Le facteur ne pouvait pas répondre à la création ; la place manque toujours ensuite.
    let a = PrivateMessenger::create_two(
        path(alice.vault.path()),
        b"premier".to_vec(),
        b"second".to_vec(),
        vec![7; 32],
        Arc::new(Unreachable),
    )
    .unwrap();
    drop(a);
    let a = PrivateMessenger::open(
        path(alice.vault.path()),
        b"premier".to_vec(),
        vec![7; 32],
        alice.channel(),
    )
    .unwrap();
    let told = a.sync_courier(CourierMode::Balanced).is_err();
    drop(a);
    let decoy = PrivateMessenger::open(
        path(alice.vault.path()),
        b"second".to_vec(),
        vec![7; 32],
        alice.channel(),
    )
    .unwrap();
    let served = decoy.sync_courier(CourierMode::Balanced);
    let state = alice.courier.take_state().unwrap().unwrap_or_default();
    let leaks = state.windows(6).any(|w| w == b"relais");
    assert!(
        told || served.is_ok(),
        "leurre : {served:?}, files du premier encore servies : {leaks}"
    );
}
