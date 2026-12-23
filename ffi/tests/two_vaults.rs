//! Deux coffres sur un téléphone, à travers la liaison et le vrai service du facteur (module « coffre
//! leurre ») : aucun ne voit l'autre, aucun message n'est perdu.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pm_ffi::{
    AttachmentType, Content, CourierChannel, CourierMode, CourierService, InProcessRelay,
    MessengerError, MessengerEvent, PrivateMessenger,
};

const RELAY: &str = "relais.test:5223";

struct Direct(Arc<CourierService>, Arc<AtomicU64>);

impl CourierChannel for Direct {
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        self.0.handle(request, self.1.load(Ordering::SeqCst))
    }
}

struct Phone {
    courier: Arc<CourierService>,
    clock: Arc<AtomicU64>,
    vault: tempfile::TempDir,
    _boxes: tempfile::TempDir,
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
            _boxes: boxes,
        }
    }

    fn channel(&self) -> Arc<Direct> {
        Arc::new(Direct(Arc::clone(&self.courier), Arc::clone(&self.clock)))
    }

    fn create(&self, second: Option<&[u8]>) -> Arc<PrivateMessenger> {
        let dir = path(self.vault.path());
        let (p, d) = (b"premier".to_vec(), vec![7; 32]);
        match second {
            None => PrivateMessenger::create(dir, p, d, self.channel()),
            Some(s) => PrivateMessenger::create_two(dir, p, s.to_vec(), d, self.channel()),
        }
        .unwrap()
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

#[test]
fn the_second_vault_shows_nothing_of_the_first_and_no_message_is_lost() {
    let relay = InProcessRelay::new().unwrap();
    let (alice, bob) = (Phone::new(&relay), Phone::new(&relay));
    let a = alice.create(Some(b"second"));
    let b = bob.create(None);
    let (b_for_a, a_for_b) = connect(&a, &b);
    a.sync_courier(CourierMode::Balanced).unwrap();
    b.sync_courier(CourierMode::Balanced).unwrap();
    // Bob écrit ; le facteur d'Alice relève pendant que son coffre est fermé.
    let slot = a.slot().unwrap();
    drop(a);
    b.send_text(a_for_b.clone(), "avant".into(), None).unwrap();
    bob.run(30);
    alice.run(30);
    assert!(alice.courier.inbox_len().unwrap() > 0);

    // Le second coffre s'ouvre : vide, autre identité, et plus rien dans le facteur.
    let decoy = alice.open(b"second").unwrap();
    assert_ne!(decoy.slot().unwrap(), slot);
    assert!(decoy.contacts().unwrap().is_empty());
    assert_eq!(alice.courier.inbox_len().unwrap(), 0);
    assert!(decoy.poll().unwrap().is_empty());
    assert_eq!(alice.courier.expected_slots_per_hour().unwrap(), 0);
    let state = alice.courier.take_state().unwrap().unwrap();
    assert!(!state.windows(6).any(|w| w == b"relais"));
    // Il sert pour de bon : son propre contact, ses propres messages.
    let carol = Phone::new(&relay);
    let c = carol.create(None);
    let (_, d_for_c) = connect(&decoy, &c);
    decoy.sync_courier(CourierMode::Balanced).unwrap();
    c.sync_courier(CourierMode::Balanced).unwrap();
    c.send_text(d_for_c, "au leurre".into(), None).unwrap();
    // Bob continue pendant ce temps.
    b.send_text(a_for_b, "pendant".into(), None).unwrap();
    bob.run(30);
    carol.run(30);
    alice.run(30);
    decoy.poll().unwrap();
    let known = decoy.contacts().unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(texts(&decoy, &known[0].id), ["au leurre"]);
    drop(decoy);

    // Le premier revient : le message relevé avant et celui resté au relais sont là.
    let a = alice.open(b"premier").unwrap();
    a.poll().unwrap();
    alice.run(30);
    a.poll().unwrap();
    assert_eq!(texts(&a, &b_for_a), ["avant", "pendant"]);
}

#[test]
fn a_wrong_passphrase_moves_nothing_in_the_courier() {
    let relay = InProcessRelay::new().unwrap();
    let (alice, bob) = (Phone::new(&relay), Phone::new(&relay));
    let a = alice.create(Some(b"second"));
    let b = bob.create(None);
    connect(&a, &b);
    a.sync_courier(CourierMode::Balanced).unwrap();
    drop(a);
    let before = alice.courier.expected_slots_per_hour().unwrap();
    assert!(before > 0);
    let r = alice.open(b"faux");
    assert!(matches!(r, Err(MessengerError::WrongCredentials)));
    assert_eq!(alice.courier.expected_slots_per_hour().unwrap(), before);
}

#[test]
fn the_same_passphrase_twice_is_refused() {
    let relay = InProcessRelay::new().unwrap();
    let phone = Phone::new(&relay);
    let r = PrivateMessenger::create_two(
        path(phone.vault.path()),
        b"pareil".to_vec(),
        b"pareil".to_vec(),
        vec![7; 32],
        phone.channel(),
    );
    assert!(matches!(r, Err(MessengerError::InvalidInput)));
    assert_eq!(std::fs::read_dir(phone.vault.path()).unwrap().count(), 0);
}

#[test]
fn a_full_vault_refuses_photos_before_sending_and_still_takes_texts() {
    let relay = InProcessRelay::new().unwrap();
    let (alice, bob) = (Phone::new(&relay), Phone::new(&relay));
    let (a, b) = (alice.create(None), bob.create(None));
    let (b_for_a, a_for_b) = connect(&a, &b);
    let photo = |app: &PrivateMessenger, to: &str| {
        let data = vec![1; 200_000];
        app.send_attachment(
            to.to_owned(),
            AttachmentType::File,
            "application/octet-stream".into(),
            Some("f".into()),
            data,
            false,
        )
    };
    // De la place : la photo part et arrive.
    photo(&a, &b_for_a).unwrap();
    for _ in 0..4 {
        b.poll().unwrap();
    }
    // Le coffre de Bob (8 Mio dans les tests) se remplit jusqu'à la réserve : il ne peut plus en envoyer…
    let fill = |app: &PrivateMessenger, value: Option<&str>| {
        for i in 0..5_300 {
            app.set_preference(format!("remplissage-{i}"), value.map(str::to_owned))
                .unwrap();
        }
    };
    let text = "x".repeat(1_000);
    fill(&b, Some(&text));
    let refused = photo(&b, &a_for_b);
    assert!(matches!(refused, Err(MessengerError::StorageFull)));
    photo(&a, &b_for_a).unwrap();
    a.send_text(b_for_a.clone(), "encore".into(), None).unwrap();
    // … ni en recevoir : les photos de trop ne sont pas gardées, et rien d'autre n'est bloqué.
    for _ in 0..4 {
        b.poll().unwrap();
    }
    let missing = |app: &PrivateMessenger, c: &str| {
        let history = app.history(c.to_owned()).unwrap();
        let missing = |m: &&pm_ffi::MessageView| matches!(m.content, Content::Attachment { missing, .. } if missing);
        history.iter().filter(missing).count()
    };
    assert_eq!(missing(&b, &a_for_b), 1);
    assert_eq!(missing(&a, &b_for_a), 0);
    assert!(texts(&b, &a_for_b).contains(&"encore".to_owned()));
    // Effacer l'historique ici rend la place, sans toucher au contact.
    b.clear_history(a_for_b.clone()).unwrap();
    assert!(b.history(a_for_b.clone()).unwrap().is_empty());
    fill(&b, None);
    photo(&b, &a_for_b).unwrap();
    assert!(b.clear_history("00".repeat(16)).is_err());
}

/// L'appareil garde l'époque de chaque coffre dans une entrée que seul ce coffre sait lire.
#[test]
fn an_epoch_entry_is_read_only_by_its_own_vault() {
    let relay = InProcessRelay::new().unwrap();
    let phone = Phone::new(&relay);
    let a = phone.create(Some(b"second"));
    // Le facteur sert le premier coffre dès sa création (place réservée, RT-36).
    let changes = phone.courier.vault_changes();
    assert!(!a.epoch_noted().unwrap(), "rien encore à comparer");
    let entry = a.epoch_entry().unwrap();
    assert_eq!(entry.len(), pm_core::slots::EPOCH_ENTRY);
    assert_ne!(entry, a.epoch_entry().unwrap());
    let epoch = a.vault_epoch().unwrap();
    assert_eq!(a.read_epoch_entry(entry.clone()).unwrap(), Some(epoch));
    a.touch_vault_epoch().unwrap();
    assert!(a.epoch_noted().unwrap());
    drop(a);
    let b = phone.open(b"second").unwrap();
    assert!(!b.epoch_noted().unwrap());
    for bad in [entry.clone(), entry[..47].to_vec(), Vec::new(), vec![0; 48]] {
        assert_eq!(b.read_epoch_entry(bad).unwrap(), None);
    }
    assert_eq!(phone.courier.vault_changes(), changes + 1);
}

/// Coffre rempli jusqu'au dernier octet : la relève dit pourquoi elle échoue, et rien n'est perdu.
#[test]
fn a_vault_full_to_the_last_page_says_so_and_loses_nothing() {
    let relay = InProcessRelay::new().unwrap();
    let (alice, bob) = (Phone::new(&relay), Phone::new(&relay));
    let (a, b) = (alice.create(None), bob.create(None));
    let (b_for_a, a_for_b) = connect(&a, &b);
    let mut n = 0;
    let mut full = None;
    for size in [1_000, 100] {
        while full.is_none() {
            full = b
                .set_preference(format!("p{n}"), Some("x".repeat(size)))
                .err();
            n += 1;
        }
        assert!(
            matches!(full, Some(MessengerError::StorageFull)),
            "{full:?}"
        );
        full = None;
    }
    let long = "y".repeat(6_000);
    a.send_text(b_for_a, long.clone(), None).unwrap();
    assert!(matches!(b.poll(), Err(MessengerError::StorageFull)));
    for i in 0..200 {
        b.set_preference(format!("p{i}"), None).unwrap();
    }
    b.poll().unwrap();
    assert!(texts(&b, &a_for_b) == [long], "message perdu");
}

/// Chaque appel qui écrit remet les dates à zéro avant de rendre la main, sans attendre le verrouillage.
#[test]
fn no_call_leaves_a_date_behind() {
    use pm_core::slots::{HEADER_FILE, SLOT_FILES};
    let relay = InProcessRelay::new().unwrap();
    let phone = Phone::new(&relay);
    let a = phone.create(Some(b"second"));
    a.set_preference("x".into(), Some("1".into())).unwrap();
    for f in SLOT_FILES.iter().chain(&[HEADER_FILE]) {
        let m = std::fs::metadata(phone.vault.path().join(f)).unwrap();
        assert_eq!(m.modified().unwrap(), std::time::UNIX_EPOCH, "{f}");
    }
    // Le même coffre servi deux fois n'est pas un changement ; l'autre en est un.
    let first = phone.courier.vault_changes();
    a.sync_courier(CourierMode::Balanced).unwrap();
    assert_eq!(phone.courier.vault_changes(), first);
    drop(a);
    phone.open(b"second").unwrap();
    assert_eq!(phone.courier.vault_changes(), first + 1);
}
