//! RT-38 : un message envoyé n'est jamais perdu quand le facteur ne peut pas écrire son état (stockage
//! plein) puis s'arrête, et n'arrive jamais deux fois. Messagerie et facteur réels, relais en mémoire.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pm_ffi::{
    AttachmentType, Content, CourierChannel, CourierMode, CourierService, InProcessRelay,
    MessengerError, MessengerEvent, PrivateMessenger,
};

const RELAY: &str = "relais.test:5223";
const JPEG: &[u8] = include_bytes!("../../core/tests/fixtures/gps.jpg");

/// Le processus du facteur, comme sur le téléphone : l'état est écrit après chaque demande et chaque
/// créneau, et tout ce qui n'est pas écrit disparaît avec le processus.
struct Process {
    relay: Arc<InProcessRelay>,
    service: Mutex<Arc<CourierService>>,
    /// Dernier état écrit.
    disk: Mutex<Option<Vec<u8>>>,
    /// Écritures encore acceptées avant que le stockage soit plein.
    room: AtomicU32,
    /// Le processus est tué juste après la prochaine écriture : la réponse ne revient pas.
    dies_after_write: AtomicBool,
    clock: AtomicU64,
}

impl Process {
    fn service(&self) -> Arc<CourierService> {
        Arc::clone(&self.service.lock().unwrap())
    }

    fn persist(&self) -> bool {
        let service = self.service();
        let Some(state) = service.take_state().unwrap() else {
            return true;
        };
        let done = self
            .room
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if done {
            *self.disk.lock().unwrap() = Some(state);
        }
        service.state_saved(done).unwrap();
        done
    }

    fn kill(&self) {
        let saved = self.disk.lock().unwrap().clone();
        let now = self.clock.load(Ordering::SeqCst);
        *self.service.lock().unwrap() = self.relay.courier(saved, now);
    }

    fn storage(&self, full: bool) {
        self.room
            .store(if full { 0 } else { u32::MAX }, Ordering::SeqCst);
    }

    /// Le facteur tourne seul pendant `minutes`.
    fn run(&self, minutes: u64) {
        let end = self.clock.load(Ordering::SeqCst) + minutes * 60_000;
        loop {
            let now = self.clock.load(Ordering::SeqCst);
            match self.service().next_in_ms(now).unwrap() {
                Some(wait) if now + wait < end => {
                    self.clock.store(now + wait, Ordering::SeqCst);
                    self.service().tick(now + wait).unwrap();
                    self.persist();
                }
                _ => break,
            }
        }
        self.clock.store(end, Ordering::SeqCst);
    }
}

struct Channel(Arc<Process>);

impl CourierChannel for Channel {
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        let (p, now) = (&self.0, self.0.clock.load(Ordering::SeqCst));
        let service = p.service();
        let answer = service.handle(request, now)?;
        let written = p.persist();
        if written && p.dies_after_write.swap(false, Ordering::SeqCst) {
            p.kill();
            return Err(MessengerError::Network);
        }
        service.settle(answer, written)
    }
}

struct Phone {
    app: Arc<PrivateMessenger>,
    courier: Arc<Process>,
    dir: tempfile::TempDir,
}

impl Phone {
    fn new(relay: &Arc<InProcessRelay>) -> Self {
        let courier = Arc::new(Process {
            relay: Arc::clone(relay),
            service: Mutex::new(relay.courier(None, 0)),
            disk: Mutex::new(None),
            room: AtomicU32::new(u32::MAX),
            dies_after_write: AtomicBool::new(false),
            clock: AtomicU64::new(0),
        });
        let dir = tempfile::tempdir().unwrap();
        let app = PrivateMessenger::create(
            dir.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            vec![7; 32],
            Arc::new(Channel(Arc::clone(&courier))),
        )
        .unwrap();
        Self { app, courier, dir }
    }

    /// L'application est tuée puis rouverte : seul le coffre reste.
    fn reopen(&mut self) {
        self.app = PrivateMessenger::open(
            self.dir.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            vec![7; 32],
            Arc::new(Channel(Arc::clone(&self.courier))),
        )
        .unwrap();
    }

    fn sync(&self) {
        self.app.sync_courier(CourierMode::Balanced).unwrap();
    }

    fn texts(&self, contact: &str) -> Vec<String> {
        let history = self.app.history(contact.to_owned()).unwrap();
        history
            .into_iter()
            .filter_map(|m| match m.content {
                Content::Text { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    fn photos(&self, contact: &str) -> usize {
        let history = self.app.history(contact.to_owned()).unwrap();
        history
            .iter()
            .filter(|m| matches!(&m.content, Content::Attachment { data, .. } if !data.is_empty()))
            .count()
    }

    fn group_photos(&self, group: &str) -> usize {
        let history = self.app.group_history(group.to_owned()).unwrap();
        history
            .iter()
            .filter(|m| {
                matches!(&m.message.content, Content::Attachment { data, .. } if !data.is_empty())
            })
            .count()
    }
}

/// Deux téléphones en conversation, chacun derrière son facteur.
fn pair(relay: &Arc<InProcessRelay>) -> (Phone, String, Phone, String) {
    let (a, b) = (Phone::new(relay), Phone::new(relay));
    let link = a.app.invite(RELAY.into()).unwrap();
    let a_for_b = b.app.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact }] = &a.app.poll().unwrap()[..] else {
        panic!()
    };
    let contact = contact.clone();
    b.app.poll().unwrap();
    a.app.poll().unwrap();
    a.sync();
    b.sync();
    (a, contact, b, a_for_b)
}

/// Tout arrive : le facteur d'Alice dépose jusqu'à ne plus rien avoir (un éventuel double compris), celui
/// de Bob relève, Bob déverrouille.
fn deliver(a: &Phone, b: &Phone) {
    while a.courier.service().pending_len().unwrap() > 0 {
        a.courier.run(5);
    }
    b.courier.run(20);
    b.app.poll().unwrap();
}

#[test]
fn rt38_a_text_survives_full_storage_and_a_killed_courier() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, b, alice) = pair(&relay);
    a.courier.storage(true);
    a.app
        .send_text(bob.clone(), "important".into(), None)
        .unwrap();
    assert!(a.app.has_unsent().unwrap(), "gardé dans le coffre");
    a.courier.kill();
    a.courier.storage(false);
    a.app.poll().unwrap();
    assert!(!a.app.has_unsent().unwrap());
    deliver(&a, &b);
    assert_eq!(b.texts(&alice), ["important"]);
    assert_eq!(a.texts(&bob), ["important"], "une seule ligne chez Alice");
}

#[test]
fn rt38_a_kept_text_survives_the_app_being_killed_too() {
    let relay = InProcessRelay::new().unwrap();
    let (mut a, bob, b, alice) = pair(&relay);
    a.courier.storage(true);
    for text in ["un", "deux", "trois"] {
        a.app.send_text(bob.clone(), text.into(), None).unwrap();
    }
    a.courier.kill();
    a.reopen();
    assert_eq!(a.texts(&bob).len(), 3);
    assert!(a.app.has_unsent().unwrap());
    a.courier.storage(false);
    a.sync();
    a.app.maintain().unwrap();
    assert!(!a.app.has_unsent().unwrap());
    deliver(&a, &b);
    assert_eq!(b.texts(&alice), ["un", "deux", "trois"]);
}

/// Le facteur a écrit le message, mais meurt avant de répondre : l'application le confie de nouveau. Le
/// même chiffré part deux fois ; le contact ne le voit qu'une fois.
#[test]
fn rt38_a_lost_answer_never_shows_the_message_twice() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, b, alice) = pair(&relay);
    a.courier.dies_after_write.store(true, Ordering::SeqCst);
    a.app.send_text(bob, "une fois".into(), None).unwrap();
    assert!(a.app.has_unsent().unwrap(), "réponse perdue : gardé");
    a.app.poll().unwrap();
    let waiting = a.courier.service().pending_len().unwrap();
    assert_eq!(
        waiting, 2,
        "le cas voulu : le même message confié deux fois"
    );
    deliver(&a, &b);
    assert_eq!(b.texts(&alice), ["une fois"]);
}

/// Le stockage se remplit au milieu des morceaux d'une photo, puis le facteur est tué.
#[test]
fn rt38_a_photo_in_several_parts_arrives_whole_and_once() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, b, alice) = pair(&relay);
    a.courier.room.store(1, Ordering::SeqCst);
    let kind = AttachmentType::Image;
    a.app
        .send_attachment(
            bob.clone(),
            kind,
            "image/jpeg".into(),
            None,
            JPEG.to_vec(),
            false,
        )
        .unwrap();
    assert!(a.app.has_unsent().unwrap());
    a.courier.kill();
    a.courier.storage(false);
    a.app.poll().unwrap();
    deliver(&a, &b);
    assert_eq!((a.photos(&bob), b.photos(&alice)), (1, 1));
}

/// Même chose pour une photo de groupe, étalée par le facteur ; l'application est tuée elle aussi.
#[test]
fn rt38_a_group_photo_arrives_whole_and_once() {
    let relay = InProcessRelay::new().unwrap();
    let (mut a, bob, b, alice) = pair(&relay);
    b.app
        .share_group_key(alice, RELAY.into(), "Bob".into())
        .unwrap();
    deliver(&b, &a);
    let g = a.app.create_group(RELAY.into(), "Alice".into()).unwrap();
    a.app.add_member(g.clone(), bob).unwrap();
    b.app.poll().unwrap();
    a.sync();
    b.sync();
    // Une écriture pour la table, onze blocs, puis plus de place.
    a.courier.room.store(12, Ordering::SeqCst);
    let send = || {
        a.app
            .send_group_attachment(g.clone(), AttachmentType::Image, JPEG.to_vec(), false)
    };
    send().unwrap();
    assert!(a.app.has_unsent().unwrap());
    assert_eq!(a.courier.service().pending_len().unwrap(), 11);
    a.courier.kill();
    a.reopen();
    a.courier.storage(false);
    a.sync();
    a.app.poll().unwrap();
    assert!(!a.app.has_unsent().unwrap());
    assert_eq!(
        a.courier.service().pending_len().unwrap(),
        32,
        "chaque bloc une seule fois"
    );
    deliver(&a, &b);
    assert_eq!((a.group_photos(&g), b.group_photos(&g)), (1, 1));
}

/// Facteur vivant mais stockage plein pendant longtemps : le nombre de messages gardés est borné, le refus
/// est franc, et rien de refusé n'apparaît dans l'historique.
#[test]
fn rt38_kept_messages_are_bounded() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, _b, _) = pair(&relay);
    a.courier.storage(true);
    // Une photo de grande taille : beaucoup de morceaux à chaque envoi.
    let mut big = JPEG[..JPEG.len() - 2].to_vec();
    big.resize(900_000, 0x55);
    big.extend_from_slice(&[0xFF, 0xD9]);
    let photo = || {
        let kind = AttachmentType::Image;
        let mime = "image/jpeg".into();
        a.app
            .send_attachment(bob.clone(), kind, mime, None, big.clone(), false)
    };
    let mut accepted = 0;
    let refused = loop {
        match photo() {
            Ok(_) => accepted += 1,
            Err(e) => break e,
        }
        assert!(accepted <= 512);
    };
    assert!(matches!(refused, MessengerError::TooManyPending));
    assert!(accepted > 1);
    assert_eq!(a.photos(&bob), accepted);
}

/// Un coffre créé par la version précédente (instantané 13, avec un contact, un groupe et un message)
/// s'ouvre toujours, et se rouvre après le premier enregistrement au nouveau format.
#[test]
fn rt38_a_vault_from_the_previous_version_still_opens() {
    let relay = InProcessRelay::new().unwrap();
    let mut a = Phone::new(&relay);
    let old = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/vault-v13");
    a.dir = tempfile::tempdir().unwrap();
    for name in ["vault.db", "vault.params"] {
        std::fs::copy(old.join(name), a.dir.path().join(name)).unwrap();
    }
    for _ in 0..2 {
        a.reopen();
        let contacts = a.app.contacts().unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(a.texts(&contacts[0].id), ["avant"]);
        assert_eq!(a.app.groups().unwrap().len(), 1);
        assert!(!a.app.has_unsent().unwrap());
        a.app.set_rotation(Some(7)).unwrap();
    }
}
