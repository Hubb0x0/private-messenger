//! Photos et vocaux dans les groupes, par la liaison et à travers le vrai service du facteur.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pm_ffi::{
    AttachmentType, Content, CourierChannel, CourierMode, CourierService, InProcessRelay,
    MessengerError, MessengerEvent, PrivateMessenger,
};

const RELAY: &str = "relais.test:5223";
const JPEG: &[u8] = include_bytes!("../../core/tests/fixtures/gps.jpg");

struct Direct(Arc<CourierService>, Arc<AtomicU64>);

impl CourierChannel for Direct {
    fn call(&self, request: Vec<u8>) -> Result<Vec<u8>, MessengerError> {
        self.0.handle(request, self.1.load(Ordering::SeqCst))
    }
}

struct Phone {
    app: Arc<PrivateMessenger>,
    courier: Arc<CourierService>,
    clock: Arc<AtomicU64>,
    _dir: tempfile::TempDir,
}

impl Phone {
    fn new(relay: &Arc<InProcessRelay>) -> Self {
        let clock = Arc::new(AtomicU64::new(0));
        let courier = relay.courier(None, 0);
        let dir = tempfile::tempdir().unwrap();
        let app = PrivateMessenger::create(
            dir.path().to_str().unwrap().to_owned(),
            b"phrase".to_vec(),
            vec![7; 32],
            Arc::new(Direct(Arc::clone(&courier), Arc::clone(&clock))),
        )
        .unwrap();
        Self {
            app,
            courier,
            clock,
            _dir: dir,
        }
    }

    /// Le facteur tourne seul pendant `minutes`, puis l'application relève.
    fn run(&self, minutes: u64) {
        let end = self.clock.load(Ordering::SeqCst) + minutes * 60_000;
        loop {
            let now = self.clock.load(Ordering::SeqCst);
            match self.courier.next_in_ms(now).unwrap() {
                Some(wait) if now + wait < end => {
                    self.clock.store(now + wait, Ordering::SeqCst);
                    self.courier.tick(now + wait).unwrap();
                    // Comme l'application : un blob n'est acquitté qu'une fois l'état enregistré.
                    self.courier.take_state().unwrap();
                }
                _ => break,
            }
        }
        self.clock.store(end, Ordering::SeqCst);
    }

    fn sync(&self) {
        self.app.sync_courier(CourierMode::Balanced).unwrap();
    }

    fn photos(&self, group: &str) -> Vec<(String, Vec<u8>, bool)> {
        let history = self.app.group_history(group.to_owned()).unwrap();
        history
            .into_iter()
            .filter_map(|m| match m.message.content {
                Content::Attachment { data, opened, .. } => Some((m.message.id, data, opened)),
                _ => None,
            })
            .collect()
    }
}

/// Alice administratrice, Bob membre, tous deux derrière leur facteur.
fn group(relay: &Arc<InProcessRelay>) -> (Phone, Phone, String) {
    let (a, b) = (Phone::new(relay), Phone::new(relay));
    let link = a.app.invite(RELAY.into()).unwrap();
    let a_for_b = b.app.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact }] = &a.app.poll().unwrap()[..] else {
        panic!()
    };
    b.app.poll().unwrap();
    a.app.poll().unwrap();
    b.app
        .share_group_key(a_for_b, RELAY.into(), "Bob".into())
        .unwrap();
    a.app.poll().unwrap();
    let g = a.app.create_group(RELAY.into(), "Alice".into()).unwrap();
    a.app.add_member(g.clone(), contact.clone()).unwrap();
    b.app.poll().unwrap();
    a.sync();
    b.sync();
    (a, b, g)
}

#[test]
fn a_group_photo_leaves_slowly_while_the_app_is_locked() {
    let relay = InProcessRelay::new().unwrap();
    let (a, b, g) = group(&relay);
    a.app
        .send_group_attachment(g.clone(), AttachmentType::Image, JPEG.to_vec(), false)
        .unwrap();
    let sent = a.photos(&g).remove(0).1;
    assert!(!sent.windows(4).any(|w| w == b"Exif"), "métadonnées");
    // Verrouillage : plus rien n'appelle la messagerie d'Alice, seul son facteur continue.
    a.run(150);
    b.run(60);
    let events = b.app.poll().unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, MessengerEvent::GroupMessage { .. })),
        "{events:?}"
    );
    assert_eq!(b.photos(&g)[0].1, sent);
}

#[test]
fn without_an_up_to_date_courier_table_nothing_leaves_in_a_burst() {
    let relay = InProcessRelay::new().unwrap();
    let (a, b, g) = group(&relay);
    // Coffre rouvert, table pas encore confiée : refus, plutôt qu'une rafale visible.
    let (dir, courier, clock) = (&a._dir, &a.courier, &a.clock);
    let path = dir.path().to_str().unwrap().to_owned();
    let Phone { app, .. } = &a;
    app.maintain().unwrap();
    let again = PrivateMessenger::open(
        path,
        b"phrase".to_vec(),
        vec![7; 32],
        Arc::new(Direct(Arc::clone(courier), Arc::clone(clock))),
    )
    .unwrap();
    assert!(matches!(
        again.send_group_attachment(g.clone(), AttachmentType::Image, JPEG.to_vec(), false),
        Err(MessengerError::Network)
    ));
    b.run(20);
    assert!(b.app.poll().unwrap().is_empty());
    assert!(b.photos(&g).is_empty());
}

#[test]
fn view_once_and_duration_are_respected_in_a_group() {
    let relay = InProcessRelay::new().unwrap();
    let (a, b, g) = group(&relay);
    assert_eq!(a.app.group_ephemeral(g.clone()).unwrap(), 0);
    a.app.set_group_ephemeral(g.clone(), 3600).unwrap();
    assert_eq!(a.app.group_ephemeral(g.clone()).unwrap(), 3600);
    a.app
        .send_group_attachment(g.clone(), AttachmentType::Image, JPEG.to_vec(), true)
        .unwrap();
    assert_eq!(a.photos(&g)[0].1, Vec::<u8>::new(), "aucune copie gardée");
    a.app
        .send_group_text(g.clone(), "bref".into(), None)
        .unwrap();
    a.run(150);
    b.run(60);
    b.app.poll().unwrap();
    let history = b.app.group_history(g.clone()).unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|m| m.message.expires_at.is_some()));
    let (id, data, opened) = b.photos(&g).remove(0);
    assert!(data.is_empty() && !opened, "contenu jamais rendu d'office");
    assert!(
        !b.app
            .open_group_once(g.clone(), id.clone())
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        b.app.open_group_once(g.clone(), id.clone()),
        Err(MessengerError::NotFound)
    ));
    assert!(b.photos(&g)[0].2, "ouverte");
    // Vue unique : jamais citée.
    let reply = b
        .app
        .send_group_text(g.clone(), "?".into(), Some(id))
        .unwrap();
    let history = b.app.group_history(g).unwrap();
    let reply = history.iter().find(|m| m.message.id == reply).unwrap();
    assert_eq!(reply.message.reply_to, None);
}

#[test]
fn a_file_and_an_oversized_photo_are_refused() {
    let relay = InProcessRelay::new().unwrap();
    let (a, _b, g) = group(&relay);
    let send = |kind, data: Vec<u8>| a.app.send_group_attachment(g.clone(), kind, data, false);
    assert!(matches!(
        send(AttachmentType::File, b"x".to_vec()),
        Err(MessengerError::InvalidInput)
    ));
    let mut big = JPEG[..JPEG.len() - 2].to_vec();
    big.resize(300_000, 0x55);
    big.extend_from_slice(&[0xFF, 0xD9]);
    assert!(matches!(
        send(AttachmentType::Image, big),
        Err(MessengerError::InvalidInput)
    ));
    assert!(a.photos(&g).is_empty());
    // Seize médias tiennent dans la sortie du facteur ; le suivant est refusé en entier.
    for _ in 0..16 {
        send(AttachmentType::Image, JPEG.to_vec()).unwrap();
    }
    assert!(matches!(
        send(AttachmentType::Image, JPEG.to_vec()),
        Err(MessengerError::TooManyPending)
    ));
    assert_eq!(a.photos(&g).len(), 16);
}

#[test]
fn clearing_a_group_history_removes_it_here_and_keeps_the_group() {
    let relay = InProcessRelay::new().unwrap();
    let (a, _b, g) = group(&relay);
    a.app
        .send_group_attachment(g.clone(), AttachmentType::Image, JPEG.to_vec(), false)
        .unwrap();
    assert_eq!(a.photos(&g).len(), 1);
    a.app.clear_group_history(g.clone()).unwrap();
    assert!(a.app.group_history(g.clone()).unwrap().is_empty());
    a.app
        .send_group_attachment(g, AttachmentType::Image, JPEG.to_vec(), false)
        .unwrap();
    assert!(a.app.clear_group_history("00".repeat(16)).is_err());
}
