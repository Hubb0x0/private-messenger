//! Mode direct (partie 2, module 4), par la liaison : deux coffres, deux services du facteur.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pm_ffi::{
    ContactView, Content, CourierBell, CourierChannel, CourierMode, CourierService, DirectStatus,
    InProcessRelay, MessengerError, MessengerEvent, PrivateMessenger,
};

const RELAY: &str = "relais.test:5223";

struct Pipe(Arc<CourierService>, Arc<AtomicU64>);

impl CourierChannel for Pipe {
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
            Arc::new(Pipe(Arc::clone(&courier), Arc::clone(&clock))),
        )
        .unwrap();
        Self {
            app,
            courier,
            clock,
            _dir: dir,
        }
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
        self.courier.tick(end).unwrap();
        self.courier.take_state().unwrap();
    }

    fn contact(&self) -> ContactView {
        self.app.contacts().unwrap().remove(0)
    }

    fn sync(&self) {
        self.app.sync_courier(CourierMode::Balanced).unwrap();
    }
}

/// Quelques minutes des deux côtés ; renvoie les événements de chacun.
fn turn(a: &Phone, b: &Phone) -> (Vec<MessengerEvent>, Vec<MessengerEvent>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    for _ in 0..3 {
        for (p, out) in [(a, &mut ea), (b, &mut eb)] {
            p.run(8);
            out.extend(p.app.poll().unwrap());
            p.sync();
        }
    }
    (ea, eb)
}

fn texts(p: &Phone) -> Vec<String> {
    let history = p.app.history(p.contact().id).unwrap();
    history
        .into_iter()
        .filter_map(|m| match m.content {
            Content::Text { text } => Some(text),
            _ => None,
        })
        .collect()
}

fn pair() -> (Phone, Phone) {
    let relay = InProcessRelay::new().unwrap();
    let (a, b) = (Phone::new(&relay), Phone::new(&relay));
    let link = a.app.invite(RELAY.into()).unwrap();
    b.app.accept(link, RELAY.into(), "Alice".into()).unwrap();
    a.app.poll().unwrap();
    b.app.poll().unwrap();
    a.app.poll().unwrap();
    a.sync();
    b.sync();
    (a, b)
}

fn verify(a: &Phone, b: &Phone) {
    let code = b.app.safety_number(b.contact().id).unwrap().qr;
    assert!(a.app.verify_scanned(a.contact().id, code).unwrap());
}

fn told(events: &[MessengerEvent]) -> bool {
    let direct = |e: &MessengerEvent| matches!(e, MessengerEvent::DirectChanged { .. });
    events.iter().any(direct)
}

#[test]
fn two_phones_agree_talk_directly_then_stop() {
    let (a, b) = pair();
    assert_eq!(a.contact().direct, DirectStatus::Off);
    let refused = a.app.start_direct(a.contact().id);
    assert!(
        matches!(refused, Err(MessengerError::NotReady)),
        "pas vérifié"
    );
    verify(&a, &b);
    verify(&b, &a);
    a.app.start_direct(a.contact().id).unwrap();
    a.sync();
    assert_eq!(a.contact().direct, DirectStatus::Offered);
    assert!(told(&turn(&a, &b).1));
    assert_eq!(b.contact().direct, DirectStatus::Proposed);
    b.app.start_direct(b.contact().id).unwrap();
    b.sync();
    assert!(told(&turn(&a, &b).0));
    assert_eq!(a.contact().direct, DirectStatus::Active);

    let send = |p: &Phone, t: &str| p.app.send_text(p.contact().id, t.into(), None);
    send(&a, "de téléphone à téléphone").unwrap();
    assert_eq!(a.app.direct_waiting(a.contact().id).unwrap(), 1);
    turn(&a, &b);
    assert_eq!(a.app.direct_waiting(a.contact().id).unwrap(), 0);
    assert_eq!(texts(&b), ["de téléphone à téléphone"]);

    b.app.stop_direct(b.contact().id).unwrap();
    b.sync();
    turn(&a, &b);
    let view = a.contact();
    assert_eq!((view.direct, view.direct_paused), (DirectStatus::Off, true));
    assert!(matches!(
        send(&a, "refusé"),
        Err(MessengerError::DirectPaused)
    ));
    a.app.resume_relay(view.id).unwrap();
    assert!(!a.contact().direct_paused);
    send(&a, "par le relais").unwrap();
    turn(&a, &b);
    assert_eq!(texts(&b), ["de téléphone à téléphone", "par le relais"]);
}

struct Silent;
impl CourierBell for Silent {
    fn ring(&self) {}
}

/// Vrai service Tor, hors réseau : par défaut aucune boîte ; poser la sonnette n'ouvre rien.
#[test]
fn the_real_service_opens_nothing_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let tor = dir.path().join("tor");
    let s = CourierService::new(tor.to_str().unwrap().to_owned(), None, 0);
    s.set_bell(Arc::new(Silent));
    assert_eq!(s.next_in_ms(0).unwrap(), None);
    assert!(!tor.exists(), "aucun client Tor");
}
