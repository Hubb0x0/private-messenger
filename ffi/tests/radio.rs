//! Échange par Bluetooth sans Internet (partie 2, module 5), par la liaison : deux applications, leurs vrais
//! facteurs, et les deux processus `:radio` (ici, dans le même programme).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pm_ffi::{
    Content, CourierChannel, CourierMode, CourierService, InProcessRelay, MessengerError,
    MessengerEvent, PrivateMessenger, RadioAdvert, RadioExchange, RadioSession, RadioStatus,
    RadioStep, radio_active_seconds,
};

const RELAY: &str = "relais.test:5223";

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
}

impl Phone {
    fn status(&self) -> RadioStatus {
        self.app.contacts().unwrap()[0].radio
    }

    fn texts(&self, contact: &str) -> Vec<String> {
        let history = self.app.history(contact.to_owned()).unwrap();
        let text = |c| match c {
            Content::Text { text, .. } => Some(text),
            _ => None,
        };
        history
            .into_iter()
            .filter_map(|m| text(m.content))
            .collect()
    }
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap().as_secs()
}

/// Alice et Bob, vérifiés, tous deux derrière leur facteur.
fn pair(relay: &Arc<InProcessRelay>) -> (Phone, String, Phone, String) {
    let (a, b) = (Phone::new(relay), Phone::new(relay));
    let link = a.app.invite(RELAY.into()).unwrap();
    let alice = b.app.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact: bob }] = &a.app.poll().unwrap()[..] else {
        panic!()
    };
    b.app.poll().unwrap();
    a.app.poll().unwrap();
    let bob = bob.clone();
    let code = b.app.safety_number(alice.clone()).unwrap().qr;
    assert!(a.app.verify_scanned(bob.clone(), code).unwrap());
    let code = a.app.safety_number(bob.clone()).unwrap().qr;
    assert!(b.app.verify_scanned(alice.clone(), code).unwrap());
    (a, bob, b, alice)
}

fn talk(a: &RadioExchange, b: &RadioExchange) {
    let mut wires = [Vec::new(), Vec::new()];
    let mut wants = [0usize; 2];
    let mut done = [false, false];
    while done != [true, true] {
        for (i, side) in [a, b].into_iter().enumerate() {
            if wires[i].len() < wants[i] {
                continue;
            }
            let input: Vec<u8> = wires[i].drain(..std::mem::take(&mut wants[i])).collect();
            match side.step(input).unwrap() {
                RadioStep::Write { bytes } => wires[1 - i].extend(bytes),
                RadioStep::Read { len } => wants[i] = usize::try_from(len).unwrap(),
                RadioStep::Done => done[i] = true,
            }
        }
    }
}

#[test]
fn a_message_crosses_by_radio_and_is_shown_once() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, b, alice) = pair(&relay);
    assert_eq!(a.status(), RadioStatus::Off);
    let refused = a.app.radio_plan(bob.clone());
    assert!(matches!(refused, Err(MessengerError::NotReady)));
    a.app.allow_radio(bob.clone()).unwrap();
    assert_eq!(a.status(), RadioStatus::Offered);
    let events = b.app.poll().unwrap();
    assert!(matches!(events[..], [MessengerEvent::RadioChanged { .. }]));
    assert_eq!(b.status(), RadioStatus::Proposed);
    b.app.allow_radio(alice.clone()).unwrap();
    a.app.poll().unwrap();
    assert_eq!(
        (a.status(), b.status()),
        (RadioStatus::Agreed, RadioStatus::Agreed)
    );
    a.sync();
    b.sync();

    // Écrit alors que le facteur n'a encore rien pu déposer.
    a.app
        .send_text(bob.clone(), "par la radio".into(), None)
        .unwrap();
    let plans = [
        a.app.radio_plan(bob.clone()).unwrap(),
        b.app.radio_plan(alice.clone()).unwrap(),
    ];
    let clear = |p: &Vec<u8>| {
        p.windows(12)
            .any(|w| w == b"par la radio" || w == b"relais.test:")
    };
    assert!(!plans.iter().any(clear), "ni clair ni adresse dans le plan");
    let sessions = plans.map(|p| RadioSession::new(p).unwrap());
    let [x, y] = &sessions;
    assert_ne!(x.advertises(), y.advertises());
    let (sender, seeker) = if x.advertises() { (x, y) } else { (y, x) };

    // Émission : un seul côté, dans la durée prévue.
    let at = now();
    let advert = sender.advert(at, 0xa7).unwrap();
    assert_eq!(advert.bytes.len(), 16);
    assert!((1..=120).contains(&advert.seconds_left));
    assert_eq!(advert.seconds_left, 120 - u32::try_from(at % 120).unwrap());
    let last = at + u64::from(radio_active_seconds());
    assert!(sender.advert(last, 0xa7).is_some());
    assert!(sender.advert(last + 600, 0xa7).is_none());
    assert!(seeker.advert(at, 0xa7).is_none());
    assert!(sender.wanted().is_empty());
    assert!(sender.recognise(advert.bytes.clone()).is_none());
    let same = |w: &Vec<u8>| w[..15] == advert.bytes[..15];
    assert_eq!(seeker.wanted().iter().filter(|w| same(w)).count(), 1);
    assert!(seeker.recognise(vec![0; 16]).is_none());
    let found = seeker.recognise(advert.bytes.clone()).unwrap();
    assert_eq!((found.slot, found.port), (advert.slot, 0xa7));
    assert!(seeker.exchange(200).is_err());

    let ends = [
        sender.exchange(advert.slot).unwrap(),
        seeker.exchange(found.slot).unwrap(),
    ];
    // Celui qui émet attend : il ne dit rien tant que l'autre n'a pas prouvé qu'il connaît le secret.
    let first = |s: &RadioSession| s.exchange(0).unwrap().step(vec![]).unwrap();
    assert!(matches!(first(sender), RadioStep::Read { .. }));
    assert!(matches!(first(seeker), RadioStep::Write { .. }));
    talk(&ends[0], &ends[1]);
    let bob_end = usize::from(x.advertises());
    let got = ends[bob_end].take_received().unwrap();
    let events = b.app.radio_receive(alice.clone(), got.clone()).unwrap();
    assert!(matches!(events[..], [MessengerEvent::Message { .. }]));
    assert_eq!(b.texts(&alice), ["par la radio"]);
    let bad = b.app.radio_receive(alice.clone(), got[..100].to_vec());
    assert!(matches!(bad, Err(MessengerError::InvalidInput)));

    // Le facteur dépose aussi l'original : aucun double, et la suite arrive.
    a.app.send_text(bob, "par le relais".into(), None).unwrap();
    a.run(60);
    b.run(60);
    b.app.poll().unwrap();
    assert_eq!(b.texts(&alice), ["par la radio", "par le relais"]);
}

#[test]
fn a_malformed_plan_is_refused() {
    for bad in [vec![], vec![0; 10], vec![1, 0, 1]] {
        assert!(matches!(
            RadioSession::new(bad),
            Err(MessengerError::InvalidInput)
        ));
    }
}

/// Retirer son accord prend effet aussitôt ici, et chez le contact à sa relève.
#[test]
fn withdrawing_the_agreement_works_on_both_sides() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, b, alice) = pair(&relay);
    a.app.allow_radio(bob.clone()).unwrap();
    b.app.poll().unwrap();
    b.app.allow_radio(alice.clone()).unwrap();
    a.app.poll().unwrap();
    assert_eq!(a.status(), RadioStatus::Agreed);
    a.app.forbid_radio(bob.clone()).unwrap();
    assert_eq!(a.status(), RadioStatus::Off);
    let refused = a.app.radio_plan(bob);
    assert!(matches!(refused, Err(MessengerError::NotReady)));
    b.app.poll().unwrap();
    assert_eq!(b.status(), RadioStatus::Off);
    let refused = b.app.radio_plan(alice);
    assert!(matches!(refused, Err(MessengerError::NotReady)));
}

/// La radio s'éteint seule après cinq minutes ; ce qui peut finir dans un journal ne montre rien.
#[test]
fn the_limit_is_five_minutes_and_debug_output_is_masked() {
    assert_eq!(radio_active_seconds(), 300);
    let advert = RadioAdvert {
        slot: 1,
        bytes: vec![171; 16],
        seconds_left: 9,
    };
    assert_eq!(format!("{advert:?}"), "RadioAdvert(<masqué>)");
    let step = RadioStep::Write { bytes: vec![171] };
    assert_eq!(format!("{step:?}"), "Write(<masqué>)");
}
