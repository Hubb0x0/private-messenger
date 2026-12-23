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

use pm_courier::Request;
use pm_ffi::{
    AttachmentType, Content, CourierChannel, CourierMode, CourierService, InProcessRelay,
    MessengerError, MessengerEvent, PrivateMessenger,
};
use pm_proto::Command;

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
    /// Le processus est tué quand l'application reprend les messages d'une file remplacée.
    dies_on_take: Mutex<Option<Dies>>,
    /// La réponse du relais au prochain dépôt direct se perd : il a pourtant réussi.
    loses_deposit_answer: AtomicBool,
    clock: AtomicU64,
}

/// Moment de l'arrêt pendant une reprise de messages.
#[derive(Clone, Copy, Debug)]
enum Dies {
    /// Avant d'avoir traité la demande.
    Before,
    /// Une fois la demande traitée et écrite : la réponse ne revient pas.
    After,
    /// À la deuxième demande : une partie des messages est déjà rendue.
    Halfway,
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
        if matches!(Request::decode(&request), Ok(Request::TakePending { .. })) {
            let mut dies = p.dies_on_take.lock().unwrap();
            match *dies {
                None => {}
                Some(Dies::Halfway) => *dies = Some(Dies::Before),
                Some(Dies::Before) => {
                    *dies = None;
                    p.kill();
                    return Err(MessengerError::Network);
                }
                Some(Dies::After) => {
                    *dies = None;
                    p.service().handle(request, now)?;
                    p.persist();
                    p.kill();
                    return Err(MessengerError::Network);
                }
            }
        }
        let service = p.service();
        let deposit = matches!(
            Request::decode(&request),
            Ok(Request::Submit { signed, .. }) if matches!(signed.command(), Command::Send { .. })
        );
        let answer = service.handle(request, now)?;
        if deposit && p.loses_deposit_answer.swap(false, Ordering::SeqCst) {
            return Err(MessengerError::Network);
        }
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
            dies_on_take: Mutex::new(None),
            loses_deposit_answer: AtomicBool::new(false),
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

    fn group_texts(&self, group: &str) -> Vec<String> {
        let history = self.app.group_history(group.to_owned()).unwrap();
        history
            .into_iter()
            .filter_map(|m| match m.message.content {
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

/// Deux téléphones en conversation, dans un groupe créé par le premier.
fn group_pair(relay: &Arc<InProcessRelay>) -> (Phone, String, Phone, String, String) {
    let (a, bob, b, alice) = pair(relay);
    b.app
        .share_group_key(alice.clone(), RELAY.into(), "Bob".into())
        .unwrap();
    deliver(&b, &a);
    let g = a.app.create_group(RELAY.into(), "Alice".into()).unwrap();
    a.app.add_member(g.clone(), bob.clone()).unwrap();
    b.app.poll().unwrap();
    a.sync();
    b.sync();
    (a, bob, b, alice, g)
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
    let (mut a, _, b, _, g) = group_pair(&relay);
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

/// Un coffre créé par une version précédente (instantané 13, ou 14 avec une photo de groupe encore gardée ; un
/// contact, un groupe et un message) s'ouvre toujours, et se rouvre après un enregistrement au nouveau format.
#[test]
fn rt38_vaults_from_previous_versions_still_open() {
    let relay = InProcessRelay::new().unwrap();
    for (version, kept) in [("vault-v13", false), ("vault-v14", true)] {
        let mut a = Phone::new(&relay);
        let old = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(version);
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
            assert_eq!(a.app.has_unsent().unwrap(), kept);
            a.app.set_rotation(Some(7)).unwrap();
        }
    }
}

/// RT-39 : un texte de groupe écrit hors ligne est envoyé, une fois. Avant, il était gardé pour plus tard et
/// une erreur s'affichait : l'utilisateur le renvoyait, et le groupe le recevait deux fois.
#[test]
fn rt39_an_offline_group_text_is_accepted_and_arrives_once() {
    let relay = InProcessRelay::new().unwrap();
    let (mut a, _, b, _, g) = group_pair(&relay);
    relay.set_reachable(false);
    a.app
        .send_group_text(g.clone(), "hors ligne".into(), None)
        .expect("gardé, pas refusé");
    assert_eq!(a.group_texts(&g), ["hors ligne"]);
    assert!(a.app.has_unsent().unwrap(), "annoncé comme en attente");
    a.reopen();
    assert!(a.app.has_unsent().unwrap(), "encore là après un arrêt");
    relay.set_reachable(true);
    a.app.poll().unwrap();
    a.app.poll().unwrap();
    assert!(!a.app.has_unsent().unwrap());
    deliver(&a, &b);
    assert_eq!(b.group_texts(&g), ["hors ligne"]);
    assert_eq!(a.group_texts(&g), ["hors ligne"]);
}

/// RT-39 : un texte refusé (trop attendent déjà) n'apparaît pas dans l'historique.
#[test]
fn rt39_a_refused_group_text_is_not_shown() {
    let relay = InProcessRelay::new().unwrap();
    let (a, _, _b, _, g) = group_pair(&relay);
    relay.set_reachable(false);
    // De longs textes : plusieurs blocs chacun, la borne vient vite.
    let long = "x".repeat(3_000);
    let mut accepted = 0;
    let refused = loop {
        match a.app.send_group_text(g.clone(), long.clone(), None) {
            Ok(_) => accepted += 1,
            Err(e) => break e,
        }
        assert!(accepted <= 256);
    };
    assert!(
        matches!(refused, MessengerError::TooManyPending),
        "{refused:?}"
    );
    assert!(accepted > 1);
    assert_eq!(a.group_texts(&g).len(), accepted);
}

/// RT-39 : le dépôt réussit mais la réponse se perd, puis l'application est tuée. Le même message repart ; le
/// groupe ne le voit qu'une fois.
#[test]
fn rt39_a_group_text_deposited_twice_is_seen_once() {
    let relay = InProcessRelay::new().unwrap();
    let (mut a, _, b, _, g) = group_pair(&relay);
    a.courier.loses_deposit_answer.store(true, Ordering::SeqCst);
    a.app
        .send_group_text(g.clone(), "une fois".into(), None)
        .unwrap();
    assert!(!a.courier.loses_deposit_answer.load(Ordering::SeqCst));
    a.reopen();
    assert_eq!(a.group_texts(&g), ["une fois"]);
    assert!(a.app.has_unsent().unwrap());
    a.app.poll().unwrap();
    deliver(&a, &b);
    assert_eq!(b.group_texts(&g), ["une fois"]);
}

/// Bob change de file ; le facteur d'Alice a relevé l'annonce mais son application ne l'a pas encore lue, et
/// `texts` attendent chez lui pour l'ancienne file.
fn moved_with_pending(
    relay: &Arc<InProcessRelay>,
    texts: &[String],
) -> (Phone, String, Phone, String) {
    let (a, bob, b, alice) = pair(relay);
    assert_eq!(b.app.renew_all_queues().unwrap(), 1);
    b.sync();
    b.courier.run(120);
    // Les envois factices de Bob sont relevés avant son annonce, qui sinon attendrait derrière eux.
    a.courier.run(180);
    a.app.poll().unwrap();
    b.app.maintain().unwrap();
    b.sync();
    while b.courier.service().pending_len().unwrap() > 0 {
        b.courier.run(5);
    }
    a.courier.run(60);
    for text in texts {
        a.app.send_text(bob.clone(), text.clone(), None).unwrap();
    }
    assert_eq!(
        usize::try_from(a.courier.service().pending_len().unwrap()).unwrap(),
        texts.len()
    );
    (a, bob, b, alice)
}

/// RT-40 (L4) : le facteur est tué pendant que l'application reprend les messages d'une file que le contact
/// vient de remplacer. Aucun n'est perdu, aucun n'est vu deux fois, même si l'application est tuée ensuite.
#[test]
fn rt40_a_courier_killed_during_a_queue_change_loses_nothing() {
    std::thread::scope(|threads| {
        for dies in [Dies::Before, Dies::After, Dies::Halfway] {
            for app_killed in [false, true] {
                threads.spawn(move || killed_during_a_queue_change(dies, app_killed));
            }
        }
    });
}

fn killed_during_a_queue_change(dies: Dies, app_killed: bool) {
    // Plus d'un lot (`MAX_TAKEN`) : la reprise peut être coupée au milieu.
    let texts: Vec<String> = (10..50).map(|n| format!("texte {n}")).collect();
    let relay = InProcessRelay::new().unwrap();
    let (mut a, bob, b, alice) = moved_with_pending(&relay, &texts);
    *a.courier.dies_on_take.lock().unwrap() = Some(dies);
    // La relève s'interrompt : le facteur vient de disparaître.
    let _ = a.app.poll();
    assert!(a.courier.dies_on_take.lock().unwrap().is_none());
    if app_killed {
        a.reopen();
    }
    a.sync();
    a.app.poll().unwrap();
    a.sync();
    deliver(&a, &b);
    b.app.poll().unwrap();
    let mut got = b.texts(&alice);
    got.sort();
    assert_eq!(got, texts, "{dies:?}, application tuée : {app_killed}");
    assert_eq!(a.texts(&bob).len(), texts.len());
}

/// RT-40 : contact supprimé alors que l'ancienne file attend encore d'être reprise : rien ne reste chez le
/// facteur.
#[test]
fn rt40_a_deleted_contact_leaves_nothing_in_the_replaced_queue() {
    let relay = InProcessRelay::new().unwrap();
    let (a, bob, _b, _) = moved_with_pending(&relay, &["secret".to_owned()]);
    *a.courier.dies_on_take.lock().unwrap() = Some(Dies::Before);
    let _ = a.app.poll();
    a.sync();
    a.app.delete_contact(bob).unwrap();
    a.sync();
    assert_eq!(a.courier.service().pending_len().unwrap(), 0);
}
