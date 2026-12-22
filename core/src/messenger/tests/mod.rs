//! Tests unitaires de la messagerie.

mod introductions;

use super::relay_ops::random_auth;
use super::state::{SendQueue, Spare, Upkeep};
use super::*;
use crate::handshake::Handshake;
use crate::message::{AttachmentInfo, AttachmentKind, Body, MessageId, VERSION};
use crate::secrets::QueueKey;
use crate::snapshot::{Reader, Writer};
use zeroize::Zeroizing;

fn upkeep_bytes(fill: impl FnOnce(&mut Writer)) -> zeroize::Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    for v in [1u64, 2, 3] {
        w.u64(v);
    }
    w.u8(0);
    fill(&mut w);
    w.finish().unwrap()
}

/// RT-19 : les messages repris sont relus à l'identique, et leur lecture est bornée (nombre,
/// taille) : un coffre corrompu est refusé, jamais une allocation démesurée.
#[test]
fn unsent_messages_round_trip_and_their_reading_is_bounded() {
    let mut u = Upkeep::new(1);
    u.unsent = vec![Zeroizing::new(vec![1u8; 10]), Zeroizing::new(vec![2u8; 3])];
    let mut w = Writer::new();
    u.write(&mut w).unwrap();
    let bytes = w.finish().unwrap();
    let back = Upkeep::read(&mut Reader::new(&bytes).unwrap()).unwrap();
    assert_eq!(back.unsent, u.unsent);

    let too_many = upkeep_bytes(|w| {
        w.len(MAX_UNSENT + 1).unwrap();
        for _ in 0..=MAX_UNSENT {
            w.bytes(&[1]).unwrap();
        }
    });
    let empty = upkeep_bytes(|w| {
        w.len(1).unwrap();
        w.bytes(&[]).unwrap();
    });
    let oversized = upkeep_bytes(|w| {
        w.len(1).unwrap();
        w.bytes(&vec![0u8; crate::queue::MAX_BLOB_PAYLOAD + 1])
            .unwrap();
    });
    for bad in [too_many, empty, oversized] {
        let r = Upkeep::read(&mut Reader::new(&bad).unwrap());
        assert!(matches!(r, Err(Error::Corrupted)));
    }
}

/// Lien qui enregistre toute commande : un message reçu ne doit en déclencher aucune.
#[derive(Default)]
struct Recorder(usize);

impl RelayLink for Recorder {
    fn request(&mut self, _: &RelayAddress, _: Command, _: Option<&AuthKey>) -> Result<Response> {
        self.0 = self.0.saturating_add(1);
        Ok(Response::Ok)
    }
}

fn queue_ids(n: u8) -> (RecvId, SendId) {
    (RecvId::from_bytes([n; 32]), SendId::from_bytes([n; 32]))
}

/// Conversation établie dont les files portent les identifiants `n` (réception) et `n + 1` (envoi).
fn ready_contact(n: u8) -> Contact {
    let relay = RelayAddress::new("relais.test:1").unwrap();
    let (recv_id, send_id) = queue_ids(n);
    let (_, their_send) = queue_ids(n.saturating_add(1));
    Contact {
        name: String::new(),
        bundle: None,
        stage: Stage::Ready,
        recv: RecvQueue {
            relay: relay.clone(),
            recv_id,
            send_id,
            auth: random_auth().unwrap(),
            key: QueueKey::random().unwrap(),
        },
        send: Some(SendQueue {
            relay,
            send_id: their_send,
            auth: random_auth().unwrap(),
            key: QueueKey::random().unwrap(),
        }),
        incoming: Vec::new(),
        ephemeral: 0,
        timer_open: false,
        last_seen: 0,
        warned: false,
        wake: None,
        wake_told: None,
        upkeep: Upkeep::new(0),
        step: None,
        fast: false,
        introduced_by: None,
    }
}

/// Alice (messagerie) a une conversation établie avec Bob (client libsignal nu, qui peut donc
/// chiffrer n'importe quel clair, comme un contact compromis).
fn established() -> (Messenger, ContactId, Client, ContactId) {
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Client::new(&Identity::generate().unwrap()).unwrap();
    let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    let bundle = alice.client.prekey_bundle().unwrap();
    bob.start_session(&a, &bundle).unwrap();
    let hello = AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Noise).unwrap();
    let w = bob.encrypt(&a, &hello.encode().unwrap()).unwrap();
    alice.client.decrypt(&b, &w).unwrap();
    alice.contacts.insert(b.clone(), ready_contact(1));
    (alice, b, bob, a)
}

/// Lien de relais complaisant sauf pour les dépôts, tous refusés ; compte les créations de file.
#[derive(Default)]
struct RefusingSends {
    news: usize,
    dels: usize,
    accept_sends: bool,
}

impl RelayLink for RefusingSends {
    fn request(
        &mut self,
        _: &RelayAddress,
        command: Command,
        _: Option<&AuthKey>,
    ) -> Result<Response> {
        Ok(match command {
            Command::New { .. } => {
                self.news = self.news.saturating_add(1);
                let (recv_id, send_id) =
                    queue_ids(u8::try_from(self.news).unwrap().saturating_add(100));
                Response::Ids { recv_id, send_id }
            }
            Command::Send { .. } if !self.accept_sends => {
                Response::Err(pm_proto::ErrorCode::Refused)
            }
            Command::Del { .. } => {
                self.dels = self.dels.saturating_add(1);
                Response::Ok
            }
            _ => Response::Ok,
        })
    }
}

/// Relecture indépendante, M3 : un contact dont la file refuse nos dépôts ne peut pas nous faire
/// créer une file (preuve de travail comprise) à chaque `Renew` : la limite d'une demande par jour
/// compte les tentatives, pas seulement les réussites.
#[test]
fn m3_renew_requests_are_rate_limited_even_when_they_fail() {
    let (mut alice, b, mut bob, a) = established();
    let mut link = RefusingSends::default();
    let mut events = Vec::new();
    for _ in 0..10 {
        let wire = bob
            .encrypt(&a, &Handshake::Renew.encode().unwrap())
            .unwrap();
        let _ = alice.process(&mut link, &b, &wire, 1_000, &mut events);
    }
    assert!(link.news <= 1, "{} files créées", link.news);
}

/// Lien dont l'enregistrement de l'état est compté, et peut échouer.
#[derive(Default)]
struct Saving {
    saved: usize,
    broken: bool,
}

impl RelayLink for Saving {
    fn request(&mut self, _: &RelayAddress, _: Command, _: Option<&AuthKey>) -> Result<Response> {
        Ok(Response::Ok)
    }

    fn checkpoint(&mut self, _: &Messenger) -> Result<()> {
        if self.broken {
            return Err(Error::Storage);
        }
        self.saved = self.saved.saturating_add(1);
        Ok(())
    }
}

/// Relecture indépendante, M1 : un `Move`, un « prêt » ou la fin d'une poignée de main changent
/// l'état de la conversation. Cet état est enregistré avant que le blob soit acquitté ; si
/// l'enregistrement échoue, l'erreur remonte et le blob n'est pas acquitté (il sera relu).
#[test]
fn m1_state_changing_messages_are_saved_before_they_are_acknowledged() {
    let moved = || Handshake::Move {
        relay: RelayAddress::new("ailleurs.test:1").unwrap(),
        send_id: queue_ids(50).1,
        queue_key: QueueKey::random().unwrap(),
        sender_seed: Zeroizing::new([3; 32]),
        seq: 1,
    };
    let text = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("x".into()),
    )
    .unwrap()
    .encode()
    .unwrap()
    .to_vec();
    let cases: [(Stage, Vec<u8>); 3] = [
        (Stage::Ready, moved().encode().unwrap().to_vec()),
        (
            Stage::AwaitingReady,
            Handshake::Ready.encode().unwrap().to_vec(),
        ),
        (Stage::AwaitingReady, text),
    ];
    for broken in [false, true] {
        for (stage, plain) in &cases {
            let (mut alice, b, mut bob, a) = established();
            alice.contacts.get_mut(&b).unwrap().stage = *stage;
            let wire = bob.encrypt(&a, plain).unwrap();
            let mut link = Saving {
                broken,
                ..Default::default()
            };
            let got = alice.process(&mut link, &b, &wire, 0, &mut Vec::new());
            if broken {
                assert!(matches!(got, Err(Error::Storage)));
            } else {
                assert!(got.is_ok());
                assert!(link.saved >= 1, "état non enregistré");
            }
        }
    }
}

/// Relecture indépendante, M4 : tant que l'ancienne file est encore relevée (délai de grâce), un
/// second remplacement volontaire ne la détruit pas — le contact y écrit peut-être encore.
#[test]
fn m4_a_second_replacement_during_grace_keeps_the_retiring_queue() {
    let (mut alice, b, _bob, _a) = established();
    let mut link = RefusingSends {
        accept_sends: true,
        ..Default::default()
    };
    let first = alice.contacts[&b].recv.recv_id;
    assert!(matches!(
        alice.replace_recv(&mut link, &b, Some(10)),
        Ok(true)
    ));
    let second = alice.contacts[&b].recv.recv_id;
    assert!(matches!(
        alice.replace_recv(&mut link, &b, Some(20)),
        Ok(false)
    ));
    let c = &alice.contacts[&b];
    assert!(c.recv.recv_id == second, "file courante inchangée");
    assert!(
        c.upkeep
            .retiring
            .as_ref()
            .is_some_and(|(q, _)| q.recv_id == first)
    );
    assert_eq!((link.news, link.dels), (1, 0));
}

/// Relecture indépendante, M5 : un message ordinaire du contact prouve qu'il a fini la poignée de
/// main. Si son « prêt » s'est perdu (ou la confirmation du nôtre), la conversation s'établit quand
/// même et le message n'est pas jeté.
#[test]
fn m5_an_application_message_completes_an_unfinished_handshake() {
    for stage in [Stage::AwaitingReady, Stage::Accepting, Stage::Finishing] {
        let (mut alice, b, mut bob, a) = established();
        alice.contacts.get_mut(&b).unwrap().stage = stage;
        let text = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Text("x".into()),
        )
        .unwrap();
        let wire = bob.encrypt(&a, &text.encode().unwrap()).unwrap();
        let mut events = Vec::new();
        let got = alice.process(&mut Recorder::default(), &b, &wire, 0, &mut events);
        assert!(matches!(got, Ok(Some(Event::Message { .. }))));
        assert_eq!(events, vec![Event::ContactConnected { contact: b.clone() }]);
        assert!(alice.contacts[&b].stage == Stage::Ready);
    }
}

/// Relecture indépendante, M2 : un contact qui annonce pour sa nouvelle file l'identifiant de
/// dépôt d'un autre contact est ignoré, et la table confiée au facteur ne contient jamais de
/// doublon (le facteur refuserait la table entière).
#[test]
fn m2_duplicate_queue_identifiers_never_reach_the_courier_table() {
    let (mut alice, b, mut bob, a) = established();
    alice
        .contacts
        .insert(ContactId::random().unwrap(), ready_contact(7));
    let stolen = queue_ids(8).1;
    let moved = Handshake::Move {
        relay: RelayAddress::new("ailleurs.test:1").unwrap(),
        send_id: stolen,
        queue_key: QueueKey::random().unwrap(),
        sender_seed: Zeroizing::new([3; 32]),
        seq: 1,
    };
    let wire = bob.encrypt(&a, &moved.encode().unwrap()).unwrap();
    let mut events = Vec::new();
    let _ = alice.process(&mut Recorder::default(), &b, &wire, 0, &mut events);
    assert_ne!(alice.contacts[&b].send.as_ref().unwrap().send_id, stolen);
    // Même si un doublon existait (relais qui rend deux fois le même identifiant de lecture),
    // la table reste acceptable.
    let mut twin = ready_contact(1);
    twin.send = None;
    alice.contacts.insert(ContactId::random().unwrap(), twin);
    let table = alice.courier_table(crate::courier::Mode::Discreet);
    let bytes = pm_courier::Request::SetTable(table).encode().unwrap();
    assert!(pm_courier::Request::decode(&bytes).is_ok(), "table refusée");
}

/// Le facteur ne reçoit que relais, identifiants et graines d'authentification : aucune clé de file
/// (il ne peut ni lire ni fabriquer un vrai message).
#[test]
fn courier_table_holds_seeds_but_no_queue_key() {
    let (alice, b, _bob, _a) = established();
    let table = alice.courier_table(crate::courier::Mode::Discreet);
    assert_eq!((table.recv.len(), table.send.len()), (1, 1));
    let bytes = pm_courier::Request::SetTable(table).encode().unwrap();
    let c = &alice.contacts[&b];
    let send = c.send.as_ref().unwrap();
    for key in [c.recv.key.expose(), send.key.expose()] {
        assert!(
            !bytes.windows(key.len()).any(|w| w == key),
            "clé de file transmise"
        );
    }
    for seed in [c.recv.auth.expose(), send.auth.expose()] {
        assert!(bytes.windows(seed.len()).any(|w| w == seed));
    }
}

/// Rythme par conversation : seules les files de la conversation réglée sur Rapide portent la marque,
/// le réglage survit à l'enregistrement, et il n'envoie rien.
#[test]
fn a_fast_conversation_marks_only_its_own_queues_and_is_saved() {
    let identity = Identity::generate().unwrap();
    let mut alice = Messenger::new(&identity).unwrap();
    let (b, other) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    alice.contacts.insert(b.clone(), ready_contact(1));
    alice.contacts.insert(other, ready_contact(5));
    assert!(!alice.is_fast(&b).unwrap());
    let before = alice.courier_table(crate::courier::Mode::Discreet);
    assert!(
        before.recv.iter().all(|e| !e.fast)
            && before
                .send
                .iter()
                .all(|e| e.pace == pm_courier::Pace::General)
    );
    alice.set_fast(&b, true).unwrap();
    let table = alice.courier_table(crate::courier::Mode::Discreet);
    let c = &alice.contacts[&b];
    let (recv_id, send_id) = (c.recv.recv_id, c.send.as_ref().unwrap().send_id);
    assert_eq!((table.recv.len(), table.send.len()), (2, 2));
    for e in &table.recv {
        assert_eq!(
            e.fast,
            e.recv_id == recv_id,
            "file d'une autre conversation"
        );
    }
    for e in &table.send {
        assert_eq!(
            e.pace == pm_courier::Pace::Fast,
            e.send_id == send_id,
            "file d'une autre conversation"
        );
    }
    assert_eq!(table.mode, crate::courier::Mode::Discreet);
    // Enregistré dans le coffre, et réversible.
    let back = Messenger::restore(&identity, &alice.snapshot().unwrap()).unwrap();
    assert!(back.is_fast(&b).unwrap());
    alice.set_fast(&b, false).unwrap();
    let table = alice.courier_table(crate::courier::Mode::Discreet);
    assert!(
        table.recv.iter().all(|e| !e.fast)
            && table
                .send
                .iter()
                .all(|e| e.pace == pm_courier::Pace::General)
    );
    assert!(matches!(
        alice.set_fast(&ContactId::random().unwrap(), true),
        Err(Error::NotFound)
    ));
}

/// Règle A3 : liste fermée de types, version stricte ; type inconnu, champ en trop ou mauvaise
/// version = rejeté sans réponse (aucun événement, aucune commande vers le relais).
#[test]
fn unknown_or_malformed_messages_are_dropped_without_response() {
    let (mut alice, b, mut bob, a) = established();
    let valid = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("x".into()),
    )
    .unwrap()
    .encode()
    .unwrap()
    .to_vec();
    let mut variants: Vec<Vec<u8>> = Vec::new();
    for (i, v) in [
        (0usize, VERSION.wrapping_add(1)),
        (0, 0),
        (1, 0),
        (1, 2),
        (1, 11),
        (1, 0xff),
        (3, 1),
    ] {
        let mut m = valid.clone();
        if let Some(byte) = m.get_mut(i) {
            *byte = v;
        }
        variants.push(m);
    }
    // Champ en trop : octet non nul dans le bourrage, ou message plus long / plus court.
    let mut extra = valid.clone();
    if let Some(last) = extra.last_mut() {
        *last = 1;
    }
    variants.push(extra);
    let mut longer = valid.clone();
    longer.push(0);
    variants.push(longer);
    variants.push(
        valid
            .get(..valid.len().saturating_sub(1))
            .unwrap_or_default()
            .to_vec(),
    );
    variants.push(Vec::new());
    // Étapes de poignée de main hors de leur étape : ignorées.
    variants.push(Handshake::Ready.encode().unwrap().to_vec());
    variants.push(
        Handshake::Accept {
            sender_pub: [7; pm_proto::PUB_LEN],
        }
        .encode()
        .unwrap()
        .to_vec(),
    );
    variants.push(
        Handshake::Request {
            relay: RelayAddress::new("ailleurs.test:1").unwrap(),
            send_id: SendId::from_bytes([9; 32]),
            queue_key: QueueKey::random().unwrap(),
            sender_pub: [8; pm_proto::PUB_LEN],
        }
        .encode()
        .unwrap()
        .to_vec(),
    );

    let mut link = Recorder::default();
    for plain in &variants {
        let wire = bob.encrypt(&a, plain).unwrap();
        assert!(matches!(
            alice.process(&mut link, &b, &wire, 0, &mut Vec::new()),
            Ok(None)
        ));
    }
    assert_eq!(link.0, 0);
    // La conversation n'a pas changé d'état et reste utilisable.
    let wire = bob.encrypt(&a, &valid).unwrap();
    assert!(matches!(
        alice.process(&mut link, &b, &wire, 0, &mut Vec::new()),
        Ok(Some(Event::Message { .. }))
    ));
    assert_eq!(link.0, 0);
    assert!(
        alice
            .contacts
            .get(&b)
            .is_some_and(|c| c.stage == Stage::Ready)
    );
}

/// Relecture indépendante, G6 : une annonce qui porte un numéro déjà suivi ne change plus rien, même si
/// elle désigne une autre file ; la suivante est prise.
#[test]
fn g6_a_move_with_a_number_already_seen_is_ignored() {
    let (mut alice, b, mut bob, a) = established();
    for (n, seq, expected) in [(50, 1, 50), (51, 1, 50), (52, 2, 52)] {
        let moved = Handshake::Move {
            relay: RelayAddress::new("ailleurs.test:1").unwrap(),
            send_id: queue_ids(n).1,
            queue_key: QueueKey::random().unwrap(),
            sender_seed: Zeroizing::new([3; 32]),
            seq,
        };
        let wire = bob.encrypt(&a, &moved.encode().unwrap()).unwrap();
        alice
            .process(&mut Saving::default(), &b, &wire, 0, &mut Vec::new())
            .unwrap();
        let current = alice.contacts[&b].send.as_ref().unwrap().send_id;
        assert!(current == queue_ids(expected).1, "file {n}, numéro {seq}");
    }
}

/// Numéro des annonces `Move` (G6) : croissant depuis 1, jamais repris à zéro une fois épuisé.
#[test]
fn g6_move_numbers_grow_and_never_wrap() {
    let (mut alice, b, _bob, _a) = established();
    for expected in 1..=3 {
        assert_eq!(alice.next_move_seq(&b), Some(expected));
    }
    alice.contacts.get_mut(&b).unwrap().upkeep.move_sent = u16::MAX - 1;
    assert_eq!(alice.next_move_seq(&b), Some(u16::MAX));
    assert_eq!(alice.next_move_seq(&b), None);
    assert_eq!(alice.next_move_seq(&ContactId::random().unwrap()), None);
}

/// Une réserve prête n'est adoptée pendant le délai de grâce de l'ancienne file que si la file courante
/// a disparu : sinon l'ancienne, où le contact écrit peut-être encore, ne serait plus relevée.
#[test]
fn a_ready_spare_waits_for_the_grace_period_unless_the_queue_is_lost() {
    for lost in [false, true] {
        let (mut alice, b, _bob, _a) = established();
        let mut link = RefusingSends {
            accept_sends: true,
            ..Default::default()
        };
        let first = alice.contacts[&b].recv.recv_id;
        assert!(matches!(
            alice.replace_recv(&mut link, &b, Some(10)),
            Ok(true)
        ));
        let second = alice.contacts[&b].recv.recv_id;
        let auth = random_auth().unwrap();
        let (recv_id, send_id) = queue_ids(60);
        let ready = [pm_courier::SpareIds {
            recipient_pub: auth.key().public(),
            recv_id,
            send_id,
        }];
        let c = alice.contacts.get_mut(&b).unwrap();
        c.upkeep.recv_lost = lost;
        c.upkeep.spare = Some(Spare {
            relay: RelayAddress::new("ailleurs.test:1").unwrap(),
            auth,
            sender: random_auth().unwrap(),
            urgent: true,
        });
        alice.renew_with_spare(&mut link, &b, &ready, 20);
        let c = &alice.contacts[&b];
        let expected = if lost { recv_id } else { second };
        assert!(c.recv.recv_id == expected, "file perdue : {lost}");
        assert_eq!(c.upkeep.spare.is_none(), lost);
        assert!(!c.upkeep.recv_lost);
        let retiring = &c.upkeep.retiring.as_ref().unwrap().0;
        assert!(retiring.recv_id == first, "l'ancienne reste relevée");
    }
}

/// M7 : la réserve urgente évite le relais du contact **et** celui de la file à remplacer, dès qu'un
/// troisième existe.
#[test]
fn m7_an_urgent_spare_avoids_both_relays_in_use() {
    let (mut alice, ..) = established();
    let named = |n: &str| RelayAddress::new(n).unwrap();
    let (send, current, third) = (
        named("un.test:1"),
        named("deux.test:1"),
        named("trois.test:1"),
    );
    alice.relays = vec![send.clone(), current.clone(), third.clone()];
    for _ in 0..20 {
        assert!(alice.spare_relay(&send, &current) == third);
    }
}

/// Nom de la personne qui a présenté un contact : la longueur maximale exacte est relue, un octet de
/// plus est refusé.
#[test]
fn the_saved_introducer_name_is_bounded_exactly() {
    for (extra, accepted) in [(0, true), (1, false)] {
        let mut contact = ready_contact(1);
        let name = "x".repeat(MAX_NAME_LEN.saturating_add(extra));
        contact.introduced_by = Some(name.clone());
        let mut w = Writer::new();
        contact.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        match Contact::read(&mut Reader::new(&bytes).unwrap()) {
            Ok(back) => assert!(accepted && back.introduced_by == Some(name)),
            Err(e) => assert!(!accepted && matches!(e, Error::Corrupted)),
        }
    }
}

/// Relit un contact enregistré : `Some` s'il est accepté, `None` s'il est refusé comme corrompu.
fn reread(contact: &Contact) -> Option<Contact> {
    let mut w = Writer::new();
    contact.write(&mut w).unwrap();
    let bytes = w.finish().unwrap();
    match Contact::read(&mut Reader::new(&bytes).unwrap()) {
        Ok(back) => Some(back),
        Err(e) => {
            assert!(matches!(e, Error::Corrupted));
            None
        }
    }
}

/// Nom d'un contact et nombre de pièces jointes en cours : la limite exacte est relue, une unité de
/// plus est refusée.
#[test]
fn the_saved_contact_is_bounded_exactly() {
    for (extra, accepted) in [(0, true), (1, false)] {
        let mut named = ready_contact(1);
        named.name = "x".repeat(MAX_NAME_LEN.saturating_add(extra));
        let back = reread(&named);
        assert_eq!(back.is_some(), accepted, "nom, dépassement {extra}");
        assert!(back.is_none_or(|b| b.name == named.name));

        let mut receiving = ready_contact(1);
        let info = AttachmentInfo::new(AttachmentKind::Image, 10, "image/jpeg", None).unwrap();
        for _ in 0..MAX_INCOMING_ATTACHMENTS.saturating_add(extra) {
            let id = MessageId::random().unwrap();
            receiving.incoming.push(super::state::Incoming {
                header: AppMessage::new(id, None, 0, Body::Attachment(info.clone())).unwrap(),
                info: info.clone(),
                next: 0,
                data: Vec::new(),
            });
        }
        let back = reread(&receiving);
        assert_eq!(back.is_some(), accepted, "pièces, dépassement {extra}");
        assert!(back.is_none_or(|b| b.incoming.len() == MAX_INCOMING_ATTACHMENTS));
    }
}

/// Le type annoncé vient du contenu, jamais de l'appelant ; un PNG reste un PNG.
#[test]
fn the_announced_type_of_a_photo_comes_from_its_content() {
    for (data, mime) in [
        (
            &include_bytes!("../../../tests/fixtures/meta.png")[..],
            "image/png",
        ),
        (
            &include_bytes!("../../../tests/fixtures/gps.jpg")[..],
            "image/jpeg",
        ),
    ] {
        let out = OutgoingAttachment {
            kind: AttachmentKind::Image,
            mime: "faux/type",
            reply_to: None,
            name: None,
            data,
            view_once: false,
        };
        let (sent, _) = super::sending::prepare_attachment(&out, 0).unwrap();
        let Body::Attachment(info) = sent.header.body() else {
            panic!()
        };
        assert_eq!(info.mime(), mime);
    }
}

/// Des envois jamais terminés n'occupent qu'une place bornée, et c'est celui qui en prend le plus qui
/// perd, pas les autres.
#[test]
fn unfinished_attachments_are_bounded_and_the_greediest_contact_pays() {
    let begin = |m: &mut Messenger, c: &ContactId, len: u32, blocks: u16| {
        let id = MessageId::random().unwrap();
        let info = AttachmentInfo::new(AttachmentKind::File, len, "a/b", None).unwrap();
        let head = AppMessage::new(id, None, 0, Body::Attachment(info)).unwrap();
        assert!(m.on_attachment_part(c, head).is_none());
        for index in 0..blocks {
            let body = Body::Chunk {
                attachment: id,
                index,
                data: vec![1; crate::message::CHUNK_LEN],
            };
            let part = AppMessage::new(MessageId::random().unwrap(), None, 0, body).unwrap();
            assert!(m.on_attachment_part(c, part).is_none());
        }
    };
    let held = |m: &Messenger, c: &ContactId| -> usize {
        m.contacts[c].incoming.iter().map(|i| i.data.len()).sum()
    };
    let mut m = Messenger::new(&crate::secrets::Identity::generate().unwrap()).unwrap();
    let ids: Vec<ContactId> = (1..=3).map(|n| ContactId::from_bytes([n; 16])).collect();
    for id in &ids {
        m.contacts.insert(id.clone(), ready_contact(1));
    }
    let blocks = |len: usize| u16::try_from(len / crate::message::CHUNK_LEN).unwrap();
    let whole = 1024 * 1024;
    let len = u32::try_from(whole).unwrap();
    begin(&mut m, &ids[0], len, blocks(200_000));
    let modest = held(&m, &ids[0]);
    for _ in 0..2 {
        begin(&mut m, &ids[1], len, blocks(whole) - 1);
        begin(&mut m, &ids[2], len, blocks(whole) - 1);
    }
    let total: usize = ids.iter().map(|c| held(&m, c)).sum();
    assert!(total <= super::MAX_INCOMING_BYTES);
    assert!(total > super::MAX_INCOMING_BYTES / 2, "borne trop sévère");
    assert_eq!(held(&m, &ids[0]), modest);
}
