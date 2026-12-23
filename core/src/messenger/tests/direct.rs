//! Mode direct (partie 2, module 4) : lecture de l'état et comportement d'un lien qui l'ignore.

use super::super::direct::{Direct, DirectState};
use super::*;
use crate::queue::MAX_BLOB_PAYLOAD;
use crate::secrets::AuthSeed;

fn queue(n: u8) -> SendQueue {
    SendQueue {
        relay: RelayAddress::new("contact.onion:5223").unwrap(),
        send_id: SendId::from_bytes([n; 32]),
        auth: AuthSeed::from_bytes(&[n; 32]),
        key: QueueKey::random().unwrap(),
    }
}

/// État avec, ou sans, la boîte `theirs` du contact et des messages retenus de ces longueurs.
fn state(theirs: Option<u8>, held: &[usize]) -> Result<Direct> {
    let mut w = Writer::new();
    w.bool(false);
    w.bool(false);
    w.bool(theirs.is_some());
    if let Some(n) = theirs {
        queue(n).write(&mut w).unwrap();
    }
    w.bool(true);
    w.len(held.len()).unwrap();
    for n in held {
        w.bytes(&vec![1; *n]).unwrap();
    }
    w.u16(1);
    w.u16(1);
    let bytes = w.finish().unwrap();
    let mut r = Reader::new(&bytes).unwrap();
    Direct::read(&mut r)
}

/// Un coffre corrompu est refusé : ni liste sans fin, ni message vide ou plus grand qu'un blob.
#[test]
fn held_messages_are_bounded() {
    assert!(state(None, &[]).is_ok());
    assert!(state(None, &[1, MAX_BLOB_PAYLOAD]).is_ok());
    assert!(state(None, &[0]).is_err());
    assert!(state(None, &[MAX_BLOB_PAYLOAD + 1]).is_err());
    assert!(state(None, &[1; MAX_UNSENT]).is_ok());
    assert!(state(None, &[1; MAX_UNSENT + 1]).is_err());
}

/// La boîte d'un contact est reconnue : un autre contact ne peut pas annoncer la même.
#[test]
fn a_box_already_used_is_recognised() {
    let d = state(Some(4), &[]).unwrap();
    assert!(d.uses(&SendId::from_bytes([4; 32])));
    assert!(!d.uses(&SendId::from_bytes([5; 32])));
    assert!(!state(None, &[]).unwrap().uses(&SendId::from_bytes([4; 32])));
}

/// Un lien qui ne connaît pas le mode direct refuse, au lieu de faire croire que le message est parti.
#[test]
fn a_link_without_direct_mode_never_pretends() {
    struct Plain;
    impl RelayLink for Plain {
        fn request(
            &mut self,
            _: &RelayAddress,
            _: Command,
            _: Option<&AuthKey>,
        ) -> Result<Response> {
            Err(Error::Network)
        }
    }
    let id = SendId::from_bytes([1; 32]);
    let blob = pm_proto::Blob::from_bytes(&[0; pm_proto::BLOB_LEN]).unwrap();
    let sent = Plain.deposit_direct(&id, blob);
    assert!(matches!(sent, Err(Error::Network)));
    let address = Plain.host_address(&[1; 32]);
    assert!(matches!(address, Err(Error::InvalidParams)));
    assert!(matches!(Plain.pending(&id), Ok(0)));
}

/// Lien sans réseau : boîtes vides, `pending` blobs repris au facteur, enregistrements comptés.
#[derive(Default)]
struct Local {
    pending: Vec<pm_proto::Blob>,
    saved: usize,
}

impl RelayLink for Local {
    fn request(&mut self, _: &RelayAddress, _: Command, _: Option<&AuthKey>) -> Result<Response> {
        Err(Error::Network)
    }

    fn checkpoint(&mut self, _: &Messenger) -> Result<()> {
        self.saved = self.saved.saturating_add(1);
        Ok(())
    }

    fn take_pending(&mut self, _: &SendId) -> Result<Vec<pm_proto::Blob>> {
        Ok(std::mem::take(&mut self.pending))
    }

    fn collect(&mut self, _: RecvId, _: Option<pm_proto::BlobId>) -> Result<Response> {
        Ok(Response::Empty)
    }
}

fn offer(relay: &str, box_id: u8, seq: u16) -> Handshake {
    Handshake::Direct {
        relay: RelayAddress::new(relay).unwrap(),
        send_id: SendId::from_bytes([box_id; 32]),
        queue_key: QueueKey::random().unwrap(),
        sender_seed: Zeroizing::new([3; 32]),
        seq,
    }
}

const PHONE: &str = "contact.onion:5223";

/// Une proposition n'est retenue que d'une conversation établie, vers un téléphone (adresse onion).
#[test]
fn an_offer_needs_a_ready_conversation_and_an_onion_address() {
    for (stage, relay, kept) in [
        (Stage::Ready, PHONE, true),
        (Stage::Ready, "relais.test:5223", false),
        (Stage::AwaitingReady, PHONE, false),
    ] {
        let (mut alice, b, mut bob, a) = established();
        alice.contacts.get_mut(&b).unwrap().stage = stage;
        let wire = bob
            .encrypt(&a, &offer(relay, 60, 1).encode().unwrap())
            .unwrap();
        let _ = alice.process(&mut Local::default(), &b, &wire, 0, &mut Vec::new());
        let id = SendId::from_bytes([60; 32]);
        assert_eq!(alice.contacts[&b].direct.uses(&id), kept, "{relay}");
    }
}

/// Une boîte déjà annoncée ne peut pas l'être une seconde fois, même avec un numéro plus grand.
#[test]
fn a_box_already_announced_is_refused() {
    let (mut alice, b, mut bob, a) = established();
    let other = ContactId::random().unwrap();
    let mut taken = ready_contact(7);
    taken.direct = state(Some(60), &[]).unwrap();
    alice.contacts.insert(other, taken);
    let wire = bob
        .encrypt(&a, &offer(PHONE, 60, 1).encode().unwrap())
        .unwrap();
    let got = alice.process(&mut Local::default(), &b, &wire, 0, &mut Vec::new());
    assert!(matches!(got, Ok(None)));
    assert!(alice.contacts[&b].direct.state() == DirectState::Off);
}

/// Un numéro d'annonce ne sert qu'une fois, pour une proposition comme pour un arrêt.
#[test]
fn an_announcement_number_is_used_once() {
    let (mut alice, b, mut bob, a) = established();
    let mut told = Vec::new();
    for message in [
        offer(PHONE, 60, 1),
        offer(PHONE, 61, 1),
        Handshake::DirectStop { seq: 1 },
        Handshake::DirectStop { seq: 2 },
    ] {
        let wire = bob.encrypt(&a, &message.encode().unwrap()).unwrap();
        let got = alice.process(&mut Local::default(), &b, &wire, 0, &mut Vec::new());
        told.push(got.unwrap().is_some());
    }
    assert_eq!(told, [true, false, false, true]);
    assert!(alice.contacts[&b].direct.state() == DirectState::Off);
}

/// État actif, avec notre boîte et celle, `theirs`, du contact.
fn active(theirs: &SendQueue) -> Direct {
    let mut w = Writer::new();
    w.bool(true);
    ready_contact(20).recv.write(&mut w).unwrap();
    w.raw(&[8; 32]);
    w.raw(&[9; 32]);
    w.bool(false);
    w.bool(true);
    theirs.write(&mut w).unwrap();
    w.bool(false);
    w.len(0).unwrap();
    w.u16(1);
    w.u16(1);
    let bytes = w.finish().unwrap();
    Direct::read(&mut Reader::new(&bytes).unwrap()).unwrap()
}

/// À la fermeture, les messages repris au facteur sont bornés, à la borne relue dans le coffre près :
/// sinon le coffre enregistré ne se rouvrirait plus.
#[test]
fn messages_taken_back_never_exceed_what_the_vault_accepts() {
    let (mut alice, b, _bob, _a) = established();
    let q = queue(4);
    alice.contacts.get_mut(&b).unwrap().direct = active(&q);
    let blob = || crate::queue::seal_blob(&q.key, &q.send_id, &[1]).unwrap();
    let mut link = Local {
        pending: (0..MAX_UNSENT + 3).map(|_| blob()).collect(),
        saved: 0,
    };
    alice.close_direct(&mut link, &b, true).unwrap();
    let mut w = Writer::new();
    alice.contacts[&b].direct.write(&mut w).unwrap();
    let bytes = w.finish().unwrap();
    assert!(Direct::read(&mut Reader::new(&bytes).unwrap()).is_ok());
    let waiting = alice.direct_waiting(&mut link, &b).unwrap();
    assert_eq!(waiting, MAX_UNSENT);
}

/// Relever une boîte ouverte et vide ne change rien : aucun enregistrement, la boîte reste ouverte.
#[test]
fn an_empty_open_box_changes_nothing() {
    let (mut alice, b, _bob, _a) = established();
    alice.contacts.get_mut(&b).unwrap().direct = active(&queue(4));
    let mut link = Local::default();
    alice
        .poll_direct(&mut link, &b, 0, &mut Vec::new())
        .unwrap();
    assert_eq!(link.saved, 0);
    assert!(alice.contacts[&b].direct.state() == DirectState::Active);
}
