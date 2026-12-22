//! Présentations (B1) : relecture stricte de l'état enregistré et étapes inattendues, au niveau de la
//! liste locale. Écrits pour les mutants que le parcours complet (`core/tests/introductions.rs`)
//! laissait survivre.

use super::super::introductions::{Introductions, MAX_INTRODUCTIONS};
use super::*;
use crate::invitation::{INVITATION_TTL_SECS, MAX_INVITATION_LEN};
use crate::message::{IntroId, MAX_INTRO_NAME_LEN};

const NOW: u64 = 1_800_000_000;

fn contact(n: u8) -> ContactId {
    ContactId::from_bytes([n; crate::session::CONTACT_ID_LEN])
}

fn id(n: u8) -> IntroId {
    IntroId::from_bytes([n; 16])
}

/// Présentation lancée : `id` 1 octet répété, hôte, invité, invitation, accord de l'invité.
type MadeRow = (u8, u8, u8, Option<Vec<u8>>, bool);
/// Présentation reçue : `id`, contact qui présente, nom, côté qui invite, étape, invitation.
type ReceivedRow = (u8, u8, String, bool, u8, Vec<u8>);

/// Octets de la liste, écrits à la main : l'état peut donc être incohérent.
fn bytes(made: &[MadeRow], received: &[ReceivedRow]) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    w.len(made.len()).unwrap();
    for (i, host, guest, invitation, accepted) in made {
        w.raw(id(*i).as_bytes());
        w.raw(contact(*host).as_bytes());
        w.raw(contact(*guest).as_bytes());
        match invitation {
            None => w.u8(0),
            Some(b) => {
                w.u8(1);
                w.bytes(b).unwrap();
            }
        }
        w.bool(*accepted);
        w.u64(NOW);
    }
    w.len(received.len()).unwrap();
    for (i, from, name, host, step, invitation) in received {
        w.raw(id(*i).as_bytes());
        w.raw(contact(*from).as_bytes());
        w.str(name).unwrap();
        w.bool(*host);
        w.u8(*step);
        if *step >= 1 {
            w.str("relais.test:1").unwrap();
        }
        if *step >= 2 {
            w.bytes(invitation).unwrap();
        }
        w.u64(NOW);
    }
    w.finish().unwrap()
}

fn read(b: &[u8]) -> Result<Introductions> {
    Introductions::read(&mut Reader::new(b).unwrap())
}

/// L'état se relit et se réécrit à l'octet près.
fn accepted(b: &[u8]) {
    let mut w = Writer::new();
    read(b).unwrap().write(&mut w).unwrap();
    assert_eq!(w.finish().unwrap().as_slice(), b);
}

fn refused(b: &[u8]) {
    assert!(matches!(read(b), Err(Error::Corrupted)));
}

fn row(i: u8, host: bool, step: u8) -> ReceivedRow {
    (i, 9, "Nom".to_owned(), host, step, vec![7; 5])
}

#[test]
fn every_saved_step_is_read_back_exactly() {
    accepted(&bytes(
        &[(1, 1, 2, None, true), (2, 2, 3, Some(vec![5; 9]), false)],
        &[
            row(3, true, 0),
            row(4, false, 0),
            row(5, false, 1),
            row(6, false, 2),
        ],
    ));
}

#[test]
fn every_saved_bound_accepts_its_maximum_and_refuses_one_more() {
    let made = |n: usize| -> Vec<MadeRow> {
        (0..n)
            .map(|i| (u8::try_from(i).unwrap(), 1, 2, None, false))
            .collect()
    };
    let received = |n: usize| -> Vec<ReceivedRow> {
        (0..n)
            .map(|i| row(u8::try_from(i).unwrap(), false, 0))
            .collect()
    };
    accepted(&bytes(&made(MAX_INTRODUCTIONS), &[]));
    refused(&bytes(&made(MAX_INTRODUCTIONS + 1), &[]));
    accepted(&bytes(&[], &received(MAX_INTRODUCTIONS)));
    refused(&bytes(&[], &received(MAX_INTRODUCTIONS + 1)));

    for (len, ok) in [
        (0, false),
        (1, true),
        (MAX_INVITATION_LEN, true),
        (MAX_INVITATION_LEN + 1, false),
    ] {
        let b = bytes(&[(1, 1, 2, Some(vec![5; len]), false)], &[]);
        if ok { accepted(&b) } else { refused(&b) }
    }
    for (len, ok) in [
        (0, false),
        (1, true),
        (MAX_INTRO_NAME_LEN, true),
        (MAX_INTRO_NAME_LEN + 1, false),
    ] {
        let mut r = row(1, false, 0);
        r.2 = "n".repeat(len);
        let b = bytes(&[], &[r]);
        if ok { accepted(&b) } else { refused(&b) }
    }
}

#[test]
fn an_incoherent_saved_list_is_refused() {
    // Même identifiant deux fois, dans une liste ou d'une liste à l'autre.
    refused(&bytes(
        &[(1, 1, 2, None, false), (1, 3, 4, None, false)],
        &[],
    ));
    refused(&bytes(&[], &[row(1, false, 0), row(1, false, 0)]));
    refused(&bytes(&[(1, 1, 2, None, false)], &[row(1, false, 0)]));
    // Un contact présenté à lui-même.
    refused(&bytes(&[(1, 2, 2, None, false)], &[]));
    // Le côté qui crée l'invitation n'attend jamais rien.
    refused(&bytes(&[], &[row(1, true, 1)]));
    refused(&bytes(&[], &[row(1, true, 2)]));
    // Étape inconnue.
    refused(&bytes(&[], &[row(1, false, 3)]));
}

fn with(made: &[MadeRow], received: &[ReceivedRow]) -> Messenger {
    let mut m = Messenger::new(&Identity::generate().unwrap()).unwrap();
    m.intros = read(&bytes(made, received)).unwrap();
    m
}

fn state(m: &Messenger) -> Vec<u8> {
    let mut w = Writer::new();
    m.intros.write(&mut w).unwrap();
    w.finish().unwrap().to_vec()
}

/// Une réponse n'est retenue que si elle vient de la bonne personne, sous la forme attendue d'elle, une
/// seule fois. Tout le reste ne change rien à la liste.
#[test]
fn a_reply_only_counts_from_the_right_person_in_the_right_form() {
    let reply = |invitation: Vec<u8>| Body::IntroReply {
        intro: id(1),
        invitation,
    };
    let (host, guest, other) = (contact(1), contact(2), contact(3));
    let inv = || vec![5u8; 9];
    let old = || Some(vec![6u8; 9]);

    // Invitation déjà reçue, accord de l'invité, expéditeur de la réponse, invitation portée.
    type Case<'a> = (Option<Vec<u8>>, bool, &'a ContactId, Vec<u8>);
    let ignored: [Case<'_>; 8] = [
        (None, false, &host, Vec::new()),
        (None, false, &guest, inv()),
        (None, false, &other, inv()),
        (None, false, &other, Vec::new()),
        (old(), false, &host, inv()),
        (old(), false, &guest, inv()),
        (old(), true, &guest, Vec::new()),
        (old(), false, &other, Vec::new()),
    ];
    for (n, (saved, done, from, answer)) in ignored.into_iter().enumerate() {
        let mut m = with(&[(1, 1, 2, saved, done)], &[]);
        let before = state(&m);
        assert!(
            m.on_introduction(from, &reply(answer), NOW - 1).is_none(),
            "cas {n}"
        );
        assert_eq!(state(&m), before, "cas {n}");
    }

    // Les deux réponses attendues, dans l'ordre inverse : l'événement ne vient qu'à la seconde.
    let mut m = with(&[(1, 1, 2, None, false)], &[]);
    assert!(
        m.on_introduction(&guest, &reply(Vec::new()), NOW - 1)
            .is_none()
    );
    assert!(m.on_introduction(&host, &reply(inv()), NOW - 1).is_some());
    let mut w = Writer::new();
    read(&bytes(&[(1, 1, 2, Some(inv()), true)], &[]))
        .unwrap()
        .write(&mut w)
        .unwrap();
    assert_eq!(state(&m), w.finish().unwrap().to_vec());
}

/// Un identifiant déjà connu n'est jamais ajouté une seconde fois, même loin des limites ; la limite
/// globale vaut aussi pour des contacts différents.
#[test]
fn a_known_identifier_and_a_full_list_refuse_any_proposal() {
    let propose = |n: u8| Body::IntroPropose {
        intro: id(n),
        name: "Nom".to_owned(),
        host: true,
    };
    let mut m = with(&[(1, 1, 2, None, false)], &[row(2, false, 0)]);
    for known in [1, 2] {
        assert!(
            m.on_introduction(&contact(5), &propose(known), NOW - 1)
                .is_none()
        );
    }
    assert!(
        m.on_introduction(&contact(5), &propose(3), NOW - 1)
            .is_some()
    );

    let mut m = with(&[], &[]);
    for n in 0..u8::try_from(MAX_INTRODUCTIONS).unwrap() {
        let from = contact(n);
        assert!(m.on_introduction(&from, &propose(n), NOW).is_some());
    }
    assert!(
        m.on_introduction(&contact(99), &propose(99), NOW).is_none(),
        "liste pleine"
    );
}

/// Une présentation vit exactement la durée d'une invitation, dans les deux sens.
#[test]
fn an_introduction_disappears_exactly_at_its_deadline() {
    let both = || with(&[(1, 1, 2, None, false)], &[row(2, false, 0)]);
    let mut m = both();
    m.expire_introductions(NOW - 1);
    assert_eq!(m.introductions(NOW - 1).len(), 2);
    let kept = state(&m);
    assert_eq!(kept, state(&both()), "encore là la seconde d'avant");
    m.expire_introductions(NOW);
    assert_eq!(state(&m), state(&with(&[], &[])), "oubliées à l'échéance");

    let mut m = with(&[], &[]);
    m.on_introduction(
        &contact(1),
        &Body::IntroPropose {
            intro: id(1),
            name: "Nom".to_owned(),
            host: false,
        },
        NOW,
    )
    .unwrap();
    let deadline = NOW + INVITATION_TTL_SECS;
    assert_eq!(m.introductions(deadline - 1).len(), 1);
    assert!(m.introductions(deadline).is_empty());
}

/// Supprimer un contact n'efface que ce qui le concerne ; refuser n'efface que la présentation refusée.
#[test]
fn forgetting_and_declining_touch_nothing_else() {
    let list = || {
        with(
            &[(1, 1, 2, None, false), (2, 3, 4, None, false)],
            &[row(3, false, 0), row(4, false, 0)],
        )
    };
    for (gone, left) in [(1, 2u8), (2, 2), (3, 1), (4, 1)] {
        let mut m = list();
        m.intros.forget_contact(&contact(gone));
        let row_left = if left == 1 {
            (1, 1, 2, None, false)
        } else {
            (2, 3, 4, None, false)
        };
        let expected = with(&[row_left], &[row(3, false, 0), row(4, false, 0)]);
        assert_eq!(state(&m), state(&expected), "contact {gone}");
    }
    let mut m = list();
    m.intros.forget_contact(&contact(9));
    assert_eq!(m.introductions(NOW - 1).len(), 2);

    let mut m = list();
    m.decline_introduction(&id(3)).unwrap();
    let expected = with(
        &[(1, 1, 2, None, false), (2, 3, 4, None, false)],
        &[row(4, false, 0)],
    );
    assert_eq!(state(&m), state(&expected));
    let mut m = list();
    m.decline_introduction(&id(1)).unwrap();
    let expected = with(
        &[(2, 3, 4, None, false)],
        &[row(3, false, 0), row(4, false, 0)],
    );
    assert_eq!(state(&m), state(&expected));
}

/// Le nom donné d'avance à un invité est borné : la longueur maximale exacte passe, un octet de plus non.
#[test]
fn the_name_given_to_a_future_contact_is_bounded_exactly() {
    let mut m = with(&[], &[]);
    let relay = RelayAddress::new("relais.test:5223").unwrap();
    let mut net = Queues(0);
    let max = "x".repeat(MAX_NAME_LEN);
    let (id, _) = m.invite_as(&mut net, &relay, 1, &max, None).unwrap();
    assert_eq!(m.contacts[&id].name, max);
    let long = format!("{max}x");
    assert!(matches!(
        m.invite_as(&mut net, &relay, 1, &long, None),
        Err(Error::Malformed)
    ));
    assert_eq!(m.contacts.len(), 1, "rien n'est créé");
}

/// Relais qui ne sait que créer des files.
struct Queues(u8);

impl RelayLink for Queues {
    fn request(&mut self, _: &RelayAddress, _: Command, _: Option<&AuthKey>) -> Result<Response> {
        self.0 = self.0.saturating_add(1);
        let (recv_id, send_id) = super::queue_ids(self.0);
        Ok(Response::Ids { recv_id, send_id })
    }
}
