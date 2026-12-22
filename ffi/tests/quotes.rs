//! Répondre à un message : la citation est recalculée depuis l'historique et ne survit jamais au message
//! d'origine ; rien de plus n'est visible pour le relais.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::sync::Arc;

use pm_ffi::{
    AttachmentType, InProcessRelay, MessengerEvent, PrivateMessenger, QuoteView, QuotedContent,
};

const RELAY: &str = "relais.test:5223";
const JPEG: &[u8] = include_bytes!("../../core/tests/fixtures/gps.jpg");

fn user(dir: &tempfile::TempDir, relay: &Arc<InProcessRelay>) -> Arc<PrivateMessenger> {
    PrivateMessenger::create_in_process(
        dir.path().to_str().unwrap().to_owned(),
        b"phrase".to_vec(),
        vec![7; 32],
        Arc::clone(relay),
    )
    .unwrap()
}

fn connect(a: &PrivateMessenger, b: &PrivateMessenger) -> (String, String) {
    let link = a.invite(RELAY.into()).unwrap();
    let a_for_b = b.accept(link, RELAY.into(), "Alice".into()).unwrap();
    let [MessengerEvent::ContactRequested { contact: b_for_a }] = &a.poll().unwrap()[..] else {
        panic!()
    };
    b.poll().unwrap();
    a.poll().unwrap();
    (b_for_a.clone(), a_for_b)
}

fn last_quote(user: &PrivateMessenger, contact: &str) -> Option<QuoteView> {
    let history = user.history(contact.to_owned()).unwrap();
    history.last().unwrap().quote.clone()
}

fn quote(outgoing: bool, text: &str) -> Option<QuoteView> {
    Some(QuoteView {
        outgoing,
        sender: String::new(),
        content: QuotedContent::Text {
            excerpt: text.into(),
        },
    })
}

fn gone() -> Option<QuoteView> {
    Some(QuoteView {
        outgoing: false,
        sender: String::new(),
        content: QuotedContent::Unavailable,
    })
}

#[test]
fn a_reply_quotes_the_original_follows_its_edits_and_loses_it_when_deleted() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (user(&da, &relay), user(&db, &relay));
    let (b, a) = connect(&alice, &bob);
    let first = alice
        .send_text(b.clone(), "on se voit ?".into(), None)
        .unwrap();
    bob.poll().unwrap();
    bob.send_text(a.clone(), "oui".into(), Some(first.clone()))
        .unwrap();
    alice.poll().unwrap();
    assert_eq!(last_quote(&bob, &a), quote(false, "on se voit ?"));
    assert_eq!(last_quote(&alice, &b), quote(true, "on se voit ?"));

    alice
        .edit_text(b.clone(), first.clone(), "demain ?".into())
        .unwrap();
    bob.poll().unwrap();
    assert_eq!(last_quote(&bob, &a), quote(false, "demain ?"));

    alice.delete_for_everyone(b.clone(), first).unwrap();
    bob.poll().unwrap();
    assert_eq!(last_quote(&bob, &a), gone());
    assert_eq!(last_quote(&alice, &b), gone());
}

/// Répondre à une vue unique, à un message disparu ou à un message d'une **autre** conversation : le
/// texte part sans référence (un identifiant venu d'ailleurs relierait deux conversations).
#[test]
fn a_reference_that_must_not_leave_is_dropped() {
    let relay = InProcessRelay::new().unwrap();
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let (alice, bob, carol) = (
        user(&dirs[0], &relay),
        user(&dirs[1], &relay),
        user(&dirs[2], &relay),
    );
    let (b, a) = connect(&alice, &bob);
    let (c, _) = connect(&alice, &carol);
    let elsewhere = alice.send_text(c, "pour Carol".into(), None).unwrap();
    let once = bob
        .send_attachment(
            a.clone(),
            AttachmentType::Image,
            "image/jpeg".into(),
            None,
            JPEG.to_vec(),
            true,
        )
        .unwrap();
    alice.poll().unwrap();
    for target in [elsewhere, once, "00".repeat(16)] {
        alice
            .send_text(b.clone(), "réponse".into(), Some(target))
            .unwrap();
        bob.poll().unwrap();
        assert_eq!(
            alice.history(b.clone()).unwrap().last().unwrap().reply_to,
            None
        );
        assert_eq!(
            bob.history(a.clone()).unwrap().last().unwrap().reply_to,
            None
        );
    }
}

#[test]
fn a_group_reply_names_the_author_of_the_original() {
    let relay = InProcessRelay::new().unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (user(&da, &relay), user(&db, &relay));
    let (b, a) = connect(&alice, &bob);
    bob.share_group_key(a.clone(), RELAY.into(), "Bob".into())
        .unwrap();
    alice.poll().unwrap();
    let g = alice.create_group(RELAY.into(), "Alice".into()).unwrap();
    alice.add_member(g.clone(), b.clone()).unwrap();
    bob.poll().unwrap();
    let private = alice.send_text(b, "en privé".into(), None).unwrap();
    let first = bob
        .send_group_text(g.clone(), "qui vient ?".into(), None)
        .unwrap();
    alice.poll().unwrap();
    alice
        .send_group_text(g.clone(), "moi".into(), Some(first))
        .unwrap();
    bob.poll().unwrap();
    let expected = |outgoing, sender: &str| {
        Some(QuoteView {
            outgoing,
            sender: sender.into(),
            content: QuotedContent::Text {
                excerpt: "qui vient ?".into(),
            },
        })
    };
    let quote_seen = |u: &PrivateMessenger| {
        let h = u.group_history(g.clone()).unwrap();
        h.last().unwrap().message.quote.clone()
    };
    assert_eq!(quote_seen(&alice), expected(false, "Bob"));
    assert_eq!(quote_seen(&bob), expected(true, ""));
    // Un message d'une conversation privée ne se cite pas dans un groupe.
    alice
        .send_group_text(g.clone(), "et ?".into(), Some(private))
        .unwrap();
    bob.poll().unwrap();
    assert_eq!(quote_seen(&bob), None);
    assert_eq!(quote_seen(&alice), None);
}
