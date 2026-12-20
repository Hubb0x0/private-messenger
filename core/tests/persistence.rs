//! Persistance de l'état de la messagerie (tâche 19) : après fermeture et réouverture du coffre chiffré,
//! les conversations, invitations, groupes et réglages continuent ; un contact supprimé ne revient pas ;
//! l'instantané n'apparaît jamais en clair sur le disque.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::path::Path;

use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::{ContactId, Trust};
use pm_core::store::{DB_FILE, Store};
use pm_proto::{AuthKey, Command, QueueLifetime, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";

struct Local(RelayState);

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if relay.as_str() != RELAY {
            return Err(Error::Network);
        }
        let nonce = self.0.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.0.pow_bits()).unwrap();
        }
        Ok(self.0.handle(&signed, &nonce, NOW / 3600))
    }
}

fn net() -> Local {
    Local(
        RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .unwrap(),
    )
}

fn relay() -> RelayAddress {
    RelayAddress::new(RELAY).unwrap()
}

fn passphrase() -> Passphrase {
    Passphrase::new(b"phrase").unwrap()
}

fn device() -> DeviceSecret {
    DeviceSecret::from_bytes(&mut [3; 32])
}

/// Coffre neuf et messagerie chargée depuis lui (état vide).
fn create(dir: &Path) -> (Store, Messenger) {
    let store = Store::create(
        dir,
        &passphrase(),
        &device(),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let m = Messenger::load(&store).unwrap();
    (store, m)
}

/// Enregistre, ferme tout, rouvre le coffre et recharge l'état.
fn restart(dir: &Path, store: Store, m: Messenger) -> (Store, Messenger) {
    m.save(&store).unwrap();
    drop(m);
    drop(store);
    let store = Store::open(dir, &passphrase(), &device()).unwrap();
    let m = Messenger::load(&store).unwrap();
    (store, m)
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

fn texts(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message { message, .. } | Event::GroupMessage { message, .. } => {
                match message.body() {
                    Body::Text(t) => Some(t.clone()),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect()
}

struct Two {
    net: Local,
    dirs: [tempfile::TempDir; 2],
    alice: (Store, Messenger),
    bob: (Store, Messenger),
    b: ContactId,
    a: ContactId,
}

fn two() -> Two {
    let mut net = net();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let mut alice = create(dirs[0].path());
    let mut bob = create(dirs[1].path());
    let inv = alice.1.create_invitation(&mut net, &relay(), NOW).unwrap();
    let a = bob
        .1
        .accept_invitation(&mut net, &inv, &relay(), "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.1.poll(&mut net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.1.poll(&mut net, NOW).unwrap();
    alice.1.poll(&mut net, NOW).unwrap();
    Two {
        net,
        dirs,
        alice,
        bob,
        b,
        a,
    }
}

#[test]
fn a_conversation_continues_after_both_devices_restart() {
    let mut t = two();
    t.alice.1.send(&mut t.net, &t.b, &text("avant")).unwrap();
    assert_eq!(texts(&t.bob.1.poll(&mut t.net, NOW).unwrap()), ["avant"]);
    let number = t.alice.1.client_mut().safety_number(&t.b).unwrap();
    let scanned = t.bob.1.client_mut().safety_number(&t.a).unwrap();
    assert!(
        t.alice
            .1
            .client_mut()
            .verify_scanned(&t.b, scanned.scannable())
            .unwrap()
    );

    let (sa, ma) = t.alice;
    let (sb, mb) = t.bob;
    let mut alice = restart(t.dirs[0].path(), sa, ma);
    let mut bob = restart(t.dirs[1].path(), sb, mb);

    assert_eq!(alice.1.contacts(), vec![t.b.clone()]);
    assert_eq!(alice.1.name(&t.b).unwrap(), "");
    assert_eq!(bob.1.name(&t.a).unwrap(), "Alice");
    assert_eq!(alice.1.client_mut().safety_number(&t.b).unwrap(), number);
    assert_eq!(alice.1.client_mut().trust(&t.b).unwrap(), Trust::Verified);
    assert_eq!(bob.1.client_mut().trust(&t.a).unwrap(), Trust::Unverified);

    alice.1.send(&mut t.net, &t.b, &text("après")).unwrap();
    assert_eq!(texts(&bob.1.poll(&mut t.net, NOW).unwrap()), ["après"]);
    bob.1.send(&mut t.net, &t.a, &text("réponse")).unwrap();
    assert_eq!(texts(&alice.1.poll(&mut t.net, NOW).unwrap()), ["réponse"]);
}

/// Règle B7 : après un redémarrage, les pré-clés d'une invitation expirée pendant l'arrêt sont effacées
/// à la première relève, et une pré-clé sans invitation ne survit pas au chargement de l'état.
#[test]
fn prekeys_do_not_outlive_their_invitation_across_a_restart() {
    let mut net = net();
    let dir = tempfile::tempdir().unwrap();
    let (store, mut alice) = create(dir.path());
    alice.create_invitation(&mut net, &relay(), NOW).unwrap();
    // Lot sans invitation : effacé dès le chargement.
    alice.client_mut().prekey_bundle().unwrap();
    assert_eq!(alice.client_mut().stored_prekeys(), 6);
    let (store, mut alice) = restart(dir.path(), store, alice);
    assert_eq!(alice.pending_invitations(), 1);
    assert_eq!(alice.client_mut().stored_prekeys(), 3);

    let (store, mut alice) = restart(dir.path(), store, alice);
    alice
        .poll(&mut net, NOW + pm_core::invitation::INVITATION_TTL_SECS)
        .unwrap();
    assert_eq!(alice.client_mut().stored_prekeys(), 0);
    // Et l'état enregistré ensuite n'en contient plus.
    let (_store, mut alice) = restart(dir.path(), store, alice);
    assert_eq!(alice.pending_invitations(), 0);
    assert_eq!(alice.client_mut().stored_prekeys(), 0);
}

#[test]
fn an_invitation_published_before_a_restart_can_still_be_accepted() {
    let mut net = net();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (sa, mut ma) = create(dirs[0].path());
    let (_sb, mut bob) = create(dirs[1].path());
    let inv = ma.create_invitation(&mut net, &relay(), NOW).unwrap();
    let (_sa, mut alice) = restart(dirs[0].path(), sa, ma);
    assert_eq!(alice.pending_invitations(), 1);

    let a = bob
        .accept_invitation(&mut net, &inv, &relay(), "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.poll(&mut net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    alice.send(&mut net, &b, &text("bonjour")).unwrap();
    assert_eq!(texts(&bob.poll(&mut net, NOW).unwrap()), ["bonjour"]);
    bob.send(&mut net, &a, &text("salut")).unwrap();
    assert_eq!(texts(&alice.poll(&mut net, NOW).unwrap()), ["salut"]);
}

#[test]
fn settings_survive_a_restart() {
    let mut t = two();
    t.alice.1.set_inactivity_limit(Some(30)).unwrap();
    t.alice.1.set_queue_lifetime(QueueLifetime::Month);
    t.alice.1.set_ephemeral(&mut t.net, &t.b, 3600).unwrap();
    let (sa, ma) = t.alice;
    let (_s, alice) = restart(t.dirs[0].path(), sa, ma);
    assert_eq!(alice.inactivity_limit(), Some(30));
    assert_eq!(alice.queue_lifetime(), QueueLifetime::Month);
    assert_eq!(alice.ephemeral(&t.b).unwrap(), 3600);
    assert_eq!(alice.last_seen(&t.b).unwrap(), NOW);
}

#[test]
fn a_deleted_contact_does_not_come_back_after_a_restart() {
    let mut t = two();
    t.alice.1.delete_contact(&mut t.net, &t.b).unwrap();
    let (sa, ma) = t.alice;
    let (_s, mut alice) = restart(t.dirs[0].path(), sa, ma);
    assert!(alice.contacts().is_empty());
    assert!(
        alice.client_mut().safety_number(&t.b).is_err(),
        "clés détruites"
    );
    // Les messages de Bob vers la file supprimée n'arrivent plus nulle part.
    assert!(t.bob.1.send(&mut t.net, &t.a, &text("encore ?")).is_err());
    assert!(alice.poll(&mut t.net, NOW).unwrap().is_empty());
}

#[test]
fn groups_and_pending_group_keys_survive_a_restart() {
    let mut t = two();
    // Bob partage sa clé de groupe, puis redémarre avant d'être ajouté.
    t.bob
        .1
        .share_key_package(&mut t.net, &t.a, &relay(), "Bob")
        .unwrap();
    let (sb, mb) = t.bob;
    let mut bob = restart(t.dirs[1].path(), sb, mb);
    t.alice.1.poll(&mut t.net, NOW).unwrap();
    let (sa, ma) = t.alice;
    let mut alice = restart(t.dirs[0].path(), sa, ma);

    let g = alice.1.create_group(&mut t.net, &relay(), "Alice").unwrap();
    alice.1.add_member(&mut t.net, &g, &t.b).unwrap();
    let events = bob.1.poll(&mut t.net, NOW).unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::GroupJoined { group } if *group == g))
    );
    alice.1.send_group(&mut t.net, &g, &text("un")).unwrap();
    assert_eq!(texts(&bob.1.poll(&mut t.net, NOW).unwrap()), ["un"]);

    let epoch = alice.1.group_epoch(&g).unwrap();
    let (sa, ma) = alice;
    let mut alice = restart(t.dirs[0].path(), sa, ma);
    let (sb, mb) = bob;
    let mut bob = restart(t.dirs[1].path(), sb, mb);
    assert_eq!(alice.1.groups(), vec![g.clone()]);
    assert_eq!(bob.1.group_epoch(&g).unwrap(), epoch);
    assert_eq!(alice.1.group_members(&g).unwrap().len(), 2);

    bob.1.send_group(&mut t.net, &g, &text("deux")).unwrap();
    assert_eq!(texts(&alice.1.poll(&mut t.net, NOW).unwrap()), ["deux"]);
    alice.1.send_group(&mut t.net, &g, &text("trois")).unwrap();
    assert_eq!(texts(&bob.1.poll(&mut t.net, NOW).unwrap()), ["trois"]);
}

/// Une boîte de groupe déplacée (« renouveler toutes mes files ») survit au redémarrage des deux
/// côtés : l'ancienne boîte reste relevée pendant la grâce, et l'autre membre dépose dans la nouvelle.
#[test]
fn a_moved_group_box_survives_a_restart() {
    let mut t = two();
    t.bob
        .1
        .share_key_package(&mut t.net, &t.a, &relay(), "Bob")
        .unwrap();
    t.alice.1.poll(&mut t.net, NOW).unwrap();
    let g = t
        .alice
        .1
        .create_group(&mut t.net, &relay(), "Alice")
        .unwrap();
    t.alice.1.add_member(&mut t.net, &g, &t.b).unwrap();
    t.bob.1.poll(&mut t.net, NOW).unwrap();

    // Bob renouvelle tout (une conversation, une boîte de groupe), puis redémarre.
    assert_eq!(t.bob.1.renew_all_queues(&mut t.net, NOW).unwrap(), 2);
    let (sb, mb) = t.bob;
    let mut bob = restart(t.dirs[1].path(), sb, mb);
    // Alice écrit avant d'avoir relevé l'annonce : l'ancienne boîte est toujours relevée.
    t.alice
        .1
        .send_group(&mut t.net, &g, &text("avant"))
        .unwrap();
    assert_eq!(texts(&bob.1.poll(&mut t.net, NOW).unwrap()), ["avant"]);

    // Alice relève l'annonce, redémarre, et écrit après la fin de la grâce : nouvelle boîte.
    t.alice.1.poll(&mut t.net, NOW).unwrap();
    let (sa, ma) = t.alice;
    let mut alice = restart(t.dirs[0].path(), sa, ma);
    let later = NOW + pm_core::courier::RETIRE_GRACE_SECS + 1;
    let (sb, mb) = bob;
    let mut bob = restart(t.dirs[1].path(), sb, mb);
    bob.1.poll(&mut t.net, later).unwrap();
    bob.1.maintain(&mut t.net, later);
    alice.1.send_group(&mut t.net, &g, &text("après")).unwrap();
    assert_eq!(texts(&bob.1.poll(&mut t.net, later).unwrap()), ["après"]);
}

#[test]
fn undelivered_group_deposits_survive_a_restart() {
    let mut t = two();
    t.bob
        .1
        .share_key_package(&mut t.net, &t.a, &relay(), "Bob")
        .unwrap();
    t.alice.1.poll(&mut t.net, NOW).unwrap();
    let g = t
        .alice
        .1
        .create_group(&mut t.net, &relay(), "Alice")
        .unwrap();
    t.alice.1.add_member(&mut t.net, &g, &t.b).unwrap();
    t.bob.1.poll(&mut t.net, NOW).unwrap();

    // Réseau coupé : le message attend dans la file locale, qui survit au redémarrage.
    struct Down;
    impl RelayLink for Down {
        fn request(
            &mut self,
            _: &RelayAddress,
            _: Command,
            _: Option<&AuthKey>,
        ) -> pm_core::Result<Response> {
            Err(Error::Network)
        }
    }
    assert!(matches!(
        t.alice.1.send_group(&mut Down, &g, &text("plus tard")),
        Err(Error::Network)
    ));
    assert_eq!(t.alice.1.group_outbox_len(&g).unwrap(), 1);
    let (sa, ma) = t.alice;
    let mut alice = restart(t.dirs[0].path(), sa, ma);
    assert_eq!(alice.1.group_outbox_len(&g).unwrap(), 1);
    alice.1.poll(&mut t.net, NOW).unwrap();
    assert_eq!(alice.1.group_outbox_len(&g).unwrap(), 0);
    assert_eq!(
        texts(&t.bob.1.poll(&mut t.net, NOW).unwrap()),
        ["plus tard"]
    );
}

#[test]
fn the_saved_state_is_never_written_in_clear() {
    let mut t = two();
    t.alice.1.send(&mut t.net, &t.b, &text("secret")).unwrap();
    t.alice.1.save(&t.alice.0).unwrap();
    drop(t.alice);
    let raw = std::fs::read(t.dirs[0].path().join(DB_FILE)).unwrap();
    for needle in [&b"PMST"[..], RELAY.as_bytes(), b"SQLite format"] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "{:?} trouvé en clair",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn a_vault_with_a_wrong_passphrase_gives_no_state() {
    let t = two();
    t.alice.1.save(&t.alice.0).unwrap();
    drop(t.alice);
    let wrong = Passphrase::new(b"autre").unwrap();
    assert!(matches!(
        Store::open(t.dirs[0].path(), &wrong, &device()),
        Err(Error::WrongCredentials)
    ));
}
