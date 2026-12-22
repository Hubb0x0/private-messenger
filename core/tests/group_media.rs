//! Photos et messages vocaux dans les groupes : acheminement étalé, taille cachée, durée éphémère, vue
//! unique, changements de membres et de boîtes pendant l'envoi, reprise après redémarrage.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashMap;

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::group::{GROUP_MEDIA_DEPOSITS, GroupId, MAX_GROUP_MEDIA_LEN};
use pm_core::message::{AppMessage, AttachmentKind, Body, CHUNK_LEN, MessageId};
use pm_core::messenger::{Event, Messenger, OutgoingAttachment, RelayAddress, RelayLink};
use pm_core::session::ContactId;
use pm_courier::courier::{Network, Prepared, Unreachable};
use pm_courier::{Courier, Pace, Reply, Request};
use pm_proto::{AuthKey, Blob, Command, Response, SendId, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const R1: &str = "un.test:5223";
const R2: &str = "deux.test:5223";

/// Deux relais locaux : les blobs étalés attendent dans `spread` et partent quand le
/// test le décide, par le vrai facteur.
struct Net {
    relays: HashMap<String, RelayState>,
    /// Dépôts immédiats.
    sends: usize,
    /// Place annoncée par boîte (`None` : pas de facteur, dépôt immédiat).
    room: Option<usize>,
    spread: Vec<(SendId, Blob)>,
    refused: usize,
    /// Heure du relais (quota horaire de dépôts par file).
    hour: u64,
}

impl RelayLink for Net {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let state = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        if matches!(command, Command::Send { .. }) {
            self.sends += 1;
        }
        let nonce = state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, state.pow_bits()).unwrap();
        }
        Ok(state.handle(&signed, &nonce, self.hour))
    }

    fn spread_room(&mut self, _: &[SendId]) -> pm_core::Result<Option<usize>> {
        Ok(self.room)
    }

    fn spread(&mut self, send_id: &SendId, blob: Blob) -> pm_core::Result<()> {
        self.spread.push((*send_id, blob));
        Ok(())
    }
}

/// Les relais vus par le vrai facteur.
struct Wire<'a>(&'a mut HashMap<String, RelayState>, u64);

impl Network for Wire<'_> {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response, Unreachable> {
        let state = self.0.get_mut(relay.as_str()).ok_or(Unreachable)?;
        let nonce = state.session_nonce();
        let mut signed = SignedCommand::sign(command, key.unwrap(), &nonce);
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, state.pow_bits()).unwrap();
        }
        Ok(state.handle(&signed, &nonce, self.1))
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Err(Unreachable)
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Err(Unreachable)
    }
}

impl Net {
    /// Dépose les `n` plus anciens blobs de chaque boîte par le vrai facteur, avec la table courante
    /// de l'expéditeur (sans ses conversations : pas de factice).
    fn leave(&mut self, sender: &Messenger, n: usize) {
        let table = sender.courier_table(pm_core::courier::Mode::Discreet);
        let mut wire = Wire(&mut self.relays, self.hour);
        let mut courier = Courier::new();
        let set = Request::SetTable(pm_courier::Table {
            send: table
                .send
                .iter()
                .filter(|e| e.pace == Pace::Spread)
                .cloned()
                .collect(),
            ..pm_courier::Table::default()
        });
        assert_eq!(courier.apply(&mut wire, set, 0), Reply::Ok);
        let mut done: HashMap<SendId, usize> = HashMap::new();
        let mut rest = Vec::new();
        for (id, blob) in std::mem::take(&mut self.spread) {
            let count = done.entry(id).or_default();
            if !table.send.iter().any(|e| e.send_id == id) {
                continue; // boîte sortie de la table : le facteur détruit ce qui l'attendait
            };
            if *count >= n {
                rest.push((id, blob));
                continue;
            }
            *count += 1;
            let enqueue = Request::Enqueue { send_id: id, blob };
            assert_eq!(courier.apply(&mut wire, enqueue, 0), Reply::Ok);
        }
        self.spread = rest;
        let mut now = 0;
        for _ in 0..courier.pending_len() {
            now += courier.next_in_ms(now).unwrap();
            courier.tick(&mut wire, now);
        }
        self.refused += courier.pending_len();
    }
}

fn net() -> Net {
    let relay = || {
        RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .unwrap()
    };
    Net {
        relays: HashMap::from([(R1.to_owned(), relay()), (R2.to_owned(), relay())]),
        sends: 0,
        room: Some(512),
        spread: Vec::new(),
        refused: 0,
        hour: NOW / 3600,
    }
}

fn r(addr: &str) -> RelayAddress {
    RelayAddress::new(addr).unwrap()
}

fn user() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

/// Met `a` et `b` en contact ; renvoie (b vu par a, a vu par b).
fn connect(net: &mut Net, a: &mut Messenger, b: &mut Messenger) -> (ContactId, ContactId) {
    let inv = a.create_invitation(net, &r(R1), NOW).unwrap();
    let a_for_b = b.accept_invitation(net, &inv, &r(R1), "", NOW).unwrap();
    let ev = a.poll(net, NOW).unwrap();
    let Some(Event::ContactRequested { contact }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    b.poll(net, NOW).unwrap();
    a.poll(net, NOW).unwrap();
    (contact, a_for_b)
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

fn poll(net: &mut Net, m: &mut Messenger) -> Vec<Event> {
    m.poll(net, NOW).unwrap()
}

fn group_texts(events: &[Event], group: &GroupId) -> Vec<(u32, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::GroupMessage {
                group: g,
                sender,
                message,
            } if g == group => match message.body() {
                Body::Text(t) => Some((*sender, t.clone())),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Alice (administratrice) et ses contacts Bob et Carol, qui ne se connaissent pas entre eux. Bob a sa
/// boîte de groupe sur un autre relais.
struct World {
    net: Net,
    alice: Messenger,
    bob: Messenger,
    carol: Messenger,
    group: GroupId,
}

fn world() -> World {
    let mut net = net();
    let (mut alice, mut bob, mut carol) = (user(), user(), user());
    let (b, a_b) = connect(&mut net, &mut alice, &mut bob);
    let (c, a_c) = connect(&mut net, &mut alice, &mut carol);

    // Consentement explicite : chacun partage une clé de groupe avec Alice.
    bob.share_key_package(&mut net, &a_b, &r(R2), "Bob")
        .unwrap();
    carol
        .share_key_package(&mut net, &a_c, &r(R1), "Carol")
        .unwrap();
    let ev = poll(&mut net, &mut alice);
    assert!(ev.contains(&Event::KeyPackageReceived { contact: b.clone() }));
    assert!(ev.contains(&Event::KeyPackageReceived { contact: c.clone() }));

    let group = alice.create_group(&mut net, &r(R1), "Alice").unwrap();
    alice.add_member(&mut net, &group, &b).unwrap();
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![Event::GroupJoined {
            group: group.clone()
        }]
    );
    alice.add_member(&mut net, &group, &c).unwrap();
    assert_eq!(
        poll(&mut net, &mut bob),
        vec![Event::GroupMembersChanged {
            group: group.clone()
        }]
    );
    assert_eq!(
        poll(&mut net, &mut carol),
        vec![Event::GroupJoined {
            group: group.clone()
        }]
    );
    World {
        net,
        alice,
        bob,
        carol,
        group,
    }
}

const GPS_JPG: &[u8] = include_bytes!("fixtures/gps.jpg");
const DAY: u64 = 86_400;

/// Une photo valide de `len` octets une fois nettoyée : des données de balayage en plus, avant la fin.
fn photo(len: usize) -> Vec<u8> {
    let clean = pm_core::media::sanitize(GPS_JPG).unwrap();
    let mut out = clean[..clean.len() - 2].to_vec();
    out.resize(len - 2, 0x55);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn image(data: &[u8]) -> OutgoingAttachment<'_> {
    OutgoingAttachment {
        kind: AttachmentKind::Image,
        mime: "",
        name: None,
        data,
        reply_to: None,
        view_once: false,
    }
}

type Received = (u32, AppMessage, Vec<u8>);

fn media(events: &[Event]) -> Vec<Received> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::GroupAttachment {
                sender,
                header,
                data,
                ..
            } => Some((*sender, header.clone(), data.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_photo_reaches_every_member_without_its_metadata_while_texts_pass_it() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    let before = net.sends;
    alice.open_group_spread(&group, NOW).unwrap();
    let sent = alice
        .send_group_attachment(&mut net, &group, &image(GPS_JPG))
        .unwrap();
    assert_eq!(sent.data, pm_core::media::sanitize(GPS_JPG).unwrap());
    assert_ne!(sent.data, GPS_JPG, "métadonnées retirées");
    assert_eq!(net.sends, before, "aucun dépôt immédiat");
    assert_eq!(net.spread.len(), 2 * GROUP_MEDIA_DEPOSITS);

    // Un texte écrit juste après arrive avant tout le média (32 messages doublés).
    alice.send_group(&mut net, &group, &text("vite")).unwrap();
    assert_eq!(group_texts(&poll(&mut net, &mut bob), &group).len(), 1);
    net.leave(&alice, 1);
    assert!(media(&poll(&mut net, &mut bob)).is_empty(), "incomplet");
    net.leave(&alice, GROUP_MEDIA_DEPOSITS);
    assert_eq!(net.refused, 0);
    for m in [&mut bob, &mut carol] {
        let got = media(&poll(&mut net, m));
        assert_eq!(got, vec![(0, sent.header.clone(), sent.data.clone())]);
    }
}

#[test]
fn every_photo_costs_the_same_deposits_and_a_larger_one_is_refused() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    alice.open_group_spread(&group, NOW).unwrap();
    for len in [GPS_JPG.len(), CHUNK_LEN * 5 + 1, MAX_GROUP_MEDIA_LEN] {
        let data = photo(len);
        alice
            .send_group_attachment(&mut net, &group, &image(&data))
            .unwrap();
        assert_eq!(net.spread.len(), 2 * GROUP_MEDIA_DEPOSITS, "{len}");
        let sizes = net.spread.iter().map(|(_, b)| b.as_bytes().len());
        assert!(sizes.clone().all(|n| n == pm_proto::BLOB_LEN), "{len}");
        net.leave(&alice, GROUP_MEDIA_DEPOSITS);
        let got = media(&poll(&mut net, &mut bob));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, data);
    }
    let refused = |m: &mut Messenger, net: &mut Net, out: &OutgoingAttachment<'_>| {
        assert!(matches!(
            m.send_group_attachment(net, &group, out),
            Err(Error::InvalidParams)
        ));
        assert!(net.spread.is_empty(), "rien n'est parti");
    };
    refused(
        &mut alice,
        &mut net,
        &image(&photo(MAX_GROUP_MEDIA_LEN + 1)),
    );
    let file = OutgoingAttachment {
        kind: AttachmentKind::File,
        mime: "text/plain",
        name: Some("a.txt"),
        ..image(b"bonjour")
    };
    refused(&mut alice, &mut net, &file);
}

#[test]
fn a_photo_is_accepted_whole_or_not_at_all() {
    let World {
        mut net,
        mut alice,
        group,
        ..
    } = world();
    net.room = Some(GROUP_MEDIA_DEPOSITS - 1);
    assert!(matches!(
        alice.send_group_attachment(&mut net, &group, &image(GPS_JPG)),
        Err(Error::TooManyPending)
    ));
    assert!(net.spread.is_empty());
    net.room = Some(GROUP_MEDIA_DEPOSITS);
    alice
        .send_group_attachment(&mut net, &group, &image(GPS_JPG))
        .unwrap();
    assert_eq!(net.spread.len(), 2 * GROUP_MEDIA_DEPOSITS);
}

/// Le facteur n'apprend les boîtes des membres que le temps d'un envoi.
#[test]
fn the_courier_knows_the_members_boxes_only_during_a_media() {
    let World {
        mut net,
        mut alice,
        group,
        ..
    } = world();
    let spread = |m: &Messenger| {
        m.courier_table(pm_core::courier::Mode::Discreet)
            .send
            .iter()
            .filter(|e| e.pace == Pace::Spread)
            .count()
    };
    let all = |m: &Messenger| m.courier_table(pm_core::courier::Mode::Discreet).send.len();
    assert_eq!((spread(&alice), all(&alice)), (0, 2));
    alice.open_group_spread(&group, NOW).unwrap();
    assert_eq!((spread(&alice), all(&alice)), (2, 4));
    alice.maintain(&mut net, NOW + 3 * DAY - 1);
    assert_eq!(spread(&alice), 2);
    alice.maintain(&mut net, NOW + 3 * DAY);
    assert_eq!(spread(&alice), 0);
}

#[test]
fn a_photo_survives_a_membership_change_and_a_removed_member_loses_the_rest() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
    } = world();
    alice.open_group_spread(&group, NOW).unwrap();
    let data = photo(3 * CHUNK_LEN);
    alice
        .send_group_attachment(&mut net, &group, &image(&data))
        .unwrap();
    net.leave(&alice, 1);
    let index = carol
        .group_members(&group)
        .unwrap()
        .iter()
        .find(|m| m.me)
        .unwrap()
        .index;
    alice.remove_member(&mut net, &group, index).unwrap();
    // Bob n'a pas encore relevé : sa boîte garde la clé de l'époque précédente.
    net.leave(&alice, 1);
    assert_eq!(net.refused, 0, "graine de rechange");
    assert!(media(&poll(&mut net, &mut bob)).is_empty());
    net.leave(&alice, GROUP_MEDIA_DEPOSITS);
    assert_eq!(net.refused, 0);
    assert_eq!(media(&poll(&mut net, &mut bob)).len(), 1);
    assert!(media(&poll(&mut net, &mut carol)).is_empty());
}

#[test]
fn a_photo_on_its_way_follows_a_member_who_moves_its_box() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    alice.open_group_spread(&group, NOW).unwrap();
    let data = photo(3 * CHUNK_LEN);
    alice
        .send_group_attachment(&mut net, &group, &image(&data))
        .unwrap();
    net.leave(&alice, 1);
    bob.renew_all_queues(&mut net, NOW).unwrap();
    poll(&mut net, &mut alice);
    net.leave(&alice, GROUP_MEDIA_DEPOSITS);
    assert_eq!(net.refused, 0);
    assert_eq!(media(&poll(&mut net, &mut bob)).len(), 1);
}

#[test]
fn a_half_received_photo_survives_a_restart_and_is_forgotten_after_three_days() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    let dir = tempfile::tempdir().unwrap();
    let store = pm_core::store::Store::create(
        dir.path(),
        &pm_core::secrets::Passphrase::new(b"une phrase").unwrap(),
        &pm_core::secrets::DeviceSecret::from_bytes(&mut [7; 32]),
        pm_core::keys::KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let data = photo(3 * CHUNK_LEN);
    alice.open_group_spread(&group, NOW).unwrap();
    for _ in 0..2 {
        alice
            .send_group_attachment(&mut net, &group, &image(&data))
            .unwrap();
        net.leave(&alice, 2);
        poll(&mut net, &mut bob);
        bob.save(&store).unwrap();
        bob = Messenger::load(&store).unwrap();
        net.leave(&alice, 1);
        assert!(media(&poll(&mut net, &mut bob)).is_empty());
        // Deuxième tour : trois jours passent avant le dernier bloc.
        if net.refused == 1000 {
            bob.maintain(&mut net, NOW + 3 * DAY);
        }
        net.leave(&alice, GROUP_MEDIA_DEPOSITS);
        let got = media(&poll(&mut net, &mut bob));
        assert_eq!(got.len(), usize::from(net.refused != 1000));
        net.refused = 1000;
    }
}

#[test]
fn a_group_duration_is_local_and_carried_by_texts_and_photos() {
    let World {
        mut net,
        mut alice,
        mut bob,
        group,
        ..
    } = world();
    assert_eq!(alice.group_ephemeral(&group).unwrap(), 0);
    assert!(matches!(
        alice.set_group_ephemeral(&group, 299),
        Err(Error::InvalidParams)
    ));
    let before = net.sends;
    alice.set_group_ephemeral(&group, 300).unwrap();
    assert_eq!(net.sends, before, "réglage local, rien n'est envoyé");
    assert!(
        alice
            .send_group(&mut net, &group, &text("durable"))
            .is_err(),
        "un message ne contredit pas la durée du groupe"
    );
    let m = alice
        .compose_group(&group, Body::Text("bref".into()), None)
        .unwrap();
    assert_eq!(m.expire_secs(), 300);
    alice.send_group(&mut net, &group, &m).unwrap();
    alice.open_group_spread(&group, NOW).unwrap();
    let once = OutgoingAttachment {
        view_once: true,
        ..image(GPS_JPG)
    };
    alice
        .send_group_attachment(&mut net, &group, &once)
        .unwrap();
    net.leave(&alice, GROUP_MEDIA_DEPOSITS);
    let events = poll(&mut net, &mut bob);
    assert_eq!(group_texts(&events, &group).len(), 1);
    let (_, header, _) = media(&events).remove(0);
    assert_eq!(header.expire_secs(), 300);
    assert!(matches!(header.body(), Body::Attachment(i) if i.view_once()));
    assert_eq!(bob.group_ephemeral(&group).unwrap(), 0, "rien n'est imposé");
}

/// La durée par défaut des nouvelles conversations vaut aussi pour les nouveaux groupes.
#[test]
fn a_new_group_takes_the_default_duration() {
    let mut net = net();
    let mut alice = user();
    alice.set_default_ephemeral(3600).unwrap();
    let g = alice.create_group(&mut net, &r(R1), "Alice").unwrap();
    assert_eq!(alice.group_ephemeral(&g).unwrap(), 3600);
}

/// Seize médias en route (la file d'un membre dans le facteur est pleine) : un texte les double tous, et
/// aucun n'est perdu. Avec la tolérance par défaut d'OpenMLS (5 messages), tous le seraient.
#[test]
fn a_text_overtakes_a_full_courier_and_nothing_is_lost() {
    let World {
        mut net,
        mut alice,
        mut bob,
        mut carol,
        group,
        ..
    } = world();
    alice.open_group_spread(&group, NOW).unwrap();
    let data = photo(MAX_GROUP_MEDIA_LEN);
    // L'application Android réduit ses photos et vocaux de groupe à 240 Kio (`GROUP_MEDIA_BYTES`).
    const { assert!(MAX_GROUP_MEDIA_LEN >= 240 * 1024) };
    for _ in 0..16 {
        alice
            .send_group_attachment(&mut net, &group, &image(&data))
            .unwrap();
    }
    alice.send_group(&mut net, &group, &text("vite")).unwrap();
    assert_eq!(group_texts(&poll(&mut net, &mut bob), &group).len(), 1);
    let mut got = 0;
    for _ in 0..16 {
        net.leave(&alice, GROUP_MEDIA_DEPOSITS);
        // Carol relève aussi : sa boîte (256 blobs au plus) ne déborde pas.
        poll(&mut net, &mut carol);
        got += media(&poll(&mut net, &mut bob)).len();
        net.hour += 1;
    }
    assert_eq!((got, net.refused), (16, 0));
}
