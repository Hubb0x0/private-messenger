//! Tests unitaires des groupes.

use super::card::member_cards;
use super::frames::{Frame, Reassembly, parse_frame, split_frames};
use super::membership::{capabilities, try_welcome};
use super::state::{GroupIncoming, GroupState};
use super::transport::epoch_seed;
use super::*;
use crate::message::{AppMessage, AttachmentInfo, AttachmentKind, Body, MessageId};
use crate::messenger::{Event, Incoming, RelayAddress, RelayLink};
use crate::mls_storage::{MlsProvider, SafeStorage};
use crate::queue::{open_blob, seal_blob};
use crate::secrets::{Identity, QueueKey};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{
    BasicCredential, CredentialWithKey, GroupId as MlsGroupId, KeyPackage, LeafNodeParameters,
    MlsGroup,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use pm_proto::{AuthKey, Blob, Command, Response, SendId, SignedCommand};
use pm_relay::state::{Limits, RelayState};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";

/// Relais local qui garde aussi une copie de chaque dépôt (relais complice dans les tests).
struct Net {
    state: RelayState,
    deposits: Vec<(SendId, Blob)>,
}

impl RelayLink for Net {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response> {
        if let Command::Send { send_id, blob } = &command {
            self.deposits.push((*send_id, blob.clone()));
        }
        let nonce = self.state.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.state.pow_bits()).unwrap();
        }
        Ok(self.state.handle(&signed, &nonce, NOW / 3600))
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new(RELAY).unwrap()
}

fn user() -> Messenger {
    Messenger::new(&Identity::generate().unwrap()).unwrap()
}

fn connect(net: &mut Net, a: &mut Messenger, b: &mut Messenger) -> (ContactId, ContactId) {
    let inv = a.create_invitation(net, &relay(), NOW).unwrap();
    let a_for_b = b.accept_invitation(net, &inv, &relay(), "", NOW).unwrap();
    let Some(Event::ContactRequested { contact }) = a.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    b.poll(net, NOW).unwrap();
    a.poll(net, NOW).unwrap();
    (contact, a_for_b)
}

/// Alice administratrice ; Bob et Carol membres.
fn world() -> (Net, Messenger, Messenger, Messenger, GroupId) {
    let mut net = Net {
        state: RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .unwrap(),
        deposits: Vec::new(),
    };
    let (mut alice, mut bob, mut carol) = (user(), user(), user());
    let (b, a_b) = connect(&mut net, &mut alice, &mut bob);
    let (c, a_c) = connect(&mut net, &mut alice, &mut carol);
    bob.share_key_package(&mut net, &a_b, &relay(), "Bob")
        .unwrap();
    carol
        .share_key_package(&mut net, &a_c, &relay(), "Carol")
        .unwrap();
    alice.poll(&mut net, NOW).unwrap();
    let g = alice.create_group(&mut net, &relay(), "Alice").unwrap();
    alice.add_member(&mut net, &g, &b).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    alice.add_member(&mut net, &g, &c).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    carol.poll(&mut net, NOW).unwrap();
    (net, alice, bob, carol, g)
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

/// Tâche 25 : le magasin MLS renvoie une erreur au lieu de paniquer, quelle que soit la valeur
/// abîmée (le `MemoryStorage` d'OpenMLS paniquait).
#[test]
fn a_corrupted_mls_storage_gives_errors_not_panics() {
    let (_net, alice, _bob, _carol, g) = world();
    let id = MlsGroupId::from_slice(&g.0);
    let snapshot: Vec<(Vec<u8>, Vec<u8>)> = {
        let values = alice.groups.provider.storage().values.read().unwrap();
        values
            .iter()
            .map(|(k, v)| (k.clone(), v.to_vec()))
            .collect()
    };
    assert!(snapshot.len() > 5);
    for (target, original) in &snapshot {
        for bad in [
            b"{".to_vec(),
            b"[]".to_vec(),
            b"null".to_vec(),
            original[..original.len() / 2].to_vec(),
        ] {
            let storage = SafeStorage::default();
            {
                let mut values = storage.values.write().unwrap();
                for (k, v) in &snapshot {
                    let v = if k == target { bad.clone() } else { v.clone() };
                    values.insert(k.clone(), zeroize::Zeroizing::new(v));
                }
            }
            // Erreur ou groupe chargé : jamais de panique.
            let _ = MlsGroup::load(&storage, &id);
        }
    }
}

/// Tâche 25 : supprimer un groupe ne laisse aucune proposition en attente dans le magasin
/// (corrige `clear_proposal_queue` d'OpenMLS, qui oubliait le libellé de la clé).
#[test]
fn deleting_a_group_leaves_no_queued_proposal() {
    let (mut net, mut alice, _bob, _carol, g) = world();
    {
        let groups = &mut alice.groups;
        let st = groups.groups.get_mut(&g).unwrap();
        st.mls
            .propose_self_update(&groups.provider, &st.signer, LeafNodeParameters::default())
            .unwrap();
    }
    let queued = |m: &Messenger| {
        let values = m.groups.provider.storage().values.read().unwrap();
        values
            .keys()
            .filter(|k| k.starts_with(b"QueuedProposal"))
            .count()
    };
    assert_eq!(queued(&alice), 1);
    alice.leave_group(&mut net, &g).unwrap();
    assert_eq!(queued(&alice), 0);
}

#[test]
fn a_damaged_snapshot_is_rejected_without_panicking() {
    let (mut net, mut alice, _bob, _carol, g) = world();
    alice.send_group(&mut net, &g, &text("état")).unwrap();
    let identity = Identity::generate().unwrap();
    let snap = alice.snapshot().unwrap();
    // L'instantané complet se relit et se réécrit à l'identique (taille : l'ordre des tables varie).
    let back = Messenger::restore(&identity, &snap).unwrap();
    assert_eq!(back.snapshot().unwrap().len(), snap.len());
    assert_eq!(back.groups(), vec![g.clone()]);
    // Toute troncature et toute altération sont refusées (empreinte vérifiée avant lecture).
    let step = (snap.len() / 3000).max(1);
    for cut in (0..snap.len()).step_by(step) {
        assert!(
            Messenger::restore(&identity, &snap[..cut]).is_err(),
            "{cut}"
        );
        let mut bad = snap.to_vec();
        bad[cut] ^= 0x41;
        assert!(Messenger::restore(&identity, &bad).is_err(), "{cut}");
    }
    let mut longer = snap.to_vec();
    longer.push(0);
    assert!(Messenger::restore(&identity, &longer).is_err());
}

#[test]
fn a_commit_from_a_non_administrator_is_ignored() {
    let (mut net, mut alice, mut bob, mut carol, g) = world();
    let epoch = carol.group_epoch(&g).unwrap();
    // Bob contourne l'API et forge un commit valide pour MLS (mise à jour de sa feuille).
    let groups = &mut bob.groups;
    let st = groups.groups.get_mut(&g).unwrap();
    let bundle = st
        .mls
        .self_update(&groups.provider, &st.signer, LeafNodeParameters::default())
        .unwrap();
    let forged = bundle.into_commit().tls_serialize_detached().unwrap();
    let mut events = Vec::new();
    carol.on_group_message(&mut net, &g, forged, 0, &mut events);
    assert!(events.is_empty());
    assert_eq!(carol.group_epoch(&g).unwrap(), epoch, "commit non appliqué");
    // Le groupe reste utilisable.
    alice.send_group(&mut net, &g, &text("toujours")).unwrap();
    let ev = carol.poll(&mut net, NOW).unwrap();
    assert!(
        matches!(ev.as_slice(), [Event::GroupMessage { sender: 0, .. }]),
        "{ev:?}"
    );
}

/// Relecture indépendante, G7 : Bob, simple membre, contourne l'API et invite Dave sur une
/// branche du groupe qu'il est seul à connaître. Dave ne doit pas croire qu'il a rejoint le groupe.
#[test]
fn g7_a_welcome_from_a_non_administrator_is_refused() {
    let (mut net, _alice, mut bob, _carol, g) = world();
    let mut dave = user();
    let (d, b_d) = connect(&mut net, &mut bob, &mut dave);
    dave.share_key_package(&mut net, &b_d, &relay(), "Dave")
        .unwrap();
    bob.poll(&mut net, NOW).unwrap();
    let groups = &mut bob.groups;
    let kp = groups.received.remove(&d).unwrap();
    let st = groups.groups.get_mut(&g).unwrap();
    let (_, welcome, _) = st
        .mls
        .add_members(&groups.provider, &st.signer, &[kp])
        .unwrap();
    let welcome = welcome.tls_serialize_detached().unwrap();
    assert!(try_welcome(&dave.groups.provider, &welcome).is_none());
}

/// Relecture indépendante, G4 : des messages d'époques lointaines ne s'installent pas dans le
/// tampon des messages « en avance », et un tampon plein laisse entrer le message le plus récent.
#[test]
fn g4_far_future_messages_do_not_poison_the_early_buffer() {
    let (mut net, _alice, mut bob, mut carol, g) = world();
    let groups = &mut bob.groups;
    let st = groups.groups.get_mut(&g).unwrap();
    let wire = st
        .mls
        .create_message(&groups.provider, &st.signer, &text("x").encode().unwrap())
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    // L'époque est en clair dans l'en-tête : version (2), format (2), identifiant du groupe
    // (longueur sur un octet), puis l'époque sur huit octets.
    let at = 5 + usize::from(wire[4]);
    let current = carol.group_epoch(&g).unwrap();
    let with_epoch = |epoch: u64, mark: u8| {
        let mut w = wire.clone();
        w[at..at + 8].copy_from_slice(&epoch.to_be_bytes());
        *w.last_mut().unwrap() = mark;
        w
    };
    let mut events = Vec::new();
    for i in 0..40u8 {
        carol.on_group_message(&mut net, &g, with_epoch(1 << 60, i), 0, &mut events);
    }
    assert!(
        carol.groups.groups[&g].early.is_empty(),
        "époque lointaine jetée"
    );
    for i in 0..40u8 {
        carol.on_group_message(&mut net, &g, with_epoch(current + 1, i), 0, &mut events);
    }
    let early = &carol.groups.groups[&g].early;
    assert_eq!(early.len(), MAX_EARLY);
    assert_eq!(
        early.last().unwrap().last(),
        Some(&39),
        "le plus récent est gardé"
    );
    assert!(events.is_empty());
}

/// Un membre ne peut annoncer que sa propre boîte : Bob, qui contourne l'API, ne détourne pas les
/// dépôts destinés à Alice vers une boîte qu'il contrôle.
#[test]
fn a_box_notice_for_someone_else_is_ignored() {
    let (mut net, _alice, mut bob, mut carol, g) = world();
    let groups = &mut bob.groups;
    let st = groups.groups.get_mut(&g).unwrap();
    let own = st
        .mls
        .own_leaf_node()
        .and_then(MemberCard::of_leaf)
        .unwrap();
    let forge =
        |st: &mut GroupState, provider: &MlsProvider, leaf: u32, seq: u32, card: &MemberCard| {
            let notice = AppMessage::new(
                crate::message::MessageId::random().unwrap(),
                None,
                0,
                Body::GroupBox {
                    leaf,
                    seq,
                    card: card.encode().unwrap().to_vec(),
                },
            )
            .unwrap();
            st.mls
                .create_message(provider, &st.signer, &notice.encode().unwrap())
                .unwrap()
                .tls_serialize_detached()
                .unwrap()
        };
    // Pour la feuille d'Alice (0), puis pour celle de Carol elle-même (2) : refusées.
    for leaf in [0u32, 2] {
        let forged = forge(st, &groups.provider, leaf, 1, &own);
        let mut events = Vec::new();
        carol.on_group_message(&mut net, &g, forged, 0, &mut events);
        assert!(events.is_empty());
        assert!(carol.groups.groups[&g].moved.is_empty(), "feuille {leaf}");
    }
    // Pour la sienne (1) : acceptée, sans événement.
    let honest = forge(st, &groups.provider, 1, 1, &own);
    let mut events = Vec::new();
    carol.on_group_message(&mut net, &g, honest, 0, &mut events);
    assert!(events.is_empty());
    let moved = &carol.groups.groups[&g].moved;
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].0, 1);
    // Un numéro déjà vu ne change plus rien, même avec une autre carte ; le suivant, si (G6).
    let mut other = own.clone();
    other.send_id = SendId::from_bytes([0x5a; 32]);
    for (seq, expected) in [(1, &own.send_id), (2, &other.send_id)] {
        let again = forge(st, &groups.provider, 1, seq, &other);
        carol.on_group_message(&mut net, &g, again, 0, &mut events);
        let moved = &carol.groups.groups[&g].moved;
        assert_eq!(moved.len(), 1);
        assert!(moved[0].1.send_id == *expected, "numéro {seq}");
    }
}

/// Relecture indépendante, G1 : OpenMLS garde les secrets de trois époques passées, et un membre
/// retiré y figurait. Son message tardif ne doit ni rediriger la boîte du nouveau venu qui occupe
/// sa feuille, ni s'afficher sous le nom de ce nouveau venu.
#[test]
fn g1_a_removed_member_cannot_act_as_the_newcomer_who_took_its_leaf() {
    let (mut net, mut alice, mut bob, mut carol, g) = world();
    let mut dave = user();
    let (d, a_d) = connect(&mut net, &mut alice, &mut dave);
    dave.share_key_package(&mut net, &a_d, &relay(), "Dave")
        .unwrap();
    alice.poll(&mut net, NOW).unwrap();
    let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
    // Carol prépare, tant qu'elle est membre, une annonce de boîte et un texte.
    let groups = &mut carol.groups;
    let st = groups.groups.get_mut(&g).unwrap();
    let own = st
        .mls
        .own_leaf_node()
        .and_then(MemberCard::of_leaf)
        .unwrap();
    let notice = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::GroupBox {
            leaf: carol_index,
            seq: 1,
            card: own.encode().unwrap().to_vec(),
        },
    )
    .unwrap();
    let mut forge = |m: &AppMessage| {
        st.mls
            .create_message(&groups.provider, &st.signer, &m.encode().unwrap())
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    };
    let late_notice = forge(&notice);
    let late_text = forge(&text("je suis Dave"));
    // Carol est retirée, Dave prend sa feuille ; Bob suit les deux changements.
    alice.remove_member(&mut net, &g, carol_index).unwrap();
    alice.add_member(&mut net, &g, &d).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    dave.poll(&mut net, NOW).unwrap();
    assert_eq!(
        dave.groups.groups[&g].mls.own_leaf_index().u32(),
        carol_index,
        "Dave occupe l'ancienne feuille de Carol"
    );
    for late in [late_notice, late_text] {
        let mut events = Vec::new();
        bob.on_group_message(&mut net, &g, late, 0, &mut events);
        assert!(events.is_empty(), "rien n'est affiché au nom de Dave");
        assert!(
            bob.groups.groups[&g].moved.is_empty(),
            "boîte de Dave intacte"
        );
    }
}

#[test]
fn a_removed_member_colluding_with_the_relay_reads_nothing_new() {
    let (mut net, mut alice, bob, mut carol, g) = world();
    let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
    alice.remove_member(&mut net, &g, carol_index).unwrap();
    net.deposits.clear();
    alice.send_group(&mut net, &g, &text("secret")).unwrap();
    // Carol connaît la carte de Bob (clé de file, clé d'envoi) et le relais lui donne le blob déposé
    // pour Bob ; elle n'a pas encore traité son retrait (ancienne époque).
    let bob_inbox = bob.groups.groups[&g].inbox.send_id;
    let card = member_cards(&carol.groups.groups[&g].mls, &[], &[])
        .into_iter()
        .find(|c| c.send_id == bob_inbox)
        .unwrap();
    let (_, blob) = net.deposits.iter().find(|(s, _)| *s == bob_inbox).unwrap();
    let frame = open_blob(&card.queue_key, &card.send_id, blob).unwrap();
    let mls = Reassembly::default()
        .push(parse_frame(&frame).unwrap())
        .unwrap();
    let mut events = Vec::new();
    carol.on_group_message(&mut net, &g, mls, 0, &mut events);
    assert!(events.is_empty(), "nouvelle époque illisible");
    // Puis son retrait arrive : le message mis de côté disparaît avec le groupe.
    assert_eq!(
        carol.poll(&mut net, NOW).unwrap(),
        vec![Event::GroupRemoved { group: g.clone() }]
    );
}

/// Red team RT-12 : un membre retiré connaît la carte (relais, file, graine d'envoi) de chaque autre
/// membre. Après son retrait, et dès que la victime a relevé le commit, il ne doit plus pouvoir
/// déposer dans sa boîte (remplissage, tampon des messages « en avance », réassemblages évincés).
#[test]
fn rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes() {
    let (mut net, mut alice, mut bob, carol, g) = world();
    let bob_inbox = bob.groups.groups[&g].inbox.send_id;
    let card = member_cards(&carol.groups.groups[&g].mls, &[], &[])
        .into_iter()
        .find(|c| c.send_id == bob_inbox)
        .unwrap();
    // Toutes les clés que Carol peut connaître : la graine de la carte, et celles de ses époques.
    let mut stolen = vec![*card.sender_seed];
    stolen.push(
        *epoch_seed(
            &carol.groups.groups[&g].mls,
            &carol.groups.provider,
            &card.send_id,
        )
        .unwrap(),
    );
    let carol_index = carol.groups.groups[&g].mls.own_leaf_index().u32();
    alice.remove_member(&mut net, &g, carol_index).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    for seed in stolen {
        let frame = vec![FRAME_NOISE];
        let blob = seal_blob(&card.queue_key, &card.send_id, &frame).unwrap();
        let mut seed = seed;
        let key = AuthKey::from_seed(&mut seed);
        let r = net
            .request(
                &card.relay,
                Command::Send {
                    send_id: card.send_id,
                    blob,
                },
                Some(&key),
            )
            .unwrap();
        assert_eq!(
            r,
            Response::Err(pm_proto::ErrorCode::Refused),
            "dépôt accepté"
        );
    }
    // Les membres restants, eux, continuent d'écrire à Bob.
    alice.send_group(&mut net, &g, &text("sans Carol")).unwrap();
    let ev = bob.poll(&mut net, NOW).unwrap();
    assert!(
        matches!(ev.as_slice(), [Event::GroupMessage { .. }]),
        "{ev:?}"
    );
}

#[test]
fn frames_roundtrip_and_bursts_are_rounded() {
    let msg: Vec<u8> = (0..FRAME_CAPACITY * 2 + 5)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let frames = split_frames(&msg).unwrap();
    assert_eq!(frames.len(), 4, "3 blocs de données + 1 factice");
    let mut r = Reassembly::default();
    let mut out = None;
    for f in frames.iter().rev() {
        out = out.or(r.push(parse_frame(f).unwrap()));
    }
    assert_eq!(out.unwrap(), msg);
    assert!(split_frames(&vec![1; FRAME_CAPACITY * MAX_FRAMES + 1]).is_err());
    assert!(split_frames(&[]).is_err());
}

#[test]
fn frames_are_parsed_strictly() {
    assert_eq!(parse_frame(&[FRAME_NOISE]).unwrap(), Frame::Noise);
    assert!(parse_frame(&[FRAME_NOISE, 0]).is_err());
    assert!(parse_frame(&[]).is_err());
    assert!(parse_frame(&[2]).is_err());
    let mut f = vec![FRAME_DATA];
    f.extend_from_slice(&[0; 16]);
    for (index, count) in [(0u8, 0u8), (1, 1), (0, 9)] {
        let mut g = f.clone();
        g.extend_from_slice(&[index, count, 7]);
        assert!(parse_frame(&g).is_err(), "{index}/{count}");
    }
    let mut g = f.clone();
    g.extend_from_slice(&[0, 1]);
    assert!(parse_frame(&g).is_err(), "données vides");
}

#[test]
fn member_cards_roundtrip_and_reject_garbage() {
    let card = MemberCard {
        relay: RelayAddress::new("relais.test:5223").unwrap(),
        send_id: SendId::from_bytes([1; 32]),
        queue_key: QueueKey::from_bytes(&[2; 32]),
        sender_seed: Zeroizing::new([3; 32]),
        name: "Zoé".into(),
        seq: 0,
    };
    let bytes = card.encode().unwrap();
    let back = MemberCard::parse(&bytes).unwrap();
    assert!(back.relay == card.relay && back.send_id == card.send_id);
    assert_eq!(back.name, "Zoé");
    assert_eq!(*back.sender_seed, [3; 32]);
    for cut in 0..bytes.len() {
        assert!(MemberCard::parse(&bytes[..cut]).is_err());
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(MemberCard::parse(&longer).is_err());
    let mut bad = bytes.to_vec();
    bad[0] = 2;
    assert!(MemberCard::parse(&bad).is_err());
    let mut ctl = card.clone();
    ctl.name = "a\nb".into();
    assert!(MemberCard::parse(&ctl.encode().unwrap()).is_err());
    assert!(format!("{card:?}").contains("masqué"));
}

/// M7 : une seule réserve urgente par groupe, et aucune tant qu'un déplacement de boîte est en cours.
#[test]
fn a_group_whose_box_is_already_moving_asks_for_no_spare() {
    let (mut net, _alice, mut bob, _carol, g) = world();
    assert_eq!(bob.renew_group_boxes(&mut net, NOW).unwrap(), 1);
    assert!(bob.groups.groups[&g].retiring.is_some());
    assert_eq!(bob.request_group_spares().unwrap(), 0);
    assert!(bob.groups.groups[&g].spare.is_none());
    // Déplacement terminé : la demande est prise, une fois.
    bob.groups.groups.get_mut(&g).unwrap().retiring = None;
    for _ in 0..2 {
        assert_eq!(bob.request_group_spares().unwrap(), 1);
        assert!(bob.groups.groups[&g].spare.as_ref().unwrap().urgent);
    }
}

/// La taille maximale exacte d'un groupe est admise, un membre de plus est refusé (à l'ajout par
/// l'administrateur comme à la réception de son commit).
#[test]
fn a_group_is_full_at_exactly_its_maximum() {
    use super::membership::has_room;
    assert!(has_room(MAX_GROUP_MEMBERS - 1, 1));
    assert!(!has_room(MAX_GROUP_MEMBERS, 1));
    assert!(has_room(MAX_GROUP_MEMBERS, 0));
    assert!(has_room(MAX_GROUP_MEMBERS - 2, 2));
    assert!(!has_room(MAX_GROUP_MEMBERS - 1, 2));
}

/// RT-24, côté réception : un membre hostile ne fait entrer ni fichier ni média trop grand, et ne peut
/// ni compléter ni faire perdre le média d'un autre membre.
#[test]
fn rt24_a_member_disturbs_only_its_own_incoming_media() {
    let (_, _, mut bob, _, g) = world();
    let st = bob.groups.groups.get_mut(&g).unwrap();
    let message = |body| AppMessage::new(MessageId::random().unwrap(), None, 0, body).unwrap();
    let header = |kind, size: usize| {
        let size = u32::try_from(size).unwrap();
        let info = AttachmentInfo::new(kind, size, "image/png", None).unwrap();
        message(Body::Attachment(info))
    };
    let chunk = |of: &AppMessage, index, len: usize| {
        message(Body::Chunk {
            attachment: of.id(),
            index,
            data: vec![7; len],
        })
    };
    let full = crate::message::CHUNK_LEN;
    for bad in [
        header(AttachmentKind::File, 10),
        header(AttachmentKind::Image, MAX_GROUP_MEDIA_LEN + 1),
    ] {
        assert!(st.on_media_part(&g, 0, &bad, NOW).is_none());
        assert!(st.incoming.is_empty());
    }
    let ok = header(AttachmentKind::Image, MAX_GROUP_MEDIA_LEN);
    st.on_media_part(&g, 0, &ok, NOW);
    assert_eq!(st.incoming.len(), 1);

    let honest = header(AttachmentKind::Image, full + 1);
    st.on_media_part(&g, 0, &honest, NOW);
    assert_eq!(st.incoming.len(), 1, "un seul média en cours par membre");
    let hostile = header(AttachmentKind::Voice, 5);
    st.on_media_part(&g, 2, &hostile, NOW);
    assert_eq!(st.incoming.len(), 2);
    // Bloc du média d'un autre : sans effet.
    assert!(
        st.on_media_part(&g, 2, &chunk(&honest, 0, full), NOW)
            .is_none()
    );
    assert!(
        st.on_media_part(&g, 0, &chunk(&honest, 0, full), NOW)
            .is_none()
    );
    // Bloc incohérent : seul le média de son auteur est abandonné.
    assert!(
        st.on_media_part(&g, 2, &chunk(&hostile, 1, 5), NOW)
            .is_none()
    );
    assert_eq!(st.incoming.len(), 1);
    let done = st.on_media_part(&g, 0, &chunk(&honest, 1, 1), NOW);
    assert!(matches!(
        done,
        Some(Event::GroupAttachment { sender: 0, ref data, .. }) if data.len() == full + 1
    ));
    assert!(st.incoming.is_empty());

    // Oubli à trois jours exactement, et avec le membre.
    st.on_media_part(&g, 0, &honest, NOW);
    st.expire_media(NOW + SPREAD_SECS - 1);
    assert_eq!(st.incoming.len(), 1);
    st.expire_media(NOW + SPREAD_SECS);
    assert!(st.incoming.is_empty());
    st.on_media_part(&g, 2, &honest, NOW);
    st.prune_moved(&[2]);
    assert!(st.incoming.is_empty());
}

/// Oubli des boîtes et des médias : seulement ceux des membres retirés et des feuilles sans membre.
#[test]
fn only_removed_members_and_empty_leaves_are_pruned() {
    let (_, _, mut bob, _, g) = world();
    let st = bob.groups.groups.get_mut(&g).unwrap();
    let card = st
        .mls
        .own_leaf_node()
        .and_then(MemberCard::of_leaf)
        .unwrap();
    let info = AttachmentInfo::new(AttachmentKind::Image, 10, "image/png", None).unwrap();
    for leaf in [0, 1, 2, 9] {
        st.moved.push((leaf, card.clone()));
        st.former.push((leaf, card.clone()));
        let header = AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Attachment(info.clone()),
        );
        st.on_media_part(&g, leaf, &header.unwrap(), NOW);
    }
    assert_eq!(st.incoming.len(), 4);
    st.prune_moved(&[2]);
    let leaves = |l: &[(u32, MemberCard)]| l.iter().map(|(l, _)| *l).collect::<Vec<_>>();
    assert_eq!(leaves(&st.moved), [0, 1]);
    assert_eq!(leaves(&st.former), [0, 1]);
    let media: Vec<_> = st.incoming.iter().map(|i| i.leaf).collect();
    assert_eq!(media, [0, 1]);
}

/// Boîtes précédentes et médias en cours relus dans un instantané : bornés exactement, sans doublon ni
/// genre interdit.
#[test]
fn saved_boxes_and_media_are_bounded_exactly() {
    let (_, _, mut bob, _, g) = world();
    let identity = Identity::generate().unwrap();
    let card = bob.groups.groups[&g]
        .mls
        .own_leaf_node()
        .and_then(MemberCard::of_leaf)
        .unwrap();
    let media = |leaf, kind| {
        let info = AttachmentInfo::new(kind, 10, "image/png", None).unwrap();
        let id = MessageId::random().unwrap();
        let header = AppMessage::new(id, None, 0, Body::Attachment(info)).unwrap();
        GroupIncoming {
            leaf,
            since: NOW,
            part: Incoming::start(header).unwrap(),
        }
    };
    let max = u32::try_from(MAX_GROUP_MEMBERS).unwrap();
    let all: Vec<u32> = (0..max).collect();
    let more: Vec<u32> = (0..=max).collect();
    let mut reread = |boxes: &[u32], leaves: &[u32], kind| {
        let st = bob.groups.groups.get_mut(&g).unwrap();
        st.former = boxes.iter().map(|l| (*l, card.clone())).collect();
        st.incoming = leaves.iter().map(|l| media(*l, kind)).collect();
        let snap = bob.snapshot().unwrap();
        Messenger::restore(&identity, &snap).map(|m| {
            let st = &m.groups.groups[&g];
            (st.former.len(), st.incoming.len())
        })
    };
    let image = AttachmentKind::Image;
    let n = MAX_GROUP_MEMBERS;
    assert_eq!(reread(&all, &all, image).unwrap(), (n, n));
    assert_eq!(reread(&[1, 2], &[2, 5], image).unwrap(), (2, 2));
    assert!(reread(&more, &[], image).is_err());
    assert!(reread(&[], &more, image).is_err());
    assert!(reread(&[3, 3], &[], image).is_err());
    assert!(reread(&[], &[3, 3], image).is_err());
    assert!(reread(&[], &[3], AttachmentKind::File).is_err());
}

/// Un membre qui déménage deux fois : seule sa dernière ancienne boîte est retenue, et celles des autres
/// restent.
#[test]
fn only_the_last_former_box_of_each_member_is_kept() {
    let (mut net, mut alice, mut bob, mut carol, g) = world();
    let own = |m: &Messenger| m.groups.groups[&g].inbox.send_id;
    let first = own(&bob);
    let carols = own(&carol);
    for m in [&mut bob, &mut carol] {
        assert_eq!(m.renew_group_boxes(&mut net, NOW).unwrap(), 1);
    }
    alice.poll(&mut net, NOW).unwrap();
    let former = |m: &Messenger| -> Vec<_> {
        let mut l: Vec<_> = m.groups.groups[&g]
            .former
            .iter()
            .map(|(_, c)| c.send_id)
            .collect();
        l.sort_by_key(|id| *id.as_bytes());
        l
    };
    let sorted = |mut l: Vec<pm_proto::SendId>| {
        l.sort_by_key(|id| *id.as_bytes());
        l
    };
    assert_eq!(former(&alice), sorted(vec![first, carols]));
    let second = own(&bob);
    bob.groups.groups.get_mut(&g).unwrap().retiring = None;
    assert_eq!(bob.renew_group_boxes(&mut net, NOW).unwrap(), 1);
    alice.poll(&mut net, NOW).unwrap();
    assert_eq!(former(&alice), sorted(vec![second, carols]));
}

/// Un administrateur hostile ajoute un membre dont la feuille n'a pas de carte lisible : refusé (personne
/// ne pourrait lui écrire, et son nom ne serait pas vérifié).
#[test]
fn a_commit_adding_a_leaf_without_a_card_is_ignored() {
    let (mut net, mut alice, mut bob, _, g) = world();
    let provider = MlsProvider::default();
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(b"sans carte".to_vec()).into(),
        signature_key: signer.public().into(),
    };
    let package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .build(CIPHERSUITE, &provider, &signer, credential)
        .unwrap();
    let st = alice.groups.groups.get_mut(&g).unwrap();
    let (commit, _, _) = st
        .mls
        .add_members(
            &alice.groups.provider,
            &st.signer,
            std::slice::from_ref(package.key_package()),
        )
        .unwrap();
    let before = bob.groups.groups[&g].mls.epoch();
    let mut events = Vec::new();
    let bytes = commit.tls_serialize_detached().unwrap();
    bob.on_group_message(&mut net, &g, bytes, 0, &mut events);
    assert!(events.is_empty());
    assert_eq!(bob.groups.groups[&g].mls.epoch(), before);
    assert_eq!(bob.groups.groups[&g].mls.members().count(), 3);
}

/// Un lien sans facteur (seulement dans les tests) dit ne pas étaler, et refuse un dépôt à étaler plutôt
/// que de le perdre en silence.
#[test]
fn a_link_without_a_courier_says_so_and_never_swallows_a_spread_blob() {
    let (mut net, _, bob, _, g) = world();
    let id = bob.groups.groups[&g].inbox.send_id;
    assert_eq!(net.spread_room(&[id]).unwrap(), None);
    let blob = seal_blob(&QueueKey::random().unwrap(), &id, b"x").unwrap();
    assert!(net.spread(&id, blob).is_err());
}

/// Boîte déplacée : seuls les dépôts en attente pour cette boîte sont redirigés.
#[test]
fn a_moved_box_redirects_only_its_own_pending_deposits() {
    let (mut net, mut alice, mut bob, carol, g) = world();
    let own = |m: &Messenger| m.groups.groups[&g].inbox.send_id;
    let (old, carols) = (own(&bob), own(&carol));
    let groups = &mut bob.groups;
    let st = groups.groups.get_mut(&g).unwrap();
    let card = st
        .mls
        .own_leaf_node()
        .and_then(MemberCard::of_leaf)
        .unwrap();
    let to = |byte| {
        let mut c = card.clone();
        c.send_id = SendId::from_bytes([byte; 32]);
        c
    };
    let notice = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::GroupBox {
            leaf: st.mls.own_leaf_index().u32(),
            seq: 1,
            card: to(9).encode().unwrap().to_vec(),
        },
    )
    .unwrap();
    let bytes = st
        .mls
        .create_message(&groups.provider, &st.signer, &notice.encode().unwrap())
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let outbox = &mut alice.groups.groups.get_mut(&g).unwrap().outbox;
    for send_id in [old, carols] {
        let mut card = card.clone();
        card.send_id = send_id;
        outbox.push(super::state::Outgoing {
            card,
            frame: vec![0],
            seed: Zeroizing::new([5; 32]),
            tries: 1,
        });
    }
    alice.on_group_message(&mut net, &g, bytes, 0, &mut Vec::new());
    let left: Vec<_> = alice.groups.groups[&g]
        .outbox
        .iter()
        .map(|o| (o.card.send_id, o.tries))
        .collect();
    assert_eq!(left, [(SendId::from_bytes([9; 32]), 0), (carols, 1)]);
}
