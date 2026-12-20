//! Pièces jointes de bout en bout (tâche 15) : métadonnées retirées avant l'envoi, découpage en blocs
//! indiscernables des messages, réassemblage borné et strict chez le destinataire.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::media::sanitize;
use pm_core::message::{
    AppMessage, AttachmentInfo, AttachmentKind, Body, CHUNK_LEN, MAX_ATTACHMENT_LEN, MessageId,
};
use pm_core::messenger::{
    Event, MAX_INCOMING_ATTACHMENTS, Messenger, OutgoingAttachment, RelayAddress, RelayLink,
    attachment_deposits,
};
use pm_core::session::ContactId;
use pm_proto::{AuthKey, BLOB_LEN, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";
const GPS_JPG: &[u8] = include_bytes!("fixtures/gps.jpg");

/// Relais en mémoire qui garde chaque blob déposé (ce que voit l'opérateur).
struct Local {
    state: RelayState,
    blobs: Vec<Vec<u8>>,
}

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
        if let Command::Send { blob, .. } = &command {
            self.blobs.push(blob.as_bytes().to_vec());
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

fn net() -> Local {
    Local {
        state: RelayState::new(Limits {
            pow_bits: 8,
            ..Limits::default()
        })
        .unwrap(),
        blobs: Vec::new(),
    }
}

fn messenger() -> Messenger {
    Messenger::new(&IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}

/// Alice et Bob connectés ; renvoie (alice, bob, Bob chez Alice, Alice chez Bob).
fn pair(net: &mut Local) -> (Messenger, Messenger, ContactId, ContactId) {
    let (mut alice, mut bob) = (messenger(), messenger());
    let relay = RelayAddress::new(RELAY).unwrap();
    let inv = alice.create_invitation(net, &relay, NOW).unwrap();
    let a = bob
        .accept_invitation(net, &inv, &relay, "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.poll(net, NOW).unwrap();
    alice.poll(net, NOW).unwrap();
    (alice, bob, b, a)
}

fn outgoing<'a>(kind: AttachmentKind, mime: &'a str, data: &'a [u8]) -> OutgoingAttachment<'a> {
    OutgoingAttachment {
        kind,
        mime,
        name: None,
        data,
        reply_to: None,
        view_once: false,
    }
}

fn raw(m: &mut Messenger, net: &mut Local, to: &ContactId, body: Body) -> MessageId {
    let msg = AppMessage::new(MessageId::random().unwrap(), None, 0, body).unwrap();
    m.send(net, to, &msg).unwrap();
    msg.id()
}

#[test]
fn image_arrives_without_metadata_in_blocks_identical_to_messages() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = pair(&mut net);
    let before = net.blobs.len();
    let mut out = outgoing(AttachmentKind::Image, "image/heic", GPS_JPG);
    out.name = Some("vacances.jpg");
    let id = alice
        .send_attachment(&mut net, &b, &out)
        .unwrap()
        .header
        .id();

    let clean = sanitize(GPS_JPG).unwrap();
    let chunks = clean.len().div_ceil(CHUNK_LEN);
    assert_eq!(chunks, 1);
    assert_eq!(
        net.blobs.len() - before,
        2,
        "en-tête + bloc (2 : déjà une puissance de deux)"
    );
    assert!(
        net.blobs[before..]
            .iter()
            .all(|blob| blob.len() == BLOB_LEN)
    );

    let ev = bob.poll(&mut net, NOW).unwrap();
    let [
        Event::Attachment {
            contact,
            header,
            data,
        },
    ] = &ev[..]
    else {
        panic!("{ev:?}")
    };
    assert_eq!(contact, &a);
    assert_eq!(header.id(), id);
    let Body::Attachment(info) = header.body() else {
        panic!()
    };
    assert_eq!(info.kind(), AttachmentKind::Image);
    assert_eq!(
        info.mime(),
        "image/jpeg",
        "type déduit du contenu, pas du déclaré"
    );
    assert_eq!(info.name(), Some("vacances.jpg"));
    assert_eq!(data, &clean);
    assert!(!data.windows(6).any(|w| w == b"Secret"));
}

#[test]
fn largest_attachment_arrives_intact_and_larger_is_refused_before_sending() {
    let mut net = net();
    let (mut alice, mut bob, b, _) = pair(&mut net);
    let big: Vec<u8> = (0..MAX_ATTACHMENT_LEN)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    alice
        .send_attachment(
            &mut net,
            &b,
            &outgoing(AttachmentKind::File, "application/octet-stream", &big),
        )
        .unwrap();
    let ev = bob.poll(&mut net, NOW).unwrap();
    let [Event::Attachment { data, .. }] = &ev[..] else {
        panic!("{} événements", ev.len())
    };
    assert_eq!(data, &big);

    let mut too_big = big;
    too_big.push(0);
    let before = net.blobs.len();
    assert!(matches!(
        alice.send_attachment(
            &mut net,
            &b,
            &outgoing(AttachmentKind::File, "a/b", &too_big)
        ),
        Err(Error::InvalidParams)
    ));
    assert_eq!(net.blobs.len(), before, "rien n'est parti");
}

#[test]
fn an_image_must_really_be_an_image() {
    let mut net = net();
    let (mut alice, _bob, b, _) = pair(&mut net);
    let before = net.blobs.len();
    for data in [&b"%PDF-1.7"[..], &GPS_JPG[..200]] {
        assert!(
            alice
                .send_attachment(
                    &mut net,
                    &b,
                    &outgoing(AttachmentKind::Image, "image/jpeg", data)
                )
                .is_err()
        );
    }
    assert_eq!(net.blobs.len(), before);
}

#[test]
fn a_voice_message_is_only_the_project_container_with_fixed_type_and_no_name() {
    const TONE: &[u8] = include_bytes!("data/tone-440hz.pmv");
    let mut net = net();
    let (mut alice, mut bob, b, _) = pair(&mut net);
    let before = net.blobs.len();
    // Un fichier audio ordinaire (Ogg, avec ses étiquettes) n'est jamais envoyé comme message vocal.
    for data in [
        &b"OggS\x00\x02OpusHead...OpusTags ENCODER=x"[..],
        &TONE[..TONE.len() - 3],
        GPS_JPG,
    ] {
        let out = outgoing(AttachmentKind::Voice, "audio/ogg", data);
        assert!(matches!(
            alice.send_attachment(&mut net, &b, &out),
            Err(Error::InvalidParams)
        ));
    }
    assert_eq!(net.blobs.len(), before);

    // Type et nom annoncés par l'appelant : ignorés.
    let mut out = outgoing(AttachmentKind::Voice, "audio/ogg", TONE);
    out.name = Some("Enregistrement 2026-12-20 chez Paul.ogg");
    alice.send_attachment(&mut net, &b, &out).unwrap();
    let ev = bob.poll(&mut net, NOW).unwrap();
    let [Event::Attachment { header, data, .. }] = &ev[..] else {
        panic!("{ev:?}")
    };
    let Body::Attachment(info) = header.body() else {
        panic!()
    };
    assert_eq!(info.kind(), AttachmentKind::Voice);
    assert_eq!(info.mime(), "audio/x-pm-voice");
    assert_eq!(info.name(), None);
    assert_eq!(&data[..], TONE);
}

#[test]
fn forged_chunk_sequences_never_produce_an_attachment() {
    let mut net = net();
    // Bob est hostile : il fabrique lui-même des en-têtes et des blocs incohérents.
    let (mut alice, mut bob, _, a) = pair(&mut net);
    let info = |size: u32| {
        Body::Attachment(AttachmentInfo::new(AttachmentKind::File, size, "a/b", None).unwrap())
    };
    let chunk = |attachment: MessageId, index: u16, len: usize| Body::Chunk {
        attachment,
        index,
        data: vec![1; len],
    };

    // Bloc sans en-tête.
    raw(
        &mut bob,
        &mut net,
        &a,
        chunk(MessageId::random().unwrap(), 0, 10),
    );
    // Blocs dans le désordre (le bloc 1 avant le 0) : pièce jointe abandonnée.
    let h = raw(
        &mut bob,
        &mut net,
        &a,
        info(u32::try_from(CHUNK_LEN).unwrap() + 10),
    );
    raw(&mut bob, &mut net, &a, chunk(h, 1, 10));
    raw(&mut bob, &mut net, &a, chunk(h, 0, CHUNK_LEN));
    raw(&mut bob, &mut net, &a, chunk(h, 1, 10));
    // Bloc de mauvaise longueur.
    let h = raw(&mut bob, &mut net, &a, info(10));
    raw(&mut bob, &mut net, &a, chunk(h, 0, 9));
    // Bloc en double, puis bloc au-delà du dernier.
    let h = raw(&mut bob, &mut net, &a, info(20));
    raw(&mut bob, &mut net, &a, chunk(h, 0, 10));
    raw(&mut bob, &mut net, &a, chunk(h, 2, 10));
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![],
        "aucun événement"
    );
    assert_eq!(alice.incoming_attachments(), 0, "tout a été abandonné");

    // Une pièce jointe régulière passe toujours ensuite.
    let h = raw(&mut bob, &mut net, &a, info(3));
    raw(&mut bob, &mut net, &a, chunk(h, 0, 3));
    assert!(matches!(
        &alice.poll(&mut net, NOW).unwrap()[..],
        [Event::Attachment { .. }]
    ));
}

#[test]
fn unfinished_attachments_are_bounded_per_contact() {
    let mut net = net();
    let (mut alice, mut bob, _, a) = pair(&mut net);
    let info =
        Body::Attachment(AttachmentInfo::new(AttachmentKind::File, 100, "a/b", None).unwrap());
    let mut headers = Vec::new();
    for _ in 0..MAX_INCOMING_ATTACHMENTS + 3 {
        headers.push(raw(&mut bob, &mut net, &a, info.clone()));
    }
    assert_eq!(alice.poll(&mut net, NOW).unwrap(), vec![]);
    assert_eq!(alice.incoming_attachments(), MAX_INCOMING_ATTACHMENTS);
    // Les plus anciennes sont abandonnées au profit des plus récentes.
    raw(
        &mut bob,
        &mut net,
        &a,
        Body::Chunk {
            attachment: headers[0],
            index: 0,
            data: vec![0; 100],
        },
    );
    let last = *headers.last().unwrap();
    raw(
        &mut bob,
        &mut net,
        &a,
        Body::Chunk {
            attachment: last,
            index: 0,
            data: vec![0; 100],
        },
    );
    let ev = alice.poll(&mut net, NOW).unwrap();
    let [Event::Attachment { header, .. }] = &ev[..] else {
        panic!("{ev:?}")
    };
    assert_eq!(header.id(), last);
}

#[test]
fn deleting_a_contact_discards_its_unfinished_attachments() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = pair(&mut net);
    let info =
        Body::Attachment(AttachmentInfo::new(AttachmentKind::File, 100, "a/b", None).unwrap());
    raw(&mut bob, &mut net, &a, info);
    alice.poll(&mut net, NOW).unwrap();
    assert_eq!(alice.incoming_attachments(), 1);
    alice.delete_contact(&mut net, &b).unwrap();
    assert_eq!(alice.incoming_attachments(), 0);
}

#[test]
fn deposit_count_reveals_only_an_order_of_magnitude() {
    assert_eq!(attachment_deposits(2), 2);
    assert_eq!(attachment_deposits(3), 4);
    assert_eq!(attachment_deposits(5), 8);
    assert_eq!(attachment_deposits(8), 8);
    assert_eq!(attachment_deposits(65), 128);
    assert_eq!(attachment_deposits(129), 130, "plafonné au maximum");
    assert_eq!(attachment_deposits(130), 130);

    // Sur le fil : 5 et 7 messages (en-tête + 4 ou 6 blocs) donnent tous deux 8 dépôts, et le
    // destinataire ne reçoit que les pièces jointes.
    let mut net = net();
    let (mut alice, mut bob, b, _) = pair(&mut net);
    for chunks in [4usize, 6] {
        let data = vec![7u8; CHUNK_LEN * (chunks - 1) + 1];
        let before = net.blobs.len();
        alice
            .send_attachment(&mut net, &b, &outgoing(AttachmentKind::File, "a/b", &data))
            .unwrap();
        assert_eq!(net.blobs.len() - before, 8);
        let ev = bob.poll(&mut net, NOW).unwrap();
        assert!(matches!(&ev[..], [Event::Attachment { data: d, .. }] if *d == data));
    }
}
