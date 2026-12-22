//! Fuzzing **structuré** (arbitrary) du format de message applicatif, dans le sens « construction →
//! encodage → décodage » : tout message que l'application peut construire se décode à l'identique
//! (aucune perte, aucun champ réinterprété), et l'encodage est de taille fixe. Complète `app_message`
//! (sens « octets → décodage → ré-encodage »). Campagne red team, docs/REDTEAM.md.
#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use pm_core::message::{
    APP_MESSAGE_LEN, AppMessage, AttachmentInfo, AttachmentKind, Body, IntroId, MessageId,
};

#[derive(Arbitrary, Debug)]
enum Kind {
    Image,
    File,
    Voice,
}

#[derive(Arbitrary, Debug)]
enum In {
    Text(String),
    Edit([u8; 16], String),
    Delete([u8; 16]),
    Receipt([u8; 16]),
    SetEphemeral(u32),
    ProposeEphemeral(u32),
    Noise,
    Attachment(Kind, u32, String, Option<String>, bool),
    Chunk([u8; 16], u16, Vec<u8>),
    GroupKey(Vec<u8>),
    WakeClear,
    /// Présentation de contacts (B1) : proposition, réponse, transmission.
    IntroPropose([u8; 16], String, bool),
    IntroReply([u8; 16], Vec<u8>),
    IntroForward([u8; 16], Vec<u8>),
    /// Annonce de boîte déplacée, carte quelconque (presque toujours refusée à la construction).
    GroupBox(u32, u32, Vec<u8>),
    /// Annonce de boîte déplacée, carte bien formée (identifiants et nom tirés par le fuzzer).
    GroupBoxCard(u32, u32, [u8; 32], [u8; 32], [u8; 32], String),
}

#[derive(Arbitrary, Debug)]
struct Input {
    id: [u8; 16],
    reply_to: Option<[u8; 16]>,
    expire: u32,
    body: In,
}

fuzz_target!(|input: Input| {
    let body = match input.body {
        In::Text(t) => Body::Text(t),
        In::Edit(target, text) => Body::Edit {
            target: MessageId::from_bytes(target),
            text,
        },
        In::Delete(t) => Body::Delete {
            target: MessageId::from_bytes(t),
        },
        In::Receipt(t) => Body::Receipt {
            target: MessageId::from_bytes(t),
        },
        In::SetEphemeral(seconds) => Body::SetEphemeral { seconds },
        In::ProposeEphemeral(seconds) => Body::ProposeEphemeral { seconds },
        In::Noise => Body::Noise,
        In::Attachment(kind, size, mime, name, once) => {
            let kind = match kind {
                Kind::Image => AttachmentKind::Image,
                Kind::File => AttachmentKind::File,
                Kind::Voice => AttachmentKind::Voice,
            };
            let Ok(info) = AttachmentInfo::new(kind, size, &mime, name.as_deref()) else {
                return;
            };
            let info = if once {
                let Ok(info) = info.once() else {
                    return;
                };
                info
            } else {
                info
            };
            Body::Attachment(info)
        }
        In::Chunk(attachment, index, data) => Body::Chunk {
            attachment: MessageId::from_bytes(attachment),
            index,
            data,
        },
        In::GroupKey(k) => Body::GroupKey(k),
        In::WakeClear => Body::WakeClear,
        In::IntroPropose(intro, name, host) => Body::IntroPropose {
            intro: IntroId::from_bytes(intro),
            name,
            host,
        },
        In::IntroReply(intro, invitation) => Body::IntroReply {
            intro: IntroId::from_bytes(intro),
            invitation,
        },
        In::IntroForward(intro, invitation) => Body::IntroForward {
            intro: IntroId::from_bytes(intro),
            invitation,
        },
        In::GroupBox(leaf, seq, card) => Body::GroupBox { leaf, seq, card },
        In::GroupBoxCard(leaf, seq, send_id, key, seed, name) => {
            let relay = b"un.test:5223";
            let mut card = vec![1u8, 12];
            card.extend_from_slice(relay);
            card.extend_from_slice(&send_id);
            card.extend_from_slice(&key);
            card.extend_from_slice(&seed);
            let name = name.as_bytes();
            let len = name.len().min(255);
            card.push(u8::try_from(len).unwrap_or(0));
            card.extend_from_slice(name.get(..len).unwrap_or_default());
            Body::GroupBox { leaf, seq, card }
        }
    };
    let Ok(m) = AppMessage::new(
        MessageId::from_bytes(input.id),
        input.reply_to.map(MessageId::from_bytes),
        input.expire,
        body,
    ) else {
        return;
    };
    let bytes = m.encode().expect("tout message construit s'encode");
    assert_eq!(bytes.len(), APP_MESSAGE_LEN);
    // Les codes des messages et ceux de la poignée de main ne se recouvrent jamais.
    assert!(!pm_core::handshake::is_handshake(&bytes));
    let back = AppMessage::decode(&bytes).expect("tout message encodé se décode");
    assert_eq!(back, m);
});
