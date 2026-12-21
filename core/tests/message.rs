//! Tests du format de message applicatif : taille fixe, version, décodage strict.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::message::{
    APP_MESSAGE_LEN, AppMessage, AttachmentInfo, AttachmentKind, Body, CHUNK_LEN,
    MAX_ATTACHMENT_LEN, MAX_CHUNKS, MAX_MIME_LEN, MAX_NAME_LEN, MAX_TEXT_LEN, MessageId,
};
use pm_core::session::{Client, ContactId};

fn id(b: u8) -> MessageId {
    MessageId::from_bytes([b; 16])
}

fn samples() -> Vec<AppMessage> {
    vec![
        AppMessage::new(id(1), None, 0, Body::Text("bonjour".into())).unwrap(),
        AppMessage::new(id(2), Some(id(1)), 3600, Body::Text("réponse é ✓".into())).unwrap(),
        AppMessage::new(
            id(3),
            None,
            0,
            Body::Edit {
                target: id(1),
                text: "corrigé".into(),
            },
        )
        .unwrap(),
        AppMessage::new(id(4), None, 0, Body::Delete { target: id(1) }).unwrap(),
        AppMessage::new(id(5), None, 0, Body::Receipt { target: id(2) }).unwrap(),
        AppMessage::new(id(6), None, 0, Body::SetEphemeral { seconds: 300 }).unwrap(),
        AppMessage::new(id(7), None, 0, Body::SetEphemeral { seconds: 0 }).unwrap(),
        AppMessage::new(id(8), None, 0, Body::Noise).unwrap(),
        AppMessage::new(id(9), None, 2_419_200, Body::Text("x".repeat(MAX_TEXT_LEN))).unwrap(),
        AppMessage::new(id(10), None, 0, Body::GroupKey(vec![0x5a; 2781])).unwrap(),
    ]
}

#[test]
fn roundtrip_every_kind_and_fixed_size() {
    for m in samples() {
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), APP_MESSAGE_LEN);
        assert_eq!(AppMessage::decode(&bytes).unwrap(), m);
    }
}

#[test]
fn constructor_validates() {
    assert!(AppMessage::new(id(1), None, 0, Body::Text(String::new())).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::Text("x".repeat(MAX_TEXT_LEN + 1))).is_err());
    assert!(AppMessage::new(id(1), None, 299, Body::Text("x".into())).is_err());
    assert!(AppMessage::new(id(1), None, 2_419_201, Body::Text("x".into())).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::SetEphemeral { seconds: 10 }).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::GroupKey(Vec::new())).is_err());
    assert!(AppMessage::new(id(1), None, 0, Body::GroupKey(vec![1; 8150])).is_ok());
    assert!(AppMessage::new(id(1), None, 0, Body::GroupKey(vec![1; 8151])).is_err());
    assert!(
        AppMessage::new(
            id(1),
            None,
            0,
            Body::Edit {
                target: id(2),
                text: String::new()
            }
        )
        .is_err()
    );
}

#[test]
fn random_ids_differ() {
    assert_ne!(MessageId::random().unwrap(), MessageId::random().unwrap());
}

fn valid() -> Vec<u8> {
    AppMessage::new(id(1), None, 0, Body::Text("abc".into()))
        .unwrap()
        .encode()
        .unwrap()
        .to_vec()
}

fn rejected(bytes: &[u8]) -> bool {
    matches!(AppMessage::decode(bytes), Err(Error::Malformed))
}

#[test]
fn strict_decoding_rejects_every_violation() {
    let v = valid();
    assert!(AppMessage::decode(&v).is_ok());

    assert!(rejected(&v[..APP_MESSAGE_LEN - 1]));
    let mut longer = v.clone();
    longer.push(0);
    assert!(rejected(&longer));
    assert!(rejected(&[]));

    let mut m = v.clone();
    m[0] = 2; // version inconnue
    assert!(rejected(&m));
    for kind in [0u8, 2, 8, 9, 10, 11, 13, 255] {
        let mut m = v.clone();
        // Type inconnu (0, 13, 255), réservé à la poignée de main (8 à 10), ou charge « abc » invalide
        // pour une pièce jointe (2, 11 : tâche 15). Le type 12 est la clé de groupe (tâche 18).
        m[1] = kind;
        assert!(rejected(&m), "type {kind}");
    }
    let mut m = v.clone();
    m[2] = 0b10; // drapeau inconnu
    assert!(rejected(&m));
    let mut m = v.clone();
    m[3] = 1; // octet réservé
    assert!(rejected(&m));
    let mut m = v.clone();
    m[20] = 1; // reply_to non nul sans drapeau
    assert!(rejected(&m));
    let mut m = v.clone();
    m[36..40].copy_from_slice(&10u32.to_be_bytes()); // expiration hors bornes
    assert!(rejected(&m));
    let mut m = v.clone();
    m[40..42].copy_from_slice(&u16::MAX.to_be_bytes()); // longueur de charge démesurée
    assert!(rejected(&m));
    let mut m = v.clone();
    m[40..42].copy_from_slice(&0u16.to_be_bytes()); // texte vide
    assert!(rejected(&m));
    let mut m = v.clone();
    m[42] = 0xff; // UTF-8 invalide
    assert!(rejected(&m));
    let mut m = v.clone();
    m[APP_MESSAGE_LEN - 1] = 1; // padding non nul
    assert!(rejected(&m));
    let mut m = v.clone();
    m[45] = b'!'; // octet juste après la charge (padding) non nul
    assert!(rejected(&m));
}

#[test]
fn noise_must_have_empty_payload() {
    let mut m = AppMessage::new(id(8), None, 0, Body::Noise)
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    m[40..42].copy_from_slice(&1u16.to_be_bytes());
    m[42] = 0;
    assert!(rejected(&m));
}

#[test]
fn encrypted_messages_have_identical_sizes_regardless_of_content() {
    let mut rng = rand::rng();
    let mut alice = Client::new(&IdentityKeyPair::generate(&mut rng).into()).unwrap();
    let mut bob = Client::new(&IdentityKeyPair::generate(&mut rng).into()).unwrap();
    let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
    alice
        .start_session(&b, &bob.prekey_bundle().unwrap())
        .unwrap();
    let c = alice.encrypt(&b, &samples()[0].encode().unwrap()).unwrap();
    bob.decrypt(&a, &c).unwrap();
    let r = bob.encrypt(&a, &samples()[7].encode().unwrap()).unwrap();
    alice.decrypt(&b, &r).unwrap();

    let sizes: Vec<usize> = samples()
        .iter()
        .map(|m| alice.encrypt(&b, &m.encode().unwrap()).unwrap().len())
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");
}

fn info(size: u32, name: Option<&str>) -> AttachmentInfo {
    AttachmentInfo::new(AttachmentKind::Image, size, "image/jpeg", name).unwrap()
}

#[test]
fn attachment_header_and_chunks_roundtrip_at_fixed_size() {
    let msgs = [
        AppMessage::new(id(1), None, 0, Body::Attachment(info(1, None))).unwrap(),
        AppMessage::new(
            id(2),
            Some(id(1)),
            300,
            Body::Attachment(
                AttachmentInfo::new(
                    AttachmentKind::Voice,
                    MAX_ATTACHMENT_LEN,
                    "audio/ogg",
                    Some(&"é".repeat(MAX_NAME_LEN / 2)),
                )
                .unwrap(),
            ),
        )
        .unwrap(),
        AppMessage::new(
            id(3),
            None,
            0,
            Body::Chunk {
                attachment: id(1),
                index: 0,
                data: vec![7],
            },
        )
        .unwrap(),
        AppMessage::new(
            id(4),
            None,
            0,
            Body::Chunk {
                attachment: id(1),
                index: MAX_CHUNKS - 1,
                data: vec![0; CHUNK_LEN],
            },
        )
        .unwrap(),
    ];
    for m in msgs {
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), APP_MESSAGE_LEN);
        assert_eq!(AppMessage::decode(&bytes).unwrap(), m);
    }
}

#[test]
fn attachment_limits_are_enforced() {
    assert_eq!(info(1, None).chunks(), 1);
    assert_eq!(info(u32::try_from(CHUNK_LEN).unwrap(), None).chunks(), 1);
    assert_eq!(
        info(u32::try_from(CHUNK_LEN).unwrap() + 1, None).chunks(),
        2
    );
    assert_eq!(info(MAX_ATTACHMENT_LEN, None).chunks(), MAX_CHUNKS);

    let bad = |size: u32, mime: &str, name: Option<&str>| {
        AttachmentInfo::new(AttachmentKind::File, size, mime, name).is_err()
    };
    assert!(bad(0, "a/b", None), "taille nulle");
    assert!(bad(MAX_ATTACHMENT_LEN + 1, "a/b", None), "trop grand");
    assert!(bad(1, "", None));
    assert!(bad(1, "sans-barre", None));
    assert!(bad(1, "a/b/c", None));
    assert!(bad(1, "texte/é", None));
    assert!(bad(1, "a/b c", None));
    assert!(bad(1, &format!("a/{}", "b".repeat(MAX_MIME_LEN)), None));
    assert!(bad(1, "a/b", Some("")));
    assert!(bad(1, "a/b", Some("../secret")), "chemin");
    assert!(bad(1, "a/b", Some("dossier\\nom")), "chemin Windows");
    assert!(bad(1, "a/b", Some("nom\nligne")), "caractère de contrôle");
    assert!(bad(1, "a/b", Some(&"x".repeat(MAX_NAME_LEN + 1))));
    assert!(!bad(
        1,
        "application/vnd.oasis.opendocument.text",
        Some("Rapport final.odt")
    ));

    let chunk = |index: u16, data: Vec<u8>| {
        AppMessage::new(
            id(1),
            None,
            0,
            Body::Chunk {
                attachment: id(2),
                index,
                data,
            },
        )
        .is_err()
    };
    assert!(chunk(0, vec![]), "bloc vide");
    assert!(chunk(0, vec![0; CHUNK_LEN + 1]), "bloc trop long");
    assert!(chunk(MAX_CHUNKS, vec![1]), "indice hors bornes");
}

#[test]
fn attachment_decoding_is_strict() {
    let header = AppMessage::new(id(1), None, 0, Body::Attachment(info(10, Some("a.jpg"))))
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    // Charge : genre (1) | taille (4) | longueur du type (1) | type | longueur du nom (1) | nom.
    let mut m = header.clone();
    m[42] = 0; // genre inconnu
    assert!(rejected(&m));
    let mut m = header.clone();
    m[42] = 4;
    assert!(rejected(&m));
    let mut m = header.clone();
    m[43..47].copy_from_slice(&0u32.to_be_bytes()); // taille nulle
    assert!(rejected(&m));
    let mut m = header.clone();
    m[47] = 200; // longueur du type au-delà de la charge
    assert!(rejected(&m));
    let mut m = header.clone();
    let len = usize::from(u16::from_be_bytes([m[40], m[41]]));
    m[40..42].copy_from_slice(&u16::try_from(len + 1).unwrap().to_be_bytes()); // octet en trop
    assert!(rejected(&m));

    let chunk = AppMessage::new(
        id(3),
        None,
        0,
        Body::Chunk {
            attachment: id(1),
            index: 0,
            data: vec![1, 2, 3],
        },
    )
    .unwrap()
    .encode()
    .unwrap()
    .to_vec();
    let mut m = chunk.clone();
    m[58..60].copy_from_slice(&MAX_CHUNKS.to_be_bytes()); // indice hors bornes
    assert!(rejected(&m));
    let mut m = chunk.clone();
    m[40..42].copy_from_slice(&18u16.to_be_bytes()); // bloc vide
    m[60..63].fill(0);
    assert!(rejected(&m));
}

#[test]
fn no_application_message_can_be_taken_for_a_handshake() {
    let mut all = samples();
    all.push(AppMessage::new(id(1), None, 0, Body::Attachment(info(1, None))).unwrap());
    all.push(
        AppMessage::new(
            id(2),
            None,
            0,
            Body::Chunk {
                attachment: id(1),
                index: 0,
                data: vec![1],
            },
        )
        .unwrap(),
    );
    for m in all {
        assert!(
            !pm_core::handshake::is_handshake(&m.encode().unwrap()),
            "{m:?}"
        );
    }
}

/// Messages de présentation de contacts (B1) : aller-retour exact, taille fixe, rejets stricts.
#[test]
fn introduction_messages_round_trip_and_are_strict() {
    use pm_core::message::{IntroId, MAX_INTRO_NAME_LEN};
    let intro = IntroId::from_bytes([7; 16]);
    let new = |body: Body| AppMessage::new(MessageId::from_bytes([1; 16]), None, 0, body);
    let bodies = [
        Body::IntroPropose {
            intro,
            name: "Carol".into(),
            host: true,
        },
        Body::IntroPropose {
            intro,
            name: "é".repeat(MAX_INTRO_NAME_LEN / 2),
            host: false,
        },
        Body::IntroReply {
            intro,
            invitation: Vec::new(),
        },
        Body::IntroReply {
            intro,
            invitation: vec![9; 3072],
        },
        Body::IntroForward {
            intro,
            invitation: vec![9; 1],
        },
    ];
    for body in bodies {
        let m = new(body).unwrap();
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), APP_MESSAGE_LEN);
        assert!(!m.is_content());
        assert_eq!(AppMessage::decode(&bytes).unwrap(), m);
    }
    // Étapes de protocole : jamais éphémères, jamais en réponse à un message.
    let propose = Body::IntroPropose {
        intro,
        name: "Carol".into(),
        host: true,
    };
    assert!(AppMessage::new(MessageId::from_bytes([1; 16]), None, 3600, propose.clone()).is_err());
    let reply_to = Some(MessageId::from_bytes([2; 16]));
    assert!(AppMessage::new(MessageId::from_bytes([1; 16]), reply_to, 0, propose.clone()).is_err());

    // Octet « qui crée l'invitation » : 0 ou 1 seulement ; nom en UTF-8 valide ; identifiant complet.
    let bytes = new(propose).unwrap().encode().unwrap();
    let at = bytes.windows(16).position(|w| w == [7; 16]).unwrap() + 16;
    assert_eq!(bytes[at], 1);
    let mut bad = bytes.to_vec();
    bad[at] = 2;
    assert!(AppMessage::decode(&bad).is_err());
    let mut bad = bytes.to_vec();
    bad[at + 1] = 0xff;
    assert!(AppMessage::decode(&bad).is_err());
    let forward = new(Body::IntroForward {
        intro,
        invitation: vec![9; 1],
    })
    .unwrap()
    .encode()
    .unwrap();
    // Une transmission sans invitation (longueur de charge réduite d'un octet) est refusée.
    let mut bad = forward.to_vec();
    let at = bad.windows(16).position(|w| w == [7; 16]).unwrap() + 16;
    assert_eq!(bad[at], 9);
    bad[at] = 0;
    let len_at = at - 16 - 2;
    let len = u16::from_be_bytes([bad[len_at], bad[len_at + 1]]);
    assert_eq!(len, 17);
    bad[len_at..len_at + 2].copy_from_slice(&16u16.to_be_bytes());
    assert!(AppMessage::decode(&bad).is_err());
}

/// Graines de fuzzing du format de message (`core/fuzz/seeds/app_message`) : toutes doivent être
/// acceptées par le décodeur actuel, et les trois messages de présentation y figurent. Pour les
/// réécrire après un changement de format voulu : `PM_WRITE_FUZZ_SEEDS=1 cargo test -p pm-core --test
/// message seeds`.
#[test]
fn app_message_fuzz_seeds_are_accepted_by_the_current_format() {
    use pm_core::message::IntroId;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/app_message");
    let intro = IntroId::from_bytes([7; 16]);
    let wanted = [
        (
            "intro_propose.bin",
            Body::IntroPropose {
                intro,
                name: "Carol".into(),
                host: true,
            },
        ),
        (
            "intro_reply.bin",
            Body::IntroReply {
                intro,
                invitation: vec![3; 64],
            },
        ),
        (
            "intro_forward.bin",
            Body::IntroForward {
                intro,
                invitation: vec![3; 64],
            },
        ),
    ];
    if std::env::var_os("PM_WRITE_FUZZ_SEEDS").is_some() {
        for (name, body) in &wanted {
            let m = AppMessage::new(MessageId::from_bytes([1; 16]), None, 0, body.clone()).unwrap();
            std::fs::write(dir.join(name), &*m.encode().unwrap()).unwrap();
        }
    }
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        // Comme la cible de fuzzing : une graine courte est complétée par des zéros à la taille fixe.
        let mut seed = std::fs::read(&path).unwrap();
        if seed.len() < APP_MESSAGE_LEN {
            seed.resize(APP_MESSAGE_LEN, 0);
        }
        assert!(
            AppMessage::decode(&seed).is_ok(),
            "graine refusée : {path:?}"
        );
        seen += 1;
    }
    assert!(seen >= 14, "{seen} graines");
    for (name, body) in &wanted {
        let m = AppMessage::decode(&std::fs::read(dir.join(name)).unwrap()).unwrap();
        assert_eq!(m.body(), body);
    }
}
