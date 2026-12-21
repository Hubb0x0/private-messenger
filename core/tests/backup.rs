//! Sauvegarde chiffrée manuelle (B4) : phrase générée, format strict, aucune clé dans le fichier,
//! restauration en conversations archivées.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::as_conversions, missing_docs)]

use pm_core::Error;
use pm_core::backup::{
    self, Backup, BackupPhrase, Conversation, Entry, MAX_CONVERSATIONS, PHRASE_WORDS,
};
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, AttachmentInfo, AttachmentKind, Body, MessageId};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::{Store, StoredMessage};

fn fast() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap()
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

fn entry(outgoing: bool, at: u64, t: &str) -> Entry {
    Entry {
        outgoing,
        at,
        message: text(t),
        attachment: None,
    }
}

fn sample() -> Backup {
    let photo = AttachmentInfo::new(AttachmentKind::Image, 3, "image/jpeg", Some("a.jpg")).unwrap();
    Backup {
        created_at: 1_700_000_000,
        conversations: vec![
            Conversation {
                name: "Alice".into(),
                messages: vec![
                    entry(true, 10, "bonjour"),
                    entry(false, 11, "salut"),
                    Entry {
                        outgoing: false,
                        at: 12,
                        message: AppMessage::new(
                            MessageId::random().unwrap(),
                            None,
                            0,
                            Body::Attachment(photo),
                        )
                        .unwrap(),
                        attachment: Some(vec![1, 2, 3]),
                    },
                ],
            },
            Conversation {
                name: "Bob".into(),
                messages: vec![entry(true, 20, "é")],
            },
        ],
    }
}

fn store(dir: &std::path::Path) -> Store {
    let pass = Passphrase::new(b"phrase de passe").unwrap();
    let device = DeviceSecret::from_bytes(&mut [7; 32]);
    Store::create(dir, &pass, &device, fast()).unwrap()
}

#[test]
fn a_generated_phrase_has_six_words_of_the_list_and_changes_every_time() {
    let a = BackupPhrase::generate().unwrap();
    let b = BackupPhrase::generate().unwrap();
    assert_eq!(a.expose().split(' ').count(), PHRASE_WORDS);
    assert_ne!(a.expose(), b.expose());
    // Relue telle quelle, ou avec une autre casse et des espaces en trop.
    let typed = format!("  {}  ", a.expose().to_uppercase().replace(' ', "   "));
    assert_eq!(BackupPhrase::parse(&typed).unwrap().expose(), a.expose());
    assert!(!format!("{a:?}").contains(a.expose()));
}

#[test]
fn the_wordlist_is_the_eff_large_list() {
    // 7 776 mots distincts, en minuscules, sans espace : six mots tirés uniformément ≈ 77,5 bits.
    let list = include_str!("../data/eff_large_wordlist.txt");
    let words: Vec<&str> = list.lines().collect();
    assert_eq!(words.len(), 7776);
    let unique: std::collections::BTreeSet<&str> = words.iter().copied().collect();
    assert_eq!(unique.len(), 7776);
    assert!(
        words
            .iter()
            .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
    );
    assert_eq!(words.first(), Some(&"abacus"));
    assert_eq!(words.last(), Some(&"zoom"));
}

#[test]
fn a_typed_phrase_is_refused_unless_it_is_six_words_of_the_list() {
    let good = "abacus zoom abacus zoom abacus zoom";
    assert!(BackupPhrase::parse(good).is_ok());
    for bad in [
        "",
        "abacus zoom abacus zoom abacus",
        "abacus zoom abacus zoom abacus zoom zoom",
        "abacus zoom abacus zoom abacus zzzz",
        "abacus,zoom,abacus,zoom,abacus,zoom",
    ] {
        assert!(matches!(
            BackupPhrase::parse(bad).unwrap_err(),
            Error::InvalidParams
        ));
    }
}

#[test]
fn a_backup_round_trips_and_only_opens_with_its_phrase() {
    let phrase = BackupPhrase::generate().unwrap();
    let b = sample();
    let file = b.seal(&phrase, fast()).unwrap();
    assert_eq!(Backup::open(&file, &phrase).unwrap(), b);
    let other = BackupPhrase::generate().unwrap();
    assert!(matches!(
        Backup::open(&file, &other).unwrap_err(),
        Error::Decryption
    ));
}

#[test]
fn the_file_is_padded_to_fixed_steps_and_shows_no_clear_text() {
    let phrase = BackupPhrase::generate().unwrap();
    let small = sample().seal(&phrase, fast()).unwrap();
    let mut bigger = sample();
    bigger.conversations[0]
        .messages
        .extend((0..50).map(|i| entry(true, i, "encore un message")));
    let padded = bigger.seal(&phrase, fast()).unwrap();
    // Même palier : la taille ne dit pas combien de messages il y a.
    assert_eq!(small.len(), padded.len());
    assert_eq!(small.len(), 4 + 1 + 4 + 4 + 1 + 16 + 24 + 64 * 1024 + 16);
    for needle in [&b"Alice"[..], b"bonjour", b"image/jpeg"] {
        assert!(!small.windows(needle.len()).any(|w| w == needle));
    }
    // Deux exports du même contenu ne se ressemblent pas (sel et nonce neufs).
    let again = sample().seal(&phrase, fast()).unwrap();
    assert_ne!(small[14..], again[14..]);
}

#[test]
fn any_altered_byte_is_refused() {
    let phrase = BackupPhrase::generate().unwrap();
    let file = sample().seal(&phrase, fast()).unwrap();
    // En-tête (authentifié), nonce, début, milieu et fin du chiffré.
    for i in [0, 4, 5, 9, 13, 14, 29, 30, 53, 54, 1000, file.len() - 1] {
        let mut bad = file.clone();
        bad[i] ^= 1;
        assert!(Backup::open(&bad, &phrase).is_err(), "octet {i}");
    }
    for len in [0, 10, 53, 54, 70, file.len() - 1] {
        assert!(matches!(
            Backup::open(&file[..len], &phrase).unwrap_err(),
            Error::Malformed
        ));
    }
    let mut longer = file.clone();
    longer.push(0);
    assert!(matches!(
        Backup::open(&longer, &phrase).unwrap_err(),
        Error::Malformed
    ));
}

#[test]
fn a_hostile_header_cannot_ask_for_huge_memory() {
    let phrase = BackupPhrase::generate().unwrap();
    let mut file = sample().seal(&phrase, fast()).unwrap();
    // Mémoire Argon2id demandée : 1 Gio (au-dessus du plafond de lecture) → refus avant tout calcul.
    file[5..9].copy_from_slice(&(1024u32 * 1024).to_be_bytes());
    assert!(matches!(
        Backup::open(&file, &phrase).unwrap_err(),
        Error::Malformed
    ));
}

#[test]
fn the_clear_format_is_strict() {
    let b = sample();
    let bytes = b.encode().unwrap();
    assert_eq!(Backup::decode(&bytes).unwrap(), b);
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(matches!(
        Backup::decode(&extra).unwrap_err(),
        Error::Malformed
    ));
    for len in 0..bytes.len() {
        assert!(Backup::decode(&bytes[..len]).is_err(), "tronqué à {len}");
    }
    // Drapeau hors de {0, 1}.
    let mut flag = bytes.to_vec();
    let first_message = 8 + 2 + 2 + "Alice".len() + 4;
    flag[first_message] = 2;
    assert!(matches!(
        Backup::decode(&flag).unwrap_err(),
        Error::Malformed
    ));
    // Trop de conversations annoncées.
    let mut many = bytes.to_vec();
    many[8..10].copy_from_slice(&u16::try_from(MAX_CONVERSATIONS + 1).unwrap().to_be_bytes());
    assert!(matches!(
        Backup::decode(&many).unwrap_err(),
        Error::Malformed
    ));
}

#[test]
fn an_export_holds_durable_history_only_and_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let alice = ContactId::random().unwrap();
    let save = |message: AppMessage, expires_at: Option<u64>, attachment: Option<Vec<u8>>| {
        s.save_message(&StoredMessage {
            contact: alice.clone(),
            outgoing: true,
            at: 100,
            expires_at,
            message,
            attachment,
        })
        .unwrap();
    };
    save(text("durable"), None, None);
    // Éphémère : jamais exporté.
    let ephemeral = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        3600,
        Body::Text("secret".into()),
    )
    .unwrap();
    save(ephemeral, Some(100 + 3600), None);
    // Vue unique : jamais exportée.
    let once = AttachmentInfo::new(AttachmentKind::Image, 2, "image/jpeg", None)
        .unwrap()
        .once()
        .unwrap();
    save(
        AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Attachment(once),
        )
        .unwrap(),
        None,
        Some(vec![9, 9]),
    );
    let photo = AttachmentInfo::new(AttachmentKind::Image, 2, "image/jpeg", None).unwrap();
    save(
        AppMessage::new(
            MessageId::random().unwrap(),
            None,
            0,
            Body::Attachment(photo),
        )
        .unwrap(),
        None,
        Some(vec![5, 6]),
    );
    let empty = ContactId::random().unwrap();
    let list = [
        (alice.clone(), "Alice".to_owned()),
        (empty, "Vide".to_owned()),
    ];

    let with = backup::collect(&s, &list, true, 200).unwrap();
    assert_eq!(with.conversations.len(), 1, "conversation vide omise");
    let messages = &with.conversations[0].messages;
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].message.body(), &Body::Text("durable".into()));
    assert_eq!(messages[1].attachment.as_deref(), Some(&[5u8, 6][..]));

    let without = backup::collect(&s, &list, false, 200).unwrap();
    assert_eq!(without.conversations[0].messages[1].attachment, None);

    // Le clair de la sauvegarde ne contient pas la clé d'identité du coffre.
    let identity = s.identity().unwrap();
    let public = identity.public_key().unwrap().serialize();
    let clear = with.encode().unwrap();
    assert!(!clear.windows(public.len()).any(|w| w == &public[..]));
}

#[test]
fn a_restore_creates_read_only_archives_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let mut b = sample();
    // Un message éphémère glissé dans un fichier forgé n'est pas restauré.
    b.conversations[1].messages.push(Entry {
        outgoing: false,
        at: 30,
        message: AppMessage::new(
            MessageId::random().unwrap(),
            None,
            3600,
            Body::Text("x".into()),
        )
        .unwrap(),
        attachment: None,
    });
    assert_eq!(backup::restore(&s, &b).unwrap(), 2);
    let archives = s.archives().unwrap();
    assert_eq!(
        archives.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
        ["Alice", "Bob"]
    );
    let alice = s.messages(&archives[0].0, 1_000).unwrap();
    assert_eq!(alice.len(), 3);
    assert_eq!(alice[2].attachment.as_deref(), Some(&[1u8, 2, 3][..]));
    assert_eq!(s.messages(&archives[1].0, 1_000).unwrap().len(), 1);

    // Effacement d'une archive : son historique part avec elle ; un identifiant inconnu est refusé.
    s.delete_archive(&archives[0].0).unwrap();
    assert!(s.messages(&archives[0].0, 1_000).unwrap().is_empty());
    assert_eq!(s.archives().unwrap().len(), 1);
    assert!(matches!(
        s.delete_archive(&ContactId::random().unwrap()).unwrap_err(),
        Error::NotFound
    ));
}

/// Les graines du fuzzing (`core/fuzz/seeds/backup`) sont acceptées par le format actuel ; à
/// régénérer avec `PM_WRITE_FUZZ_SEEDS=1` quand le format change.
#[test]
fn backup_fuzz_seeds_are_accepted_by_the_current_format() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/backup");
    if std::env::var_os("PM_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sample.bin"), &sample().encode().unwrap()[..]).unwrap();
        let empty = Backup {
            created_at: 0,
            conversations: Vec::new(),
        };
        std::fs::write(dir.join("empty.bin"), &empty.encode().unwrap()[..]).unwrap();
    }
    let mut seen = 0;
    for f in std::fs::read_dir(&dir).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        Backup::decode(&bytes).unwrap();
        seen += 1;
    }
    assert_eq!(seen, 2);
}
