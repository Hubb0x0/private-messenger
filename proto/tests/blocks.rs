//! Tests du protocole client ↔ relais : encodage, décodage strict, signatures liées à la session.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_proto::{
    AuthKey, BLOB_LEN, BLOCK_LEN, Blob, BlobId, Command, CoverRate, ErrorCode, ProtoError,
    PushTarget, QueueLifetime, RecvId, Response, SMALL_BLOCK_LEN, SendId, SessionNonce,
    SignedCommand, WakeId, command_block_len,
};

const P256DH: [u8; 65] = {
    let mut k = [1u8; 65];
    k[0] = 0x04;
    k
};

fn key(b: u8) -> AuthKey {
    AuthKey::from_seed(&mut [b; 32])
}

fn commands() -> Vec<Command> {
    vec![
        Command::New {
            recipient_pub: key(1).public(),
            lifetime: QueueLifetime::Relay,
        },
        Command::Key {
            recv_id: RecvId::from_bytes([2; 32]),
            sender_pub: key(3).public(),
        },
        Command::Send {
            send_id: SendId::from_bytes([4; 32]),
            blob: Blob::from_bytes(&[5; BLOB_LEN]).unwrap(),
        },
        Command::Recv {
            recv_id: RecvId::from_bytes([6; 32]),
            ack: None,
        },
        Command::Recv {
            recv_id: RecvId::from_bytes([7; 32]),
            ack: Some(BlobId::from_bytes([8; 16])),
        },
        Command::Del {
            recv_id: RecvId::from_bytes([9; 32]),
        },
        Command::WakeRegister {
            owner_pub: key(10).public(),
            target: PushTarget::unified_push("https://push.example/up/abc?x=1", P256DH, [2; 16])
                .unwrap(),
            cover: CoverRate::Low,
        },
        Command::Wake {
            wake_id: WakeId::from_bytes([11; 32]),
        },
        Command::WakeTouch {
            wake_id: WakeId::from_bytes([12; 32]),
        },
        Command::WakeDel {
            wake_id: WakeId::from_bytes([13; 32]),
        },
    ]
}

#[test]
fn every_command_roundtrips_in_a_fixed_size_block() {
    let nonce = SessionNonce::from_bytes([0xAA; 32]);
    for cmd in commands() {
        let signed = SignedCommand::sign(cmd.clone(), &key(1), &nonce);
        let block = signed.encode();
        // Deux tailles seulement, fixées par le code de la commande : grande pour un dépôt et une
        // inscription de réveil, petite (une cellule Tor) pour tout le reste.
        let large = matches!(cmd, Command::Send { .. } | Command::WakeRegister { .. });
        assert_eq!(block.len(), if large { BLOCK_LEN } else { SMALL_BLOCK_LEN });
        assert_eq!(block.len(), cmd.block_len());
        assert_eq!(command_block_len(&block[..2]), Ok(block.len()));
        let decoded = SignedCommand::decode(&block[..]).unwrap();
        assert_eq!(decoded, signed);
        assert_eq!(decoded.command(), &cmd);
    }
}

#[test]
fn every_response_roundtrips_in_a_fixed_size_block() {
    let responses = vec![
        Response::Hello {
            nonce: SessionNonce::from_bytes([1; 32]),
            pow_bits: 20,
        },
        Response::Ok,
        Response::Ids {
            recv_id: RecvId::from_bytes([2; 32]),
            send_id: SendId::from_bytes([3; 32]),
        },
        Response::Msg {
            blob_id: BlobId::from_bytes([4; 16]),
            blob: Blob::from_bytes(&[5; BLOB_LEN]).unwrap(),
        },
        Response::Empty,
        Response::Err(ErrorCode::Refused),
        Response::Err(ErrorCode::Malformed),
        Response::Err(ErrorCode::Quota),
        Response::WakeId {
            wake_id: WakeId::from_bytes([6; 32]),
        },
    ];
    for r in responses {
        // Un blob et « vide » sont toujours grands ; l'ouverture de session et les réponses de contrôle
        // toujours petites ; une erreur prend la taille de la réponse attendue par la commande.
        let always_large = matches!(r, Response::Msg { .. } | Response::Empty);
        let small = r.encode(SMALL_BLOCK_LEN);
        assert_eq!(
            small.len(),
            if always_large {
                BLOCK_LEN
            } else {
                SMALL_BLOCK_LEN
            }
        );
        assert_eq!(Response::decode(&small).unwrap(), r);
        let large = r.encode(BLOCK_LEN);
        assert_eq!(large.len(), BLOCK_LEN);
        if always_large || matches!(r, Response::Err(_)) {
            assert_eq!(Response::decode(&large).unwrap(), r);
        } else {
            assert!(Response::decode(&large).is_err(), "{r:?} en grand bloc");
        }
    }
}

/// RT-18 : toute réponse à une relève a la même taille, que la file contienne un blob, soit vide ou
/// n'existe plus ; un observateur réseau ne distingue pas ces trois cas.
#[test]
fn every_answer_to_a_collection_has_the_same_size() {
    let recv = Command::Recv {
        recv_id: RecvId::from_bytes([6; 32]),
        ack: Some(BlobId::from_bytes([8; 16])),
    };
    assert_eq!(recv.block_len(), SMALL_BLOCK_LEN);
    assert_eq!(recv.response_len(), BLOCK_LEN);
    let answers = [
        Response::Msg {
            blob_id: BlobId::from_bytes([4; 16]),
            blob: Blob::from_bytes(&[5; BLOB_LEN]).unwrap(),
        },
        Response::Empty,
        Response::Err(ErrorCode::Refused),
        Response::Err(ErrorCode::Quota),
    ];
    for a in answers {
        assert_eq!(a.encode(recv.response_len()).len(), BLOCK_LEN);
    }
    // Toute autre commande reçoit une petite réponse.
    for cmd in commands() {
        if !matches!(cmd, Command::Recv { .. }) {
            assert_eq!(cmd.response_len(), SMALL_BLOCK_LEN);
        }
    }
}

/// L'acquittement voyage dans la relève suivante ; l'identifiant nul veut dire « aucun » et ne peut
/// donc pas désigner un blob.
#[test]
fn the_acknowledgement_travels_in_the_next_collection() {
    let n = SessionNonce::from_bytes([1; 32]);
    let id = RecvId::from_bytes([6; 32]);
    let with = SignedCommand::sign(
        Command::Recv {
            recv_id: id,
            ack: Some(BlobId::from_bytes([8; 16])),
        },
        &key(1),
        &n,
    );
    let without = SignedCommand::sign(
        Command::Recv {
            recv_id: id,
            ack: None,
        },
        &key(1),
        &n,
    );
    assert_eq!(with.encode().len(), without.encode().len());
    // L'acquittement est couvert par la signature.
    let forged = SignedCommand::from_parts(with.command().clone(), *without.signature());
    assert!(!forged.verify(&key(1).public(), &n));
    // Identifiant nul sur le fil : relu comme « aucun ».
    let zero = SignedCommand::from_parts(
        Command::Recv {
            recv_id: id,
            ack: Some(BlobId::from_bytes([0; 16])),
        },
        [7; 64],
    );
    assert_eq!(
        SignedCommand::decode(&zero.encode()).unwrap().command(),
        &Command::Recv {
            recv_id: id,
            ack: None,
        }
    );
    let msg = Response::Msg {
        blob_id: BlobId::from_bytes([0; 16]),
        blob: Blob::from_bytes(&[5; BLOB_LEN]).unwrap(),
    };
    assert!(Response::decode(&msg.encode(BLOCK_LEN)).is_err());
    // L'ancienne commande d'acquittement (0x05) n'existe plus.
    let mut old = without.encode();
    old[1] = 0x05;
    assert!(SignedCommand::decode(&old).is_err());
    assert!(command_block_len(&old[..2]).is_err());
    assert!(command_block_len(&[1, 0x04]).is_err(), "ancienne version");
    assert!(command_block_len(&[2]).is_err());
}

#[test]
fn signature_is_bound_to_key_and_session() {
    let n1 = SessionNonce::from_bytes([1; 32]);
    let n2 = SessionNonce::from_bytes([2; 32]);
    let cmd = Command::Recv {
        recv_id: RecvId::from_bytes([6; 32]),
        ack: None,
    };
    let signed = SignedCommand::sign(cmd, &key(1), &n1);
    assert!(signed.verify(&key(1).public(), &n1));
    assert!(!signed.verify(&key(2).public(), &n1), "autre clé");
    assert!(
        !signed.verify(&key(1).public(), &n2),
        "autre session (rejeu)"
    );
    // Une signature ne vaut pas pour une autre commande.
    let other = SignedCommand::decode(
        &SignedCommand::sign(
            Command::Del {
                recv_id: RecvId::from_bytes([6; 32]),
            },
            &key(1),
            &n1,
        )
        .encode()[..],
    )
    .unwrap();
    let forged = SignedCommand::from_parts(
        Command::Recv {
            recv_id: RecvId::from_bytes([6; 32]),
            ack: None,
        },
        *other.signature(),
    );
    assert!(!forged.verify(&key(1).public(), &n1));
}

#[test]
fn unsigned_command_never_verifies() {
    let n = SessionNonce::from_bytes([1; 32]);
    let c = SignedCommand::unsigned(Command::Send {
        send_id: SendId::from_bytes([4; 32]),
        blob: Blob::from_bytes(&[5; BLOB_LEN]).unwrap(),
    });
    assert!(c.is_unsigned());
    assert!(!c.verify(&key(1).public(), &n));
}

#[test]
fn invalid_public_key_does_not_verify_and_does_not_panic() {
    let n = SessionNonce::from_bytes([1; 32]);
    let signed = SignedCommand::sign(
        Command::Recv {
            recv_id: RecvId::from_bytes([6; 32]),
            ack: None,
        },
        &key(1),
        &n,
    );
    assert!(!signed.verify(&[0xff; 32], &n));
}

fn valid_block() -> Vec<u8> {
    SignedCommand::sign(
        Command::Recv {
            recv_id: RecvId::from_bytes([6; 32]),
            ack: None,
        },
        &key(1),
        &SessionNonce::from_bytes([1; 32]),
    )
    .encode()
    .to_vec()
}

#[test]
fn strict_block_decoding() {
    let v = valid_block();
    assert!(SignedCommand::decode(&v).is_ok());
    assert_eq!(
        SignedCommand::decode(&v[..SMALL_BLOCK_LEN - 1]),
        Err(ProtoError::Malformed)
    );
    let mut longer = v.clone();
    longer.push(0);
    assert_eq!(SignedCommand::decode(&longer), Err(ProtoError::Malformed));
    let mut m = v.clone();
    m[0] = 1; // ancienne version
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    // Une petite commande dans un grand bloc (ou l'inverse) est refusée : la taille dépend du code seul.
    let mut large = v.clone();
    large.resize(BLOCK_LEN, 0);
    assert_eq!(SignedCommand::decode(&large), Err(ProtoError::Malformed));
    let send = SignedCommand::unsigned(Command::Send {
        send_id: SendId::from_bytes([4; 32]),
        blob: Blob::from_bytes(&[0; BLOB_LEN]).unwrap(),
    })
    .encode();
    assert!(SignedCommand::decode(&send).is_ok());
    assert!(SignedCommand::decode(&send[..SMALL_BLOCK_LEN]).is_err());
    for cmd in [0u8, 5, 7, 0x80, 0xff] {
        let mut m = v.clone();
        m[1] = cmd;
        assert_eq!(
            SignedCommand::decode(&m),
            Err(ProtoError::Malformed),
            "cmd {cmd}"
        );
    }
    let mut m = v.clone();
    m[2..4].copy_from_slice(&u16::MAX.to_be_bytes()); // longueur hors bornes
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    let mut m = v.clone();
    m[2..4].copy_from_slice(&119u16.to_be_bytes()); // longueur incorrecte pour RECV (120)
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    let mut m = v.clone();
    m[SMALL_BLOCK_LEN - 1] = 1; // padding non nul
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    // Un bloc de réponse n'est pas une commande, et inversement.
    assert!(SignedCommand::decode(&Response::Ok.encode(SMALL_BLOCK_LEN)[..]).is_err());
    assert!(Response::decode(&v).is_err());
}

#[test]
fn debug_output_hides_identifiers_and_blobs() {
    let r = RecvId::from_bytes([0x5a; 32]);
    let s = format!("{r:?} {:?}", SendId::from_bytes([0x5a; 32]));
    assert!(!s.contains("5a") && !s.contains("90"));
}

#[test]
fn queue_lifetime_roundtrips_and_unknown_classes_are_rejected() {
    for lifetime in [
        QueueLifetime::Relay,
        QueueLifetime::Week,
        QueueLifetime::Month,
    ] {
        let cmd = Command::New {
            recipient_pub: key(1).public(),
            lifetime,
        };
        let block =
            SignedCommand::sign(cmd.clone(), &key(1), &SessionNonce::from_bytes([1; 32])).encode();
        assert_eq!(SignedCommand::decode(&block[..]).unwrap().command(), &cmd);
    }
    // Trois classes seulement : une durée libre ferait de la valeur un marqueur reliant les files d'un
    // même utilisateur.
    assert_eq!(QueueLifetime::Relay.hours(), None);
    assert_eq!(QueueLifetime::Week.hours(), Some(7 * 24));
    assert_eq!(QueueLifetime::Month.hours(), Some(30 * 24));
    let block = SignedCommand::sign(
        Command::New {
            recipient_pub: key(1).public(),
            lifetime: QueueLifetime::Week,
        },
        &key(1),
        &SessionNonce::from_bytes([1; 32]),
    )
    .encode();
    for bad in [3u8, 4, 0x80, 0xff] {
        let mut m = block.to_vec();
        m[4 + 32] = bad; // octet de classe, après la clé publique
        assert_eq!(
            SignedCommand::decode(&m),
            Err(ProtoError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn push_targets_are_validated() {
    for ok in [
        "https://a.example",
        "https://ntfy.example.org/upABC?up=1",
        "https://push.example:8443/up",
    ] {
        assert!(
            PushTarget::unified_push(ok, P256DH, [2; 16]).is_ok(),
            "{ok}"
        );
    }
    let long = format!("https://a.example/{}", "x".repeat(1000));
    for bad in [
        "http://push.example/x",
        "https://",
        "https:///x",
        "https://a b",
        "https://é",
        "ftp://a",
        "",
        // Nom sans point (résolu par les domaines de recherche locaux) : refusé depuis RT-05.
        "https://a",
        "https://user@push.example/x",
        long.as_str(),
    ] {
        assert!(
            PushTarget::unified_push(bad, P256DH, [2; 16]).is_err(),
            "{bad}"
        );
    }
}

fn up(url: &[u8]) -> Vec<u8> {
    let mut b = P256DH.to_vec();
    b.extend_from_slice(&[2; 16]);
    b.extend_from_slice(url);
    b
}

fn register_block(kind: u8, target: &[u8], cover: u8, declared_len: Option<u16>) -> Vec<u8> {
    let mut body = key(1).public().to_vec();
    body.push(cover);
    body.push(kind);
    let len = declared_len.unwrap_or(u16::try_from(target.len()).unwrap());
    body.extend_from_slice(&len.to_be_bytes());
    body.extend_from_slice(target);
    body.extend_from_slice(&[0; 64 + 8]);
    let mut block = vec![2u8, 0x10];
    block.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    block.extend_from_slice(&body);
    block.resize(BLOCK_LEN, 0);
    block
}

#[test]
fn wake_registration_decoding_is_strict() {
    let url = b"https://push.example/x";
    assert!(SignedCommand::decode(&register_block(1, &up(url), 0, None)).is_ok());
    // Type de cible inconnu, classe inconnue, longueur annoncée fausse, URL non https, jeton trop court.
    assert!(SignedCommand::decode(&register_block(4, &up(url), 0, None)).is_err());
    assert!(SignedCommand::decode(&register_block(0, &up(url), 0, None)).is_err());
    // Cible UnifiedPush sans clés WebPush, ou clé tronquée : refusée.
    assert!(SignedCommand::decode(&register_block(1, url, 0, None)).is_err());
    assert!(SignedCommand::decode(&register_block(1, &up(b"")[..70], 0, None)).is_err());
    assert!(SignedCommand::decode(&register_block(1, &up(url), 3, None)).is_err());
    assert!(SignedCommand::decode(&register_block(1, &up(url), 0, Some(5))).is_err());
    assert!(SignedCommand::decode(&register_block(1, &up(url), 0, Some(500))).is_err());
    assert!(
        SignedCommand::decode(&register_block(1, &up(b"http://push.example/x"), 0, None)).is_err()
    );
    // Anciens types APNs (2 et 3, iOS abandonné) : refusés comme tout type inconnu.
    for kind in [2, 3] {
        assert!(SignedCommand::decode(&register_block(kind, &[7; 32], 0, None)).is_err());
        assert!(SignedCommand::decode(&register_block(kind, &up(url), 0, None)).is_err());
    }
}

#[test]
fn wake_commands_that_anyone_can_send_need_a_proof_of_work() {
    let nonce = SessionNonce::from_bytes([1; 32]);
    let id = WakeId::from_bytes([2; 32]);
    let wake = SignedCommand::unsigned(Command::Wake { wake_id: id });
    assert!(wake.needs_pow());
    let reg = SignedCommand::sign(
        Command::WakeRegister {
            owner_pub: key(1).public(),
            target: PushTarget::unified_push("https://push.example/up/abc", P256DH, [2; 16])
                .unwrap(),
            cover: CoverRate::Off,
        },
        &key(1),
        &nonce,
    );
    assert!(reg.needs_pow());
    for owner_only in [
        Command::WakeTouch { wake_id: id },
        Command::WakeDel { wake_id: id },
    ] {
        assert!(!SignedCommand::sign(owner_only, &key(1), &nonce).needs_pow());
    }
}

#[test]
fn wake_debug_output_hides_targets_and_ids() {
    let up =
        PushTarget::unified_push("https://push.example/secret-endpoint", P256DH, [2; 16]).unwrap();
    let mut compressed = P256DH;
    compressed[0] = 0x02;
    assert!(PushTarget::unified_push("https://a", compressed, [2; 16]).is_err());
    let id = WakeId::from_bytes([0xCD; 32]);
    let all = format!("{up:?} {id:?}");
    assert!(!all.contains("secret") && !all.contains("171") && !all.contains("205"));
    assert!(!all.to_lowercase().contains("ab, ") && !all.contains("cd"));
}

#[test]
fn cover_rates_roundtrip_through_registration() {
    for cover in [CoverRate::Off, CoverRate::Low, CoverRate::High] {
        let cmd = Command::WakeRegister {
            owner_pub: key(1).public(),
            target: PushTarget::unified_push("https://push.example/up/abc", P256DH, [2; 16])
                .unwrap(),
            cover,
        };
        let block = SignedCommand::unsigned(cmd.clone()).encode();
        assert_eq!(SignedCommand::decode(&block[..]).unwrap().command(), &cmd);
    }
    assert_eq!(CoverRate::Off.per_day(), 0);
    assert!(CoverRate::Low.per_day() < CoverRate::High.per_day());
}

/// Les graines de fuzzing des commandes de réveil restent des blocs valides : un changement de format
/// qui les rendrait caduques (le fuzzer ne partirait plus d'entrées acceptées) fait échouer ce test.
#[test]
fn wake_fuzz_seeds_are_valid_blocks() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../relay/fuzz/seeds/blocks");
    let mut seen = 0;
    for name in [
        "wake.bin",
        "wake_touch.bin",
        "wake_register_up.bin",
        "wake_id_resp.bin",
    ] {
        let seed = std::fs::read(dir.join(name)).unwrap();
        let ok = SignedCommand::decode(&seed).is_ok() || Response::decode(&seed).is_ok();
        assert!(ok, "graine {name} invalide");
        seen += 1;
    }
    assert_eq!(seen, 4);
}

// ---- Campagne red team : tests ajoutés pour les mutations survivantes (cargo-mutants, REDTEAM.md).

/// Tailles du format filaire figées par PROTOCOL.md (§3) : une modification silencieuse casserait
/// l'interopérabilité et l'indiscernabilité des blobs.
#[test]
fn wire_sizes_are_those_of_the_protocol() {
    assert_eq!(BLOCK_LEN, 16_384);
    // Charge utile d'une cellule Tor RELAY_DATA : en dessous, Tor complète de toute façon.
    assert_eq!(SMALL_BLOCK_LEN, 498);
    assert_eq!(pm_proto::VERSION, 2);
    assert_eq!(pm_proto::PADDED_LEN, 12 * 1024);
    assert_eq!(BLOB_LEN, 24 + 12 * 1024 + 16);
}

/// Un corps plus long que ce que la commande ou la réponse consomme est refusé (pas d'octets en
/// trop cachés dans le corps, même nuls).
#[test]
fn trailing_bytes_in_a_body_are_refused() {
    let n = SessionNonce::from_bytes([1; 32]);
    let cmd = SignedCommand::sign(
        Command::Recv {
            recv_id: RecvId::from_bytes([2; 32]),
            ack: None,
        },
        &key(3),
        &n,
    );
    let resp = Response::Ids {
        recv_id: RecvId::from_bytes([4; 32]),
        send_id: SendId::from_bytes([5; 32]),
    };
    for (bytes, is_cmd) in [
        (cmd.encode().to_vec(), true),
        (resp.encode(SMALL_BLOCK_LEN), false),
    ] {
        let len = u16::from_be_bytes([bytes[2], bytes[3]]);
        let mut longer = bytes.clone();
        longer[2..4].copy_from_slice(&(len + 1).to_be_bytes());
        if is_cmd {
            assert!(SignedCommand::decode(&bytes).is_ok());
            assert!(SignedCommand::decode(&longer).is_err());
        } else {
            assert!(Response::decode(&bytes).is_ok());
            assert!(Response::decode(&longer).is_err());
        }
    }
}

#[test]
fn hello_accepts_the_maximum_difficulty_and_nothing_above() {
    let n = SessionNonce::from_bytes([1; 32]);
    let max = pm_proto::pow::MAX_POW_BITS;
    let hello = Response::Hello {
        nonce: n,
        pow_bits: max,
    }
    .encode(SMALL_BLOCK_LEN);
    assert_eq!(
        Response::decode(&hello).unwrap(),
        Response::Hello {
            nonce: n,
            pow_bits: max
        }
    );
    let mut above = hello.clone();
    assert_eq!(above[4 + 32], max);
    above[4 + 32] = max + 1;
    assert!(Response::decode(&above).is_err());
}

#[test]
fn accessors_return_the_real_bytes_and_debug_output_is_masked() {
    let raw = [0x5au8; BLOB_LEN];
    let blob = Blob::from_bytes(&raw).unwrap();
    assert_eq!(blob.as_bytes(), &raw);
    assert_eq!(format!("{blob:?}"), "Blob(<masqué>)");
    assert_eq!(ProtoError::Malformed.to_string(), "bloc mal formé");
    let n = SessionNonce::from_bytes([1; 32]);
    let a = SignedCommand::sign(
        Command::Recv {
            recv_id: RecvId::from_bytes([2; 32]),
            ack: None,
        },
        &key(3),
        &n,
    );
    let b = SignedCommand::sign(
        Command::Recv {
            recv_id: RecvId::from_bytes([3; 32]),
            ack: None,
        },
        &key(3),
        &n,
    );
    assert_ne!(a.signature(), &[0u8; 64]);
    assert_ne!(a.signature(), &[1u8; 64]);
    assert_ne!(a.signature(), b.signature());
    // La signature est celle qui circule dans le bloc.
    let block = a.encode();
    assert!(block.windows(64).any(|w| w == a.signature()));
}
