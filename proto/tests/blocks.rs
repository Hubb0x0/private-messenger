//! Tests du protocole client ↔ relais : encodage, décodage strict, signatures liées à la session.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_proto::{
    AuthKey, BLOB_LEN, BLOCK_LEN, Blob, BlobId, Command, CoverRate, ErrorCode, ProtoError,
    PushTarget, QueueLifetime, RecvId, Response, SendId, SessionNonce, SignedCommand, WakeId,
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
        },
        Command::Ack {
            recv_id: RecvId::from_bytes([7; 32]),
            blob_id: BlobId::from_bytes([8; 16]),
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
        Command::WakeRegister {
            owner_pub: key(10).public(),
            target: PushTarget::apns(&[0xAB; 32], true).unwrap(),
            cover: CoverRate::High,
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
        assert_eq!(block.len(), BLOCK_LEN);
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
        let block = r.encode();
        assert_eq!(block.len(), BLOCK_LEN);
        assert_eq!(Response::decode(&block[..]).unwrap(), r);
    }
}

#[test]
fn signature_is_bound_to_key_and_session() {
    let n1 = SessionNonce::from_bytes([1; 32]);
    let n2 = SessionNonce::from_bytes([2; 32]);
    let cmd = Command::Recv {
        recv_id: RecvId::from_bytes([6; 32]),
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
        SignedCommand::decode(&v[..BLOCK_LEN - 1]),
        Err(ProtoError::Malformed)
    );
    let mut longer = v.clone();
    longer.push(0);
    assert_eq!(SignedCommand::decode(&longer), Err(ProtoError::Malformed));
    let mut m = v.clone();
    m[0] = 2; // version
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    for cmd in [0u8, 7, 0x80, 0xff] {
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
    m[2..4].copy_from_slice(&95u16.to_be_bytes()); // longueur incorrecte pour RECV (96)
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    let mut m = v.clone();
    m[BLOCK_LEN - 1] = 1; // padding non nul
    assert_eq!(SignedCommand::decode(&m), Err(ProtoError::Malformed));
    // Un bloc de réponse n'est pas une commande, et inversement.
    assert!(SignedCommand::decode(&Response::Ok.encode()[..]).is_err());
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
    for ok in ["https://a", "https://ntfy.example.org/upABC?up=1"] {
        assert!(
            PushTarget::unified_push(ok, P256DH, [2; 16]).is_ok(),
            "{ok}"
        );
    }
    let long = format!("https://a/{}", "x".repeat(1000));
    for bad in [
        "http://push.example/x",
        "https://",
        "https:///x",
        "https://a b",
        "https://é",
        "ftp://a",
        "",
        long.as_str(),
    ] {
        assert!(
            PushTarget::unified_push(bad, P256DH, [2; 16]).is_err(),
            "{bad}"
        );
    }
    assert!(PushTarget::apns(&[1; 16], false).is_ok());
    assert!(PushTarget::apns(&[1; 128], false).is_ok());
    assert!(PushTarget::apns(&[1; 15], false).is_err());
    assert!(PushTarget::apns(&[1; 129], false).is_err());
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
    let mut block = vec![1u8, 0x10];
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
    assert!(SignedCommand::decode(&register_block(2, &[7; 8], 0, None)).is_err());
    assert!(SignedCommand::decode(&register_block(2, &[7; 32], 0, None)).is_ok());
    assert!(SignedCommand::decode(&register_block(3, &[7; 32], 0, None)).is_ok());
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
            target: PushTarget::apns(&[1; 32], false).unwrap(),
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
    let apns = PushTarget::apns(&[0xAB; 32], false).unwrap();
    let id = WakeId::from_bytes([0xCD; 32]);
    let all = format!("{up:?} {apns:?} {id:?}");
    assert!(!all.contains("secret") && !all.contains("171") && !all.contains("205"));
    assert!(!all.to_lowercase().contains("ab, ") && !all.contains("cd"));
}

#[test]
fn cover_rates_roundtrip_through_registration() {
    for cover in [CoverRate::Off, CoverRate::Low, CoverRate::High] {
        let cmd = Command::WakeRegister {
            owner_pub: key(1).public(),
            target: PushTarget::apns(&[1; 32], false).unwrap(),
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
        "wake_register_apns.bin",
        "wake_id_resp.bin",
    ] {
        let seed = std::fs::read(dir.join(name)).unwrap();
        let ok = SignedCommand::decode(&seed).is_ok() || Response::decode(&seed).is_ok();
        assert!(ok, "graine {name} invalide");
        seen += 1;
    }
    assert_eq!(seen, 5);
}
