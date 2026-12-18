//! Tests du protocole client ↔ relais : encodage, décodage strict, signatures liées à la session.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_proto::{
    AuthKey, BLOB_LEN, BLOCK_LEN, Blob, BlobId, Command, ErrorCode, ProtoError, QueueLifetime,
    RecvId, Response, SendId, SessionNonce, SignedCommand,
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
