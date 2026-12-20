//! Tests de l'état du relais : cycle de vie des files, authentification, quotas, TTL.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{
    AuthKey, BLOB_LEN, Blob, BlobId, Command, CoverRate, ErrorCode, PushTarget, QueueLifetime,
    RecvId, Response, SendId, SessionNonce, SignedCommand, WakeId,
};
use pm_relay::state::{Limits, RelayState};

const H: u64 = 500_000; // heure courante arbitraire

fn nonce() -> SessionNonce {
    SessionNonce::from_bytes([7; 32])
}
fn rk() -> AuthKey {
    AuthKey::from_seed(&mut [1; 32])
}
fn sk() -> AuthKey {
    AuthKey::from_seed(&mut [2; 32])
}
fn blob(b: u8) -> Blob {
    Blob::from_bytes(&[b; BLOB_LEN]).unwrap()
}
fn run(st: &mut RelayState, cmd: Command, key: &AuthKey, hour: u64) -> Response {
    st.handle(&SignedCommand::sign(cmd, key, &nonce()), &nonce(), hour)
}
fn new_queue(st: &mut RelayState) -> (RecvId, SendId) {
    match run(
        st,
        Command::New {
            recipient_pub: rk().public(),
            lifetime: QueueLifetime::Relay,
        },
        &rk(),
        H,
    ) {
        Response::Ids { recv_id, send_id } => (recv_id, send_id),
        r => panic!("{r:?}"),
    }
}
/// Limites des tests de cycle de vie : preuve de travail désactivée (`pow_bits = 0`) pour se concentrer
/// sur le comportement des files ; la preuve de travail a ses propres tests ci-dessous.
fn limits() -> Limits {
    Limits {
        pow_bits: 0,
        ..Limits::default()
    }
}
fn state() -> RelayState {
    RelayState::new(limits()).unwrap()
}
const REFUSED: Response = Response::Err(ErrorCode::Refused);

#[test]
fn full_queue_lifecycle() {
    let mut st = state();
    let (r, s) = new_queue(&mut st);
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H
        ),
        Response::Empty
    );

    // Premier dépôt non signé (prise de contact), puis enregistrement de la clé d'envoi.
    let first = SignedCommand::unsigned(Command::Send {
        send_id: s,
        blob: blob(1),
    });
    assert_eq!(st.handle(&first, &nonce(), H), Response::Ok);
    assert_eq!(
        run(
            &mut st,
            Command::Key {
                recv_id: r,
                sender_pub: sk().public()
            },
            &rk(),
            H
        ),
        Response::Ok
    );
    assert_eq!(
        run(
            &mut st,
            Command::Send {
                send_id: s,
                blob: blob(2)
            },
            &sk(),
            H
        ),
        Response::Ok
    );

    // Lecture dans l'ordre d'arrivée, acquittement.
    for expected in [1u8, 2] {
        let Response::Msg { blob_id, blob: b } = run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None,
            },
            &rk(),
            H,
        ) else {
            panic!("message attendu")
        };
        assert_eq!(b, blob(expected));
        // Sans acquittement, le même blob est renvoyé.
        assert_eq!(
            run(
                &mut st,
                Command::Recv {
                    recv_id: r,
                    ack: None
                },
                &rk(),
                H
            ),
            Response::Msg {
                blob_id,
                blob: blob(expected)
            }
        );
        // L'acquittement voyage dans la relève suivante, qui rend le blob d'après (ou « vide »).
        let next = run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: Some(blob_id),
            },
            &rk(),
            H,
        );
        match expected {
            1 => assert!(matches!(next, Response::Msg { blob: b, .. } if b == blob(2))),
            _ => assert_eq!(next, Response::Empty),
        }
    }
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H
        ),
        Response::Empty
    );

    assert_eq!(
        run(&mut st, Command::Del { recv_id: r }, &rk(), H),
        Response::Ok
    );
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H
        ),
        REFUSED
    );
    assert_eq!(
        run(
            &mut st,
            Command::Send {
                send_id: s,
                blob: blob(3)
            },
            &sk(),
            H
        ),
        REFUSED
    );
}

#[test]
fn queues_get_distinct_random_ids() {
    let mut st = state();
    let (r1, s1) = new_queue(&mut st);
    let (r2, s2) = new_queue(&mut st);
    assert_ne!(r1, r2);
    assert_ne!(s1, s2);
    assert_ne!(r1.as_bytes(), s1.as_bytes());
}

#[test]
fn new_requires_proof_of_key_possession() {
    let mut st = state();
    let wrong = run(
        &mut st,
        Command::New {
            recipient_pub: rk().public(),
            lifetime: QueueLifetime::Relay,
        },
        &sk(),
        H,
    );
    assert_eq!(wrong, REFUSED);
}

#[test]
fn only_one_unsigned_deposit_and_none_after_key() {
    let mut st = state();
    let (r, s) = new_queue(&mut st);
    let unsigned = |b| {
        SignedCommand::unsigned(Command::Send {
            send_id: s,
            blob: blob(b),
        })
    };
    assert_eq!(st.handle(&unsigned(1), &nonce(), H), Response::Ok);
    assert_eq!(st.handle(&unsigned(2), &nonce(), H), REFUSED);
    assert_eq!(
        run(
            &mut st,
            Command::Key {
                recv_id: r,
                sender_pub: sk().public()
            },
            &rk(),
            H
        ),
        Response::Ok
    );
    assert_eq!(st.handle(&unsigned(3), &nonce(), H), REFUSED);
    // Le destinataire peut remplacer la clé d'envoi (boîtes de groupe, RT-12) : l'ancienne clé ne vaut
    // plus rien, la nouvelle est acceptée ; personne d'autre ne peut la remplacer.
    let other = AuthKey::from_seed(&mut [9; 32]);
    let send = |b: u8| Command::Send {
        send_id: s,
        blob: blob(b),
    };
    assert_eq!(run(&mut st, send(4), &sk(), H), Response::Ok);
    let rekey = |k: &AuthKey| Command::Key {
        recv_id: r,
        sender_pub: k.public(),
    };
    assert_eq!(run(&mut st, rekey(&other), &sk(), H), REFUSED);
    assert_eq!(run(&mut st, rekey(&other), &other, H), REFUSED);
    assert_eq!(run(&mut st, send(5), &sk(), H), Response::Ok);
    assert_eq!(run(&mut st, rekey(&other), &rk(), H), Response::Ok);
    assert_eq!(run(&mut st, send(6), &sk(), H), REFUSED);
    assert_eq!(run(&mut st, send(7), &other, H), Response::Ok);
    assert_eq!(st.handle(&unsigned(8), &nonce(), H), REFUSED);
}

#[test]
fn wrong_key_wrong_session_and_unknown_queue_are_indistinguishable() {
    let mut st = state();
    let (r, s) = new_queue(&mut st);
    run(
        &mut st,
        Command::Key {
            recv_id: r,
            sender_pub: sk().public(),
        },
        &rk(),
        H,
    );

    let unknown = RecvId::from_bytes([0x42; 32]);
    let by_sender_key = run(
        &mut st,
        Command::Recv {
            recv_id: r,
            ack: None,
        },
        &sk(),
        H,
    );
    let unknown_queue = run(
        &mut st,
        Command::Recv {
            recv_id: unknown,
            ack: None,
        },
        &rk(),
        H,
    );
    let other_session = st.handle(
        &SignedCommand::sign(
            Command::Recv {
                recv_id: r,
                ack: None,
            },
            &rk(),
            &SessionNonce::from_bytes([8; 32]),
        ),
        &nonce(),
        H,
    );
    let send_by_recipient = run(
        &mut st,
        Command::Send {
            send_id: s,
            blob: blob(1),
        },
        &rk(),
        H,
    );
    for resp in [
        by_sender_key,
        unknown_queue,
        other_session,
        send_by_recipient,
    ] {
        assert_eq!(resp, REFUSED);
    }
    // Acquittement d'un blob inexistant : ignoré, la relève répond comme sans acquittement (un
    // acquittement répété après une coupure ne doit rien casser ni changer la forme de la relève).
    let plain = run(
        &mut st,
        Command::Recv {
            recv_id: r,
            ack: None,
        },
        &rk(),
        H,
    );
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: Some(BlobId::from_bytes([7; 16]))
            },
            &rk(),
            H
        ),
        plain
    );
    // Un acquittement ne vaut que signé par le destinataire.
    if let Response::Msg { blob_id, .. } = plain {
        assert_eq!(
            run(
                &mut st,
                Command::Recv {
                    recv_id: r,
                    ack: Some(blob_id)
                },
                &sk(),
                H
            ),
            REFUSED
        );
        assert_eq!(
            run(
                &mut st,
                Command::Recv {
                    recv_id: r,
                    ack: None
                },
                &rk(),
                H
            ),
            plain,
            "le blob est toujours là"
        );
    }
}

#[test]
fn quotas_are_enforced() {
    let limits = Limits {
        max_queues: 2,
        max_blobs_per_queue: 2,
        max_total_blobs: 3,
        ..limits()
    };
    let mut st = RelayState::new(limits).unwrap();
    let (r1, s1) = new_queue(&mut st);
    let (r2, s2) = new_queue(&mut st);
    assert_eq!(
        run(
            &mut st,
            Command::New {
                recipient_pub: rk().public(),
                lifetime: QueueLifetime::Relay,
            },
            &rk(),
            H
        ),
        Response::Err(ErrorCode::Quota)
    );
    for (r, _) in [(r1, s1), (r2, s2)] {
        run(
            &mut st,
            Command::Key {
                recv_id: r,
                sender_pub: sk().public(),
            },
            &rk(),
            H,
        );
    }
    let send = |st: &mut RelayState, s| {
        run(
            st,
            Command::Send {
                send_id: s,
                blob: blob(0),
            },
            &sk(),
            H,
        )
    };
    assert_eq!(send(&mut st, s1), Response::Ok);
    assert_eq!(send(&mut st, s1), Response::Ok);
    assert_eq!(send(&mut st, s1), Response::Err(ErrorCode::Quota)); // par file
    assert_eq!(send(&mut st, s2), Response::Ok);
    assert_eq!(send(&mut st, s2), Response::Err(ErrorCode::Quota)); // global
    // Une suppression libère le quota global.
    run(&mut st, Command::Del { recv_id: r1 }, &rk(), H);
    assert_eq!(send(&mut st, s2), Response::Ok);
}

#[test]
fn blobs_expire_after_ttl() {
    let limits = Limits {
        blob_ttl_hours: 24,
        ..limits()
    };
    let mut st = RelayState::new(limits).unwrap();
    let (r, s) = new_queue(&mut st);
    run(
        &mut st,
        Command::Key {
            recv_id: r,
            sender_pub: sk().public(),
        },
        &rk(),
        H,
    );
    run(
        &mut st,
        Command::Send {
            send_id: s,
            blob: blob(1),
        },
        &sk(),
        H,
    );
    run(
        &mut st,
        Command::Send {
            send_id: s,
            blob: blob(2),
        },
        &sk(),
        H + 10,
    );
    st.sweep(H + 23);
    assert!(matches!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H + 23
        ),
        Response::Msg { .. }
    ));
    st.sweep(H + 24);
    let Response::Msg { blob: b, .. } = run(
        &mut st,
        Command::Recv {
            recv_id: r,
            ack: None,
        },
        &rk(),
        H + 24,
    ) else {
        panic!()
    };
    assert_eq!(b, blob(2), "le blob le plus ancien a expiré");
    st.sweep(H + 34);
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H + 34
        ),
        Response::Empty
    );
    assert_eq!(st.total_blobs(), 0);
}

#[test]
fn inactive_queues_expire_but_sending_does_not_keep_them_alive() {
    let limits = Limits {
        queue_inactivity_hours: Some(48),
        ..limits()
    };
    let mut st = RelayState::new(limits).unwrap();
    let (r, s) = new_queue(&mut st);
    run(
        &mut st,
        Command::Key {
            recv_id: r,
            sender_pub: sk().public(),
        },
        &rk(),
        H,
    );
    run(
        &mut st,
        Command::Send {
            send_id: s,
            blob: blob(1),
        },
        &sk(),
        H + 47,
    );
    st.sweep(H + 47);
    assert_eq!(st.queue_count(), 1);
    st.sweep(H + 48);
    assert_eq!(st.queue_count(), 0);
    assert_eq!(st.total_blobs(), 0);
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None
            },
            &rk(),
            H + 48
        ),
        REFUSED
    );
}

#[test]
fn recipient_activity_keeps_queue_alive() {
    let limits = Limits {
        queue_inactivity_hours: Some(48),
        ..limits()
    };
    let mut st = RelayState::new(limits).unwrap();
    let (r, _s) = new_queue(&mut st);
    run(
        &mut st,
        Command::Recv {
            recv_id: r,
            ack: None,
        },
        &rk(),
        H + 40,
    );
    st.sweep(H + 80);
    assert_eq!(st.queue_count(), 1);
}

#[test]
fn limits_are_validated() {
    assert!(
        RelayState::new(Limits {
            blob_ttl_hours: 337,
            ..limits()
        })
        .is_err()
    );
    assert!(
        RelayState::new(Limits {
            blob_ttl_hours: 0,
            ..limits()
        })
        .is_err()
    );
    assert!(
        RelayState::new(Limits {
            max_queues: 0,
            ..limits()
        })
        .is_err()
    );
}

#[test]
fn new_queue_requires_proof_of_work() {
    let mut st = RelayState::new(Limits {
        pow_bits: 10,
        ..Limits::default()
    })
    .unwrap();
    let n = st.session_nonce();
    let k = AuthKey::from_seed(&mut [4; 32]);
    let cmd = Command::New {
        recipient_pub: k.public(),
        lifetime: QueueLifetime::Relay,
    };
    let without = SignedCommand::sign(cmd.clone(), &k, &n);
    assert_eq!(st.handle(&without, &n, H), REFUSED);
    let wrong_session = SignedCommand::sign(cmd.clone(), &k, &n)
        .solve_pow(&nonce(), 10)
        .unwrap();
    assert_eq!(st.handle(&wrong_session, &n, H), REFUSED);
    let with = SignedCommand::sign(cmd, &k, &n).solve_pow(&n, 10).unwrap();
    assert!(matches!(st.handle(&with, &n, H), Response::Ids { .. }));
    assert_eq!(st.queue_count(), 1);
}

#[test]
fn unsigned_send_requires_proof_signed_send_does_not() {
    let mut st = RelayState::new(Limits {
        pow_bits: 10,
        ..Limits::default()
    })
    .unwrap();
    let n = st.session_nonce();
    let k = AuthKey::from_seed(&mut [4; 32]);
    let Response::Ids { recv_id, send_id } = st.handle(
        &SignedCommand::sign(
            Command::New {
                recipient_pub: k.public(),
                lifetime: QueueLifetime::Relay,
            },
            &k,
            &n,
        )
        .solve_pow(&n, 10)
        .unwrap(),
        &n,
        H,
    ) else {
        panic!()
    };
    let send = |b: u8| Command::Send {
        send_id,
        blob: Blob::from_bytes(&[b; BLOB_LEN]).unwrap(),
    };
    // Sans preuve : refusé, et le dépôt non signé unique n'est pas consommé.
    assert_eq!(st.handle(&SignedCommand::unsigned(send(1)), &n, H), REFUSED);
    let ok = SignedCommand::unsigned(send(1)).solve_pow(&n, 10).unwrap();
    assert_eq!(st.handle(&ok, &n, H), Response::Ok);
    // Dépôts signés par la clé d'envoi enregistrée : aucune preuve exigée.
    let sender = AuthKey::from_seed(&mut [6; 32]);
    let key = Command::Key {
        recv_id,
        sender_pub: sender.public(),
    };
    assert_eq!(
        st.handle(&SignedCommand::sign(key, &k, &n), &n, H),
        Response::Ok
    );
    assert_eq!(
        st.handle(&SignedCommand::sign(send(2), &sender, &n), &n, H),
        Response::Ok
    );
}

#[test]
fn unknown_queue_and_missing_proof_are_indistinguishable() {
    let mut st = RelayState::new(Limits {
        pow_bits: 10,
        ..Limits::default()
    })
    .unwrap();
    let n = st.session_nonce();
    let send = Command::Send {
        send_id: SendId::from_bytes([1; 32]),
        blob: Blob::from_bytes(&[0; BLOB_LEN]).unwrap(),
    };
    assert_eq!(
        st.handle(&SignedCommand::unsigned(send.clone()), &n, H),
        REFUSED
    );
    let proved = SignedCommand::unsigned(send).solve_pow(&n, 10).unwrap();
    assert_eq!(st.handle(&proved, &n, H), REFUSED);
}

#[test]
fn pow_bits_are_bounded_and_announced() {
    assert!(
        RelayState::new(Limits {
            pow_bits: pm_proto::pow::MAX_POW_BITS + 1,
            ..Limits::default()
        })
        .is_err()
    );
    assert_eq!(Limits::default().pow_bits, 20);
    let st = RelayState::new(Limits {
        pow_bits: 0,
        ..Limits::default()
    })
    .unwrap();
    assert_eq!(st.pow_bits(), 0);
}

fn new_queue_for(st: &mut RelayState, lifetime: QueueLifetime) -> RecvId {
    match run(
        st,
        Command::New {
            recipient_pub: rk().public(),
            lifetime,
        },
        &rk(),
        H,
    ) {
        Response::Ids { recv_id, .. } => recv_id,
        r => panic!("{r:?}"),
    }
}

#[test]
fn queue_lifetime_chosen_by_the_recipient_never_exceeds_the_relay_limit() {
    // Relais à 90 jours : la classe « semaine » expire après 7 jours sans relève, « mois » après 30,
    // la classe par défaut après 90.
    let mut st = RelayState::new(Limits {
        queue_inactivity_hours: Some(90 * 24),
        ..limits()
    })
    .unwrap();
    let week = new_queue_for(&mut st, QueueLifetime::Week);
    let month = new_queue_for(&mut st, QueueLifetime::Month);
    let _default = new_queue_for(&mut st, QueueLifetime::Relay);
    st.sweep(H + 7 * 24 - 1);
    assert_eq!(st.queue_count(), 3);
    st.sweep(H + 7 * 24);
    assert_eq!(st.queue_count(), 2);
    assert_eq!(
        run(
            &mut st,
            Command::Recv {
                recv_id: week,
                ack: None
            },
            &rk(),
            H + 7 * 24
        ),
        REFUSED
    );
    // Une relève par le destinataire repousse l'échéance de sa propre file uniquement.
    run(
        &mut st,
        Command::Recv {
            recv_id: month,
            ack: None,
        },
        &rk(),
        H + 29 * 24,
    );
    st.sweep(H + 30 * 24);
    assert_eq!(st.queue_count(), 2);
    st.sweep(H + 59 * 24);
    assert_eq!(st.queue_count(), 1);
    st.sweep(H + 90 * 24);
    assert_eq!(st.queue_count(), 0);

    // Relais plus strict (10 jours) : la classe « mois » ne prolonge rien.
    let mut st = RelayState::new(Limits {
        queue_inactivity_hours: Some(10 * 24),
        ..limits()
    })
    .unwrap();
    new_queue_for(&mut st, QueueLifetime::Month);
    st.sweep(H + 10 * 24);
    assert_eq!(st.queue_count(), 0);

    // Relais sans limite d'inactivité : la classe choisie s'applique quand même.
    let mut st = RelayState::new(Limits {
        queue_inactivity_hours: None,
        ..limits()
    })
    .unwrap();
    new_queue_for(&mut st, QueueLifetime::Week);
    new_queue_for(&mut st, QueueLifetime::Relay);
    st.sweep(H + 7 * 24);
    assert_eq!(st.queue_count(), 1);
}

#[test]
fn message_relay_refuses_every_wake_command() {
    // Les réveils vivent sur un relais distinct (`pm-wake`) : un relais de messages ne les accepte pas,
    // même avec une preuve de travail valide, et son état ne change pas.
    let mut st = state();
    let id = WakeId::from_bytes([3; 32]);
    for cmd in [
        Command::WakeRegister {
            owner_pub: rk().public(),
            target: PushTarget::unified_push(
                "https://push.example/up/abc",
                {
                    let mut k = [1; 65];
                    k[0] = 0x04;
                    k
                },
                [2; 16],
            )
            .unwrap(),
            cover: CoverRate::Off,
        },
        Command::Wake { wake_id: id },
        Command::WakeTouch { wake_id: id },
        Command::WakeDel { wake_id: id },
    ] {
        assert_eq!(run(&mut st, cmd.clone(), &rk(), H), REFUSED);
        let unsigned = SignedCommand::unsigned(cmd);
        assert_eq!(st.handle(&unsigned, &nonce(), H), REFUSED);
    }
    assert_eq!(st.queue_count(), 0);
}

// ---- Campagne red team : tests ajoutés pour les mutations survivantes (cargo-mutants, REDTEAM.md).

#[test]
fn degenerate_limits_are_refused() {
    let bad = [
        Limits {
            max_queues: 0,
            ..limits()
        },
        Limits {
            max_blobs_per_queue: 0,
            ..limits()
        },
        Limits {
            max_total_blobs: 0,
            ..limits()
        },
        Limits {
            queue_inactivity_hours: Some(0),
            ..limits()
        },
        Limits {
            blob_ttl_hours: pm_relay::state::MAX_BLOB_TTL_HOURS + 1,
            ..limits()
        },
    ];
    for l in bad {
        assert!(RelayState::new(l).is_err());
    }
    assert_eq!(
        pm_relay::state::MAX_BLOB_TTL_HOURS,
        336,
        "14 jours (PROTOCOL.md)"
    );
    assert!(
        RelayState::new(Limits {
            blob_ttl_hours: 336,
            ..limits()
        })
        .is_ok()
    );
    assert!(
        RelayState::new(Limits {
            queue_inactivity_hours: Some(1),
            ..limits()
        })
        .is_ok()
    );
    let err = RelayState::new(Limits {
        max_queues: 0,
        ..limits()
    })
    .err()
    .unwrap();
    assert_eq!(err.to_string(), "limites invalides");
}

#[test]
fn the_global_blob_count_is_tracked() {
    let mut st = state();
    // Un premier dépôt non signé par file (prise de contact) : trois files, trois blobs.
    let ids: Vec<SendId> = (0..3).map(|_| new_queue(&mut st).1).collect();
    assert_eq!(st.total_blobs(), 0);
    for (b, send_id) in (1u8..).zip(ids) {
        let cmd = SignedCommand::unsigned(Command::Send {
            send_id,
            blob: blob(b),
        });
        assert_eq!(st.handle(&cmd, &nonce(), H), Response::Ok);
    }
    assert_eq!(st.total_blobs(), 3);
}

// --- Red team RT-06 : quotas globaux (décision du propriétaire) ---

/// File avec clé d'expéditeur `sk()` enregistrée.
fn keyed_queue(st: &mut RelayState) -> (RecvId, SendId) {
    let (r, s) = new_queue(st);
    assert_eq!(
        run(
            st,
            Command::Key {
                recv_id: r,
                sender_pub: sk().public()
            },
            &rk(),
            H
        ),
        Response::Ok
    );
    (r, s)
}

fn send(st: &mut RelayState, s: SendId, hour: u64) -> Response {
    run(
        st,
        Command::Send {
            send_id: s,
            blob: blob(9),
        },
        &sk(),
        hour,
    )
}

/// Difficulté adaptative : base sous 50 % de remplissage, +1 bit de 50 à 80 %, +2 bits au-delà
/// (plafond). Une preuve suffisante pour la difficulté annoncée plus tôt mais plus pour l'actuelle
/// reçoit « quota » (réessayer), jamais « refusé ».
#[test]
fn rt06_difficulty_rises_with_the_relay_fill() {
    let mut st = RelayState::new(Limits {
        max_total_blobs: 100,
        max_blobs_per_queue: 100,
        pow_bits: 4,
        ..Limits::default()
    })
    .unwrap();
    let new = |st: &mut RelayState, bits: u8| {
        let n = st.session_nonce();
        let cmd = SignedCommand::sign(
            Command::New {
                recipient_pub: rk().public(),
                lifetime: QueueLifetime::Relay,
            },
            &rk(),
            &n,
        );
        // Preuve d'exactement `bits` bits, refusée pour bits + 1 (cherchée jusqu'à en trouver une).
        let proved = (0u64..)
            .map(|i| cmd.clone().with_pow(i))
            .find(|c| c.check_pow(&n, bits) && !c.check_pow(&n, bits + 1))
            .unwrap();
        st.handle(&proved, &n, H)
    };
    assert_eq!(st.pow_bits(), 4);
    let r = new(&mut st, 4);
    let Response::Ids { recv_id, send_id } = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        run(
            &mut st,
            Command::Key {
                recv_id,
                sender_pub: sk().public()
            },
            &rk(),
            H
        ),
        Response::Ok
    );
    for _ in 0..50 {
        assert_eq!(send(&mut st, send_id, H), Response::Ok);
    }
    assert_eq!(st.pow_bits(), 5, "50 % : +1 bit");
    assert_eq!(new(&mut st, 4), Response::Err(ErrorCode::Quota));
    assert!(matches!(new(&mut st, 5), Response::Ids { .. }));
    for _ in 0..30 {
        assert_eq!(send(&mut st, send_id, H), Response::Ok);
    }
    assert_eq!(st.pow_bits(), 6, "80 % : +2 bits (plafond)");
    assert_eq!(new(&mut st, 5), Response::Err(ErrorCode::Quota));
    assert!(matches!(new(&mut st, 6), Response::Ids { .. }));
    // Une preuve absente reste « refusé » (aucun oracle d'existence).
    let n = st.session_nonce();
    let bare = SignedCommand::sign(
        Command::New {
            recipient_pub: rk().public(),
            lifetime: QueueLifetime::Relay,
        },
        &rk(),
        &n,
    );
    // Une valeur prise au hasard satisfait la difficulté de base (4 bits) une fois sur seize et
    // recevrait alors « quota » : on en choisit une qui ne la satisfait pas.
    let bare = (0u64..)
        .map(|i| bare.clone().with_pow(i))
        .find(|c| !c.check_pow(&n, 4))
        .unwrap();
    assert_eq!(st.handle(&bare, &n, H), REFUSED);
}

/// Le nombre de files compte aussi : un relais plein de files vides devient plus cher.
#[test]
fn rt06_queue_count_also_raises_the_difficulty() {
    let mut st = RelayState::new(Limits {
        max_queues: 10,
        pow_bits: 0,
        ..Limits::default()
    })
    .unwrap();
    for _ in 0..8 {
        new_queue(&mut st);
    }
    // pow désactivée par l'opérateur (0) : reste désactivée, quel que soit le remplissage.
    assert_eq!(st.pow_bits(), 0);
    let mut st = RelayState::new(Limits {
        max_queues: 10,
        pow_bits: 3,
        ..Limits::default()
    })
    .unwrap();
    for _ in 0..5 {
        let n = st.session_nonce();
        let c = SignedCommand::sign(
            Command::New {
                recipient_pub: rk().public(),
                lifetime: QueueLifetime::Relay,
            },
            &rk(),
            &n,
        )
        .solve_pow(&n, st.pow_bits())
        .unwrap();
        assert!(matches!(st.handle(&c, &n, H), Response::Ids { .. }));
    }
    assert_eq!(st.pow_bits(), 4);
}

/// 256 dépôts par file et par heure ; l'heure suivante, la file accepte de nouveau. Rien n'est supprimé.
#[test]
fn rt06_hourly_quota_per_queue() {
    let mut st = state();
    let (r, s) = keyed_queue(&mut st);
    for i in 0..256 {
        assert_eq!(send(&mut st, s, H), Response::Ok, "dépôt {i}");
        // Acquitté au fur et à mesure : seul le quota horaire peut refuser.
        let Response::Msg { blob_id, .. } = run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: None,
            },
            &rk(),
            H,
        ) else {
            panic!()
        };
        run(
            &mut st,
            Command::Recv {
                recv_id: r,
                ack: Some(blob_id),
            },
            &rk(),
            H,
        );
    }
    assert_eq!(send(&mut st, s, H), Response::Err(ErrorCode::Quota));
    assert_eq!(send(&mut st, s, H + 1), Response::Ok, "heure suivante");
}

/// Au-dessus de 80 % de remplissage, une file qui contient déjà 16 blobs reçoit « quota » ; les autres
/// files continuent de recevoir. Aucun blob n'est supprimé.
#[test]
fn rt06_fair_share_near_full_without_deleting_anything() {
    let mut st = RelayState::new(Limits {
        max_total_blobs: 100,
        max_blobs_per_queue: 100,
        pow_bits: 0,
        ..Limits::default()
    })
    .unwrap();
    let (_, hog) = keyed_queue(&mut st);
    for _ in 0..80 {
        assert_eq!(send(&mut st, hog, H), Response::Ok);
    }
    assert_eq!(send(&mut st, hog, H), Response::Err(ErrorCode::Quota));
    let (_, small) = keyed_queue(&mut st);
    for i in 0..16 {
        assert_eq!(send(&mut st, small, H), Response::Ok, "dépôt {i}");
    }
    assert_eq!(send(&mut st, small, H), Response::Err(ErrorCode::Quota));
    assert_eq!(st.total_blobs(), 96, "rien n'a été supprimé");
    // Sous 80 % (relais peu rempli), une file peut dépasser 16 blobs.
    let mut st = state();
    let (_, s) = keyed_queue(&mut st);
    for _ in 0..40 {
        assert_eq!(send(&mut st, s, H), Response::Ok);
    }
}
