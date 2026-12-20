//! Tests de l'état du relais de réveil : inscription, délai, regroupement, plafond, réveils factices,
//! expiration, absence d'oracle d'existence.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{
    AuthKey, BLOB_LEN, Blob, Command, CoverRate, ErrorCode, PushTarget, QueueLifetime, RecvId,
    Response, SendId, SessionNonce, SignedCommand, WakeId,
};
use pm_wake::state::{WakeLimits, WakeState};

const T0: u64 = 1_800_000_000;
const REFUSED: Response = Response::Err(ErrorCode::Refused);

fn nonce() -> SessionNonce {
    SessionNonce::from_bytes([7; 32])
}
fn owner() -> AuthKey {
    AuthKey::from_seed(&mut [1; 32])
}
fn other() -> AuthKey {
    AuthKey::from_seed(&mut [2; 32])
}
fn target() -> PushTarget {
    real_target("https://push.example/up/1")
}
fn limits() -> WakeLimits {
    WakeLimits {
        pow_bits: 0,
        min_delay_secs: 10,
        max_delay_secs: 40,
        ..WakeLimits::default()
    }
}
fn state_with(l: WakeLimits) -> WakeState {
    WakeState::with_seed(l, [9; 32]).unwrap()
}
fn signed(st: &mut WakeState, cmd: Command, key: &AuthKey, now: u64) -> Response {
    st.handle(&SignedCommand::sign(cmd, key, &nonce()), &nonce(), now)
}
fn register(st: &mut WakeState, cover: CoverRate, now: u64) -> WakeId {
    match signed(
        st,
        Command::WakeRegister {
            owner_pub: owner().public(),
            target: target(),
            cover,
        },
        &owner(),
        now,
    ) {
        Response::WakeId { wake_id } => wake_id,
        r => panic!("{r:?}"),
    }
}
fn wake(st: &mut WakeState, id: WakeId, now: u64) -> Response {
    st.handle(
        &SignedCommand::unsigned(Command::Wake { wake_id: id }),
        &nonce(),
        now,
    )
}
/// Nombre de pushs émis en avançant seconde par seconde de `from` à `to` (exclu).
fn run(st: &mut WakeState, from: u64, to: u64) -> Vec<u64> {
    let mut at = Vec::new();
    for t in from..to {
        for _ in st.due(t) {
            at.push(t);
        }
    }
    at
}

#[test]
fn registration_needs_the_owner_signature() {
    let mut st = state_with(limits());
    let cmd = Command::WakeRegister {
        owner_pub: owner().public(),
        target: target(),
        cover: CoverRate::Off,
    };
    assert_eq!(signed(&mut st, cmd.clone(), &other(), T0), REFUSED);
    assert_eq!(
        st.handle(&SignedCommand::unsigned(cmd), &nonce(), T0),
        REFUSED
    );
    assert_eq!(st.registration_count(), 0);
    register(&mut st, CoverRate::Off, T0);
    assert_eq!(st.registration_count(), 1);
}

#[test]
fn proof_of_work_is_required_to_register_and_to_wake() {
    let mut st = state_with(WakeLimits {
        pow_bits: 8,
        ..limits()
    });
    let reg = Command::WakeRegister {
        owner_pub: owner().public(),
        target: target(),
        cover: CoverRate::Off,
    };
    assert_eq!(signed(&mut st, reg.clone(), &owner(), T0), REFUSED);
    let solved = SignedCommand::sign(reg, &owner(), &nonce())
        .solve_pow(&nonce(), 8)
        .unwrap();
    let Response::WakeId { wake_id } = st.handle(&solved, &nonce(), T0) else {
        panic!()
    };
    // Sans preuve : refusé, aucun push prévu.
    assert_eq!(wake(&mut st, wake_id, T0), REFUSED);
    assert!(run(&mut st, T0, T0 + 3600).is_empty());
    let solved = SignedCommand::unsigned(Command::Wake { wake_id })
        .solve_pow(&nonce(), 8)
        .unwrap();
    assert_eq!(st.handle(&solved, &nonce(), T0 + 3600), Response::Ok);
    assert_eq!(run(&mut st, T0 + 3600, T0 + 7200).len(), 1);
}

#[test]
fn a_wake_is_delayed_at_random_within_the_configured_bounds() {
    let mut delays = Vec::new();
    for seed in 0..40u8 {
        let mut st = WakeState::with_seed(limits(), [seed; 32]).unwrap();
        let id = register(&mut st, CoverRate::Off, T0);
        assert_eq!(wake(&mut st, id, T0), Response::Ok);
        let at = run(&mut st, T0, T0 + 120);
        assert_eq!(at.len(), 1);
        delays.push(at[0] - T0);
    }
    assert!(delays.iter().all(|d| (10..=40).contains(d)), "{delays:?}");
    let distinct: std::collections::HashSet<_> = delays.iter().collect();
    assert!(distinct.len() > 5, "délais non aléatoires : {delays:?}");
}

#[test]
fn close_wakes_are_batched_into_one_push() {
    let mut st = state_with(limits());
    let id = register(&mut st, CoverRate::Off, T0);
    for dt in 0..10 {
        assert_eq!(wake(&mut st, id, T0 + dt), Response::Ok);
    }
    assert_eq!(run(&mut st, T0, T0 + 300).len(), 1);
    // Après le push, un nouveau réveil en produit un autre.
    wake(&mut st, id, T0 + 300);
    assert_eq!(run(&mut st, T0 + 300, T0 + 600).len(), 1);
}

#[test]
fn pushes_are_capped_per_hour() {
    let mut st = state_with(WakeLimits {
        max_pushes_per_hour: 3,
        ..limits()
    });
    let id = register(&mut st, CoverRate::Off, T0);
    let mut pushes = Vec::new();
    // Un ancien contact réveille toutes les minutes pendant 3 heures.
    for minute in 0..180u64 {
        let t = T0 + minute * 60;
        wake(&mut st, id, t);
        pushes.extend(run(&mut st, t, t + 60));
    }
    for window_start in (T0..T0 + 3 * 3600).step_by(60) {
        let n = pushes
            .iter()
            .filter(|&&p| p >= window_start && p < window_start + 3600)
            .count();
        assert!(n <= 3, "{n} pushs dans une heure");
    }
    assert!(pushes.len() >= 8, "le plafond ne doit pas tout bloquer");
}

#[test]
fn cover_wakes_follow_the_chosen_class() {
    let day = 24 * 3600;
    let mut counts = Vec::new();
    for cover in [CoverRate::Off, CoverRate::Low, CoverRate::High] {
        let mut st = state_with(WakeLimits {
            max_pushes_per_hour: 60,
            ..limits()
        });
        register(&mut st, cover, T0);
        // Trois jours sans aucune demande de réveil.
        counts.push(run(&mut st, T0, T0 + 3 * day).len());
    }
    assert_eq!(counts[0], 0);
    assert!((6..=40).contains(&counts[1]), "faible : {}", counts[1]);
    assert!((40..=120).contains(&counts[2]), "fort : {}", counts[2]);
}

#[test]
fn unknown_or_deleted_registrations_answer_like_existing_ones() {
    let mut st = state_with(limits());
    let id = register(&mut st, CoverRate::Off, T0);
    let unknown = WakeId::from_bytes([0x55; 32]);
    assert_eq!(wake(&mut st, unknown, T0), Response::Ok);
    assert_eq!(wake(&mut st, id, T0), Response::Ok);
    assert_eq!(run(&mut st, T0, T0 + 100).len(), 1);
    // Suppression par le propriétaire seulement.
    assert_eq!(
        signed(&mut st, Command::WakeDel { wake_id: id }, &other(), T0),
        REFUSED
    );
    assert_eq!(
        signed(&mut st, Command::WakeDel { wake_id: id }, &owner(), T0),
        Response::Ok
    );
    // Un ancien contact n'apprend rien : toujours « OK », mais plus aucun push.
    assert_eq!(wake(&mut st, id, T0 + 200), Response::Ok);
    assert!(run(&mut st, T0 + 200, T0 + 400).is_empty());
    assert_eq!(st.registration_count(), 0);
}

#[test]
fn registrations_expire_unless_touched_by_their_owner() {
    let l = WakeLimits {
        registration_ttl_hours: 48,
        ..limits()
    };
    let mut st = state_with(l);
    let kept = register(&mut st, CoverRate::Off, T0);
    let _dropped = register(&mut st, CoverRate::Off, T0);
    assert_eq!(
        signed(&mut st, Command::WakeTouch { wake_id: kept }, &other(), T0),
        REFUSED
    );
    assert_eq!(
        signed(
            &mut st,
            Command::WakeTouch { wake_id: kept },
            &owner(),
            T0 + 40 * 3600
        ),
        Response::Ok
    );
    st.sweep(T0 + 49 * 3600);
    assert_eq!(st.registration_count(), 1);
    wake(&mut st, kept, T0 + 49 * 3600);
    assert_eq!(run(&mut st, T0 + 49 * 3600, T0 + 50 * 3600).len(), 1);
    // Le toucher repousse l'échéance de la durée configurée, pas davantage : sans nouveau toucher,
    // l'inscription expire 48 h après le dernier (red team, mutation survivante).
    st.sweep(T0 + 87 * 3600);
    assert_eq!(st.registration_count(), 1);
    st.sweep(T0 + 88 * 3600);
    assert_eq!(st.registration_count(), 0);
}

#[test]
fn invalid_limits_have_a_readable_error() {
    let l = WakeLimits {
        max_pushes_per_hour: 0,
        ..limits()
    };
    let err = WakeState::new(l).err().unwrap();
    assert_eq!(err.to_string(), "limites invalides");
}

#[test]
fn gone_targets_are_forgotten() {
    let mut st = state_with(limits());
    let id = register(&mut st, CoverRate::High, T0);
    st.forget(&id);
    assert_eq!(st.registration_count(), 0);
    assert_eq!(st.next_deadline(), None);
}

#[test]
fn the_wake_relay_handles_no_message_queue() {
    let mut st = state_with(limits());
    for cmd in [
        Command::New {
            recipient_pub: owner().public(),
            lifetime: QueueLifetime::Relay,
        },
        Command::Send {
            send_id: SendId::from_bytes([1; 32]),
            blob: Blob::from_bytes(&[0; BLOB_LEN]).unwrap(),
        },
        Command::Recv {
            recv_id: RecvId::from_bytes([1; 32]),
            ack: None,
        },
        Command::Del {
            recv_id: RecvId::from_bytes([1; 32]),
        },
    ] {
        assert_eq!(signed(&mut st, cmd, &owner(), T0), REFUSED);
    }
}

#[test]
fn quota_on_registrations() {
    let mut st = state_with(WakeLimits {
        max_registrations: 2,
        ..limits()
    });
    register(&mut st, CoverRate::Off, T0);
    register(&mut st, CoverRate::Off, T0);
    let cmd = Command::WakeRegister {
        owner_pub: owner().public(),
        target: target(),
        cover: CoverRate::Off,
    };
    assert_eq!(
        signed(&mut st, cmd, &owner(), T0),
        Response::Err(ErrorCode::Quota)
    );
}

#[test]
fn invalid_limits_are_rejected() {
    for bad in [
        WakeLimits {
            max_registrations: 0,
            ..limits()
        },
        WakeLimits {
            min_delay_secs: 50,
            max_delay_secs: 40,
            ..limits()
        },
        WakeLimits {
            max_delay_secs: 901,
            ..limits()
        },
        WakeLimits {
            max_pushes_per_hour: 0,
            ..limits()
        },
        WakeLimits {
            registration_ttl_hours: 0,
            ..limits()
        },
        WakeLimits {
            pow_bits: 29,
            ..limits()
        },
    ] {
        assert!(WakeState::with_seed(bad, [0; 32]).is_err());
    }
}

/// Cible UnifiedPush avec une vraie clé P-256 (le relais vérifie le point à l'inscription).
fn real_target(url: &str) -> PushTarget {
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh: [u8; 65] = secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    PushTarget::unified_push(url, p256dh, [9; 16]).unwrap()
}
