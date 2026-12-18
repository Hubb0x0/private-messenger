//! Fuzzing de l'état du relais de réveil : des séquences arbitraires d'inscriptions, de demandes de
//! réveil (signées ou non, identifiants connus ou non), de prolongations, de suppressions et de passages
//! du temps ne doivent jamais provoquer de panique, dépasser le quota d'inscriptions ni le plafond
//! horaire de pushs.
#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use pm_proto::{AuthKey, Command, CoverRate, PushTarget, Response, SessionNonce, SignedCommand, WakeId};
use pm_wake::state::{WakeLimits, WakeState};

const MAX_PER_HOUR: usize = 3;

/// Point générateur de P-256 (SEC 2), non compressé : clé publique valide et publique, pour que le
/// fuzzer atteigne aussi les inscriptions UnifiedPush acceptées.
const P256_G: [u8; 65] = [
    0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
    0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2,
    0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
    0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51,
    0xF5,
];

fuzz_target!(|data: &[u8]| {
    let limits = WakeLimits {
        max_registrations: 4,
        min_delay_secs: 0,
        max_delay_secs: 30,
        max_pushes_per_hour: MAX_PER_HOUR,
        registration_ttl_hours: 5,
        pow_bits: 0,
        apns: data.first().is_some_and(|b| b & 1 == 1),
    };
    let Ok(mut st) = WakeState::with_seed(limits, [3; 32]) else { return };
    let keys = [AuthKey::from_seed(&mut [1; 32]), AuthKey::from_seed(&mut [2; 32])];
    let nonce = SessionNonce::from_bytes([9; 32]);
    let mut ids: Vec<WakeId> = vec![WakeId::from_bytes([0; 32])];
    let mut now = 1_800_000_000u64;
    let mut sent: HashMap<WakeId, Vec<u64>> = HashMap::new();

    for chunk in data.chunks(3) {
        let &[op, a, b] = chunk else { break };
        let key = &keys[usize::from(a & 1)];
        let id = ids[usize::from(a) % ids.len()];
        let cmd = match op % 7 {
            0 => Command::WakeRegister {
                owner_pub: key.public(),
                target: if b & 1 == 0 {
                    // Clé valide (générateur) ou arbitraire (le plus souvent hors courbe : refusée).
                    let p256dh = if b & 2 == 0 {
                        P256_G
                    } else {
                        let mut k = [b; 65];
                        k[0] = 0x04;
                        k
                    };
                    PushTarget::UnifiedPush { endpoint: format!("https://push.example/{b}"), p256dh, auth: [a; 16] }
                } else {
                    PushTarget::Apns { token: vec![b; 32], sandbox: b & 2 == 2 }
                },
                cover: match b % 3 {
                    0 => CoverRate::Off,
                    1 => CoverRate::Low,
                    _ => CoverRate::High,
                },
            },
            1 | 2 => Command::Wake { wake_id: id },
            3 => Command::WakeTouch { wake_id: id },
            4 => Command::WakeDel { wake_id: id },
            5 => {
                now = now.saturating_add(u64::from(b) * 97);
                for push in st.due(now) {
                    let times = sent.entry(push.wake_id).or_default();
                    times.retain(|&t| now.saturating_sub(t) < 3600);
                    times.push(now);
                    assert!(times.len() <= MAX_PER_HOUR, "plafond horaire dépassé");
                }
                st.sweep(now);
                continue;
            }
            _ => {
                st.forget(&id);
                continue;
            }
        };
        let signed = if b & 0x80 != 0 {
            SignedCommand::unsigned(cmd)
        } else {
            SignedCommand::sign(cmd, key, &nonce)
        };
        if let Response::WakeId { wake_id } = st.handle(&signed, &nonce, now) {
            ids.push(wake_id);
        }
        assert!(st.registration_count() <= 4);
        if let Some(deadline) = st.next_deadline() {
            // Une échéance n'est jamais repoussée au-delà d'une fenêtre de plafond plus le délai maximal,
            // ni d'un intervalle maximal de réveil factice (2 jours / 6).
            assert!(deadline <= now.saturating_add(2 * 24 * 3600 / 6 + 3600 + 30));
        }
    }
});
