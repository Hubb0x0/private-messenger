//! Fuzzing **structuré** (arbitrary) du relais du point de vue d'un attaquant : plusieurs sessions,
//! preuves de travail réelles et registre par session (`PowLedger`, comme `server.rs`), rejeu de
//! commandes déjà envoyées, clés de l'attaquant et des victimes. Invariants : quotas jamais dépassés ;
//! une file n'est lue, acquittée ou détruite que par la clé de son destinataire ; une commande à preuve
//! rejouée dans la même session n'est jamais acceptée deux fois. Campagne red team, docs/REDTEAM.md.
#![no_main]

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use pm_proto::pow::PowLedger;
use pm_proto::{
    AuthKey, BLOB_LEN, Blob, Command, QueueLifetime, RecvId, Response, SendId, SignedCommand,
};
use pm_relay::state::{Limits, RelayState};

const BITS: u8 = 2;

#[derive(Arbitrary, Debug)]
enum Op {
    NewSession,
    New { key: u8 },
    Key { queue: u8, signer: u8, sender: u8 },
    Send { queue: u8, signer: Option<u8>, fill: u8 },
    Recv { queue: u8, signer: u8 },
    Ack { queue: u8, signer: u8, blob: u8 },
    Del { queue: u8, signer: u8 },
    Replay { which: u8 },
    Hours { n: u8 },
}

struct Queue {
    recv: RecvId,
    send: SendId,
    owner: usize,
}

fuzz_target!(|ops: Vec<Op>| {
    let limits = Limits {
        max_queues: 6,
        max_blobs_per_queue: 3,
        max_total_blobs: 8,
        blob_ttl_hours: 5,
        queue_inactivity_hours: Some(9),
        pow_bits: BITS,
    };
    let Ok(mut st) = RelayState::new(limits) else { return };
    let keys: Vec<AuthKey> = (1..=3u8).map(|i| AuthKey::from_seed(&mut [i; 32])).collect();
    let mut nonce = st.session_nonce();
    let mut ledger = PowLedger::new();
    let mut sent: Vec<SignedCommand> = Vec::new();
    let mut queues: Vec<Queue> = Vec::new();
    let mut blobs = Vec::new();
    let mut hour = 100u64;
    let k = |i: u8| usize::from(i) % 3;

    for op in ops.into_iter().take(64) {
        let (cmd, signer) = match op {
            Op::NewSession => {
                nonce = st.session_nonce();
                ledger = PowLedger::new();
                sent.clear();
                continue;
            }
            Op::Hours { n } => {
                hour = hour.saturating_add(u64::from(n % 4));
                st.sweep(hour);
                continue;
            }
            Op::Replay { which } => {
                let Some(cmd) = sent.get(usize::from(which) % sent.len().max(1)).cloned() else {
                    continue;
                };
                let admitted = ledger.admit(&nonce, &cmd);
                let r = if admitted { st.handle(&cmd, &nonce, hour) } else { Response::Err(pm_proto::ErrorCode::Refused) };
                // Une commande à preuve déjà acceptée dans cette session n'est jamais réacceptée.
                if cmd.needs_pow() {
                    assert!(!admitted || !matches!(r, Response::Ids { .. } | Response::Ok), "rejeu accepté");
                }
                continue;
            }
            Op::New { key } => (
                Command::New { recipient_pub: keys[k(key)].public(), lifetime: QueueLifetime::Relay },
                Some(k(key)),
            ),
            Op::Key { queue, signer, sender } => {
                let Some(q) = queues.get(usize::from(queue) % queues.len().max(1)) else { continue };
                (Command::Key { recv_id: q.recv, sender_pub: keys[k(sender)].public() }, Some(k(signer)))
            }
            Op::Send { queue, signer, fill } => {
                let Some(q) = queues.get(usize::from(queue) % queues.len().max(1)) else { continue };
                let blob = Blob::from_bytes(&[fill; BLOB_LEN]).expect("taille");
                (Command::Send { send_id: q.send, blob }, signer.map(k))
            }
            Op::Recv { queue, signer } => {
                let Some(q) = queues.get(usize::from(queue) % queues.len().max(1)) else { continue };
                (Command::Recv { recv_id: q.recv }, Some(k(signer)))
            }
            Op::Ack { queue, signer, blob } => {
                let Some(q) = queues.get(usize::from(queue) % queues.len().max(1)) else { continue };
                let Some(&b) = blobs.get(usize::from(blob) % blobs.len().max(1)) else { continue };
                (Command::Ack { recv_id: q.recv, blob_id: b }, Some(k(signer)))
            }
            Op::Del { queue, signer } => {
                let Some(q) = queues.get(usize::from(queue) % queues.len().max(1)) else { continue };
                (Command::Del { recv_id: q.recv }, Some(k(signer)))
            }
        };
        let owner_of = |c: &Command| match c {
            Command::Key { recv_id, .. } | Command::Recv { recv_id } | Command::Ack { recv_id, .. } | Command::Del { recv_id } => {
                queues.iter().find(|q| q.recv == *recv_id).map(|q| q.owner)
            }
            _ => None,
        };
        let owner = owner_of(&cmd);
        let mut signed = match signer {
            Some(i) => SignedCommand::sign(cmd, &keys[i], &nonce),
            None => SignedCommand::unsigned(cmd),
        };
        if signed.needs_pow() {
            match signed.solve_pow(&nonce, BITS) {
                Some(s) => signed = s,
                None => continue,
            }
        }
        sent.push(signed.clone());
        let r = if ledger.admit(&nonce, &signed) {
            st.handle(&signed, &nonce, hour)
        } else {
            Response::Err(pm_proto::ErrorCode::Refused)
        };
        // Une file n'obéit qu'à la clé de son destinataire.
        if let (Some(owner), Some(signer)) = (owner, signer) {
            if owner != signer {
                assert!(
                    !matches!(r, Response::Ok | Response::Msg { .. } | Response::Empty),
                    "file commandée par une autre clé"
                );
            }
        }
        match r {
            Response::Ids { recv_id, send_id } => {
                if let Some(i) = signer {
                    queues.push(Queue { recv: recv_id, send: send_id, owner: i });
                }
            }
            Response::Msg { blob_id, .. } => blobs.push(blob_id),
            _ => {}
        }
        assert!(st.queue_count() <= 6);
        assert!(st.total_blobs() <= 8);
    }
});
