//! Fuzzing de l'état du relais : des séquences de commandes arbitraires (signées par des clés connues ou
//! non, sur des files existantes ou non) ne doivent jamais provoquer de panique ni violer les quotas.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_proto::{
    AuthKey, BLOB_LEN, Blob, BlobId, Command, QueueLifetime, RecvId, Response, SendId, SessionNonce, SignedCommand,
};
use pm_relay::state::{Limits, RelayState};

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_queues: 4,
        max_blobs_per_queue: 3,
        max_total_blobs: 5,
        blob_ttl_hours: 5,
        queue_inactivity_hours: Some(7),
        // Preuve de travail désactivée : le fuzzing explore la logique des files (cible `blocks` pour
        // le décodage du champ de preuve).
        pow_bits: 0,
    };
    let Ok(mut st) = RelayState::new(limits) else { return };
    let keys = [AuthKey::from_seed(&mut [1; 32]), AuthKey::from_seed(&mut [2; 32])];
    let nonce = SessionNonce::from_bytes([9; 32]);
    let mut recv: Vec<RecvId> = vec![RecvId::from_bytes([0; 32])];
    let mut send: Vec<SendId> = vec![SendId::from_bytes([0; 32])];
    let mut blobs: Vec<BlobId> = vec![BlobId::from_bytes([0; 16])];
    let mut hour = 1000u64;
    let blob = Blob::from_bytes(&[0x5a; BLOB_LEN]).expect("taille");

    for chunk in data.chunks(3) {
        let &[op, a, b] = chunk else { break };
        let key = &keys[usize::from(a & 1)];
        let r = recv[usize::from(a) % recv.len()];
        let s = send[usize::from(a) % send.len()];
        let cmd = match op % 8 {
            0 => Command::New { recipient_pub: key.public(), lifetime: QueueLifetime::Relay, },
            1 => Command::Key { recv_id: r, sender_pub: keys[usize::from(b & 1)].public() },
            2 => Command::Send { send_id: s, blob: blob.clone() },
            3 => Command::Recv { recv_id: r, ack: None },
            4 => Command::Recv { recv_id: r, ack: Some(blobs[usize::from(b) % blobs.len()]) },
            5 => Command::Del { recv_id: r },
            6 => {
                hour = hour.saturating_add(u64::from(b % 4));
                st.sweep(hour);
                continue;
            }
            _ => Command::Recv { recv_id: RecvId::from_bytes([b; 32]), ack: None },
        };
        let signed = if b & 0x80 != 0 {
            SignedCommand::unsigned(cmd)
        } else {
            SignedCommand::sign(cmd, key, &nonce)
        };
        match st.handle(&signed, &nonce, hour) {
            Response::Ids { recv_id, send_id } => {
                recv.push(recv_id);
                send.push(send_id);
            }
            Response::Msg { blob_id, .. } => blobs.push(blob_id),
            _ => {}
        }
        assert!(st.queue_count() <= 4);
        assert!(st.total_blobs() <= 5);
    }
});
