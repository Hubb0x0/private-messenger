//! Fuzzing du chiffrement de file : un blob arbitraire n'est jamais accepté ni ne provoque de panique,
//! et tout message filaire admissible fait l'aller-retour.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_core::queue::{MAX_BLOB_PAYLOAD, open_blob, seal_blob};
use pm_core::secrets::QueueKey;
use pm_proto::{BLOB_LEN, Blob, SendId};

fuzz_target!(|data: &[u8]| {
    let key = QueueKey::random().expect("clé");
    let sid = SendId::from_bytes([9; 32]);
    let mut raw = data.to_vec();
    raw.resize(BLOB_LEN, 0);
    if let Ok(blob) = Blob::from_bytes(&raw) {
        assert!(open_blob(&key, &sid, &blob).is_err());
    }
    if data.len() <= MAX_BLOB_PAYLOAD {
        let blob = seal_blob(&key, &sid, data).expect("chiffrement");
        assert_eq!(&open_blob(&key, &sid, &blob).expect("déchiffrement")[..], data);
    }
});
