//! Fuzzing du magasin d'état OpenMLS (`pm_core::mls_storage::SafeStorage`, tâche 25) : on part de
//! l'état réel d'un groupe, on remplace une valeur par des octets arbitraires (ou on la retire), puis
//! on recharge le groupe et on lit son état. Jamais de panique : erreur ou groupe chargé.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use pm_core::group::CIPHERSUITE;
use pm_core::mls_storage::{MlsProvider, SafeStorage};

struct World {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    id: GroupId,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let provider = MlsProvider::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("clé");
        signer.store(provider.storage()).expect("stockage");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(b"fuzz".to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let config = MlsGroupCreateConfig::builder().ciphersuite(CIPHERSUITE).build();
        let mut group = MlsGroup::new(&provider, &signer, &config, credential).expect("groupe");
        group
            .self_update(&provider, &signer, LeafNodeParameters::default())
            .expect("mise à jour");
        group.merge_pending_commit(&provider).expect("fusion");
        group
            .propose_self_update(&provider, &signer, LeafNodeParameters::default())
            .expect("proposition");
        let entries = provider
            .storage()
            .entries()
            .expect("entrées")
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        World { entries, id: group.group_id().clone() }
    })
}

fuzz_target!(|data: &[u8]| {
    let w = world();
    let Some((&pick, value)) = data.split_first() else { return };
    let target = usize::from(pick) % w.entries.len();
    let entries = w.entries.iter().enumerate().filter_map(|(i, (k, v))| {
        if i != target {
            Some((k.clone(), v.clone()))
        } else if value.first() == Some(&0xFF) {
            None
        } else {
            Some((k.clone(), value.to_vec()))
        }
    });
    let Ok(storage) = SafeStorage::from_entries(entries) else { return };
    if let Ok(Some(group)) = MlsGroup::load(&storage, &w.id) {
        let _ = group.pending_proposals().count();
        let _ = group.members().count();
        let _ = group.epoch();
    }
});
