//! Magasins de pré-clés qui **effacent** (règles anti-compromission B6 et B7, CLAUDE.md §1 bis).
//!
//! Les magasins en mémoire de libsignal ne suppriment ni les pré-clés signées ni les pré-clés Kyber, et
//! gardent les enregistrements en clair dans des structures non effacées. Ici :
//! - chaque enregistrement est conservé **sérialisé** dans un tampon `Zeroizing` : sa suppression écrase
//!   ses octets ;
//! - un bundle sert à une seule invitation : dès que libsignal a accepté le premier message PreKey (après
//!   vérification AEAD), la pré-clé unique (`remove_pre_key`), la pré-clé Kyber (`mark_kyber_pre_key_used`)
//!   puis la pré-clé signée (effacée par [`crate::session::Client`] juste après) sont supprimées ;
//! - un bundle dont l'invitation expire ou est abandonnée est supprimé en entier
//!   ([`crate::session::Client::discard_bundle`]).
//!
//! Les pré-clés signées ne vivent donc jamais plus longtemps que l'invitation qui les porte (7 jours au
//! plus) : c'est leur renouvellement (une par invitation) et la suppression des anciennes.
//!
//! Limite (docs/AUDIT.md) : libsignal désérialise l'enregistrement le temps d'une opération ; cette copie
//! transitoire n'est pas effacée par libsignal.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    GenericSignedPreKey, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId,
    PreKeyRecord, PreKeyStore, PublicKey, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    SignedPreKeyStore,
};
use zeroize::Zeroizing;

type SignalResult<T> = std::result::Result<T, SignalProtocolError>;

/// Pré-clés uniques (courbe elliptique).
#[derive(Default)]
pub(crate) struct OneTimeStore(HashMap<PreKeyId, Zeroizing<Vec<u8>>>);

/// Pré-clés signées.
#[derive(Default)]
pub(crate) struct SignedStore(HashMap<SignedPreKeyId, Zeroizing<Vec<u8>>>);

/// Pré-clés Kyber (à usage unique dans ce projet : une par invitation).
#[derive(Default)]
pub(crate) struct KyberStore {
    records: HashMap<KyberPreKeyId, Zeroizing<Vec<u8>>>,
    /// Pré-clés signées utilisées avec une pré-clé Kyber consommée : à effacer par l'appelant.
    spent_signed: Vec<SignedPreKeyId>,
}

impl OneTimeStore {
    pub(crate) fn remove(&mut self, id: PreKeyId) {
        // `Zeroizing` efface les octets à la destruction.
        self.0.remove(&id);
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl SignedStore {
    pub(crate) fn remove(&mut self, id: SignedPreKeyId) {
        self.0.remove(&id);
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl KyberStore {
    pub(crate) fn remove(&mut self, id: KyberPreKeyId) {
        self.records.remove(&id);
    }

    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    /// Pré-clés signées à effacer depuis la dernière consommation.
    pub(crate) fn take_spent_signed(&mut self) -> Vec<SignedPreKeyId> {
        std::mem::take(&mut self.spent_signed)
    }
}

#[async_trait(?Send)]
impl PreKeyStore for OneTimeStore {
    async fn get_pre_key(&self, id: PreKeyId) -> SignalResult<PreKeyRecord> {
        let raw = self
            .0
            .get(&id)
            .ok_or(SignalProtocolError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(raw)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> SignalResult<()> {
        self.0.insert(id, Zeroizing::new(record.serialize()?));
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> SignalResult<()> {
        self.remove(id);
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SignedStore {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> SignalResult<SignedPreKeyRecord> {
        let raw = self
            .0
            .get(&id)
            .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        SignedPreKeyRecord::deserialize(raw.as_slice())
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> SignalResult<()> {
        self.0.insert(id, Zeroizing::new(record.serialize()?));
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for KyberStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> SignalResult<KyberPreKeyRecord> {
        let raw = self
            .records
            .get(&id)
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(raw.as_slice())
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> SignalResult<()> {
        self.records.insert(id, Zeroizing::new(record.serialize()?));
        Ok(())
    }

    /// Une pré-clé Kyber ne sert qu'une fois : elle est effacée. Un second usage (rejeu) échoue donc
    /// avec `InvalidKyberPreKeyId`, ce qui fait rejeter le message par libsignal.
    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed: SignedPreKeyId,
        _base_key: &PublicKey,
    ) -> SignalResult<()> {
        if self.records.remove(&id).is_none() {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        }
        self.spent_signed.push(signed);
        Ok(())
    }
}
