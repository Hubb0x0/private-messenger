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

use crate::error::{Error, Result};
use crate::snapshot::{Reader, Writer};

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

/// Écrit une table `identifiant → enregistrement sérialisé`.
fn write_records<K: Copy + Into<u32>>(
    w: &mut Writer,
    map: &HashMap<K, Zeroizing<Vec<u8>>>,
) -> Result<()> {
    w.len(map.len())?;
    for (id, record) in map {
        w.u32((*id).into());
        w.bytes(record)?;
    }
    Ok(())
}

/// Relit une table ; chaque enregistrement est validé par `check` (désérialisation libsignal).
fn read_records<K: From<u32> + Eq + std::hash::Hash>(
    r: &mut Reader<'_>,
    check: impl Fn(&[u8]) -> bool,
) -> Result<HashMap<K, Zeroizing<Vec<u8>>>> {
    let mut map = HashMap::new();
    for _ in 0..r.count()? {
        let id = K::from(r.u32()?);
        let record = Zeroizing::new(r.bytes()?.to_vec());
        if !check(&record) || map.insert(id, record).is_some() {
            return Err(Error::Corrupted);
        }
    }
    Ok(map)
}

/// Instantané des trois magasins (coffre local uniquement).
pub(crate) fn write_all(
    w: &mut Writer,
    one_time: &OneTimeStore,
    signed: &SignedStore,
    kyber: &KyberStore,
) -> Result<()> {
    write_records(w, &one_time.0)?;
    write_records(w, &signed.0)?;
    write_records(w, &kyber.records)?;
    w.len(kyber.spent_signed.len())?;
    for id in &kyber.spent_signed {
        w.u32((*id).into());
    }
    Ok(())
}

/// Relit les trois magasins.
pub(crate) fn read_all(r: &mut Reader<'_>) -> Result<(OneTimeStore, SignedStore, KyberStore)> {
    let one_time = OneTimeStore(read_records(r, |b| PreKeyRecord::deserialize(b).is_ok())?);
    let signed = SignedStore(read_records(r, |b| {
        SignedPreKeyRecord::deserialize(b).is_ok()
    })?);
    let records = read_records(r, |b| KyberPreKeyRecord::deserialize(b).is_ok())?;
    let mut spent_signed = Vec::new();
    for _ in 0..r.count()? {
        spent_signed.push(SignedPreKeyId::from(r.u32()?));
    }
    Ok((
        one_time,
        signed,
        KyberStore {
            records,
            spent_signed,
        },
    ))
}

impl OneTimeStore {
    /// Ne garde que les pré-clés dont l'identifiant satisfait `keep` (les autres sont effacées).
    pub(crate) fn retain(&mut self, keep: impl Fn(PreKeyId) -> bool) {
        self.0.retain(|id, _| keep(*id));
    }

    pub(crate) fn remove(&mut self, id: PreKeyId) {
        // `Zeroizing` efface les octets à la destruction.
        self.0.remove(&id);
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl SignedStore {
    /// Ne garde que les pré-clés signées dont l'identifiant satisfait `keep`.
    pub(crate) fn retain(&mut self, keep: impl Fn(SignedPreKeyId) -> bool) {
        self.0.retain(|id, _| keep(*id));
    }

    pub(crate) fn remove(&mut self, id: SignedPreKeyId) {
        self.0.remove(&id);
    }

    pub(crate) fn contains(&self, id: SignedPreKeyId) -> bool {
        self.0.contains_key(&id)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl KyberStore {
    /// Ne garde que les pré-clés Kyber dont l'identifiant satisfait `keep`.
    pub(crate) fn retain(&mut self, keep: impl Fn(KyberPreKeyId) -> bool) {
        self.records.retain(|id, _| keep(*id));
    }

    pub(crate) fn remove(&mut self, id: KyberPreKeyId) {
        self.records.remove(&id);
    }

    pub(crate) fn contains(&self, id: KyberPreKeyId) -> bool {
        self.records.contains_key(&id)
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
