//! Magasins des clés des contacts qui **effacent** (règle anti-compromission B6, et « suppression d'un
//! contact = destruction de ses clés », CLAUDE.md §5.1).
//!
//! Les magasins en mémoire de libsignal (`InMemSessionStore`, `InMemIdentityKeyStore`) n'offrent aucune
//! suppression et gardent les sessions désérialisées dans des structures non effacées. Ici :
//! - chaque session est conservée **sérialisée** dans un tampon `Zeroizing` : son remplacement (à chaque
//!   pas du ratchet) ou sa suppression écrase ses octets ;
//! - [`Sessions::remove`] et [`Identities::remove`] suppriment réellement l'état d'un contact (session et
//!   clé d'identité publique mémorisée).
//!
//! Aucune cryptographie ici : de simples tables, avec la même sémantique que les magasins de référence
//! de libsignal (confiance au premier usage, puis clé épinglée).
//!
//! Limite (docs/AUDIT.md) : libsignal désérialise l'enregistrement le temps d'une opération ; cette copie
//! transitoire n'est pas effacée par libsignal.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, ProtocolAddress,
    SessionRecord, SessionStore, SignalProtocolError,
};
use zeroize::Zeroizing;

type SignalResult<T> = std::result::Result<T, SignalProtocolError>;

/// Sessions libsignal des contacts, sérialisées et effacées au remplacement.
#[derive(Default)]
pub(crate) struct Sessions(HashMap<ProtocolAddress, Zeroizing<Vec<u8>>>);

impl Sessions {
    /// Supprime la session d'un contact (octets écrasés).
    pub(crate) fn remove(&mut self, address: &ProtocolAddress) {
        self.0.remove(address);
    }

    /// Nombre de sessions conservées.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

#[async_trait(?Send)]
impl SessionStore for Sessions {
    async fn load_session(&self, address: &ProtocolAddress) -> SignalResult<Option<SessionRecord>> {
        self.0
            .get(address)
            .map(|raw| SessionRecord::deserialize(raw))
            .transpose()
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> SignalResult<()> {
        // L'ancienne valeur (`Zeroizing`) est écrasée en étant remplacée.
        self.0
            .insert(address.clone(), Zeroizing::new(record.serialize()?));
        Ok(())
    }
}

/// Identité locale et clés d'identité publiques des contacts.
pub(crate) struct Identities {
    key_pair: IdentityKeyPair,
    registration_id: u32,
    known: HashMap<ProtocolAddress, IdentityKey>,
}

impl Identities {
    pub(crate) fn new(key_pair: IdentityKeyPair, registration_id: u32) -> Self {
        Self {
            key_pair,
            registration_id,
            known: HashMap::new(),
        }
    }

    /// Oublie la clé d'identité d'un contact.
    pub(crate) fn remove(&mut self, address: &ProtocolAddress) {
        self.known.remove(address);
    }

    /// Nombre de clés de contacts mémorisées.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.known.len()
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for Identities {
    async fn get_identity_key_pair(&self) -> SignalResult<IdentityKeyPair> {
        Ok(self.key_pair)
    }

    async fn get_local_registration_id(&self) -> SignalResult<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> SignalResult<IdentityChange> {
        Ok(match self.known.insert(address.clone(), *identity) {
            Some(old) if old != *identity => IdentityChange::ReplacedExisting,
            _ => IdentityChange::NewOrUnchanged,
        })
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> SignalResult<bool> {
        // Premier usage : accepté (la clé est ensuite épinglée ; l'invitation l'a déjà vérifiée, C11).
        Ok(self.known.get(address).is_none_or(|k| k == identity))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> SignalResult<Option<IdentityKey>> {
        Ok(self.known.get(address).copied())
    }
}
