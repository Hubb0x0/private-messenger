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
    DeviceId, Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    ProtocolAddress, SessionRecord, SessionStore, SignalProtocolError,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::snapshot::{Reader, Writer};

/// Longueur maximale d'un nom d'adresse libsignal relu du coffre.
const MAX_ADDRESS_NAME_LEN: usize = 64;

type SignalResult<T> = std::result::Result<T, SignalProtocolError>;

/// Sessions libsignal des contacts, sérialisées et effacées au remplacement.
#[derive(Default)]
pub(crate) struct Sessions(HashMap<ProtocolAddress, Zeroizing<Vec<u8>>>);

/// Écrit une adresse (nom seulement : le numéro d'appareil est toujours 1).
fn write_address(w: &mut Writer, address: &ProtocolAddress) -> Result<()> {
    w.str(address.name())
}

fn read_address(r: &mut Reader<'_>) -> Result<ProtocolAddress> {
    let name = r.str()?;
    if name.is_empty() || name.len() > MAX_ADDRESS_NAME_LEN {
        return Err(Error::Corrupted);
    }
    let device = DeviceId::new(1).map_err(|_| Error::Corrupted)?;
    Ok(ProtocolAddress::new(name.to_owned(), device))
}

impl Sessions {
    /// Instantané (coffre local uniquement).
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.len(self.0.len())?;
        for (address, record) in &self.0 {
            write_address(w, address)?;
            w.bytes(record)?;
        }
        Ok(())
    }

    /// Relit un instantané ; chaque session est validée par libsignal.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let mut out = Self::default();
        for _ in 0..r.count()? {
            let address = read_address(r)?;
            let record = Zeroizing::new(r.bytes()?.to_vec());
            SessionRecord::deserialize(&record).map_err(|_| Error::Corrupted)?;
            if out.0.insert(address, record).is_some() {
                return Err(Error::Corrupted);
            }
        }
        Ok(out)
    }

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

    /// Instantané des clés des contacts (la paire de clés de l'utilisateur vient du coffre).
    pub(crate) fn write(&self, w: &mut Writer) -> Result<()> {
        w.u32(self.registration_id);
        w.len(self.known.len())?;
        for (address, key) in &self.known {
            write_address(w, address)?;
            w.bytes(&key.serialize())?;
        }
        Ok(())
    }

    /// Relit un instantané.
    pub(crate) fn read(r: &mut Reader<'_>, key_pair: IdentityKeyPair) -> Result<Self> {
        let mut out = Self::new(key_pair, r.u32()?);
        for _ in 0..r.count()? {
            let address = read_address(r)?;
            let key = IdentityKey::decode(r.bytes()?).map_err(|_| Error::Corrupted)?;
            if out.known.insert(address, key).is_some() {
                return Err(Error::Corrupted);
            }
        }
        Ok(out)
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
