//! Enregistrement et restauration de tout l'état de la messagerie (instantané chiffré dans le coffre).

use std::collections::{HashMap, HashSet};

use pm_proto::QueueLifetime;

use crate::error::{Error, Result};
use crate::group::Groups;
use crate::secrets::Identity;
use crate::session::{CONTACT_ID_LEN, Client, ContactId};
use crate::snapshot::{Reader, Writer};
use crate::store::Store;
use crate::wake::WakeRegistration;

use super::state::Contact;
use super::{
    MAX_INACTIVITY_DAYS, MAX_RELAYS, MIN_INACTIVITY_DAYS, Messenger, RelayAddress, valid_timer,
};

impl Messenger {
    /// Enregistre tout l'état (sessions, pré-clés, contacts, files, groupes, réglages) dans le coffre
    /// chiffré, en remplaçant l'état précédent (les anciennes pages sont écrasées : `secure_delete`).
    /// À appeler après chaque opération qui modifie l'état (envoi, relève, réglage).
    pub fn save(&self, store: &Store) -> Result<()> {
        store.save_state(&self.snapshot()?)
    }

    /// Instantané de tout l'état (secrets compris) : réservé au coffre, jamais exposé hors du crate.
    pub(crate) fn snapshot(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut w = Writer::new();
        self.client.write_state(&mut w)?;
        w.len(self.contacts.len())?;
        for (id, contact) in &self.contacts {
            w.raw(id.as_bytes());
            contact.write(&mut w)?;
        }
        match self.inactivity_limit {
            None => w.u8(0),
            Some(days) => {
                w.u8(1);
                w.u32(days);
            }
        }
        w.u8(match self.queue_lifetime {
            QueueLifetime::Relay => 0,
            QueueLifetime::Week => 1,
            QueueLifetime::Month => 2,
        });
        match &self.wake {
            None => w.u8(0),
            Some(reg) => {
                w.u8(1);
                reg.write(&mut w)?;
            }
        }
        self.groups.write(&mut w)?;
        match self.rotation_days {
            None => w.u8(0),
            Some(days) => {
                w.u8(1);
                w.u32(days);
            }
        }
        w.len(self.relays.len())?;
        for relay in &self.relays {
            w.str(relay.as_str())?;
        }
        w.u8(self.decoy_pauses);
        w.u32(self.default_ephemeral);
        self.intros.write(&mut w)?;
        w.finish()
    }

    /// État en clair pour la cible de fuzzing `snapshot`. N'existe que sous `cargo fuzz` (`cfg(fuzzing)`),
    /// jamais dans l'application.
    #[cfg(fuzzing)]
    pub fn fuzzing_snapshot(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.snapshot()
    }

    /// Recharge l'état enregistré dans le coffre, ou une messagerie neuve si aucun état n'y est encore.
    pub fn load(store: &Store) -> Result<Self> {
        let identity = store.identity()?;
        match store.load_state()? {
            Some(snapshot) => Self::restore(&identity, &snapshot),
            None => Self::new(&identity),
        }
    }

    /// Reconstruit une messagerie depuis un instantané écrit par [`Messenger::save`] (lecture stricte et
    /// bornée : [`Error::Corrupted`] sinon). Utilisée par [`Messenger::load`] et par le fuzzing.
    pub fn restore(identity: &Identity, snapshot: &[u8]) -> Result<Self> {
        let mut r = Reader::new(snapshot)?;
        let client = Client::read_state(identity, &mut r)?;
        let mut contacts = HashMap::new();
        for _ in 0..r.count()? {
            let id = ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?);
            let contact = Contact::read(&mut r)?;
            if contacts.insert(id, contact).is_some() {
                return Err(Error::Corrupted);
            }
        }
        let inactivity_limit = match r.u8()? {
            0 => None,
            1 => {
                let days = r.u32()?;
                if !(MIN_INACTIVITY_DAYS..=MAX_INACTIVITY_DAYS).contains(&days) {
                    return Err(Error::Corrupted);
                }
                Some(days)
            }
            _ => return Err(Error::Corrupted),
        };
        let queue_lifetime = match r.u8()? {
            0 => QueueLifetime::Relay,
            1 => QueueLifetime::Week,
            2 => QueueLifetime::Month,
            _ => return Err(Error::Corrupted),
        };
        let wake = match r.u8()? {
            0 => None,
            1 => Some(WakeRegistration::read(&mut r)?),
            _ => return Err(Error::Corrupted),
        };
        let groups = Groups::read(&mut r)?;
        let rotation_days = match r.u8()? {
            0 => None,
            1 => {
                let days = r.u32()?;
                if !(crate::courier::MIN_ROTATION_DAYS..=crate::courier::MAX_ROTATION_DAYS)
                    .contains(&days)
                {
                    return Err(Error::Corrupted);
                }
                Some(days)
            }
            _ => return Err(Error::Corrupted),
        };
        let n = r.count()?;
        if n > MAX_RELAYS {
            return Err(Error::Corrupted);
        }
        let mut relays: Vec<RelayAddress> = Vec::with_capacity(n);
        for _ in 0..n {
            let relay = RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)?;
            if relays.contains(&relay) {
                return Err(Error::Corrupted);
            }
            relays.push(relay);
        }
        let decoy_pauses = r.u8()?;
        if decoy_pauses > pm_courier::table::MAX_DECOY_PAUSES {
            return Err(Error::Corrupted);
        }
        let default_ephemeral = r.u32()?;
        if !valid_timer(default_ephemeral) {
            return Err(Error::Corrupted);
        }
        let intros = super::introductions::Introductions::read(&mut r)?;
        r.end()?;
        let mut messenger = Self {
            client,
            contacts,
            inactivity_limit,
            queue_lifetime,
            groups,
            wake,
            lost: HashSet::new(),
            restored: HashSet::new(),
            rotation_days,
            relays,
            decoy_pauses,
            default_ephemeral,
            intros,
        };
        messenger.sweep_prekeys();
        Ok(messenger)
    }
}
