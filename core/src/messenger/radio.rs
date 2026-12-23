//! Échange par Bluetooth avec un contact, sans Internet (partie 2, module 5), désactivé par défaut.
//!
//! - Il faut un geste **des deux côtés**, à l'avance, et un contact vérifié en personne. Chacun envoie une
//!   moitié de secret par la session chiffrée (`Handshake::Radio`) ; ensemble, elles donnent une clé propre à
//!   cette paire, qui change chaque jour (`pm_radio`). Les moitiés et les clés passées sont effacées.
//! - Une activation ne concerne qu'un contact et ne dure que quelques minutes ([`Messenger::radio_plan`]).
//! - Le Bluetooth ne transporte que des **copies** de messages déjà chiffrés. Les originaux restent destinés
//!   au relais : si la copie se perd, rien n'est perdu ; si elle arrive, le double sera ignoré.
//! - Un blob reçu ici suit exactement le chemin d'un blob relevé sur un relais (règle A4).

use pm_proto::Blob;
use pm_radio::{ACTIVE_SECS, DAY_SECS, DayKey, MAX_BLOBS, Plan, Slot, WINDOW_SECS};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::handshake::Handshake;
use crate::queue::{open_blob, seal_blob};
use crate::session::{ContactId, Trust};
use crate::snapshot::{Reader, Writer};

use super::relay_ops::random_auth;
use super::{Event, Messenger, RelayLink};

/// Au-delà de ce nombre de jours sans mise à jour de la clé, l'accord est à refaire.
const MAX_IDLE_DAYS: u64 = 400;

/// Où en est l'accord avec un contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioState {
    /// Désactivé (défaut).
    Off,
    /// Nous l'avons proposé ; le contact n'a pas encore accepté.
    Offered,
    /// Le contact le propose ; rien ne change sans notre accord.
    Proposed,
    /// Accord des deux côtés : une activation est possible, à la demande.
    Agreed,
}

/// Moitié de secret et jour où elle a été créée.
struct Half {
    seed: Zeroizing<[u8; 32]>,
    day: u64,
}

struct Keys {
    /// Ce téléphone émet ; sinon il cherche. L'autre fait l'inverse.
    advertiser: bool,
    day: u64,
    today: DayKey,
    yesterday: Option<DayKey>,
}

/// État pour un contact.
#[derive(Default)]
pub(super) struct Radio {
    ours: Option<Half>,
    theirs: Option<Half>,
    keys: Option<Keys>,
    sent_seq: u16,
    seen_seq: u16,
}

fn day(now: u64) -> u64 {
    now.checked_div(DAY_SECS).unwrap_or(0)
}

impl Radio {
    fn state(&self) -> RadioState {
        match (&self.keys, &self.ours, &self.theirs) {
            (Some(_), _, _) => RadioState::Agreed,
            (None, Some(_), _) => RadioState::Offered,
            (None, None, Some(_)) => RadioState::Proposed,
            (None, None, None) => RadioState::Off,
        }
    }

    fn next_seq(&mut self) -> Result<u16> {
        self.sent_seq = self.sent_seq.checked_add(1).ok_or(Error::NotReady)?;
        Ok(self.sent_seq)
    }

    /// Oublie tout accord et toute proposition.
    pub(super) fn forget(&mut self) {
        self.ours = None;
        self.theirs = None;
        self.keys = None;
    }

    /// Les deux moitiés connues : clé commune, puis effacement des moitiés.
    fn combine(&mut self) -> Result<()> {
        let (Some(ours), Some(theirs)) = (&self.ours, &self.theirs) else {
            return Ok(());
        };
        if ours.seed == theirs.seed {
            // Notre propre moitié renvoyée : ce n'est pas un accord.
            self.theirs = None;
            return Ok(());
        }
        self.keys = Some(Keys {
            advertiser: ours.seed.as_slice() > theirs.seed.as_slice(),
            day: ours.day.min(theirs.day),
            today: pm_radio::first_key(&ours.seed, &theirs.seed).map_err(|_| Error::Crypto)?,
            yesterday: None,
        });
        self.ours = None;
        self.theirs = None;
        Ok(())
    }

    /// Fait avancer la clé jusqu'à aujourd'hui et efface celles d'avant-hier et plus tôt.
    pub(super) fn advance(&mut self, now: u64) {
        let today = day(now);
        let Some(keys) = &mut self.keys else {
            return;
        };
        if today.saturating_sub(keys.day) > MAX_IDLE_DAYS {
            self.keys = None;
            return;
        }
        while keys.day < today {
            let Ok(next) = pm_radio::next_key(&keys.today) else {
                self.keys = None;
                return;
            };
            keys.yesterday = Some(std::mem::replace(&mut keys.today, next));
            keys.day = keys.day.saturating_add(1);
        }
    }

    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        for half in [&self.ours, &self.theirs] {
            w.bool(half.is_some());
            if let Some(h) = half {
                w.raw(h.seed.as_slice());
                w.u64(h.day);
            }
        }
        w.bool(self.keys.is_some());
        if let Some(k) = &self.keys {
            w.bool(k.advertiser);
            w.u64(k.day);
            w.raw(k.today.as_slice());
            w.bool(k.yesterday.is_some());
            if let Some(y) = &k.yesterday {
                w.raw(y.as_slice());
            }
        }
        w.u16(self.sent_seq);
        w.u16(self.seen_seq);
        Ok(())
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let mut half = || -> Result<Option<Half>> {
            Ok(if r.bool()? {
                Some(Half {
                    seed: Zeroizing::new(r.array()?),
                    day: r.u64()?,
                })
            } else {
                None
            })
        };
        let (ours, theirs) = (half()?, half()?);
        let keys = if r.bool()? {
            Some(Keys {
                advertiser: r.bool()?,
                day: r.u64()?,
                today: Zeroizing::new(r.array()?),
                yesterday: if r.bool()? {
                    Some(Zeroizing::new(r.array()?))
                } else {
                    None
                },
            })
        } else {
            None
        };
        if keys.is_some() && (ours.is_some() || theirs.is_some()) {
            return Err(Error::Corrupted);
        }
        Ok(Self {
            ours,
            theirs,
            keys,
            sent_seq: r.u16()?,
            seen_seq: r.u16()?,
        })
    }
}

impl Keys {
    /// Valeurs d'une fenêtre d'hier, d'aujourd'hui ou de demain.
    fn slot(&self, window: u64) -> Result<Slot> {
        let at = day(window.saturating_mul(WINDOW_SECS));
        let slot = if at == self.day {
            pm_radio::slot(&self.today, window)
        } else if at.checked_add(1) == Some(self.day) {
            pm_radio::slot(self.yesterday.as_ref().ok_or(Error::NotReady)?, window)
        } else if self.day.checked_add(1) == Some(at) {
            pm_radio::next_key(&self.today).and_then(|k| pm_radio::slot(&k, window))
        } else {
            return Err(Error::NotReady);
        };
        slot.map_err(|_| Error::Crypto)
    }
}

impl Messenger {
    /// État de l'accord Bluetooth avec ce contact.
    pub fn radio_state(&self, contact: &ContactId) -> Result<RadioState> {
        Ok(self
            .contacts
            .get(contact)
            .ok_or(Error::NotFound)?
            .radio
            .state())
    }

    fn check_radio(&self, contact: &ContactId) -> Result<()> {
        self.check_ready(contact)?;
        if self.client.trust(contact)? != Trust::Verified
            || self.client.pending_identity_change(contact)?.is_some()
        {
            return Err(Error::NotReady);
        }
        Ok(())
    }

    /// Propose l'échange par Bluetooth à ce contact, ou accepte sa proposition. N'allume rien. Il faut un
    /// contact vérifié en personne ([`Error::NotReady`] sinon) et une connexion à Internet.
    pub fn allow_radio(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        now: u64,
    ) -> Result<()> {
        self.check_radio(contact)?;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        if c.radio.ours.is_some() || c.radio.keys.is_some() {
            return Ok(());
        }
        let seed = Zeroizing::new(*random_auth()?.expose());
        let announce = Handshake::Radio {
            seed: seed.clone(),
            day: day(now),
            seq: c.radio.next_seq()?,
        };
        // La moitié est enregistrée avec le chiffré qui la porte (point de reprise de l'envoi).
        c.radio.ours = Some(Half {
            seed,
            day: day(now),
        });
        if let Err(e) = self.send_plain(link, contact, &announce.encode()?) {
            // Jamais partie : rien n'a changé.
            if let Some(c) = self.contacts.get_mut(contact) {
                c.radio.ours = None;
            }
            return Err(e);
        }
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.radio.combine()?;
        c.radio.advance(now);
        link.checkpoint(self)
    }

    /// Retire l'accord (ou refuse la proposition) : effet immédiat ici, le contact est prévenu.
    pub fn forbid_radio(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        self.check_ready(contact)?;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.radio.forget();
        let seq = c.radio.next_seq()?;
        link.checkpoint(self)?;
        self.send_plain(link, contact, &Handshake::RadioStop { seq }.encode()?)
    }

    /// Prépare **une** activation, à la demande de l'utilisateur : ce que le processus `:radio` émettra ou
    /// cherchera, et des copies des messages qui attendent pour ce contact ([`MAX_BLOBS`] au plus).
    pub fn radio_plan(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        now: u64,
    ) -> Result<Plan> {
        self.check_radio(contact)?;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        c.radio.advance(now);
        let keys = c.radio.keys.as_ref().ok_or(Error::NotReady)?;
        // Une fenêtre de plus de chaque côté : les horloges des deux téléphones ne sont pas égales.
        let window = |at: u64| at.checked_div(WINDOW_SECS).unwrap_or(0);
        let last = now.saturating_add(ACTIVE_SECS).saturating_add(WINDOW_SECS);
        let slots = (window(now.saturating_sub(WINDOW_SECS))..=window(last))
            .map(|w| keys.slot(w))
            .collect::<Result<Vec<Slot>>>()?;
        Ok(Plan {
            advertiser: keys.advertiser,
            slots,
            blobs: self.copy_pending(link, contact)?,
        })
    }

    /// Copies des messages pas encore déposés. Ils sont repris au facteur, enregistrés, copiés, puis
    /// rendus au facteur : le relais les recevra comme si de rien n'était.
    fn copy_pending(&mut self, link: &mut dyn RelayLink, id: &ContactId) -> Result<Vec<Blob>> {
        let queue = self
            .contacts
            .get(id)
            .and_then(|c| c.send.clone())
            .ok_or(Error::NotReady)?;
        self.hold_unsent(link, id, &queue);
        let copies = self.contacts.get(id).map_or(Ok(Vec::new()), |c| {
            c.upkeep
                .unsent
                .iter()
                .take(MAX_BLOBS)
                .map(|wire| seal_blob(&queue.key, &queue.send_id, wire))
                .collect()
        });
        self.flush_unsent(link, id);
        copies
    }

    /// Blobs remis par le téléphone du contact : même traitement que ceux d'un relais (déchiffrement,
    /// vérification, rien d'autre). Ce qui est illisible, étranger ou déjà reçu est ignoré.
    pub fn radio_receive(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        blobs: &[Blob],
        now: u64,
    ) -> Result<Vec<Event>> {
        self.check_radio(contact)?;
        if self.radio_state(contact)? != RadioState::Agreed {
            return Err(Error::NotReady);
        }
        let mut events = Vec::new();
        for blob in blobs.iter().take(MAX_BLOBS) {
            let Some(c) = self.contacts.get(contact) else {
                break;
            };
            let retiring = c.upkeep.retiring.as_ref().map(|(q, _)| q);
            let wire = [Some(&c.recv), retiring]
                .into_iter()
                .flatten()
                .find_map(|q| open_blob(&q.key, &q.send_id, blob).ok());
            let Some(wire) = wire else {
                continue;
            };
            match self.process(link, contact, &wire, now, &mut events) {
                Ok(Some(event)) => events.push(event),
                Err(Error::Storage) => return Err(Error::Storage),
                Ok(None) | Err(_) => {}
            }
            link.deliver(self, &mut events)?;
        }
        Ok(events)
    }

    /// Moitié envoyée par le contact : retenue ; un accord seulement si nous avons déjà donné la nôtre.
    pub(super) fn on_radio(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        seed: Zeroizing<[u8; 32]>,
        their_day: u64,
        seq: u16,
        now: u64,
    ) -> Result<Option<Event>> {
        let Some(c) = self.contacts.get_mut(id).filter(|c| seq > c.radio.seen_seq) else {
            return Ok(None);
        };
        // Un jour trop loin (horloge fausse, ou contact malveillant) ne fait ni calculer sans fin, ni
        // créer une clé inutilisable.
        let today = day(now);
        if their_day > today.saturating_add(1) || today.saturating_sub(their_day) > MAX_IDLE_DAYS {
            return Ok(None);
        }
        c.radio.seen_seq = seq;
        // Le contact recommence : l'ancien accord ne vaut plus.
        c.radio.keys = None;
        c.radio.theirs = Some(Half {
            seed,
            day: their_day,
        });
        c.radio.combine()?;
        c.radio.advance(now);
        link.checkpoint(self)?;
        Ok(Some(Event::Radio {
            contact: id.clone(),
        }))
    }

    /// Le contact retire son accord ou refuse le nôtre.
    pub(super) fn on_radio_stop(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        seq: u16,
    ) -> Result<Option<Event>> {
        let Some(c) = self.contacts.get_mut(id).filter(|c| seq > c.radio.seen_seq) else {
            return Ok(None);
        };
        c.radio.seen_seq = seq;
        let had = c.radio.state() != RadioState::Off;
        c.radio.forget();
        link.checkpoint(self)?;
        Ok(had.then(|| Event::Radio {
            contact: id.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L'état enregistré ne peut pas contenir à la fois un accord et une proposition : un coffre qui le
    /// prétend est refusé, quelle que soit la moitié en trop.
    #[test]
    fn an_agreement_and_a_proposal_never_coexist() -> Result<()> {
        let half = || Half {
            seed: Zeroizing::new([4; 32]),
            day: 9,
        };
        for (ours, theirs, valid) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            let state = Radio {
                ours: ours.then(half),
                theirs: theirs.then(half),
                keys: Some(Keys {
                    advertiser: true,
                    day: 9,
                    today: Zeroizing::new([5; 32]),
                    yesterday: None,
                }),
                sent_seq: 1,
                seen_seq: 1,
            };
            let mut w = Writer::new();
            state.write(&mut w)?;
            let bytes = w.finish()?;
            assert_eq!(Radio::read(&mut Reader::new(&bytes)?).is_ok(), valid);
        }
        Ok(())
    }
}
