//! Mode direct entre deux téléphones (partie 2, module 4), par contact et désactivé par défaut.
//!
//! - Il faut un geste **des deux côtés**, et un contact vérifié en personne. Chacun crée alors, pour ce
//!   seul contact, une boîte servie par son propre téléphone (service onion du facteur) et l'annonce par
//!   la session chiffrée (`Handshake::Direct`). Une adresse par contact : jamais d'identifiant global.
//! - Une fois les deux boîtes connues, les messages y vont **exclusivement**. Contact injoignable : ils
//!   attendent ici. Aucun ne repasse de lui-même par un relais.
//! - Fin décidée par le contact, ou clé d'identité changée : la conversation est **en pause** (rien ne
//!   part) jusqu'à ce que l'utilisateur choisisse ([`Messenger::resume_relay`]).
//! - Les files des relais restent en place, à leur rythme habituel : un relais ne voit pas le changement.
//!   Les messages de contrôle (`Move`, `Renew`, `Direct`, `DirectStop`) continuent d'y passer.

use pm_courier::{HostEntry, Pace, Seed};
use pm_proto::{BlobId, RecvId, Response, SendId};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::handshake::Handshake;
use crate::queue::{open_blob, seal_blob};
use crate::secrets::{AuthSeed, QueueKey};
use crate::session::{ContactId, Trust};
use crate::snapshot::{Reader, Writer};

use super::relay_ops::random_auth;
use super::state::{RecvQueue, SendQueue, Stage};
use super::{Event, MAX_BLOBS_PER_POLL, MAX_UNSENT, Messenger, RelayAddress, RelayLink};

/// Conversations en mode direct au plus (chacune garde des circuits Tor ouverts en permanence).
pub const MAX_DIRECT: usize = pm_courier::table::MAX_HOSTS;

/// Où en est le mode direct d'une conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectState {
    /// Désactivé (défaut).
    Off,
    /// Nous l'avons proposé ; le contact n'a pas encore accepté. Les messages passent par le relais.
    Offered,
    /// Le contact le propose ; rien ne change sans notre accord.
    Proposed,
    /// Accord des deux côtés : messages de téléphone à téléphone seulement.
    Active,
}

/// Boîte tenue par ce téléphone.
struct Host {
    queue: RecvQueue,
    /// Graine de l'adresse onion.
    onion: AuthSeed,
    /// Graine d'envoi donnée au contact.
    sender: AuthSeed,
}

/// État du mode direct d'une conversation.
#[derive(Default)]
pub(super) struct Direct {
    ours: Option<Host>,
    /// Boîte fermée, dont les derniers messages déjà reçus restent à lire.
    closed: Option<RecvQueue>,
    theirs: Option<SendQueue>,
    /// Rien ne part avant un choix de l'utilisateur.
    paused: bool,
    /// Messages chiffrés repris au facteur pendant une pause, dans l'ordre.
    held: Vec<Zeroizing<Vec<u8>>>,
    sent_seq: u16,
    seen_seq: u16,
}

impl Direct {
    fn active(&self) -> bool {
        self.ours.is_some() && self.theirs.is_some()
    }

    pub(super) fn state(&self) -> DirectState {
        match (&self.ours, &self.theirs) {
            (None, None) => DirectState::Off,
            (Some(_), None) => DirectState::Offered,
            (None, Some(_)) => DirectState::Proposed,
            (Some(_), Some(_)) => DirectState::Active,
        }
    }

    /// Numéro de la prochaine annonce : croissant, jamais réutilisé.
    fn next_seq(&mut self) -> Result<u16> {
        self.sent_seq = self.sent_seq.checked_add(1).ok_or(Error::NotReady)?;
        Ok(self.sent_seq)
    }

    pub(super) fn host_entry(&self, fast: bool) -> Option<HostEntry> {
        self.ours.as_ref().map(|h| HostEntry {
            onion: Seed::from_bytes(h.onion.expose()),
            recv_id: h.queue.recv_id,
            send_id: h.queue.send_id,
            sender_pub: h.sender.key().public(),
            fast,
        })
    }

    pub(super) fn closed_id(&self) -> Option<RecvId> {
        self.closed.as_ref().map(|q| q.recv_id)
    }

    /// Boîte du contact, seulement une fois l'accord des deux côtés.
    pub(super) fn send_entry(&self, fast: bool) -> Option<pm_courier::SendEntry> {
        let q = self.theirs.as_ref().filter(|_| self.active())?;
        let mut e = crate::courier::send_entry(&q.relay, q.send_id, q.auth.expose());
        e.pace = if fast { Pace::DirectFast } else { Pace::Direct };
        Some(e)
    }

    pub(super) fn uses(&self, send_id: &SendId) -> bool {
        self.theirs.as_ref().is_some_and(|q| q.send_id == *send_id)
    }

    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        w.bool(self.ours.is_some());
        if let Some(h) = &self.ours {
            h.queue.write(w)?;
            w.raw(h.onion.expose());
            w.raw(h.sender.expose());
        }
        w.bool(self.closed.is_some());
        if let Some(q) = &self.closed {
            q.write(w)?;
        }
        w.bool(self.theirs.is_some());
        if let Some(q) = &self.theirs {
            q.write(w)?;
        }
        w.bool(self.paused);
        w.len(self.held.len())?;
        for wire in &self.held {
            w.bytes(wire)?;
        }
        w.u16(self.sent_seq);
        w.u16(self.seen_seq);
        Ok(())
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let ours = if r.bool()? {
            Some(Host {
                queue: RecvQueue::read(r)?,
                onion: AuthSeed::from_bytes(&r.array()?),
                sender: AuthSeed::from_bytes(&r.array()?),
            })
        } else {
            None
        };
        let closed = if r.bool()? {
            Some(RecvQueue::read(r)?)
        } else {
            None
        };
        let theirs = if r.bool()? {
            Some(SendQueue::read(r)?)
        } else {
            None
        };
        let paused = r.bool()?;
        let n = r.count()?;
        if n > MAX_UNSENT {
            return Err(Error::Corrupted);
        }
        let mut held = Vec::new();
        for _ in 0..n {
            let wire = r.bytes()?;
            if wire.is_empty() || wire.len() > crate::queue::MAX_BLOB_PAYLOAD {
                return Err(Error::Corrupted);
            }
            held.push(Zeroizing::new(wire.to_vec()));
        }
        Ok(Self {
            ours,
            closed,
            theirs,
            paused,
            held,
            sent_seq: r.u16()?,
            seen_seq: r.u16()?,
        })
    }
}

impl Messenger {
    /// État du mode direct avec ce contact.
    pub fn direct_state(&self, contact: &ContactId) -> Result<DirectState> {
        Ok(self
            .contacts
            .get(contact)
            .ok_or(Error::NotFound)?
            .direct
            .state())
    }

    /// Vrai si l'envoi est suspendu : le mode direct s'est arrêté sans que l'utilisateur l'ait choisi.
    pub fn direct_paused(&self, contact: &ContactId) -> Result<bool> {
        Ok(self
            .contacts
            .get(contact)
            .ok_or(Error::NotFound)?
            .direct
            .paused)
    }

    /// Propose le mode direct à ce contact, ou accepte sa proposition : crée notre boîte et l'annonce.
    /// Refusé si le contact n'est pas vérifié en personne ([`Error::NotReady`]) ou au-delà de
    /// [`MAX_DIRECT`] conversations ([`Error::InvalidParams`]). Le facteur ouvre la boîte dès que la
    /// table lui est confiée. L'utilisateur a été averti : le contact verra quand ce téléphone est
    /// joignable, et un observateur du réseau relie plus facilement les deux téléphones.
    pub fn start_direct(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        self.check_ready(contact)?;
        if self.client.trust(contact)? != Trust::Verified
            || self.client.pending_identity_change(contact)?.is_some()
        {
            return Err(Error::NotReady);
        }
        let hosts = self.contacts.values().filter(|c| c.direct.ours.is_some());
        let full = hosts.count() >= MAX_DIRECT;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        if c.direct.ours.is_some() {
            return Ok(());
        }
        if full {
            return Err(Error::InvalidParams);
        }
        // La boîte précédente doit être lue jusqu'au bout avant d'en ouvrir une autre.
        if c.direct.closed.is_some() {
            return Err(Error::NotReady);
        }
        let (onion, sender) = (random_auth()?, random_auth()?);
        let relay = link.host_address(onion.expose())?;
        let queue = RecvQueue {
            relay: relay.clone(),
            recv_id: RecvId::from_bytes(*random_auth()?.expose()),
            send_id: SendId::from_bytes(*random_auth()?.expose()),
            auth: random_auth()?,
            key: QueueKey::random()?,
        };
        let announce = Handshake::Direct {
            relay,
            send_id: queue.send_id,
            queue_key: queue.key.clone(),
            sender_seed: Zeroizing::new(*sender.expose()),
            seq: c.direct.next_seq()?,
        };
        c.direct.ours = Some(Host {
            queue,
            onion,
            sender,
        });
        if let Err(e) = self.announce(link, contact, &announce) {
            // Jamais partie : rien n'a changé.
            if let Some(c) = self.contacts.get_mut(contact) {
                c.direct.ours = None;
            }
            return Err(e);
        }
        self.leave_pause(link, contact)
    }

    /// Arrête le mode direct (ou refuse la proposition du contact), à la demande de l'utilisateur, qui
    /// sait que la suite passera par les relais : ce qui attendait y part aussi.
    pub fn stop_direct(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        self.check_ready(contact)?;
        self.close_direct(link, contact, false)?;
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        let seq = c.direct.next_seq()?;
        self.resume_relay(link, contact)?;
        self.announce(link, contact, &Handshake::DirectStop { seq })?;
        Ok(())
    }

    /// Choix explicite de l'utilisateur, conversation en pause : reprendre par les relais.
    pub fn resume_relay(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        let c = self.contacts.get_mut(contact).ok_or(Error::NotFound)?;
        if c.direct.active() {
            return Err(Error::InvalidParams);
        }
        c.direct.paused = false;
        let held = std::mem::take(&mut c.direct.held);
        c.upkeep.unsent.extend(held);
        link.checkpoint(self)?;
        self.flush_unsent(link, contact);
        Ok(())
    }

    /// Accord des deux côtés (à nouveau) : la pause cesse et ce qui attendait part en direct.
    fn leave_pause(&mut self, link: &mut dyn RelayLink, id: &ContactId) -> Result<()> {
        let Some(c) = self.contacts.get_mut(id).filter(|c| c.direct.active()) else {
            return Ok(());
        };
        c.direct.paused = false;
        link.checkpoint(self)?;
        self.flush_held(link, id);
        Ok(())
    }

    /// Dépose en direct ce qui attendait ; s'arrête au premier échec sans rien perdre. (La table du
    /// facteur ne connaît peut-être pas encore la boîte : la relève suivante réessaie.)
    pub(super) fn flush_held(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        while let Some(c) = self.contacts.get(id).filter(|c| c.direct.active()) {
            let (Some(wire), Some(q)) = (c.direct.held.first(), &c.direct.theirs) else {
                return;
            };
            if deposit(link, q, wire).is_err() {
                return;
            }
            if let Some(c) = self.contacts.get_mut(id) {
                c.direct.held.remove(0);
            }
        }
    }

    /// Envoie un message ordinaire en direct. `None` : la conversation passe par les relais.
    pub(super) fn send_direct(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        plain: &[u8],
    ) -> Option<Result<()>> {
        let c = self.contacts.get(id)?;
        if c.direct.paused {
            return Some(Err(Error::DirectPaused));
        }
        if !c.direct.active() {
            return None;
        }
        Some(self.encrypt_direct(link, id, plain))
    }

    fn encrypt_direct(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        plain: &[u8],
    ) -> Result<()> {
        self.flush_held(link, id);
        let wire = self.client.encrypt(id, plain)?;
        link.checkpoint(self)?;
        let q = self
            .contacts
            .get(id)
            .and_then(|c| c.direct.theirs.as_ref())
            .ok_or(Error::NotReady)?;
        deposit(link, q, &wire)
    }

    /// Ferme le mode direct : notre boîte n'accepte plus rien (les messages déjà reçus restent à lire),
    /// ce qui n'est pas parti est repris au facteur. `pause` : rien ne repart sans l'utilisateur.
    pub(super) fn close_direct(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        pause: bool,
    ) -> Result<()> {
        let c = self.contacts.get_mut(id).ok_or(Error::NotFound)?;
        let was_active = c.direct.active();
        if let Some(h) = c.direct.ours.take() {
            c.direct.closed = Some(h.queue);
        }
        c.direct.paused |= pause && was_active;
        let theirs = c.direct.theirs.take();
        if let Some(q) = theirs.filter(|_| was_active) {
            self.hold_pending(link, id, &q);
        }
        link.checkpoint(self)
    }

    /// Reprend au facteur ce qui n'est pas parti vers la boîte `q`.
    fn hold_pending(&mut self, link: &mut dyn RelayLink, id: &ContactId, q: &SendQueue) {
        let blobs = link.take_pending(&q.send_id).unwrap_or_default();
        let Some(c) = self.contacts.get_mut(id) else {
            return;
        };
        for blob in blobs {
            if let Ok(wire) = open_blob(&q.key, &q.send_id, &blob)
                && c.direct.held.len() < MAX_UNSENT
            {
                c.direct.held.push(wire);
            }
        }
    }

    /// Annonce du contact : retenue, jamais acceptée à notre place.
    pub(super) fn on_direct(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        queue: SendQueue,
        seq: u16,
    ) -> Result<Option<Event>> {
        if self.send_id_taken(&queue.send_id, id) || self.direct_id_taken(&queue.send_id) {
            return Ok(None);
        }
        let Some(c) = self
            .contacts
            .get_mut(id)
            .filter(|c| seq > c.direct.seen_seq)
        else {
            return Ok(None);
        };
        c.direct.seen_seq = seq;
        let was_active = c.direct.active();
        let old = c.direct.theirs.replace(queue);
        if let Some(old) = old.filter(|_| was_active) {
            self.hold_pending(link, id, &old);
        }
        self.leave_pause(link, id)?;
        link.checkpoint(self)?;
        Ok(Some(Event::Direct {
            contact: id.clone(),
        }))
    }

    /// Le contact arrête, ou refuse notre proposition.
    pub(super) fn on_direct_stop(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        seq: u16,
    ) -> Result<Option<Event>> {
        let Some(c) = self
            .contacts
            .get_mut(id)
            .filter(|c| seq > c.direct.seen_seq)
        else {
            return Ok(None);
        };
        c.direct.seen_seq = seq;
        if c.direct.state() == DirectState::Off {
            return Ok(None);
        }
        self.close_direct(link, id, true)?;
        Ok(Some(Event::Direct {
            contact: id.clone(),
        }))
    }

    fn direct_id_taken(&self, send_id: &SendId) -> bool {
        self.contacts.values().any(|c| c.direct.uses(send_id))
    }

    /// Lit la boîte tenue ici pour ce contact (ouverte, ou fermée mais pas encore vidée). Tout est local :
    /// le facteur a déjà reçu et enregistré ces blobs.
    pub(super) fn poll_direct(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        let mut ack: Option<BlobId> = None;
        for _ in 0..MAX_BLOBS_PER_POLL {
            let Some(c) = self.contacts.get(id) else {
                return Ok(());
            };
            // La boîte fermée d'abord : ses messages sont les plus anciens.
            let open = c.direct.ours.as_ref().map(|h| &h.queue);
            let Some(q) = c.direct.closed.as_ref().or(open) else {
                return Ok(());
            };
            let (recv_id, is_closed) = (q.recv_id, c.direct.closed.is_some());
            match link.collect(recv_id, ack.take()) {
                Ok(Response::Msg { blob_id, blob }) => {
                    if let Ok(wire) = open_blob(&q.key, &q.send_id, &blob) {
                        match self.process(link, id, &wire, now, events) {
                            Ok(Some(ev)) => events.push(ev),
                            Err(e @ (Error::Network | Error::Storage)) => return Err(e),
                            Ok(None) | Err(_) => {}
                        }
                    }
                    link.deliver(self, events)?;
                    let same = self.contacts.get(id).is_some_and(|c| {
                        c.direct.closed_id() == Some(recv_id)
                            || c.direct
                                .ours
                                .as_ref()
                                .is_some_and(|h| h.queue.recv_id == recv_id)
                    });
                    if !same {
                        return Ok(());
                    }
                    ack = Some(blob_id);
                }
                Ok(Response::Empty) if is_closed => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.direct.closed = None;
                    }
                    link.checkpoint(self)?;
                }
                // Vide, ou table pas encore confiée au facteur : la relève suivante reprendra.
                _ => return Ok(()),
            }
        }
        if let Some(blob_id) = ack
            && let Some(c) = self.contacts.get(id)
            && let Some(recv_id) =
                c.direct
                    .closed_id()
                    .or(c.direct.ours.as_ref().map(|h| h.queue.recv_id))
        {
            let _ = link.collect(recv_id, Some(blob_id));
        }
        Ok(())
    }

    /// Messages directs de ce contact qui attendent que son téléphone soit joignable.
    pub fn direct_waiting(&self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<usize> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        let queued = match c.direct.theirs.as_ref().filter(|_| c.direct.active()) {
            Some(q) => link.pending(&q.send_id)?,
            None => 0,
        };
        Ok(queued.saturating_add(c.direct.held.len()))
    }

    fn announce(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        message: &Handshake,
    ) -> Result<()> {
        // Refus du relais du contact : l'annonce reste à déposer, comme pour un changement de file.
        self.announce_move(link, id, message).map(|_| ())
    }
}

fn deposit(link: &mut dyn RelayLink, q: &SendQueue, wire: &[u8]) -> Result<()> {
    let blob = seal_blob(&q.key, &q.send_id, wire)?;
    link.deposit_direct(&q.send_id, blob)
}

/// Une annonce ne vaut que pour une conversation établie.
pub(super) fn acceptable(stage: Stage, relay: &RelayAddress) -> bool {
    stage == Stage::Ready && relay.as_str().contains(".onion:")
}
