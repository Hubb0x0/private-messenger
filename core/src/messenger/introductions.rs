//! Présentations de contacts (B1, PROTOCOL §6.1) : A, qui connaît B et C, propose de les mettre en
//! contact ; chacun accepte par un geste ; B crée une invitation ordinaire à usage unique que A
//! transmet à C ; la poignée de main habituelle se fait ensuite directement entre B et C.
//!
//! Règle A4 : **aucun message reçu ne déclenche d'envoi ni de création de file.** Un message de
//! présentation ne fait que modifier la liste locale ci-dessous ; chaque étape réseau (accepter,
//! transmettre, terminer) est une fonction appelée par un geste de l'utilisateur.
//!
//! Limite assumée (docs/studies/C1_PRESENTATIONS.md) : celui qui présente peut substituer sa propre
//! invitation et s'interposer. Rien ne l'empêche sans second canal ; la vérification par QR le révèle,
//! et un contact présenté n'est jamais « vérifié » sans elle.

use crate::error::{Error, Result};
use crate::invitation::{INVITATION_TTL_SECS, Invitation, MAX_INVITATION_LEN};
use crate::message::{AppMessage, Body, IntroId, MAX_INTRO_NAME_LEN, MessageId};
use crate::session::{CONTACT_ID_LEN, ContactId};
use crate::snapshot::{Reader, Writer};

use super::relay_ops::delete_queue;
use super::{Event, Messenger, RelayAddress, RelayLink};

/// Nombre maximal de présentations en cours dans chaque sens (faites, reçues).
pub const MAX_INTRODUCTIONS: usize = 16;
/// Nombre maximal de propositions en cours venant d'un même contact.
pub const MAX_PROPOSALS_PER_CONTACT: usize = 4;

/// Présentation lancée par l'utilisateur.
struct Made {
    id: IntroId,
    /// Contact qui crée l'invitation.
    host: ContactId,
    /// Contact qui la recevra.
    guest: ContactId,
    /// Invitation reçue de `host` (encodée).
    invitation: Option<Vec<u8>>,
    /// `guest` a accepté.
    guest_accepted: bool,
    expires_at: u64,
}

/// État d'une présentation reçue.
enum Step {
    /// En attente de la décision de l'utilisateur.
    Proposed,
    /// Acceptée (côté sans invitation) : la file de réponse sera créée sur ce relais.
    Accepted(RelayAddress),
    /// Invitation transmise par celui qui présente : il reste à l'utiliser.
    Ready(RelayAddress, Vec<u8>),
}

/// Présentation reçue d'un contact.
struct Received {
    id: IntroId,
    /// Contact qui présente.
    from: ContactId,
    /// Nom qu'il donne à l'autre personne.
    name: String,
    /// Vrai : c'est à nous de créer l'invitation.
    host: bool,
    step: Step,
    expires_at: u64,
}

/// Présentations en cours (enregistrées dans le coffre avec le reste de l'état).
#[derive(Default)]
pub(super) struct Introductions {
    made: Vec<Made>,
    received: Vec<Received>,
}

/// Où en est une présentation reçue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceivedState {
    /// L'utilisateur n'a pas encore répondu ([`Messenger::accept_introduction`] ou
    /// [`Messenger::decline_introduction`]).
    Proposed,
    /// Acceptée ; l'invitation n'est pas encore arrivée.
    Waiting,
    /// L'invitation est arrivée : [`Messenger::finish_introduction`].
    Ready,
}

/// Présentation en cours, telle que l'application la montre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Introduction {
    /// Lancée par l'utilisateur entre deux de ses contacts.
    Made {
        /// Présentation.
        id: IntroId,
        /// Contact qui crée l'invitation.
        first: ContactId,
        /// Contact qui la reçoit.
        second: ContactId,
        /// Les deux ont accepté : [`Messenger::forward_introduction`].
        ready: bool,
    },
    /// Proposée par un contact.
    Received {
        /// Présentation.
        id: IntroId,
        /// Contact qui présente.
        from: ContactId,
        /// Nom qu'il donne à l'autre personne.
        name: String,
        /// Étape.
        state: ReceivedState,
    },
}

impl Introductions {
    fn purge(&mut self, now: u64) {
        self.made.retain(|m| now < m.expires_at);
        self.received.retain(|r| now < r.expires_at);
    }

    fn knows(&self, id: &IntroId) -> bool {
        self.made.iter().any(|m| m.id == *id) || self.received.iter().any(|r| r.id == *id)
    }

    /// Oublie tout ce qui concerne un contact supprimé.
    pub(super) fn forget_contact(&mut self, contact: &ContactId) {
        self.made
            .retain(|m| m.host != *contact && m.guest != *contact);
        self.received.retain(|r| r.from != *contact);
    }

    pub(super) fn write(&self, w: &mut Writer) -> Result<()> {
        w.len(self.made.len())?;
        for m in &self.made {
            w.raw(m.id.as_bytes());
            w.raw(m.host.as_bytes());
            w.raw(m.guest.as_bytes());
            match &m.invitation {
                None => w.u8(0),
                Some(bytes) => {
                    w.u8(1);
                    w.bytes(bytes)?;
                }
            }
            w.bool(m.guest_accepted);
            w.u64(m.expires_at);
        }
        w.len(self.received.len())?;
        for r in &self.received {
            w.raw(r.id.as_bytes());
            w.raw(r.from.as_bytes());
            w.str(&r.name)?;
            w.bool(r.host);
            match &r.step {
                Step::Proposed => w.u8(0),
                Step::Accepted(relay) => {
                    w.u8(1);
                    w.str(relay.as_str())?;
                }
                Step::Ready(relay, invitation) => {
                    w.u8(2);
                    w.str(relay.as_str())?;
                    w.bytes(invitation)?;
                }
            }
            w.u64(r.expires_at);
        }
        Ok(())
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let invitation = |r: &mut Reader<'_>| -> Result<Vec<u8>> {
            let bytes = r.bytes()?;
            if bytes.is_empty() || bytes.len() > MAX_INVITATION_LEN {
                return Err(Error::Corrupted);
            }
            Ok(bytes.to_vec())
        };
        let relay = |r: &mut Reader<'_>| -> Result<RelayAddress> {
            RelayAddress::new(r.str()?).map_err(|_| Error::Corrupted)
        };
        let mut out = Self::default();
        let n = r.count()?;
        if n > MAX_INTRODUCTIONS {
            return Err(Error::Corrupted);
        }
        for _ in 0..n {
            let made = Made {
                id: IntroId::from_bytes(r.array()?),
                host: ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?),
                guest: ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?),
                invitation: match r.u8()? {
                    0 => None,
                    1 => Some(invitation(r)?),
                    _ => return Err(Error::Corrupted),
                },
                guest_accepted: r.bool()?,
                expires_at: r.u64()?,
            };
            if out.knows(&made.id) || made.host == made.guest {
                return Err(Error::Corrupted);
            }
            out.made.push(made);
        }
        let n = r.count()?;
        if n > MAX_INTRODUCTIONS {
            return Err(Error::Corrupted);
        }
        for _ in 0..n {
            let id = IntroId::from_bytes(r.array()?);
            let from = ContactId::from_bytes(r.array::<CONTACT_ID_LEN>()?);
            let name = r.str()?;
            if name.is_empty() || name.len() > MAX_INTRO_NAME_LEN || out.knows(&id) {
                return Err(Error::Corrupted);
            }
            let host = r.bool()?;
            let step = match r.u8()? {
                0 => Step::Proposed,
                1 => Step::Accepted(relay(r)?),
                2 => Step::Ready(relay(r)?, invitation(r)?),
                _ => return Err(Error::Corrupted),
            };
            // Le côté qui crée l'invitation n'attend rien : son entrée disparaît dès l'acceptation.
            if host && !matches!(step, Step::Proposed) {
                return Err(Error::Corrupted);
            }
            out.received.push(Received {
                id,
                from,
                name: name.to_owned(),
                host,
                step,
                expires_at: r.u64()?,
            });
        }
        Ok(out)
    }
}

fn step_message(body: Body) -> Result<AppMessage> {
    AppMessage::new(MessageId::random()?, None, 0, body)
}

impl Messenger {
    /// Présentations en cours (faites puis reçues), sans celles qui ont expiré.
    pub fn introductions(&self, now: u64) -> Vec<Introduction> {
        let made = self
            .intros
            .made
            .iter()
            .filter(|m| now < m.expires_at)
            .map(|m| Introduction::Made {
                id: m.id,
                first: m.host.clone(),
                second: m.guest.clone(),
                ready: m.invitation.is_some() && m.guest_accepted,
            });
        let received = self
            .intros
            .received
            .iter()
            .filter(|r| now < r.expires_at)
            .map(|r| Introduction::Received {
                id: r.id,
                from: r.from.clone(),
                name: r.name.clone(),
                state: match r.step {
                    Step::Proposed => ReceivedState::Proposed,
                    Step::Accepted(_) => ReceivedState::Waiting,
                    Step::Ready(..) => ReceivedState::Ready,
                },
            });
        made.chain(received).collect()
    }

    /// Nom de la personne qui a présenté ce contact, tant qu'il est connu (`None` : contact ajouté
    /// directement). Ne dit rien de la vérification : voir [`crate::session::Client::trust`].
    pub fn introduced_by(&self, contact: &ContactId) -> Result<Option<&str>> {
        Ok(self.known(contact)?.introduced_by.as_deref())
    }

    /// Propose à deux contacts connectés et nommés d'entrer en contact (geste de l'utilisateur). `first` créera
    /// l'invitation s'il accepte ; chacun reçoit le nom que l'utilisateur donne à l'autre. La
    /// proposition expire avec la durée de vie d'une invitation.
    pub fn introduce(
        &mut self,
        link: &mut dyn RelayLink,
        first: &ContactId,
        second: &ContactId,
        now: u64,
    ) -> Result<IntroId> {
        if first == second {
            return Err(Error::InvalidParams);
        }
        self.check_ready(first)?;
        self.check_ready(second)?;
        // Chacun reçoit le nom de l'autre : un contact sans nom ne peut pas être présenté.
        if self.name(first)?.is_empty() || self.name(second)?.is_empty() {
            return Err(Error::InvalidParams);
        }
        self.intros.purge(now);
        if self.intros.made.len() >= MAX_INTRODUCTIONS {
            return Err(Error::NotReady);
        }
        let id = IntroId::random()?;
        let propose = |name: &str, host: bool| {
            step_message(Body::IntroPropose {
                intro: id,
                name: name.to_owned(),
                host,
            })
        };
        let to_first = propose(self.name(second)?, true)?;
        let to_second = propose(self.name(first)?, false)?;
        self.send(link, first, &to_first)?;
        self.send(link, second, &to_second)?;
        self.intros.made.push(Made {
            id,
            host: first.clone(),
            guest: second.clone(),
            invitation: None,
            guest_accepted: false,
            expires_at: now.saturating_add(INVITATION_TTL_SECS),
        });
        Ok(id)
    }

    /// Accepte une présentation reçue (geste de l'utilisateur). Côté qui crée l'invitation : une
    /// invitation ordinaire à usage unique est créée sur `my_relay` et envoyée à celui qui présente ;
    /// le futur contact portera la mention « présenté par ». Autre côté : l'accord est envoyé, et la
    /// file de réponse sera créée sur `my_relay` par [`Messenger::finish_introduction`].
    pub fn accept_introduction(
        &mut self,
        link: &mut dyn RelayLink,
        id: &IntroId,
        my_relay: &RelayAddress,
        now: u64,
    ) -> Result<()> {
        self.intros.purge(now);
        let entry = self
            .intros
            .received
            .iter()
            .find(|r| r.id == *id && matches!(r.step, Step::Proposed))
            .ok_or(Error::NotFound)?;
        let (from, name, host) = (entry.from.clone(), entry.name.clone(), entry.host);
        self.check_ready(&from)?;
        if !host {
            let reply = step_message(Body::IntroReply {
                intro: *id,
                invitation: Vec::new(),
            })?;
            self.send(link, &from, &reply)?;
            if let Some(r) = self.intros.received.iter_mut().find(|r| r.id == *id) {
                r.step = Step::Accepted(my_relay.clone());
            }
            return Ok(());
        }
        let introducer = self.name(&from)?.to_owned();
        let (pending, invitation) = self.invite_as(link, my_relay, now, &name, Some(introducer))?;
        let sent = step_message(Body::IntroReply {
            intro: *id,
            invitation: invitation.encode().to_vec(),
        })
        .and_then(|reply| self.send(link, &from, &reply));
        if let Err(e) = sent {
            // L'invitation n'est jamais partie : elle est retirée, la proposition reste à accepter.
            if let Some(c) = self.contacts.remove(&pending) {
                if let Some(bundle) = &c.bundle {
                    let _ = self.client.discard_bundle(bundle);
                }
                let _ = delete_queue(link, &c.recv);
            }
            return Err(e);
        }
        self.intros.received.retain(|r| r.id != *id);
        Ok(())
    }

    /// Refuse ou annule une présentation (faite ou reçue) : effacement local, rien n'est envoyé.
    pub fn decline_introduction(&mut self, id: &IntroId) -> Result<()> {
        if !self.intros.knows(id) {
            return Err(Error::NotFound);
        }
        self.intros.made.retain(|m| m.id != *id);
        self.intros.received.retain(|r| r.id != *id);
        Ok(())
    }

    /// Transmet au second contact l'invitation créée par le premier (geste de l'utilisateur), quand
    /// les deux ont accepté. La présentation est alors terminée de ce côté.
    pub fn forward_introduction(&mut self, link: &mut dyn RelayLink, id: &IntroId) -> Result<()> {
        let made = self
            .intros
            .made
            .iter()
            .find(|m| m.id == *id)
            .ok_or(Error::NotFound)?;
        let (Some(invitation), true) = (&made.invitation, made.guest_accepted) else {
            return Err(Error::NotReady);
        };
        let guest = made.guest.clone();
        let forward = step_message(Body::IntroForward {
            intro: *id,
            invitation: invitation.clone(),
        })?;
        self.send(link, &guest, &forward)?;
        self.intros.made.retain(|m| m.id != *id);
        Ok(())
    }

    /// Utilise l'invitation transmise (geste de l'utilisateur), exactement comme un lien d'invitation
    /// collé à la main. Le nouveau contact porte la mention « présenté par » et n'est pas vérifié.
    /// Une invitation illisible ou expirée met fin à la présentation.
    pub fn finish_introduction(
        &mut self,
        link: &mut dyn RelayLink,
        id: &IntroId,
        now: u64,
    ) -> Result<ContactId> {
        let entry = self
            .intros
            .received
            .iter()
            .find(|r| r.id == *id)
            .ok_or(Error::NotFound)?;
        let Step::Ready(relay, bytes) = &entry.step else {
            return Err(Error::NotReady);
        };
        let (relay, name) = (relay.clone(), entry.name.clone());
        let introducer = self.name(&entry.from).map(str::to_owned).ok();
        let invitation = Invitation::decode(bytes);
        let result =
            invitation.and_then(|inv| self.accept_invitation(link, &inv, &relay, &name, now));
        match &result {
            // Réseau coupé : l'utilisateur pourra réessayer.
            Err(Error::Network) => {}
            _ => self.intros.received.retain(|r| r.id != *id),
        }
        let contact = result?;
        if let Some(c) = self.contacts.get_mut(&contact) {
            c.introduced_by = introducer;
        }
        Ok(contact)
    }

    /// Message de présentation reçu du contact `from` : ne modifie que la liste locale (règle A4).
    /// Tout ce qui ne correspond pas à une étape attendue de ce contact est ignoré sans bruit.
    pub(super) fn on_introduction(
        &mut self,
        from: &ContactId,
        body: &Body,
        now: u64,
    ) -> Option<Event> {
        self.intros.purge(now);
        let changed = match body {
            Body::IntroPropose { intro, name, host } => {
                let from_same = self.intros.received.iter().filter(|r| r.from == *from);
                if self.intros.knows(intro)
                    || self.intros.received.len() >= MAX_INTRODUCTIONS
                    || from_same.count() >= MAX_PROPOSALS_PER_CONTACT
                {
                    return None;
                }
                self.intros.received.push(Received {
                    id: *intro,
                    from: from.clone(),
                    name: name.clone(),
                    host: *host,
                    step: Step::Proposed,
                    expires_at: now.saturating_add(INVITATION_TTL_SECS),
                });
                true
            }
            Body::IntroReply { intro, invitation } => {
                let made = self.intros.made.iter_mut().find(|m| m.id == *intro)?;
                if made.host == *from && !invitation.is_empty() && made.invitation.is_none() {
                    made.invitation = Some(invitation.clone());
                } else if made.guest == *from && invitation.is_empty() && !made.guest_accepted {
                    made.guest_accepted = true;
                } else {
                    return None;
                }
                made.invitation.is_some() && made.guest_accepted
            }
            Body::IntroForward { intro, invitation } => {
                let entry = self.intros.received.iter_mut().find(|r| r.id == *intro)?;
                let Step::Accepted(relay) = &entry.step else {
                    return None;
                };
                if entry.from != *from || entry.host {
                    return None;
                }
                entry.step = Step::Ready(relay.clone(), invitation.clone());
                true
            }
            _ => false,
        };
        changed.then(|| Event::Introduction {
            contact: from.clone(),
        })
    }

    /// Entretien : oublie les présentations expirées.
    pub(super) fn expire_introductions(&mut self, now: u64) {
        self.intros.purge(now);
    }
}
