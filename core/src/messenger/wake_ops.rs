//! Réveils groupés : inscription, partage de l'adresse de réveil avec les contacts, entretien.

use pm_proto::{Command, CoverRate, PushTarget, Response};

use crate::error::{Error, Result};
use crate::message::{AppMessage, Body, MessageId};
use crate::session::ContactId;
use crate::wake::{TOUCH_INTERVAL_SECS, WakeAddress, WakeRegistration};

use super::relay_ops::{delete_wake, random_auth};
use super::state::Stage;
use super::{Event, Messenger, RelayAddress, RelayLink};

impl Messenger {
    /// Adresse de réveil de l'appareil (`None` : réveils désactivés).
    pub fn wake_address(&self) -> Option<&WakeAddress> {
        self.wake.as_ref().map(|w| &w.address)
    }

    /// Relais qui portent nos files de messages (contacts, invitations, boîtes de groupe).
    pub fn message_relays(&self) -> Vec<RelayAddress> {
        let mut relays: Vec<RelayAddress> = self
            .contacts
            .values()
            .map(|c| c.recv.relay.clone())
            .collect();
        relays.extend(self.groups.mailbox_relays());
        relays.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        relays.dedup();
        relays
    }

    /// Active (ou remplace) les réveils groupés : inscription sur `relay` via le lien (Tor), puis envoi
    /// de l'adresse aux contacts. `relay` doit être distinct de tous nos relais de messages, y compris
    /// `also_excluded` (relais par défaut de l'application) : [`Error::InvalidParams`] sinon, et rien
    /// n'est envoyé. Une inscription précédente est supprimée (au mieux) après la nouvelle.
    pub fn enable_wake(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        target: PushTarget,
        cover: CoverRate,
        also_excluded: &[RelayAddress],
        now: u64,
    ) -> Result<()> {
        if also_excluded.contains(relay) || self.message_relays().contains(relay) {
            return Err(Error::InvalidParams);
        }
        let owner = random_auth()?;
        let response = link.request(
            relay,
            Command::WakeRegister {
                owner_pub: owner.key().public(),
                target,
                cover,
            },
            Some(owner.key()),
        )?;
        let Response::WakeId { wake_id } = response else {
            return Err(Error::Relay);
        };
        let previous = self.wake.replace(WakeRegistration {
            address: WakeAddress::new(relay.clone(), wake_id),
            owner,
            touched_at: now,
        });
        if let Some(old) = previous {
            let _ = delete_wake(link, &old);
        }
        self.share_wake(link);
        Ok(())
    }

    /// Désactive les réveils : inscription supprimée sur le relais de réveil (au mieux) et contacts
    /// prévenus (`WakeClear`). L'état local est effacé même si le réseau est injoignable.
    pub fn disable_wake(&mut self, link: &mut dyn RelayLink) {
        if let Some(old) = self.wake.take() {
            let _ = delete_wake(link, &old);
        }
        self.share_wake(link);
    }

    /// Met les contacts prêts à jour de notre adresse de réveil (envoi de `WakeAddress` ou de
    /// `WakeClear` à ceux qui ne la connaissent pas encore). Au mieux : un échec sera repris à la
    /// prochaine relève.
    fn share_wake(&mut self, link: &mut dyn RelayLink) {
        let current = self.wake.as_ref().map(|w| w.address.clone());
        let current_id = current.as_ref().map(WakeAddress::wake_id);
        let pending: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready && c.wake_told != current_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in pending {
            // Pas d'envoi à un contact dont la clé a changé sans validation (règle C9).
            if !matches!(self.client.pending_identity_change(&id), Ok(None)) {
                continue;
            }
            let body = match &current {
                Some(a) => Body::WakeAddress(a.clone()),
                None => Body::WakeClear,
            };
            let Ok(id_msg) = MessageId::random() else {
                return;
            };
            let Ok(message) = AppMessage::new(id_msg, None, 0, body) else {
                return;
            };
            let Ok(plain) = message.encode() else {
                return;
            };
            if self.send_plain(link, &id, &plain).is_ok()
                && let Some(c) = self.contacts.get_mut(&id)
            {
                c.wake_told = current_id;
            }
        }
    }

    /// Après une relève : partage de l'adresse avec les nouveaux contacts et prolongation quotidienne de
    /// l'inscription. Une inscription inconnue du relais est oubliée ([`Event::WakeLost`]).
    pub(super) fn maintain_wake(&mut self, link: &mut dyn RelayLink, now: u64) -> Option<Event> {
        let mut lost = false;
        if let Some(reg) = &mut self.wake
            && now.saturating_sub(reg.touched_at) >= TOUCH_INTERVAL_SECS
        {
            match link.request(
                reg.address.relay(),
                Command::WakeTouch {
                    wake_id: reg.address.wake_id(),
                },
                Some(reg.owner.key()),
            ) {
                Ok(Response::Ok) => reg.touched_at = now,
                Ok(Response::Err(pm_proto::ErrorCode::Refused)) => lost = true,
                // Réseau injoignable ou autre réponse : nouvel essai à la prochaine relève.
                _ => {}
            }
        }
        if lost {
            self.wake = None;
        }
        self.share_wake(link);
        lost.then_some(Event::WakeLost)
    }
}
