//! Entretien périodique : table du facteur, renouvellement des files, expiration des contacts inactifs et
//! des invitations, purge des pré-clés.

use std::collections::HashSet;

use crate::bundle::PublicKeyBundle;
use crate::error::Result;
use crate::handshake::Handshake;
use crate::message::{AppMessage, Body, MessageId};
use crate::session::ContactId;

use super::relay_ops::delete_queue;
use super::state::Stage;
use super::{Event, INACTIVITY_WARNING_SECS, Messenger, RelayLink};

impl Messenger {
    /// Table à confier au facteur : pour chaque file, relais, identifiant, graine d'authentification et
    /// marque « Rapide » de sa conversation, **rien d'autre** (ni clé de file, ni identité, ni session,
    /// ni nom, ni identifiant de contact).
    /// Files relevées : conversations (y compris invitations en attente et anciennes files en fin de
    /// grâce) et boîtes de groupe ; files où déposer : conversations établies (y compris une file remplacée
    /// dont tout n'est pas encore repris), et boîtes des membres d'un
    /// groupe où une photo ou un vocal vient d'être envoyé.
    pub fn courier_table(&self, mode: crate::courier::Mode) -> crate::courier::Table {
        use crate::courier::{recv_entry, send_entry};
        let mut recv = Vec::new();
        let mut send = Vec::new();
        for c in self.contacts.values() {
            // Rythme par conversation : toutes les files d'une conversation Rapide le sont.
            let mut entry = recv_entry(&c.recv.relay, c.recv.recv_id, c.recv.auth.expose());
            entry.fast = c.fast;
            recv.push(entry);
            if let Some((q, _)) = &c.upkeep.retiring {
                let mut entry = recv_entry(&q.relay, q.recv_id, q.auth.expose());
                entry.fast = c.fast;
                recv.push(entry);
            }
            if let (Stage::Ready, Some(q)) = (c.stage, &c.send) {
                let mut entry = send_entry(&q.relay, q.send_id, q.auth.expose());
                if c.fast {
                    entry.pace = pm_courier::Pace::Fast;
                }
                send.push(entry);
            }
        }
        recv.extend(self.groups.courier_entries());
        // Files remplacées par un contact, tant que ce qui y attend n'est pas repris (RT-40).
        for c in self.contacts.values().filter(|c| c.stage == Stage::Ready) {
            for q in &c.upkeep.replaced {
                let mut entry = send_entry(&q.relay, q.send_id, q.auth.expose());
                if c.fast {
                    entry.pace = pm_courier::Pace::Fast;
                }
                send.push(entry);
            }
        }
        // Boîtes des membres, le temps d'un envoi étalé (RT-24) : seulement pour les groupes concernés.
        send.extend(self.groups.spread_entries());
        // Relecture indépendante, M2 : jamais deux fois le même identifiant (le facteur refuserait
        // la table entière ; un relais ou un contact malveillant bloquerait ainsi toute mise à jour).
        let mut seen = HashSet::new();
        recv.retain(|e| seen.insert(*e.recv_id.as_bytes()));
        seen.clear();
        send.retain(|e| seen.insert(*e.send_id.as_bytes()));
        recv.truncate(pm_courier::table::MAX_QUEUES);
        send.truncate(pm_courier::table::MAX_QUEUES);
        let mut spares: Vec<pm_courier::SpareEntry> = self
            .contacts
            .values()
            .filter_map(|c| c.upkeep.spare.as_ref())
            .chain(self.groups.spares())
            .map(|s| s.entry(self.queue_lifetime))
            .collect();
        spares.truncate(pm_courier::table::MAX_QUEUES);
        let days = self
            .rotation_days
            .unwrap_or(crate::courier::DEFAULT_ROTATION_DAYS);
        crate::courier::Table {
            mode,
            recv,
            send,
            spares,
            renew_mean_ms: u64::from(days).saturating_mul(86_400_000),
            decoy_pauses: self.decoy_pauses,
        }
    }

    /// « Renouveler toutes mes files » (après saisie ou perte du téléphone) : pour chaque conversation
    /// établie, nouvelle file de réception (annoncée par `Handshake::Move`, l'ancienne restant relevée
    /// pendant [`crate::courier::RETIRE_GRACE_SECS`] puis détruite), et demande au contact de changer la
    /// sienne (`Handshake::Renew`). Les boîtes de groupe sont remplacées aussi (annonce chiffrée dans le
    /// groupe, [`Body::GroupBox`]). Renvoie le nombre de files remplacées (conversations et groupes) ;
    /// une erreur réseau arrête au premier échec (relancer plus tard).
    ///
    /// Avec le facteur (relecture indépendante, M7), rien n'est créé ici : une réserve urgente est
    /// demandée pour chaque file ; le facteur crée chacune à un instant aléatoire qui lui est propre
    /// (dix minutes en moyenne), sur un autre relais si la liste le permet, et l'entretien suivant
    /// ([`Self::maintain`]) adopte chaque file prête, l'annonce, puis envoie la demande au contact.
    /// Le nombre renvoyé est alors celui des remplacements demandés.
    pub fn renew_all_queues(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<usize> {
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready && c.send.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        let mut renewed = 0usize;
        if link.creates_spares() {
            for id in ids {
                if !self.request_urgent_spare(&id) {
                    continue;
                }
                if let Some(c) = self.contacts.get_mut(&id) {
                    c.upkeep.renew_wanted = true;
                }
                renewed = renewed.saturating_add(1);
            }
            renewed = renewed.saturating_add(self.request_group_spares()?);
            link.checkpoint(self)?;
            return Ok(renewed);
        }
        for id in ids {
            if !self.replace_recv(link, &id, Some(now))? {
                continue;
            }
            self.send_plain(link, &id, &Handshake::Renew.encode()?)?;
            if let (Some(c), Some(days)) = (self.contacts.get_mut(&id), self.rotation_days) {
                c.upkeep.next_rotation = now.saturating_add(crate::courier::rotation_delay(days));
            }
            renewed = renewed.saturating_add(1);
        }
        // Les boîtes de groupe aussi : elles figurent dans la table du facteur.
        Ok(renewed.saturating_add(self.renew_group_boxes(link, now)?))
    }

    /// Entretien des files, appelé par l'application (au déverrouillage, puis périodiquement tant
    /// qu'elle est ouverte) et **jamais** déclenché par un message réseau (ni relève ni réveil, règle
    /// A4) : destruction des anciennes files en fin de grâce, rotation automatique, signe de vie
    /// quotidien. Au mieux : une erreur arrête l'entretien jusqu'à l'appel suivant.
    pub fn maintain(&mut self, link: &mut dyn RelayLink, now: u64) {
        self.flush_all_unsent(link);
        self.expire_introductions(now);
        // Réserves déjà créées par le facteur (renouvellement décalé, RT-17 ; urgentes, M7).
        let ready = if link.creates_spares() {
            link.spares().unwrap_or_default()
        } else {
            Vec::new()
        };
        self.maintain_groups(link, now, &ready);
        let ids: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.stage == Stage::Ready)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let expired = self.contacts.get(&id).is_some_and(|c| {
                // M6 : tant qu'un message repris (peut-être l'annonce de la nouvelle file) n'est pas
                // déposé, le contact écrit peut-être encore dans l'ancienne : elle n'est pas détruite.
                !c.upkeep.retire_asked
                    && c.upkeep.unsent.is_empty()
                    && c.upkeep.replaced.is_empty()
                    && c.upkeep
                        .retiring
                        .as_ref()
                        .is_some_and(|(_, until)| now >= *until)
            });
            if expired {
                // Fin de grâce sans dépôt du contact dans la nouvelle file.
                self.retire_old(link, &id);
            }
            if link.creates_spares() {
                self.renew_with_spare(link, &id, &ready, now);
                self.ask_renew_after_adoption(link, &id);
            } else if let Some(days) = self.rotation_days {
                let Some(c) = self.contacts.get_mut(&id) else {
                    continue;
                };
                if c.upkeep.next_rotation == 0 {
                    c.upkeep.next_rotation =
                        now.saturating_add(crate::courier::rotation_delay(days));
                } else if now >= c.upkeep.next_rotation {
                    match self.replace_recv(link, &id, Some(now)) {
                        Ok(_) => {
                            if let Some(c) = self.contacts.get_mut(&id) {
                                c.upkeep.next_rotation =
                                    now.saturating_add(crate::courier::rotation_delay(days));
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
            let due = self.contacts.get(&id).is_some_and(|c| {
                now >= c
                    .upkeep
                    .last_signal
                    .saturating_add(crate::courier::SIGN_OF_LIFE_SECS)
            });
            if due
                && self
                    .client
                    .pending_identity_change(&id)
                    .ok()
                    .flatten()
                    .is_none()
            {
                let Ok(noise) =
                    MessageId::random().and_then(|mid| AppMessage::new(mid, None, 0, Body::Noise))
                else {
                    return;
                };
                if self.send(link, &id, &noise).is_err() {
                    return;
                }
                if let Some(c) = self.contacts.get_mut(&id) {
                    c.upkeep.last_signal = now;
                }
            }
        }
    }

    /// Avertit puis détruit les contacts inactifs (voir [`Messenger::set_inactivity_limit`]). La
    /// destruction locale (clés, état) a lieu même sans réseau ; l'effacement de la file sur le relais est
    /// tenté une fois (sinon le relais l'efface de lui-même après inactivité). Appelée par
    /// [`Messenger::poll`] après la relève ; à appeler aussi à l'ouverture de l'application.
    pub fn expire_inactive(&mut self, link: &mut dyn RelayLink, now: u64) -> Vec<Event> {
        let Some(days) = self.inactivity_limit else {
            return Vec::new();
        };
        let limit = u64::from(days).saturating_mul(24 * 3600);
        let mut events = Vec::new();
        let mut expired = Vec::new();
        for (id, c) in &mut self.contacts {
            // Les invitations en attente ont leur propre expiration.
            if matches!(c.stage, Stage::Invited { .. }) {
                continue;
            }
            let deletes_at = c.last_seen.saturating_add(limit);
            if now >= deletes_at {
                expired.push(id.clone());
            } else if !c.warned && now >= deletes_at.saturating_sub(INACTIVITY_WARNING_SECS) {
                c.warned = true;
                events.push(Event::InactivityWarning {
                    contact: id.clone(),
                    deletes_at,
                });
            }
        }
        for id in expired {
            // Erreur réseau sans conséquence : la destruction locale a eu lieu (voir `delete_contact`).
            let _ = self.delete_contact(link, &id);
            events.push(Event::ContactExpired { contact: id });
        }
        events
    }

    pub(super) fn expire_invitations(&mut self, link: &mut dyn RelayLink, now: u64) {
        let expired: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| matches!(c.stage, Stage::Invited { expires_at } if now >= expires_at))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(c) = self.contacts.remove(&id) {
                if let Some(bundle) = &c.bundle {
                    // Règle B7 : la pré-clé signée de l'invitation disparaît avec elle.
                    let _ = self.client.discard_bundle(bundle);
                }
                // Au pire, la file expirera d'elle-même côté relais (inactivité).
                let _ = delete_queue(link, &c.recv);
            }
        }
        self.sweep_prekeys();
    }

    /// Règle B7 : ne garde que les pré-clés des invitations en attente (voir
    /// [`Client::retain_bundles`](crate::session::Client::retain_bundles)). Sans effet sur une invitation valide.
    pub(super) fn sweep_prekeys(&mut self) {
        let bundles: Vec<&PublicKeyBundle> = self
            .contacts
            .values()
            .filter(|c| matches!(c.stage, Stage::Invited { .. }))
            .filter_map(|c| c.bundle.as_ref())
            .collect();
        // Un lot illisible ne peut pas exister ici (validé à la création et au chargement) ; dans ce
        // cas, rien n'est effacé plutôt que de casser une invitation valide.
        let _ = self.client.retain_bundles(&bundles);
    }
}
