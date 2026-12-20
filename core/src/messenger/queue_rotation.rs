//! Remplacement des files : file déplacée (`Move`), renouvellement (`Renew`), files de réserve, retrait
//! des anciennes files et rétablissement d'une file perdue.

use pm_proto::Command;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::handshake::Handshake;
use crate::queue::open_blob;
use crate::secrets::{AuthSeed, QueueKey};
use crate::session::ContactId;

use super::relay_ops::{create_queue, delete_queue, expect_ok, random_auth};
use super::state::{RecvQueue, SendQueue, Spare, Stage};
use super::{MAX_UNSENT, Messenger, RelayLink};

impl Messenger {
    /// Remplace notre file de réception disparue pour ce contact (RT-13) : voir [`Self::replace_recv`].
    /// Erreur réseau : la relève suivante réessaiera.
    pub(super) fn restore_queue(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
    ) -> Result<bool> {
        let r = self.replace_recv(link, id, None);
        if matches!(r, Err(Error::Network)) {
            self.restored.remove(id);
        }
        r
    }

    /// Reprend au lien les blobs pas encore déposés dans l'ancienne file du contact, les ouvre et garde
    /// les messages chiffrés (libsignal) dans l'état, enregistré aussitôt (point de reprise), avant de
    /// tenter de les déposer dans la nouvelle file. Rien n'est perdu si le réseau est coupé ou si
    /// l'application est arrêtée : [`Self::flush_unsent`] réessaie à chaque relève, entretien et envoi.
    pub(super) fn reseal_pending(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        old: &SendQueue,
    ) {
        let Ok(blobs) = link.take_pending(&old.send_id) else {
            return;
        };
        if blobs.is_empty() {
            return;
        }
        if let Some(c) = self.contacts.get_mut(id) {
            for blob in blobs {
                // Un blob que l'ancienne clé n'ouvre pas n'était pas de nous : ignoré.
                let Ok(wire) = open_blob(&old.key, &old.send_id, &blob) else {
                    continue;
                };
                if c.upkeep.unsent.len() < MAX_UNSENT {
                    c.upkeep.unsent.push(wire);
                }
            }
        }
        // Au mieux : un échec d'enregistrement laisse les messages en mémoire, déposés plus bas.
        let _ = link.checkpoint(self);
        self.flush_unsent(link, id);
    }

    /// Confie la destruction de l'ancienne file au lien (le facteur la vide puis la détruit à un instant
    /// aléatoire) ; un lien direct la détruit sur-le-champ. Au pire, elle expirera d'elle-même.
    pub(super) fn retire_old(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let Some((relay, recv_id, seed)) = self
            .contacts
            .get(id)
            .and_then(|c| c.upkeep.retiring.as_ref())
            .map(|(q, _)| {
                (
                    q.relay.clone(),
                    q.recv_id,
                    AuthSeed::from_bytes(q.auth.expose()),
                )
            })
        else {
            return;
        };
        let retired = link.retire(&relay, recv_id, seed.key());
        let Some(c) = self.contacts.get_mut(id) else {
            return;
        };
        match retired {
            // Destruction différée : la file reste relevée jusqu'à ce qu'elle disparaisse.
            Ok(false) => c.upkeep.retire_asked = true,
            Ok(true) | Err(_) => {
                c.upkeep.retiring = None;
                c.upkeep.retire_asked = false;
            }
        }
    }

    /// Renouvellement décalé (red team RT-17) : demande une réserve au facteur s'il n'y en a pas ; si
    /// elle est créée (à un instant aléatoire choisi par le facteur) et que l'ancienne file précédente a
    /// disparu, l'adopte : clé de file tirée ici, annonce `Move` déposée à un créneau du facteur.
    pub(super) fn renew_with_spare(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        ready: &[pm_courier::SpareIds],
        now: u64,
    ) {
        let Some(c) = self.contacts.get(id) else {
            return;
        };
        if c.stage != Stage::Ready {
            return;
        }
        let Some(send_relay) = c.send.as_ref().map(|q| q.relay.clone()) else {
            return;
        };
        let Some(spare) = &c.upkeep.spare else {
            // Les deux sens sur des relais différents si possible.
            let relay = self
                .pick_relay(&send_relay)
                .unwrap_or_else(|| c.recv.relay.clone());
            let (Ok(auth), Ok(sender)) = (random_auth(), random_auth()) else {
                return;
            };
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.spare = Some(Spare {
                    relay,
                    auth,
                    sender,
                });
            }
            return;
        };
        if c.upkeep.retiring.is_some() {
            return;
        }
        let public = spare.auth.key().public();
        let Some(ids) = ready.iter().find(|s| s.recipient_pub == public) else {
            return;
        };
        let Ok(key) = QueueKey::random() else {
            return;
        };
        let Some(c) = self.contacts.get_mut(id) else {
            return;
        };
        let Some(spare) = c.upkeep.spare.take() else {
            return;
        };
        let announce = Handshake::Move {
            relay: spare.relay.clone(),
            send_id: ids.send_id,
            queue_key: key.clone(),
            sender_seed: Zeroizing::new(*spare.sender.expose()),
        };
        let new = RecvQueue {
            relay: spare.relay.clone(),
            recv_id: ids.recv_id,
            send_id: ids.send_id,
            auth: AuthSeed::from_bytes(spare.auth.expose()),
            key,
        };
        // La nouvelle file est en place avant l'annonce (point de reprise de `send_plain`).
        let old = std::mem::replace(&mut c.recv, new);
        match announce
            .encode()
            .and_then(|plain| self.send_plain(link, id, &plain))
        {
            Ok(()) => {
                if let Some(c) = self.contacts.get_mut(id) {
                    c.upkeep.retiring =
                        Some((old, now.saturating_add(crate::courier::RETIRE_GRACE_SECS)));
                    c.upkeep.retire_asked = false;
                }
            }
            Err(_) => {
                // Annonce impossible : retour à l'ancienne file, la réserve sera réessayée.
                if let Some(c) = self.contacts.get_mut(id) {
                    c.recv = old;
                    c.upkeep.spare = Some(spare);
                }
            }
        }
    }

    /// Remplace notre file de réception pour ce contact (conversation établie) : nouvelle file sur le
    /// même relais, clé d'envoi enregistrée, annonce `Handshake::Move` déposée dans la file du contact.
    /// L'ancienne file est détruite (`retire_at` vaut `None` : elle a disparu, RT-13) ou encore relevée
    /// jusqu'à `retire_at + RETIRE_GRACE_SECS` (renouvellement, rotation). `Ok(false)` si c'est
    /// impossible (conversation non établie, relais qui refuse, file du contact disparue elle aussi) : la
    /// nouvelle file est alors détruite. Erreur réseau : propagée.
    pub(super) fn replace_recv(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        retire_at: Option<u64>,
    ) -> Result<bool> {
        let Some(c) = self.contacts.get(id) else {
            return Ok(false);
        };
        if c.stage != Stage::Ready || c.send.is_none() {
            return Ok(false);
        }
        // Relecture indépendante, M4 : un remplacement volontaire attend la fin du délai de grâce du
        // précédent ; sinon l'ancienne file, où le contact écrit peut-être encore, serait détruite.
        if retire_at.is_some() && c.upkeep.retiring.is_some() {
            return Ok(false);
        }
        let relay = c.recv.relay.clone();
        let new = match create_queue(link, &relay, self.queue_lifetime) {
            Ok(q) => q,
            Err(Error::Network) => return Err(Error::Network),
            Err(_) => return Ok(false),
        };
        let sender = random_auth()?;
        let keyed = expect_ok(link.request(
            &relay,
            Command::Key {
                recv_id: new.recv_id,
                sender_pub: sender.key().public(),
            },
            Some(new.auth.key()),
        ));
        let announce = Handshake::Move {
            relay,
            send_id: new.send_id,
            queue_key: new.key.clone(),
            sender_seed: zeroize::Zeroizing::new(*sender.expose()),
        };
        // La nouvelle file est en place avant l'annonce : l'état enregistré au moment du dépôt
        // (point de reprise de `send_plain`) la contient déjà.
        let old = match self.contacts.get_mut(id) {
            Some(c) => std::mem::replace(&mut c.recv, new),
            None => return Ok(false),
        };
        let sent = match keyed {
            Ok(()) => announce
                .encode()
                .and_then(|plain| self.send_plain(link, id, &plain)),
            Err(e) => Err(e),
        };
        match sent {
            Ok(()) => {
                match retire_at {
                    // Au mieux : si le relais avait menti, l'ancienne file existe encore ; elle est
                    // détruite.
                    None => {
                        let _ = delete_queue(link, &old);
                    }
                    Some(now) => {
                        let until = now.saturating_add(crate::courier::RETIRE_GRACE_SECS);
                        let previous = self.contacts.get_mut(id).and_then(|c| {
                            c.upkeep.retire_asked = false;
                            c.upkeep.retiring.replace((old, until))
                        });
                        if let Some((previous, _)) = previous {
                            let _ = delete_queue(link, &previous);
                        }
                    }
                }
                Ok(true)
            }
            Err(e) => {
                let Some(c) = self.contacts.get_mut(id) else {
                    return Ok(false);
                };
                let new = std::mem::replace(&mut c.recv, old);
                // Au mieux : une file restée orpheline expire d'elle-même (inactivité).
                let _ = delete_queue(link, &new);
                if matches!(e, Error::Network) {
                    Err(Error::Network)
                } else {
                    Ok(false)
                }
            }
        }
    }
}
