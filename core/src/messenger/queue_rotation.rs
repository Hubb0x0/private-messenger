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
use super::state::{RecvQueue, Spare, Stage};
use super::{MAX_REPLACED, MAX_UNSENT, Messenger, RelayAddress, RelayLink};

impl Messenger {
    /// Remplace notre file de réception disparue pour ce contact (RT-13). `Some(true)` : remplacée,
    /// ou en cours de remplacement ; `Some(false)` : impossible (perte à signaler) ; `None` :
    /// remplacement déjà en cours, rien à annoncer de plus. Erreur réseau : la relève suivante
    /// réessaiera.
    ///
    /// Avec le facteur (relecture indépendante, M7), rien n'est créé ici : la file est notée perdue et
    /// une réserve urgente est demandée ; le facteur la crée à un instant qui lui est propre, sur un
    /// autre relais si la liste le permet, et l'entretien suivant l'adopte
    /// ([`Self::renew_with_spare`]). Un relais qui « perd » toutes les files d'un utilisateur ne les
    /// voit donc pas revenir en rafale. Sans facteur (lien direct) : voir [`Self::replace_recv`].
    pub(super) fn restore_queue(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
    ) -> Result<Option<bool>> {
        if link.creates_spares() {
            if self.contacts.get(id).is_some_and(|c| c.upkeep.recv_lost) {
                return Ok(None);
            }
            if !self.request_urgent_spare(id) {
                return Ok(Some(false));
            }
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.recv_lost = true;
            }
            link.checkpoint(self)?;
            return Ok(Some(true));
        }
        let r = self.replace_recv(link, id, None);
        if matches!(r, Err(Error::Network)) {
            self.restored.remove(id);
        }
        r.map(Some)
    }

    /// Demande au facteur une réserve urgente pour ce contact (relecture indépendante, M7), ou rend
    /// urgente celle déjà demandée. Faux si la conversation n'est pas établie. Le relais est choisi
    /// différent de celui de la file actuelle et de celui où nous écrivons au contact si la liste de
    /// l'utilisateur le permet ; sinon différent de celui où nous écrivons (les deux sens restent sur
    /// des relais différents, RT-17) ; sinon le relais actuel.
    pub(super) fn request_urgent_spare(&mut self, id: &ContactId) -> bool {
        let Some(c) = self.contacts.get(id) else {
            return false;
        };
        if c.stage != Stage::Ready {
            return false;
        }
        let Some(send_relay) = c.send.as_ref().map(|q| q.relay.clone()) else {
            return false;
        };
        let current = c.recv.relay.clone();
        if c.upkeep.spare.is_none() {
            let relay = self.spare_relay(&send_relay, &current);
            let (Ok(auth), Ok(sender)) = (random_auth(), random_auth()) else {
                return false;
            };
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.spare = Some(Spare {
                    relay,
                    auth,
                    sender,
                    urgent: true,
                });
            }
        } else if let Some(spare) = self
            .contacts
            .get_mut(id)
            .and_then(|c| c.upkeep.spare.as_mut())
        {
            spare.urgent = true;
        }
        true
    }

    /// Relais d'une réserve urgente : voir [`Self::request_urgent_spare`].
    pub(super) fn spare_relay(&self, send: &RelayAddress, current: &RelayAddress) -> RelayAddress {
        use rand::seq::IndexedRandom;
        let fresh: Vec<&RelayAddress> = self
            .relays
            .iter()
            .filter(|r| *r != send && *r != current)
            .collect();
        match fresh.choose(&mut rand::rng()) {
            Some(r) => (*r).clone(),
            None => self.pick_relay(send).unwrap_or_else(|| current.clone()),
        }
    }

    /// Reprend au lien les blobs pas encore déposés dans les files que le contact a remplacées, les ouvre et
    /// garde les messages chiffrés (libsignal) dans l'état, devant ceux qui attendent déjà. Une file n'est
    /// oubliée qu'une fois vide **et** l'état enregistré : si le facteur ou l'application s'arrête avant,
    /// la reprise recommence plus tard ([`Self::flush_unsent`] : à chaque relève, entretien et envoi). Un
    /// message repris deux fois est le même chiffré : gardé une fois ici, ou écarté par libsignal (RT-40).
    pub(super) fn reclaim_pending(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let mut at = 0usize;
        // Deux demandes par file suffisent (tout, puis plus rien) ; le reste attendra la fois suivante.
        for _ in 0..MAX_REPLACED.saturating_mul(2) {
            let Some(c) = self.contacts.get(id) else {
                return;
            };
            let Some(old) = c.upkeep.replaced.first() else {
                return;
            };
            let most = c.upkeep.unsent.len();
            if most.saturating_add(pm_courier::courier::MAX_PENDING_PER_QUEUE) > MAX_UNSENT {
                return;
            }
            let Ok(blobs) = link.take_pending(&old.send_id) else {
                return;
            };
            let Some(c) = self.contacts.get_mut(id) else {
                return;
            };
            if blobs.is_empty() {
                let old = c.upkeep.replaced.remove(0);
                if link.checkpoint(self).is_err() {
                    // Pas enregistré : la file reste à reprendre, le facteur garde ce qu'il a rendu.
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.upkeep.replaced.insert(0, old);
                    }
                    return;
                }
                continue;
            }
            for blob in blobs {
                let Some(old) = c.upkeep.replaced.first() else {
                    return;
                };
                // Un blob que la clé de sa file n'ouvre pas n'était pas de nous : ignoré.
                let Ok(wire) = open_blob(&old.key, &old.send_id, &blob) else {
                    continue;
                };
                if c.upkeep.unsent.len() < MAX_UNSENT && !c.upkeep.unsent.contains(&wire) {
                    c.upkeep.unsent.insert(at, wire);
                    at = at.saturating_add(1);
                }
            }
        }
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
            // Sans rotation automatique, seules les réserves urgentes (demandées ailleurs) existent.
            if self.rotation_days.is_none() {
                return;
            }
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
                    urgent: false,
                });
            }
            return;
        };
        // Une file perdue n'a pas de délai de grâce : elle est remplacée même si une ancienne file est
        // encore relevée.
        let lost = c.upkeep.recv_lost;
        if c.upkeep.retiring.is_some() && !lost {
            return;
        }
        let public = spare.auth.key().public();
        let Some(ids) = ready.iter().find(|s| s.recipient_pub == public) else {
            return;
        };
        let Ok(key) = QueueKey::random() else {
            return;
        };
        let Some(seq) = self.next_move_seq(id) else {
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
            seq,
        };
        let new = RecvQueue {
            relay: spare.relay.clone(),
            recv_id: ids.recv_id,
            send_id: ids.send_id,
            auth: AuthSeed::from_bytes(spare.auth.expose()),
            key,
        };
        // La nouvelle file et l'ancienne (en retrait) sont en place avant l'annonce : l'état
        // enregistré par `announce_move` les contient déjà. Une file perdue n'est pas mise en
        // retrait : il n'y a plus rien à y relever.
        let old = std::mem::replace(&mut c.recv, new);
        let mut gone = None;
        if lost {
            gone = Some(old);
            c.upkeep.recv_lost = false;
        } else {
            c.upkeep.retiring = Some((old, now.saturating_add(crate::courier::RETIRE_GRACE_SECS)));
            c.upkeep.retire_asked = false;
        }
        if self.announce_move(link, id, &announce).is_err() {
            // Annonce jamais partie : retour à l'ancienne file, la réserve sera réessayée.
            if let Some(c) = self.contacts.get_mut(id) {
                let old = match gone {
                    Some(old) => {
                        c.upkeep.recv_lost = true;
                        Some(old)
                    }
                    None => c.upkeep.retiring.take().map(|(q, _)| q),
                };
                if let Some(old) = old {
                    c.recv = old;
                    c.upkeep.spare = Some(spare);
                }
            }
        }
    }

    /// « Renouveler toutes mes files », suite (M7) : une fois la réserve urgente adoptée, demande au
    /// contact de changer sa file à son tour. Réessayé à chaque entretien jusqu'à ce que la demande
    /// soit partie.
    pub(super) fn ask_renew_after_adoption(&mut self, link: &mut dyn RelayLink, id: &ContactId) {
        let due = self.contacts.get(id).is_some_and(|c| {
            c.upkeep.renew_wanted && !c.upkeep.spare.as_ref().is_some_and(|s| s.urgent)
        });
        if !due {
            return;
        }
        let Ok(plain) = Handshake::Renew.encode() else {
            return;
        };
        if self.send_plain(link, id, &plain).is_ok()
            && let Some(c) = self.contacts.get_mut(id)
        {
            c.upkeep.renew_wanted = false;
        }
    }

    /// Numéro de la prochaine annonce `Move` à ce contact (G6) : croissant, jamais réutilisé, même si
    /// l'annonce ne part pas. `None` : contact inconnu, ou numéros épuisés (65 535 annonces, soit plus
    /// d'un siècle de renouvellements quotidiens) — la file n'est alors plus remplacée.
    pub(super) fn next_move_seq(&mut self, id: &ContactId) -> Option<u16> {
        let c = self.contacts.get_mut(id)?;
        let seq = c.upkeep.move_sent.checked_add(1)?;
        c.upkeep.move_sent = seq;
        Some(seq)
    }

    /// Chiffre l'annonce `Move`, l'ajoute aux messages à déposer et enregistre l'état (point de
    /// reprise), puis tente le dépôt. Relecture indépendante, M6 : une erreur n'est rendue que si
    /// l'annonce n'a **jamais pu partir** (rien de chiffré n'a quitté l'état enregistré) ; l'appelant
    /// peut alors revenir à l'ancienne file. Une fois l'état enregistré, plus de retour en arrière : un
    /// dépôt sans réponse a peut-être réussi, et le contact écrirait dans une file détruite. L'annonce
    /// reste dans `unsent` et [`Self::flush_unsent`] la redépose à chaque relève, entretien et envoi
    /// (un doublon est écarté par libsignal chez le contact). `Ok(false)` : le relais du contact a
    /// **refusé** le dépôt (sa file a disparu) ; l'annonce reste à déposer.
    fn announce_move(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        announce: &Handshake,
    ) -> Result<bool> {
        let plain = announce.encode()?;
        // Les messages repris passent avant (ordre conservé au mieux) ; l'annonce ne doit jamais
        // être écartée faute de place.
        self.flush_unsent(link, id);
        let full = self
            .contacts
            .get(id)
            .is_none_or(|c| c.upkeep.unsent.len() >= MAX_UNSENT);
        if full {
            return Err(Error::NotReady);
        }
        let wire = self.client.encrypt(id, &plain)?;
        if let Some(c) = self.contacts.get_mut(id) {
            c.upkeep.unsent.push(Zeroizing::new(wire));
        }
        if let Err(e) = link.checkpoint(self) {
            if let Some(c) = self.contacts.get_mut(id) {
                c.upkeep.unsent.pop();
            }
            return Err(e);
        }
        match self.try_flush_unsent(link, id) {
            Ok(()) => {
                self.wake_contact(link, id);
                Ok(true)
            }
            // Réponse perdue ou relais injoignable : déposée plus tard.
            Err(Error::Network) => Ok(true),
            Err(_) => Ok(false),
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
        let Some(seq) = self.next_move_seq(id) else {
            return Ok(false);
        };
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
            seq,
        };
        // La nouvelle file est en place avant l'annonce, et l'ancienne en retrait (renouvellement,
        // rotation) : l'état enregistré par `announce_move` les contient déjà. Aucune file n'est déjà
        // en retrait dans ce cas (M4, plus haut).
        let Some(c) = self.contacts.get_mut(id) else {
            return Ok(false);
        };
        let old = std::mem::replace(&mut c.recv, new);
        let mut gone = None;
        match retire_at {
            // File disparue (RT-13) : rien à relever.
            None => gone = Some(old),
            Some(now) => {
                let until = now.saturating_add(crate::courier::RETIRE_GRACE_SECS);
                c.upkeep.retiring = Some((old, until));
                c.upkeep.retire_asked = false;
            }
        }
        match keyed.and_then(|()| self.announce_move(link, id, &announce)) {
            Ok(true) => {
                // Au mieux : si le relais avait menti, l'ancienne file existe encore ; elle est
                // détruite.
                if let Some(old) = gone {
                    let _ = delete_queue(link, &old);
                }
                Ok(true)
            }
            // Refus du relais du contact pendant un remplacement volontaire : pas de retour en
            // arrière non plus (un relais menteur aurait pu garder l'annonce). L'ancienne file reste
            // relevée tant que l'annonce n'est pas déposée (`maintain`).
            Ok(false) if gone.is_none() => Ok(false),
            // File disparue (RT-13) et refus : la file du contact a disparu elle aussi. L'ancienne
            // file n'existe plus de toute façon : la nouvelle est détruite, l'annonce retirée, et la
            // perte est signalée par l'appelant.
            Ok(false) => {
                let Some(c) = self.contacts.get_mut(id) else {
                    return Ok(false);
                };
                c.upkeep.unsent.pop();
                if let Some(old) = gone {
                    let new = std::mem::replace(&mut c.recv, old);
                    let _ = delete_queue(link, &new);
                }
                Ok(false)
            }
            // L'annonce n'est jamais partie : retour à l'ancienne file.
            Err(e) => {
                let Some(c) = self.contacts.get_mut(id) else {
                    return Ok(false);
                };
                let old = match gone {
                    Some(old) => Some(old),
                    None => c.upkeep.retiring.take().map(|(q, _)| q),
                };
                if let Some(old) = old {
                    let new = std::mem::replace(&mut c.recv, old);
                    // Au mieux : une file restée orpheline expire d'elle-même (inactivité).
                    let _ = delete_queue(link, &new);
                }
                if matches!(e, Error::Network) {
                    Err(Error::Network)
                } else {
                    Ok(false)
                }
            }
        }
    }
}
