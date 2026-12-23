//! Relève des files, traitement des blobs reçus, acquittements et production des événements.

use pm_proto::{Command, RecvId, Response};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::handshake::{Handshake, is_handshake};
use crate::message::{AppMessage, Body};
use crate::queue::open_blob;
use crate::secrets::AuthSeed;
use crate::session::ContactId;

use super::relay_ops::acknowledge;
use super::state::{Incoming, SendQueue, Stage, Step};
use super::{Event, MAX_BLOBS_PER_POLL, MAX_INCOMING_ATTACHMENTS, Messenger, RelayLink};

impl Messenger {
    /// Nombre de pièces jointes en cours de réception (tous contacts confondus).
    pub fn incoming_attachments(&self) -> usize {
        self.contacts.values().map(|c| c.incoming.len()).sum()
    }

    /// Réassemblage strict : en-tête d'abord, puis blocs dans l'ordre, chacun à la longueur exacte
    /// attendue. Toute incohérence abandonne la pièce jointe, sans réponse (règles A3, A4).
    fn on_attachment_part(&mut self, id: &ContactId, message: AppMessage) -> Option<Event> {
        let c = self.contacts.get_mut(id)?;
        match message.body() {
            Body::Attachment(_) => {
                if c.incoming.iter().any(|i| i.header.id() == message.id()) {
                    return None;
                }
                if c.incoming.len() >= MAX_INCOMING_ATTACHMENTS {
                    c.incoming.remove(0);
                }
                c.incoming.push(Incoming::start(message)?);
                None
            }
            Body::Chunk {
                attachment,
                index,
                data,
            } => {
                let pos = c
                    .incoming
                    .iter()
                    .position(|i| i.header.id() == *attachment)?;
                let inc = c.incoming.get_mut(pos)?;
                match inc.push(*index, data) {
                    Some(true) => {}
                    Some(false) => return None,
                    None => {
                        c.incoming.remove(pos);
                        return None;
                    }
                }
                let done = c.incoming.remove(pos);
                Some(Event::Attachment {
                    contact: id.clone(),
                    header: done.header,
                    data: done.data,
                })
            }
            _ => None,
        }
    }

    /// Relève toutes les files : traite les poignées de main, renvoie les messages reçus, et détruit les
    /// invitations expirées. Les blobs illisibles (altérés, rejoués, inattendus) sont acquittés et
    /// ignorés.
    ///
    /// Relais injoignable en cours de relève : les événements déjà produits (messages déchiffrés,
    /// étapes de mise en relation) sont rendus quand même, la relève suivante reprendra ; l'erreur n'est
    /// renvoyée que si rien n'a été produit.
    pub fn poll(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        match self.poll_into(link, now, &mut events) {
            Err(e) if events.is_empty() => Err(e),
            _ => Ok(events),
        }
    }

    fn poll_into(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        self.expire_invitations(link, now);
        let ids: Vec<ContactId> = self.contacts.keys().cloned().collect();
        for id in ids {
            // Étape de poignée de main interrompue (réseau coupé) : reprise avant la relève.
            events.extend(self.advance(link, &id));
            // Un blob (même factice) dans la nouvelle file prouve que le contact a changé de file : file
            // d'où vient le dernier blob lu.
            let mut read_from: Option<RecvId> = None;
            // Blob traité, à acquitter par la relève suivante de la même file.
            let mut ack: Option<pm_proto::BlobId> = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(c) = self.contacts.get(&id) else {
                    break;
                };
                let response = link.request(
                    &c.recv.relay,
                    Command::Recv {
                        recv_id: c.recv.recv_id,
                        ack: ack.take(),
                    },
                    Some(c.recv.auth.key()),
                )?;
                let Response::Msg { blob_id, blob } = response else {
                    // « Refusé » à une relève signée de notre propre file : elle n'existe plus. On la
                    // remplace et on l'annonce par la file du contact (une tentative par lancement) ;
                    // sinon, la perte est signalée.
                    if response == Response::Err(pm_proto::ErrorCode::Refused) {
                        if !self.lost.contains(&id) {
                            let outcome = if self.restored.insert(id.clone()) {
                                self.restore_queue(link, &id)?
                            } else if link.creates_spares()
                                && self.contacts.get(&id).is_some_and(|c| c.upkeep.recv_lost)
                            {
                                // Remplacement en cours par une réserve du facteur (M7).
                                None
                            } else {
                                Some(false)
                            };
                            match outcome {
                                Some(true) => events.push(Event::QueueRestored {
                                    contact: id.clone(),
                                }),
                                Some(false) => {
                                    self.lost.insert(id.clone());
                                    events.push(Event::QueueLost {
                                        contact: id.clone(),
                                    });
                                }
                                None => {}
                            }
                        }
                    } else {
                        self.lost.remove(&id);
                    }
                    break;
                };
                self.lost.remove(&id);
                read_from = Some(c.recv.recv_id);
                let wire = open_blob(&c.recv.key, &c.recv.send_id, &blob);
                if let Ok(wire) = wire {
                    match self.process(link, &id, &wire, now, events) {
                        Ok(Some(ev)) => events.push(ev),
                        // Relais injoignable : le blob n'est pas acquitté, il sera relu (puis rejeté
                        // par libsignal comme doublon).
                        Err(Error::Network) => return Err(Error::Network),
                        // M1 : état non enregistré, blob non acquitté.
                        Err(Error::Storage) => return Err(Error::Storage),
                        Ok(None) | Err(_) => {}
                    }
                }
                // M1 : état et événements enregistrés avant que le blob soit acquitté.
                link.deliver(self, events)?;
                ack = Some(blob_id);
            }
            // Relève interrompue par la borne : le dernier blob traité est acquitté à part.
            if let (Some(blob_id), Some(c)) = (ack, self.contacts.get(&id)) {
                acknowledge(link, &c.recv, blob_id)?;
            }
            self.poll_direct(link, &id, now, events)?;
            self.flush_held(link, &id);
            let drained = self.poll_retiring(link, &id, now, events)?;
            // Seul un blob lu dans la file **actuelle** compte (pas celui qui annonçait le changement).
            let moved = self.contacts.get(&id).is_some_and(|c| {
                read_from == Some(c.recv.recv_id)
                    && !c.upkeep.retire_asked
                    && c.upkeep
                        .retiring
                        .as_ref()
                        .is_some_and(|(q, _)| q.recv_id != c.recv.recv_id)
            });
            if moved && drained {
                self.retire_old(link, &id);
            }
        }
        self.poll_groups(link, now, events)?;
        self.flush_all_unsent(link);
        // Après la relève : un contact dont un message attendait sur le relais n'est pas détruit.
        events.extend(self.expire_inactive(link, now));
        events.extend(self.maintain_wake(link, now));
        Ok(())
    }

    /// Relève l'ancienne file d'un contact pendant sa période de grâce (messages encore en route).
    /// Renvoie vrai si elle est vide (ou disparue).
    fn poll_retiring(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<bool> {
        let mut ack: Option<pm_proto::BlobId> = None;
        for _ in 0..MAX_BLOBS_PER_POLL {
            let Some((q, _)) = self
                .contacts
                .get(id)
                .and_then(|c| c.upkeep.retiring.as_ref())
            else {
                return Ok(true);
            };
            let command = Command::Recv {
                recv_id: q.recv_id,
                ack: ack.take(),
            };
            let response = link.request(&q.relay, command, Some(q.auth.key()))?;
            let Response::Msg { blob_id, blob } = response else {
                if response == Response::Err(pm_proto::ErrorCode::Refused) {
                    // Déjà disparue (ou détruite par le facteur) : rien de plus à attendre.
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.upkeep.retiring = None;
                        c.upkeep.retire_asked = false;
                    }
                }
                return Ok(true);
            };
            let wire = open_blob(&q.key, &q.send_id, &blob);
            if let Ok(wire) = wire {
                match self.process(link, id, &wire, now, events) {
                    Ok(Some(ev)) => events.push(ev),
                    Err(Error::Network) => return Err(Error::Network),
                    Err(Error::Storage) => return Err(Error::Storage),
                    Ok(None) | Err(_) => {}
                }
            }
            link.deliver(self, events)?;
            ack = Some(blob_id);
        }
        if let (Some(blob_id), Some((q, _))) = (
            ack,
            self.contacts
                .get(id)
                .and_then(|c| c.upkeep.retiring.as_ref()),
        ) {
            acknowledge(link, q, blob_id)?;
        }
        Ok(false)
    }

    /// Réception d'un réveil (push vide) : **une relève normale, rien d'autre** (règle A4). La charge
    /// utile du push n'est ni transmise ni lue ; un réveil factice donne une relève sans résultat.
    pub fn handle_wake(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<Vec<Event>> {
        self.poll(link, now)
    }

    /// Traite un message filaire reçu. Une erreur de transport est propagée ; un message illisible ou
    /// inattendu est ignoré (`Ok(None)`).
    pub(super) fn process(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        wire: &[u8],
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<Option<Event>> {
        // Une demande ne vaut que pour l'invitation dont elle vise les pré-clés : déplacée par le relais
        // dans la file d'une autre invitation (ou d'un contact établi), elle est ignorée sans rien
        // consommer ni alerter.
        let own = self.contacts.get(id).and_then(|c| c.bundle.as_ref());
        if self.client.targets_foreign_prekeys(wire, own) {
            return Ok(None);
        }
        let plain = match self.client.decrypt(id, wire) {
            Ok(plain) => plain,
            // Alerte locale uniquement : aucune action vers le réseau.
            Err(Error::IdentityChanged) => {
                // Mode direct : peut-être plus la même personne. Boîte fermée, envoi suspendu.
                self.close_direct(link, id, true)?;
                return Ok(Some(Event::IdentityChanged {
                    contact: id.clone(),
                }));
            }
            Err(_) => return Ok(None),
        };
        let plain = zeroize::Zeroizing::new(plain);
        let Some(c) = self.contacts.get_mut(id) else {
            return Ok(None);
        };
        // Signe de vie : tout message authentifié par la session du contact (y compris le bruit).
        c.last_seen = c.last_seen.max(now);
        c.warned = false;
        let mut stage = c.stage;
        if !is_handshake(&plain) {
            // Relecture indépendante, M5 : le contact n'écrit un message ordinaire qu'une fois la
            // poignée de main finie de son côté. Ce message, authentifié par sa session et déposé
            // avec la clé d'expéditeur que notre file a donc bien enregistrée, prouve l'étape dont la
            // confirmation nous manquait (« prêt » perdu, ou réponse du relais à notre « prêt »).
            if matches!(
                stage,
                Stage::AwaitingReady | Stage::Accepting | Stage::Finishing
            ) {
                c.step = None;
                c.stage = Stage::Ready;
                stage = Stage::Ready;
                // M1 : l'étape franchie est enregistrée avant l'acquittement du blob.
                link.checkpoint(self)?;
                self.open_timer(link, id);
                events.push(Event::ContactConnected {
                    contact: id.clone(),
                });
            }
            if stage != Stage::Ready {
                return Ok(None);
            }
            let Ok(message) = AppMessage::decode(&plain) else {
                return Ok(None);
            };
            return Ok(match message.body() {
                Body::Noise => None,
                // Adresse de réveil du contact : conservée, rien d'autre (A4). Elle ne servira qu'après
                // nos propres dépôts chez lui.
                Body::WakeAddress(address) => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.wake = Some(address.clone());
                    }
                    None
                }
                Body::WakeClear => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.wake = None;
                    }
                    None
                }
                // Clé de groupe partagée par le contact : validée et conservée, rien d'autre (A4).
                Body::GroupKey(bytes) => self.groups.on_key_package(id, bytes),
                // N'a de sens que dans un groupe : ignorée dans une conversation.
                Body::GroupBox { .. } => None,
                // Présentation (B1) : liste locale seulement, aucun envoi ni création de file (A4).
                Body::IntroPropose { .. } | Body::IntroReply { .. } | Body::IntroForward { .. } => {
                    self.on_introduction(id, message.body(), now)
                }
                Body::Attachment(_) | Body::Chunk { .. } => self.on_attachment_part(id, message),
                // Étape de protocole prévue (PROTOCOL §6) : ne modifie que le réglage local de cette
                // conversation, toujours visible par l'utilisateur dans l'historique.
                Body::SetEphemeral { seconds } => {
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.ephemeral = *seconds;
                        c.timer_open = false;
                    }
                    Some(Event::Message {
                        contact: id.clone(),
                        message,
                    })
                }
                // Durée par défaut du contact, proposée à l'établissement : prise en compte une seule
                // fois, et jamais après un réglage explicite. La plus courte durée non nulle l'emporte ;
                // rien n'est envoyé en réponse (A4). Un changement apparaît dans l'historique comme un
                // réglage ordinaire.
                Body::ProposeEphemeral { seconds } => {
                    let c = self.contacts.get_mut(id).filter(|c| c.timer_open);
                    let changed = c.and_then(|c| {
                        c.timer_open = false;
                        let merged = match (c.ephemeral, *seconds) {
                            (0, other) | (other, 0) => other,
                            (ours, theirs) => ours.min(theirs),
                        };
                        (merged != c.ephemeral).then(|| {
                            c.ephemeral = merged;
                            merged
                        })
                    });
                    changed
                        .and_then(|seconds| {
                            AppMessage::new(message.id(), None, 0, Body::SetEphemeral { seconds })
                                .ok()
                        })
                        .map(|message| Event::Message {
                            contact: id.clone(),
                            message,
                        })
                }
                _ => Some(Event::Message {
                    contact: id.clone(),
                    message,
                }),
            });
        }
        let Ok(hs) = Handshake::decode(&plain) else {
            return Ok(None);
        };
        match (stage, hs) {
            (
                Stage::Invited { .. },
                Handshake::Request {
                    relay,
                    send_id,
                    queue_key,
                    sender_pub,
                },
            ) => self.on_request(link, id, relay, send_id, queue_key, sender_pub),
            // L'acceptation prouve que notre demande est arrivée, même si son dépôt n'avait pas été
            // confirmé (`Requesting`).
            (Stage::AwaitingAccept | Stage::Requesting, Handshake::Accept { sender_pub }) => {
                let wire = Zeroizing::new(self.client.encrypt(id, &Handshake::Ready.encode()?)?);
                if let Some(c) = self.contacts.get_mut(id) {
                    c.stage = Stage::Finishing;
                    c.step = Some(Step {
                        register: Some(sender_pub),
                        wire,
                    });
                }
                // L'étape est enregistrée avant que le message reçu soit acquitté : une coupure ou un
                // arrêt brutal ne la perd pas.
                link.checkpoint(self)?;
                Ok(self.advance(link, id))
            }
            // Le contact a remplacé sa file de réception disparue (RT-13) : nos envois y vont
            // désormais. Seulement une conversation établie, et par la session authentifiée.
            (
                Stage::Ready,
                Handshake::Move {
                    relay,
                    send_id,
                    queue_key,
                    sender_seed,
                    seq,
                },
            ) => {
                // Relecture indépendante, M2 : l'identifiant annoncé ne doit pas être celui d'une
                // autre de nos files d'envoi (le facteur refuserait toute la table).
                if self.send_id_taken(&send_id, id) {
                    return Ok(None);
                }
                // Relecture indépendante, G6 : une annonce plus ancienne que la dernière suivie
                // (livrée en retard par le relais) désigne une file peut-être détruite : ignorée.
                let old = match self.contacts.get_mut(id) {
                    Some(c) if seq > c.upkeep.move_seen => {
                        c.upkeep.move_seen = seq;
                        c.send.replace(SendQueue {
                            relay,
                            send_id,
                            auth: AuthSeed::from_bytes(&sender_seed),
                            key: queue_key,
                        })
                    }
                    _ => return Ok(None),
                };
                if let Some(old) = old {
                    self.reseal_pending(link, id, &old);
                }
                // Relecture indépendante, M1 : la nouvelle file d'envoi est enregistrée avant que
                // l'annonce soit acquittée (sinon un arrêt brutal ferait écrire dans l'ancienne file,
                // que le contact détruit à la fin du délai de grâce).
                link.checkpoint(self)?;
                Ok(None)
            }
            // Mode direct : annonce retenue (A4 : aucune réponse), l'utilisateur décide.
            (
                stage,
                Handshake::Direct {
                    relay,
                    send_id,
                    queue_key,
                    sender_seed,
                    seq,
                },
            ) if super::direct::acceptable(stage, &relay) => {
                let queue = SendQueue {
                    relay,
                    send_id,
                    auth: AuthSeed::from_bytes(&sender_seed),
                    key: queue_key,
                };
                self.on_direct(link, id, queue, seq)
            }
            (Stage::Ready, Handshake::DirectStop { seq }) => self.on_direct_stop(link, id, seq),
            // Le contact demande que nous changions notre file pour lui (« renouveler toutes mes
            // files », après saisie de son téléphone). Étape de protocole prévue, par la session
            // authentifiée, au plus une fois par jour et par contact.
            (Stage::Ready, Handshake::Renew) => {
                let served = self
                    .contacts
                    .get(id)
                    .map_or(u64::MAX, |c| c.upkeep.renew_served);
                let allowed = served == 0
                    || now >= served.saturating_add(crate::courier::RENEW_MIN_INTERVAL_SECS);
                if allowed {
                    // Relecture indépendante, M3 : la limite compte les tentatives. Un contact dont
                    // la file refuse nos dépôts ne nous fait pas créer une file par demande.
                    if let Some(c) = self.contacts.get_mut(id) {
                        c.upkeep.renew_served = now.max(1);
                    }
                    // Avec le facteur, la nouvelle file est une réserve urgente créée par lui à un
                    // instant qui lui est propre (relecture indépendante, M7) ; sinon, tout de suite.
                    if link.creates_spares() {
                        if self.request_urgent_spare(id) {
                            link.checkpoint(self)?;
                        }
                    } else {
                        let _ = self.replace_recv(link, id, Some(now));
                    }
                }
                Ok(None)
            }
            // « Prêt » prouve que notre acceptation est arrivée, même non confirmée (`Accepting`) ; il
            // est signé par la clé d'expéditeur du contact, donc notre `KEY` est passé lui aussi.
            (Stage::AwaitingReady | Stage::Accepting, Handshake::Ready) => {
                if let Some(c) = self.contacts.get_mut(id) {
                    c.step = None;
                }
                self.set_stage(id, Stage::Ready);
                // M1 : conversation établie, enregistrée avant l'acquittement du « prêt ».
                link.checkpoint(self)?;
                self.open_timer(link, id);
                Ok(Some(Event::ContactConnected {
                    contact: id.clone(),
                }))
            }
            _ => Ok(None),
        }
    }
}
