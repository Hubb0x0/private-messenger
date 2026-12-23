//! Invitation, acceptation et poignée de main (demande, acceptation, « prêt »), avec sa reprise après une
//! interruption.

use pm_proto::{Command, Response, SendId};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::handshake::Handshake;
use crate::invitation::{INVITATION_TTL_SECS, Invitation};
use crate::queue::seal_blob;
use crate::secrets::{AuthSeed, QueueKey};
use crate::session::ContactId;

use super::relay_ops::{create_queue, delete_queue, expect_ok, random_auth};
use super::state::{Contact, RecvQueue, SendQueue, Stage, Step, Unconfirmed, Upkeep};
use super::{Event, MAX_NAME_LEN, Messenger, RelayAddress, RelayLink};

impl Messenger {
    /// Crée une file d'invitation sur `relay` et renvoie l'invitation à usage unique, valable
    /// [`INVITATION_TTL_SECS`] à partir de `now` (secondes Unix).
    pub fn create_invitation(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        now: u64,
    ) -> Result<Invitation> {
        Ok(self.invite_as(link, relay, now, "", None)?.1)
    }

    /// Invitation dont le futur contact reçoit d'avance un nom et, pour une présentation (B1), le nom
    /// de la personne qui présente.
    pub(super) fn invite_as(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        now: u64,
        name: &str,
        introduced_by: Option<String>,
    ) -> Result<(ContactId, Invitation)> {
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Malformed);
        }
        let recv = create_queue(link, relay, self.queue_lifetime)?;
        let expires_at = now.saturating_add(INVITATION_TTL_SECS);
        let bundle = self.client.prekey_bundle()?;
        let invitation = Invitation::new(
            expires_at,
            relay.clone(),
            recv.send_id,
            recv.key.clone(),
            bundle.clone(),
        )?;
        let contact = ContactId::random()?;
        self.contacts.insert(
            contact.clone(),
            Contact {
                name: name.to_owned(),
                bundle: Some(bundle),
                stage: Stage::Invited { expires_at },
                recv,
                send: None,
                incoming: Vec::new(),
                ephemeral: 0,
                timer_open: false,
                last_seen: now,
                warned: false,
                wake: None,
                wake_told: None,
                upkeep: Upkeep::new(now),
                fast: false,
                introduced_by,
                direct: super::direct::Direct::default(),
                step: None,
            },
        );
        Ok((contact, invitation))
    }

    /// Accepte une invitation : crée la file de réponse sur `my_relay` et envoie la demande. Si
    /// `my_relay` est le relais de l'invitation et que la liste des relais en offre un autre, la file de
    /// réponse est créée sur cet autre relais (les deux sens sur des relais différents, RT-17).
    pub fn accept_invitation(
        &mut self,
        link: &mut dyn RelayLink,
        invitation: &Invitation,
        my_relay: &RelayAddress,
        name: &str,
        now: u64,
    ) -> Result<ContactId> {
        if now >= invitation.expires_at() {
            return Err(Error::Expired);
        }
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Malformed);
        }
        let contact = ContactId::random()?;
        self.client.start_session(&contact, invitation.bundle())?;
        // Règle C11 : la session doit être ouverte avec l'identité annoncée par l'invitation.
        let pinned = self.client.identity_fingerprint(&contact);
        if !matches!(pinned, Ok(fp) if fp == *invitation.identity_fingerprint()) {
            let _ = self.client.forget(&contact);
            return Err(Error::IdentityMismatch);
        }
        let other = (my_relay == invitation.relay())
            .then(|| self.pick_relay(invitation.relay()))
            .flatten();
        let my_relay = other.as_ref().unwrap_or(my_relay);
        let result = self.send_request(link, &contact, invitation, my_relay);
        match result {
            Ok(recv) => {
                let send = SendQueue {
                    relay: invitation.relay().clone(),
                    send_id: *invitation.send_id(),
                    auth: recv.1,
                    key: invitation.queue_key().clone(),
                };
                // Dépôt non confirmé (réseau coupé) : la demande est gardée et redéposée à la relève.
                let (stage, step) = match recv.2 {
                    None => (Stage::AwaitingAccept, None),
                    Some(wire) => (
                        Stage::Requesting,
                        Some(Step {
                            register: None,
                            wire,
                        }),
                    ),
                };
                self.contacts.insert(
                    contact.clone(),
                    Contact {
                        name: name.to_owned(),
                        bundle: None,
                        stage,
                        recv: recv.0,
                        send: Some(send),
                        incoming: Vec::new(),
                        ephemeral: 0,
                        timer_open: false,
                        last_seen: now,
                        warned: false,
                        wake: None,
                        wake_told: None,
                        upkeep: Upkeep::new(now),
                        step,
                        fast: false,
                        introduced_by: None,
                        direct: super::direct::Direct::default(),
                    },
                );
                Ok(contact)
            }
            Err(e) => {
                let _ = self.client.forget(&contact);
                Err(e)
            }
        }
    }

    fn send_request(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        invitation: &Invitation,
        my_relay: &RelayAddress,
    ) -> Result<(RecvQueue, AuthSeed, Unconfirmed)> {
        let recv = create_queue(link, my_relay, self.queue_lifetime)?;
        let sender = random_auth()?;
        let request = Handshake::Request {
            relay: my_relay.clone(),
            send_id: recv.send_id,
            queue_key: recv.key.clone(),
            sender_pub: sender.key().public(),
        };
        let wire = Zeroizing::new(self.client.encrypt(contact, &request.encode()?)?);
        let blob = seal_blob(invitation.queue_key(), invitation.send_id(), &wire)?;
        let sent = link.request(
            invitation.relay(),
            Command::Send {
                send_id: *invitation.send_id(),
                blob,
            },
            None,
        );
        match sent {
            Ok(Response::Ok) => Ok((recv, sender, None)),
            // Réseau coupé : on ne sait pas si la demande est arrivée. Elle est gardée pour être
            // redéposée (le relais n'accepte qu'un dépôt non signé : pas de doublon possible).
            Err(Error::Network) => Ok((recv, sender, Some(wire))),
            other => {
                // Invitation déjà utilisée ou file détruite : on détruit la file de réponse.
                let _ = delete_queue(link, &recv);
                match other {
                    Err(e) => Err(e),
                    Ok(_) => Err(Error::Relay),
                }
            }
        }
    }

    pub(super) fn on_request(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        relay: RelayAddress,
        send_id: SendId,
        queue_key: QueueKey,
        sender_pub: [u8; pm_proto::PUB_LEN],
    ) -> Result<Option<Event>> {
        if self.send_id_taken(&send_id, id) {
            return Ok(None);
        }
        let sender = random_auth()?;
        let accept = Handshake::Accept {
            sender_pub: sender.key().public(),
        };
        let wire = Zeroizing::new(self.client.encrypt(id, &accept.encode()?)?);
        if let Some(c) = self.contacts.get_mut(id) {
            c.send = Some(SendQueue {
                relay,
                send_id,
                auth: sender,
                key: queue_key,
            });
            c.stage = Stage::Accepting;
            // Pré-clés consommées et effacées par le client lors du déchiffrement de la demande.
            c.bundle = None;
            c.step = Some(Step {
                register: Some(sender_pub),
                wire,
            });
        }
        // L'étape est enregistrée avant que la demande soit acquittée (voir `advance`).
        link.checkpoint(self)?;
        Ok(self.advance(link, id))
    }

    /// Poursuit l'étape de poignée de main en attente de ce contact, s'il y en a une : enregistre la clé
    /// d'expéditeur du contact sur notre file (`KEY`, sans effet si elle l'est déjà), puis dépose le
    /// message déjà chiffré dans sa file. Relais injoignable : rien ne change, la relève suivante
    /// réessaiera. Rien d'autre que ces deux commandes prévues n'est émis.
    pub(super) fn advance(&mut self, link: &mut dyn RelayLink, id: &ContactId) -> Option<Event> {
        let c = self.contacts.get(id)?;
        let stage = c.stage;
        let register = c.step.as_ref()?.register;
        if let Some(sender_pub) = register {
            self.register_sender(link, id, sender_pub).ok()?;
            self.contacts.get_mut(id)?.step.as_mut()?.register = None;
        }
        let c = self.contacts.get(id)?;
        let (send, step) = (c.send.as_ref()?, c.step.as_ref()?);
        let blob = seal_blob(&send.key, &send.send_id, &step.wire).ok()?;
        // Demande et acceptation : unique dépôt non signé de la file. « Prêt » : dépôt signé ordinaire.
        let signed = stage == Stage::Finishing;
        let command = Command::Send {
            send_id: send.send_id,
            blob,
        };
        let response = link.request(&send.relay, command, signed.then(|| send.auth.key()));
        let confirmed = match response {
            Ok(Response::Ok) => true,
            // Dépôt non signé refusé : la file a déjà reçu son unique dépôt non signé. C'est le nôtre,
            // dont la réponse s'était perdue ; ou bien l'invitation a servi à quelqu'un d'autre, et
            // l'attente restera sans suite (aucune clé n'est exposée, rien d'autre n'est envoyé).
            Ok(Response::Err(pm_proto::ErrorCode::Refused)) => !signed,
            _ => false,
        };
        if !confirmed {
            return None;
        }
        let c = self.contacts.get_mut(id)?;
        c.step = None;
        match stage {
            Stage::Requesting => {
                c.stage = Stage::AwaitingAccept;
                None
            }
            Stage::Accepting => {
                c.stage = Stage::AwaitingReady;
                Some(Event::ContactRequested {
                    contact: id.clone(),
                })
            }
            Stage::Finishing => {
                c.stage = Stage::Ready;
                self.open_timer(link, id);
                Some(Event::ContactConnected {
                    contact: id.clone(),
                })
            }
            _ => None,
        }
    }

    fn register_sender(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        sender_pub: [u8; pm_proto::PUB_LEN],
    ) -> Result<()> {
        let c = self.contacts.get(id).ok_or(Error::NotFound)?;
        expect_ok(link.request(
            &c.recv.relay,
            Command::Key {
                recv_id: c.recv.recv_id,
                sender_pub,
            },
            Some(c.recv.auth.key()),
        ))
    }
}
