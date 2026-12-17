//! Contacts reliés par des files unidirectionnelles (modèle SimpleX, PROTOCOL.md §4).
//!
//! Chaque contact utilise **deux files distinctes**, une par sens, éventuellement sur deux relais
//! différents. Chaque file a sa propre clé de destinataire, sa propre clé d'expéditeur et sa propre clé de
//! chiffrement : un relais ne peut relier ni deux files d'un même utilisateur, ni les deux sens d'une
//! conversation.
//!
//! Poignée de main (A invite, B accepte) :
//!
//! 1. A crée la file `QA`, génère un bundle libsignal et publie l'invitation (QR ou lien).
//! 2. B vérifie l'expiration, ouvre la session libsignal, crée sa file `QB`, génère sa clé d'envoi `sB`
//!    pour `QA`, puis dépose dans `QA` (dépôt non signé unique) une **demande** chiffrée contenant
//!    l'adresse de `QB`, sa clé de file et la partie publique de `sB`.
//! 3. A enregistre `sB` sur `QA` (commande KEY), génère `sA` pour `QB` et dépose dans `QB` (dépôt non
//!    signé unique) une **acceptation** contenant la partie publique de `sA`.
//! 4. B enregistre `sA` sur `QB` et dépose dans `QA`, signé par `sB`, le message **prêt**.
//!
//! Dès lors, chaque dépôt est signé par la clé d'expéditeur enregistrée : personne d'autre ne peut
//! écrire dans ces files. Ce module ne fait aucune entrée/sortie réseau : il passe par [`RelayLink`],
//! implémenté par la couche transport (Tor, tâche 11).

use std::collections::HashMap;

use pm_proto::{AuthKey, Command, RecvId, Response, SendId};
use rand::TryRngCore;
use rand::rngs::OsRng;

use crate::error::{Error, Result};
use crate::handshake::{Handshake, is_handshake};
use crate::invitation::{INVITATION_TTL_SECS, Invitation};
use crate::message::{AppMessage, Body};
use crate::queue::{QueueKey, open_blob, seal_blob};
use crate::session::{Client, ContactId};

/// Longueur maximale d'une adresse de relais.
pub const MAX_RELAY_ADDRESS_LEN: usize = 255;
/// Nombre maximal de blobs relevés par file et par appel à [`Messenger::poll`].
pub const MAX_BLOBS_PER_POLL: usize = 256;
/// Longueur maximale d'un nom local de contact (octets UTF-8).
pub const MAX_NAME_LEN: usize = 256;

/// Adresse d'un relais (`hôte:port`, hôte typiquement en `.onion`). Caractères autorisés :
/// `a-z`, `0-9`, `.`, `-`, `:` ; longueur 1 à 255.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RelayAddress(String);

impl RelayAddress {
    /// Valide une adresse.
    pub fn new(s: &str) -> Result<Self> {
        let ok = !s.is_empty()
            && s.len() <= MAX_RELAY_ADDRESS_LEN
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-:".contains(&b));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(Error::Malformed)
        }
    }

    /// Adresse textuelle.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RelayAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Le choix des relais est une métadonnée : jamais dans une sortie de débogage.
        f.write_str("RelayAddress(<masqué>)")
    }
}

/// Lien vers les relais, fourni par la couche transport.
pub trait RelayLink {
    /// Envoie une commande au relais et renvoie sa réponse. L'implémentation obtient le nonce de session
    /// du relais et signe la commande avec `key` (ou l'envoie non signée si `key` vaut `None`).
    /// Une erreur de transport doit être [`Error::Network`].
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response>;
}

/// Événement produit par [`Messenger::poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Quelqu'un a accepté une de nos invitations (la poignée de main se poursuit).
    ContactRequested {
        /// Nouveau contact.
        contact: ContactId,
    },
    /// La poignée de main est terminée : on peut écrire au contact.
    ContactConnected {
        /// Contact.
        contact: ContactId,
    },
    /// Message reçu.
    Message {
        /// Expéditeur.
        contact: ContactId,
        /// Message.
        message: AppMessage,
    },
}

/// File dont on est le destinataire.
struct RecvQueue {
    relay: RelayAddress,
    recv_id: RecvId,
    send_id: SendId,
    auth: AuthKey,
    key: QueueKey,
}

/// File dont on est l'expéditeur.
struct SendQueue {
    relay: RelayAddress,
    send_id: SendId,
    auth: AuthKey,
    key: QueueKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Invitation publiée, en attente d'une demande (côté invitant).
    Invited { expires_at: u64 },
    /// Demande envoyée, en attente de l'acceptation (côté invité).
    AwaitingAccept,
    /// Acceptation envoyée, en attente du message « prêt » (côté invitant).
    AwaitingReady,
    /// Conversation établie.
    Ready,
}

struct Contact {
    name: String,
    stage: Stage,
    recv: RecvQueue,
    send: Option<SendQueue>,
}

/// Messagerie : session libsignal, contacts et leurs files.
pub struct Messenger {
    client: Client,
    contacts: HashMap<ContactId, Contact>,
}

impl std::fmt::Debug for Messenger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Messenger(<masqué>)")
    }
}

impl Messenger {
    /// Crée une messagerie pour l'identité donnée.
    pub fn new(identity: libsignal_protocol::IdentityKeyPair) -> Result<Self> {
        Ok(Self {
            client: Client::new(identity)?,
            contacts: HashMap::new(),
        })
    }

    /// Client libsignal (numéros de sécurité, vérification, changements de clé).
    pub fn client_mut(&mut self) -> &mut Client {
        &mut self.client
    }

    /// Contacts connus (hors invitations en attente).
    pub fn contacts(&self) -> Vec<ContactId> {
        self.contacts
            .iter()
            .filter(|(_, c)| !matches!(c.stage, Stage::Invited { .. }))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Nombre d'invitations en attente.
    pub fn pending_invitations(&self) -> usize {
        self.contacts
            .values()
            .filter(|c| matches!(c.stage, Stage::Invited { .. }))
            .count()
    }

    /// Nom local d'un contact (jamais transmis).
    pub fn name(&self, contact: &ContactId) -> Result<&str> {
        Ok(&self.known(contact)?.name)
    }

    /// Change le nom local d'un contact (stocké uniquement sur l'appareil).
    pub fn set_name(&mut self, contact: &ContactId, name: &str) -> Result<()> {
        if name.len() > MAX_NAME_LEN {
            return Err(Error::Malformed);
        }
        self.known(contact)?;
        if let Some(c) = self.contacts.get_mut(contact) {
            c.name = name.to_owned();
        }
        Ok(())
    }

    /// Crée une file d'invitation sur `relay` et renvoie l'invitation à usage unique, valable
    /// [`INVITATION_TTL_SECS`] à partir de `now` (secondes Unix).
    pub fn create_invitation(
        &mut self,
        link: &mut dyn RelayLink,
        relay: &RelayAddress,
        now: u64,
    ) -> Result<Invitation> {
        let recv = create_queue(link, relay)?;
        let expires_at = now.saturating_add(INVITATION_TTL_SECS);
        let invitation = Invitation::new(
            expires_at,
            relay.clone(),
            recv.send_id,
            recv.key.clone(),
            &self.client.prekey_bundle()?,
        )?;
        self.contacts.insert(
            ContactId::random()?,
            Contact {
                name: String::new(),
                stage: Stage::Invited { expires_at },
                recv,
                send: None,
            },
        );
        Ok(invitation)
    }

    /// Accepte une invitation : crée la file de réponse sur `my_relay` et envoie la demande.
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
        self.client.start_session(&contact, &invitation.bundle()?)?;
        let result = self.send_request(link, &contact, invitation, my_relay);
        match result {
            Ok(recv) => {
                let send = SendQueue {
                    relay: invitation.relay().clone(),
                    send_id: *invitation.send_id(),
                    auth: recv.1,
                    key: invitation.queue_key().clone(),
                };
                self.contacts.insert(
                    contact.clone(),
                    Contact {
                        name: name.to_owned(),
                        stage: Stage::AwaitingAccept,
                        recv: recv.0,
                        send: Some(send),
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
    ) -> Result<(RecvQueue, AuthKey)> {
        let recv = create_queue(link, my_relay)?;
        let sender = random_auth()?;
        let request = Handshake::Request {
            relay: my_relay.clone(),
            send_id: recv.send_id,
            queue_key: recv.key.clone(),
            sender_pub: sender.public(),
        };
        let wire = self.client.encrypt(contact, &request.encode()?)?;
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
            Ok(Response::Ok) => Ok((recv, sender)),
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

    /// Envoie un message applicatif à un contact connecté.
    pub fn send(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        message: &AppMessage,
    ) -> Result<()> {
        let c = self.contacts.get(contact).ok_or(Error::NotFound)?;
        if c.stage != Stage::Ready {
            return Err(Error::NotReady);
        }
        let plain = message.encode()?;
        self.send_plain(link, contact, &plain)
    }

    fn send_plain(
        &mut self,
        link: &mut dyn RelayLink,
        contact: &ContactId,
        plain: &[u8],
    ) -> Result<()> {
        let wire = self.client.encrypt(contact, plain)?;
        let send = self
            .contacts
            .get(contact)
            .and_then(|c| c.send.as_ref())
            .ok_or(Error::NotReady)?;
        let blob = seal_blob(&send.key, &send.send_id, &wire)?;
        expect_ok(link.request(
            &send.relay,
            Command::Send {
                send_id: send.send_id,
                blob,
            },
            Some(&send.auth),
        ))
    }

    /// Supprime un contact : sa file de réception est détruite sur le relais, sa session et ses clés
    /// sont oubliées localement (même si le relais est injoignable ; l'erreur est alors renvoyée).
    pub fn delete_contact(&mut self, link: &mut dyn RelayLink, contact: &ContactId) -> Result<()> {
        let c = self.contacts.remove(contact).ok_or(Error::NotFound)?;
        let deleted = delete_queue(link, &c.recv);
        self.client.forget(contact)?;
        deleted
    }

    /// Relève toutes les files : traite les poignées de main, renvoie les messages reçus, et détruit les
    /// invitations expirées. Les blobs illisibles (altérés, rejoués, inattendus) sont acquittés et
    /// ignorés.
    pub fn poll(&mut self, link: &mut dyn RelayLink, now: u64) -> Result<Vec<Event>> {
        self.expire_invitations(link, now);
        let mut events = Vec::new();
        let ids: Vec<ContactId> = self.contacts.keys().cloned().collect();
        for id in ids {
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(c) = self.contacts.get(&id) else {
                    break;
                };
                let response = link.request(
                    &c.recv.relay,
                    Command::Recv {
                        recv_id: c.recv.recv_id,
                    },
                    Some(&c.recv.auth),
                )?;
                let Response::Msg { blob_id, blob } = response else {
                    break;
                };
                let wire = open_blob(&c.recv.key, &c.recv.send_id, &blob);
                let ack = Command::Ack {
                    recv_id: c.recv.recv_id,
                    blob_id,
                };
                let relay = c.recv.relay.clone();
                if let Ok(wire) = wire {
                    match self.process(link, &id, &wire) {
                        Ok(Some(ev)) => events.push(ev),
                        // Relais injoignable : le blob n'est pas acquitté, il sera relu (puis rejeté
                        // par libsignal comme doublon).
                        Err(Error::Network) => return Err(Error::Network),
                        Ok(None) | Err(_) => {}
                    }
                }
                let Some(c) = self.contacts.get(&id) else {
                    break;
                };
                expect_ok(link.request(&relay, ack, Some(&c.recv.auth)))?;
            }
        }
        Ok(events)
    }

    fn expire_invitations(&mut self, link: &mut dyn RelayLink, now: u64) {
        let expired: Vec<ContactId> = self
            .contacts
            .iter()
            .filter(|(_, c)| matches!(c.stage, Stage::Invited { expires_at } if now >= expires_at))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(c) = self.contacts.remove(&id) {
                // Au pire, la file expirera d'elle-même côté relais (inactivité).
                let _ = delete_queue(link, &c.recv);
            }
        }
    }

    /// Traite un message filaire reçu. Une erreur de transport est propagée ; un message illisible ou
    /// inattendu est ignoré (`Ok(None)`).
    fn process(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        wire: &[u8],
    ) -> Result<Option<Event>> {
        let Ok(plain) = self.client.decrypt(id, wire) else {
            return Ok(None);
        };
        let plain = zeroize::Zeroizing::new(plain);
        let Some(stage) = self.contacts.get(id).map(|c| c.stage) else {
            return Ok(None);
        };
        if !is_handshake(&plain) {
            if stage != Stage::Ready {
                return Ok(None);
            }
            return Ok(match AppMessage::decode(&plain) {
                Ok(m) if *m.body() == Body::Noise => None,
                Ok(message) => Some(Event::Message {
                    contact: id.clone(),
                    message,
                }),
                Err(_) => None,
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
            (Stage::AwaitingAccept, Handshake::Accept { sender_pub }) => {
                self.register_sender(link, id, sender_pub)?;
                self.set_stage(id, Stage::Ready);
                self.send_plain(link, id, &Handshake::Ready.encode()?)?;
                Ok(Some(Event::ContactConnected {
                    contact: id.clone(),
                }))
            }
            (Stage::AwaitingReady, Handshake::Ready) => {
                self.set_stage(id, Stage::Ready);
                Ok(Some(Event::ContactConnected {
                    contact: id.clone(),
                }))
            }
            _ => Ok(None),
        }
    }

    fn on_request(
        &mut self,
        link: &mut dyn RelayLink,
        id: &ContactId,
        relay: RelayAddress,
        send_id: SendId,
        queue_key: QueueKey,
        sender_pub: [u8; pm_proto::PUB_LEN],
    ) -> Result<Option<Event>> {
        self.register_sender(link, id, sender_pub)?;
        let sender = random_auth()?;
        let accept = Handshake::Accept {
            sender_pub: sender.public(),
        };
        let wire = self.client.encrypt(id, &accept.encode()?)?;
        let blob = seal_blob(&queue_key, &send_id, &wire)?;
        // Premier dépôt dans la file de réponse : non signé (la clé n'y est pas encore enregistrée).
        expect_ok(link.request(&relay, Command::Send { send_id, blob }, None))?;
        if let Some(c) = self.contacts.get_mut(id) {
            c.send = Some(SendQueue {
                relay,
                send_id,
                auth: sender,
                key: queue_key,
            });
            c.stage = Stage::AwaitingReady;
        }
        Ok(Some(Event::ContactRequested {
            contact: id.clone(),
        }))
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
            Some(&c.recv.auth),
        ))
    }

    fn set_stage(&mut self, id: &ContactId, stage: Stage) {
        if let Some(c) = self.contacts.get_mut(id) {
            c.stage = stage;
        }
    }

    fn known(&self, contact: &ContactId) -> Result<&Contact> {
        match self.contacts.get(contact) {
            Some(c) if !matches!(c.stage, Stage::Invited { .. }) => Ok(c),
            _ => Err(Error::NotFound),
        }
    }
}

fn random_auth() -> Result<AuthKey> {
    let mut secret = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut secret)
        .map_err(|_| Error::Crypto)?;
    // `from_bytes` efface la copie reçue.
    Ok(AuthKey::from_bytes(secret))
}

fn create_queue(link: &mut dyn RelayLink, relay: &RelayAddress) -> Result<RecvQueue> {
    let auth = random_auth()?;
    let response = link.request(
        relay,
        Command::New {
            recipient_pub: auth.public(),
        },
        Some(&auth),
    )?;
    let Response::Ids { recv_id, send_id } = response else {
        return Err(Error::Relay);
    };
    Ok(RecvQueue {
        relay: relay.clone(),
        recv_id,
        send_id,
        auth,
        key: QueueKey::random()?,
    })
}

fn delete_queue(link: &mut dyn RelayLink, q: &RecvQueue) -> Result<()> {
    expect_ok(link.request(&q.relay, Command::Del { recv_id: q.recv_id }, Some(&q.auth)))
}

fn expect_ok(r: Result<Response>) -> Result<()> {
    match r? {
        Response::Ok => Ok(()),
        _ => Err(Error::Relay),
    }
}
