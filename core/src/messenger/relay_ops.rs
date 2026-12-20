//! Commandes élémentaires envoyées aux relais : créer ou supprimer une file, acquitter un blob, vérifier
//! une réponse.

use pm_proto::{Command, QueueLifetime, Response};

use crate::error::{Error, Result};
use crate::secrets::{AuthSeed, QueueKey};
use crate::wake::WakeRegistration;

use super::state::RecvQueue;
use super::{RelayAddress, RelayLink};

pub(crate) fn random_auth() -> Result<AuthSeed> {
    AuthSeed::random()
}

pub(crate) fn create_queue(
    link: &mut dyn RelayLink,
    relay: &RelayAddress,
    lifetime: QueueLifetime,
) -> Result<RecvQueue> {
    let auth = random_auth()?;
    let response = link.request(
        relay,
        Command::New {
            recipient_pub: auth.key().public(),
            lifetime,
        },
        Some(auth.key()),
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

pub(crate) fn delete_queue(link: &mut dyn RelayLink, q: &RecvQueue) -> Result<()> {
    expect_ok(link.request(
        &q.relay,
        Command::Del { recv_id: q.recv_id },
        Some(q.auth.key()),
    ))
}

pub(super) fn delete_wake(link: &mut dyn RelayLink, reg: &WakeRegistration) -> Result<()> {
    expect_ok(link.request(
        reg.address.relay(),
        Command::WakeDel {
            wake_id: reg.address.wake_id(),
        },
        Some(reg.owner.key()),
    ))
}

/// Acquitte un blob traité quand aucune relève de la même file ne suit : une relève qui ne sert qu'à
/// porter l'acquittement. Sa réponse est ignorée (un blob suivant sera rendu à nouveau plus tard).
pub(crate) fn acknowledge(
    link: &mut dyn RelayLink,
    queue: &RecvQueue,
    blob_id: pm_proto::BlobId,
) -> Result<()> {
    let command = Command::Recv {
        recv_id: queue.recv_id,
        ack: Some(blob_id),
    };
    match link.request(&queue.relay, command, Some(queue.auth.key()))? {
        Response::Msg { .. } | Response::Empty => Ok(()),
        _ => Err(Error::Relay),
    }
}

pub(crate) fn expect_ok(r: Result<Response>) -> Result<()> {
    match r? {
        Response::Ok => Ok(()),
        _ => Err(Error::Relay),
    }
}
