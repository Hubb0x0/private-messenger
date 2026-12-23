//! Transport des groupes : boîtes (files) par membre, graines et clés d'envoi par époque, dépôts vers les
//! membres, relève des boîtes et messages arrivés en avance.

use crate::mls_storage::MlsProvider;
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{LeafNodeIndex, MlsGroup};
use openmls_traits::OpenMlsProvider;
use pm_proto::{AuthKey, Command, Response, SendId};
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::message::{AppMessage, Body};
use crate::messenger::{
    Event, MAX_BLOBS_PER_POLL, Messenger, RecvQueue, RelayAddress, RelayLink, Spare, create_queue,
    delete_queue, expect_ok, random_auth,
};
use crate::queue::{open_blob, seal_blob};

use super::card::{MemberCard, member_cards};
use super::frames::{Reassembly, parse_frame, split_frames};
use super::membership::{allowed_in_group, try_welcome};
use super::state::{GroupState, Outgoing, Retiring};
use super::{
    GroupId, INBOX_SENDER_LABEL, MAX_DEPOSIT_TRIES, MAX_EARLY, MAX_FRAMES, MAX_OUTBOX,
    MAX_WAITING_DEPOSITS, MLS_OVERHEAD, REANNOUNCE_SECS, SEED_LEN,
};

/// Graine d'envoi de la boîte `send_id` pour l'époque courante du groupe : exporteur MLS (RFC 9420
/// §8.5), connu des seuls membres de cette époque. Chaque membre enregistre la clé publique qui en dérive
/// sur sa boîte à chaque changement d'époque ; un membre retiré ne connaît pas l'exporteur des époques
/// suivantes et ne peut donc plus déposer (red team RT-12). La graine de la carte ne sert qu'au Welcome.
pub(super) fn epoch_seed(
    mls: &MlsGroup,
    provider: &MlsProvider,
    send_id: &SendId,
) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    let secret = Zeroizing::new(
        mls.export_secret(
            provider.crypto(),
            INBOX_SENDER_LABEL,
            send_id.as_bytes(),
            SEED_LEN,
        )
        .map_err(|_| Error::Crypto)?,
    );
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(secret.get(..SEED_LEN).ok_or(Error::Crypto)?);
    Ok(seed)
}

/// Enregistre sur sa propre boîte la clé d'envoi de l'époque courante, si ce n'est pas déjà fait.
/// Sans réseau, rien n'est changé : la relève suivante recommence.
pub(super) fn rekey_inbox(
    link: &mut dyn RelayLink,
    provider: &MlsProvider,
    state: &mut GroupState,
) -> Result<()> {
    let epoch = state.mls.epoch().as_u64();
    if state.keyed_epoch == Some(epoch) {
        return Ok(());
    }
    let mut seed = epoch_seed(&state.mls, provider, &state.inbox.send_id)?;
    let sender = AuthKey::from_seed(&mut seed);
    expect_ok(link.request(
        &state.inbox.relay,
        Command::Key {
            recv_id: state.inbox.recv_id,
            sender_pub: sender.public(),
        },
        Some(state.inbox.auth.key()),
    ))?;
    // L'ancienne boîte, encore relevée, suit l'époque elle aussi : les membres qui n'ont pas encore
    // relevé l'annonce y déposent avec la clé de l'époque courante. Au mieux.
    if let Some(old) = &state.retiring
        && let Ok(mut seed) = epoch_seed(&state.mls, provider, &old.inbox.send_id)
    {
        let sender = AuthKey::from_seed(&mut seed);
        let _ = link.request(
            &old.inbox.relay,
            Command::Key {
                recv_id: old.inbox.recv_id,
                sender_pub: sender.public(),
            },
            Some(old.inbox.auth.key()),
        );
    }
    state.keyed_epoch = Some(epoch);
    Ok(())
}

/// Boîte de groupe : file dont la clé d'envoi est partagée avec les membres.
pub(super) fn create_inbox(
    link: &mut dyn RelayLink,
    relay: &RelayAddress,
    lifetime: pm_proto::QueueLifetime,
    name: &str,
) -> Result<(RecvQueue, MemberCard)> {
    let inbox = create_queue(link, relay, lifetime)?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| Error::Crypto)?;
    let mut copy = *seed;
    let sender = AuthKey::from_seed(&mut copy);
    let registered = expect_ok(link.request(
        relay,
        Command::Key {
            recv_id: inbox.recv_id,
            sender_pub: sender.public(),
        },
        Some(inbox.auth.key()),
    ));
    if let Err(e) = registered {
        let _ = delete_queue(link, &inbox);
        return Err(e);
    }
    let card = MemberCard {
        relay: relay.clone(),
        send_id: inbox.send_id,
        queue_key: inbox.key.clone(),
        sender_seed: seed,
        name: name.to_owned(),
        seq: 0,
    };
    Ok((inbox, card))
}

/// Issue d'un dépôt dans la boîte d'un membre.
enum Deposit {
    /// Accepté par le relais.
    Done,
    /// Réponse inattendue : abandonné.
    Gone,
    /// Refusé : boîte supprimée (membre parti), ou boîte pas encore passée à la clé de cette époque
    /// (le membre n'a pas encore relevé le commit). Retenté un nombre borné de fois.
    Refused,
    /// À refaire plus tard : relais injoignable, ou boîte pleine. Une boîte pleine ne doit pas faire
    /// perdre un commit : le membre resterait à l'ancienne époque pour toujours (red team RT-10).
    Later { offline: bool },
}

/// Dépose un bloc dans la boîte d'un membre, signé par la clé dérivée de `seed`.
fn deposit(
    link: &mut dyn RelayLink,
    card: &MemberCard,
    seed: &[u8; SEED_LEN],
    frame: &[u8],
) -> Result<Deposit> {
    let blob = seal_blob(&card.queue_key, &card.send_id, frame)?;
    let mut seed = Zeroizing::new(*seed);
    let key = AuthKey::from_seed(&mut seed);
    Ok(
        match link.request(
            &card.relay,
            Command::Send {
                send_id: card.send_id,
                blob,
            },
            Some(&key),
        ) {
            Ok(Response::Ok) => Deposit::Done,
            Ok(Response::Err(pm_proto::ErrorCode::Quota)) => Deposit::Later { offline: false },
            Ok(Response::Err(pm_proto::ErrorCode::Refused)) => Deposit::Refused,
            Err(Error::Network) => Deposit::Later { offline: true },
            Ok(_) | Err(_) => Deposit::Gone,
        },
    )
}

/// Dépose un bloc en essayant, tant que la boîte refuse, les graines que le destinataire a pu garder :
/// d'abord `first`, puis `others` (époque courante), puis celles des époques passées connues pour
/// cette boîte, enfin celle de sa carte (boîte d'un membre qui n'a pas encore relevé son invitation).
/// Relecture indépendante, G2. Aucune graine nouvelle n'est exposée : toutes sont déjà connues de
/// l'expéditeur, et seule celle que la boîte a enregistrée est acceptée par le relais.
fn deposit_any(
    link: &mut dyn RelayLink,
    card: &MemberCard,
    first: &[u8; SEED_LEN],
    others: &[&[u8; SEED_LEN]],
    previous: &[(SendId, Zeroizing<[u8; SEED_LEN]>)],
    frame: &[u8],
) -> Result<Deposit> {
    let mut tried: Vec<&[u8; SEED_LEN]> = vec![first];
    let mut outcome = deposit(link, card, first, frame);
    let past = previous
        .iter()
        .filter(|(id, _)| *id == card.send_id)
        .map(|(_, seed)| &**seed);
    let card_seed: &[u8; SEED_LEN] = &card.sender_seed;
    for seed in others.iter().copied().chain(past).chain([card_seed]) {
        if !matches!(outcome, Ok(Deposit::Refused)) {
            break;
        }
        if tried.contains(&seed) {
            continue;
        }
        tried.push(seed);
        outcome = deposit(link, card, seed, frame);
    }
    outcome
}

/// Destinataire d'un envoi : sa carte et la graine qui signe les dépôts dans sa boîte.
pub(super) type Target = (MemberCard, Zeroizing<[u8; SEED_LEN]>);

/// Cartes des membres (sauf `except`) avec la graine d'envoi de l'époque courante.
pub(super) fn epoch_targets(
    mls: &MlsGroup,
    provider: &MlsProvider,
    moved: &[(u32, MemberCard)],
    except: &[LeafNodeIndex],
) -> Result<Vec<Target>> {
    member_cards(mls, moved, except)
        .into_iter()
        .map(|card| {
            let seed = epoch_seed(mls, provider, &card.send_id)?;
            Ok((card, seed))
        })
        .collect()
}

/// Envoie un message MLS à des membres. Un dépôt refusé (boîte supprimée, ou pas encore passée à
/// l'époque) ou sur une boîte pleine est mis en attente (retenté à la relève, borné) ; un dépôt
/// impossible faute de réseau est mis en attente et [`Error::Network`] est renvoyé.
pub(super) fn fan_out(
    link: &mut dyn RelayLink,
    outbox: &mut Vec<Outgoing>,
    previous: &[(SendId, Zeroizing<[u8; SEED_LEN]>)],
    targets: &[Target],
    bytes: &[u8],
) -> Result<()> {
    fan_out_frames(link, outbox, previous, targets, &split_frames(bytes)?)
}

/// [`fan_out`] pour des blocs déjà découpés.
pub(super) fn fan_out_frames(
    link: &mut dyn RelayLink,
    outbox: &mut Vec<Outgoing>,
    previous: &[(SendId, Zeroizing<[u8; SEED_LEN]>)],
    targets: &[Target],
    frames: &[Vec<u8>],
) -> Result<()> {
    let mut offline = false;
    for (card, seed) in targets {
        for frame in frames {
            let outcome = deposit_any(link, card, seed, &[], previous, frame);
            let retry = match outcome {
                Ok(Deposit::Later { offline: now }) => {
                    offline |= now;
                    true
                }
                Ok(Deposit::Refused) => true,
                Ok(Deposit::Done | Deposit::Gone) | Err(_) => false,
            };
            if retry {
                if outbox.len() >= MAX_OUTBOX {
                    outbox.remove(0);
                }
                outbox.push(Outgoing {
                    card: card.clone(),
                    frame: frame.clone(),
                    seed: seed.clone(),
                    tries: 0,
                });
            }
        }
    }
    if offline {
        return Err(Error::Network);
    }
    Ok(())
}

/// Tente chaque dépôt en attente et rend ceux qui restent à faire. Relecture indépendante, G3 : après un
/// échec de réseau, les autres dépôts pour ce relais attendent la fois suivante (`down`), au lieu de coûter
/// chacun une tentative de connexion.
fn deposit_waiting(
    link: &mut dyn RelayLink,
    provider: &MlsProvider,
    state: &GroupState,
    pending: Vec<Outgoing>,
    down: &mut Vec<RelayAddress>,
) -> Vec<Outgoing> {
    let mut left = Vec::new();
    for mut item in pending {
        if down.contains(&item.card.relay) {
            left.push(item);
            continue;
        }
        // Refusé avec la graine de l'époque d'envoi : le destinataire a peut-être déjà adopté
        // une époque plus récente, que l'on connaît aussi, ou n'a pas quitté une plus ancienne.
        let current = epoch_seed(&state.mls, provider, &item.card.send_id).ok();
        let others: Vec<&[u8; SEED_LEN]> = current.iter().map(|s| &**s).collect();
        let outcome = deposit_any(
            link,
            &item.card,
            &item.seed,
            &others,
            &state.previous,
            &item.frame,
        );
        if matches!(
            outcome,
            Ok(Deposit::Later { offline: true }) | Err(Error::Network)
        ) {
            down.push(item.card.relay.clone());
        }
        let keep = match outcome {
            Ok(Deposit::Later { .. }) | Err(Error::Network) => true,
            Ok(Deposit::Refused) => {
                item.tries = item.tries.saturating_add(1);
                item.tries < MAX_DEPOSIT_TRIES
            }
            Ok(Deposit::Done | Deposit::Gone) | Err(_) => false,
        };
        if keep {
            left.push(item);
        }
    }
    left
}

/// Relève un blob d'une boîte, en acquittant au passage le blob précédent (`ack`) : `None` si la boîte
/// est vide, `Some(None)` si le blob ne complète aucun message, `Some(Some(message))` sinon. Le blob
/// rendu devient le prochain à acquitter.
fn next_message(
    link: &mut dyn RelayLink,
    inbox: &RecvQueue,
    reassembly: &mut Reassembly,
    ack: &mut Option<pm_proto::BlobId>,
) -> Result<Option<Option<Vec<u8>>>> {
    let response = link.request(
        &inbox.relay,
        Command::Recv {
            recv_id: inbox.recv_id,
            ack: ack.take(),
        },
        Some(inbox.auth.key()),
    )?;
    let Response::Msg { blob_id, blob } = response else {
        return Ok(None);
    };
    let complete = open_blob(&inbox.key, &inbox.send_id, &blob)
        .ok()
        .and_then(|frame| parse_frame(&frame).ok().and_then(|f| reassembly.push(f)));
    *ack = Some(blob_id);
    Ok(Some(complete))
}

impl Messenger {
    /// Envoie un message au groupe (texte, modification ou suppression, avec la durée éphémère du groupe ;
    /// [`Error::InvalidParams`] sinon, rien n'est envoyé). Sans réseau, avec un lien qui ne garde pas les
    /// messages ([`RelayLink::keeps_unsent`]) : [`Error::Network`], et les dépôts sont retentés à la relève.
    pub fn send_group(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        message: &AppMessage,
    ) -> Result<()> {
        self.send_group_recorded(link, group, message, |m, link| link.checkpoint(m))
    }

    /// [`Self::send_group`], avec un enregistrement par l'appelant (état et historique ensemble) comme dans
    /// [`Messenger::send_recorded`]. Avec un lien qui garde les messages, l'envoi est réussi même hors
    /// ligne : les dépôts sont dans l'état enregistré et repartent à la relève (RT-39).
    /// [`Error::TooManyPending`] si trop de dépôts attendent déjà : rien n'est écarté pour faire de la place.
    pub fn send_group_recorded(
        &mut self,
        link: &mut dyn RelayLink,
        group: &GroupId,
        message: &AppMessage,
        record: impl FnOnce(&Self, &mut dyn RelayLink) -> Result<()>,
    ) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        // Un contenu porte toujours la durée choisie pour ce groupe, comme dans une conversation à deux.
        if !allowed_in_group(message)
            || (message.is_content() && message.expire_secs() != state.ephemeral)
        {
            return Err(Error::InvalidParams);
        }
        let plain = message.encode()?;
        let targets = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        // Avant de chiffrer : un refus ne consomme pas de clé de message. Le nombre de blocs est majoré.
        let most = split_frames(&vec![0; plain.len().saturating_add(MLS_OVERHEAD)])
            .map_or(MAX_FRAMES, |f| f.len())
            .saturating_mul(targets.len());
        if link.keeps_unsent() && state.outbox.len().saturating_add(most) > MAX_WAITING_DEPOSITS {
            return Err(Error::TooManyPending);
        }
        let out = state
            .mls
            .create_message(&groups.provider, &state.signer, &plain)
            .map_err(|_| Error::Crypto)?;
        let frames = split_frames(&out.tls_serialize_detached().map_err(|_| Error::Crypto)?)?;
        let mut added = 0usize;
        for (card, seed) in &targets {
            for frame in &frames {
                if state.outbox.len() >= MAX_OUTBOX {
                    state.outbox.remove(0);
                }
                state.outbox.push(Outgoing {
                    card: card.clone(),
                    frame: frame.clone(),
                    seed: seed.clone(),
                    tries: 0,
                });
                added = added.saturating_add(1);
            }
        }
        let recorded = record(self, link);
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(group).ok_or(Error::NotFound)?;
        let at = state.outbox.len().saturating_sub(added);
        let new = state.outbox.split_off(at);
        recorded?;
        let mut down = Vec::new();
        let left = deposit_waiting(link, &groups.provider, state, new, &mut down);
        state.outbox.extend(left);
        if !down.is_empty() && !link.keeps_unsent() {
            return Err(Error::Network);
        }
        Ok(())
    }

    /// « Renouveler toutes mes files », côté groupes : pour chaque groupe, crée une nouvelle boîte sur
    /// le même relais, l'annonce aux membres par un message chiffré du groupe, et garde l'ancienne
    /// relevée pendant [`crate::courier::RETIRE_GRACE_SECS`]. Renvoie le nombre de boîtes remplacées.
    /// Un groupe dont le déplacement précédent n'est pas terminé est laissé tel quel. Les clés de groupe
    /// partagées mais pas encore utilisées ne sont pas concernées (elles peuvent être partagées de
    /// nouveau).
    pub(crate) fn renew_group_boxes(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
    ) -> Result<usize> {
        let lifetime = self.queue_lifetime();
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        let mut renewed = 0usize;
        for id in ids {
            let groups = &mut self.groups;
            let Some(state) = groups.groups.get_mut(&id) else {
                continue;
            };
            if state.retiring.is_some() {
                continue;
            }
            let Some(own) = state.mls.own_leaf_node().and_then(MemberCard::of_leaf) else {
                continue;
            };
            let relay = state.inbox.relay.clone();
            // Numéro de l'annonce : supérieur à celui de la précédente (G6). Épuisé : pas de déplacement.
            let previous = state.own_card.as_ref().map_or(0, |(card, _)| card.seq);
            let Some(seq) = previous.checked_add(1) else {
                continue;
            };
            let (inbox, mut card) = create_inbox(link, &relay, lifetime, &own.name)?;
            card.seq = seq;
            self.install_box(link, &id, inbox, card, now)?;
            renewed = renewed.saturating_add(1);
        }
        Ok(renewed)
    }

    /// Met en service une nouvelle boîte pour ce groupe : l'ancienne passe en retrait (relevée pendant
    /// [`crate::courier::RETIRE_GRACE_SECS`]), la nouvelle reçoit la clé d'envoi de l'époque et est
    /// annoncée aux membres.
    fn install_box(
        &mut self,
        link: &mut dyn RelayLink,
        id: &GroupId,
        inbox: RecvQueue,
        card: MemberCard,
        now: u64,
    ) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(id).ok_or(Error::NotFound)?;
        let old = std::mem::replace(&mut state.inbox, inbox);
        let reassembly = std::mem::take(&mut state.reassembly);
        state.retiring = Some(Retiring {
            inbox: old,
            until: now.saturating_add(crate::courier::RETIRE_GRACE_SECS),
            reassembly,
            announced_at: now,
        });
        // Jamais annoncée encore : l'époque « impossible » force l'annonce ci-dessous.
        state.own_card = Some((card, u64::MAX));
        // La nouvelle boîte reçoit la clé d'envoi de l'époque courante (RT-12).
        state.keyed_epoch = None;
        let _ = rekey_inbox(link, &groups.provider, state);
        // Hors ligne : l'annonce attend dans la sortie du groupe, l'entretien la refera au besoin.
        match self.announce_box(link, id) {
            Ok(()) | Err(Error::Network) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// « Renouveler toutes mes files » avec le facteur, côté groupes (relecture indépendante, M7) :
    /// demande une boîte de réserve urgente par groupe, sur un autre relais si la liste le permet.
    /// Rien n'est créé ici : le facteur crée chaque boîte à un instant qui lui est propre, et
    /// l'entretien suivant l'adopte ([`Self::adopt_group_spare`]). Renvoie le nombre de demandes.
    pub(crate) fn request_group_spares(&mut self) -> Result<usize> {
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        let mut asked = 0usize;
        for id in ids {
            let Some(state) = self.groups.groups.get(&id) else {
                continue;
            };
            if state.retiring.is_some() || state.mls.own_leaf_node().is_none() {
                continue;
            }
            if state.spare.is_none() {
                let current = state.inbox.relay.clone();
                let relay = self.pick_relay(&current).unwrap_or(current);
                let spare = Spare {
                    relay,
                    auth: random_auth()?,
                    sender: random_auth()?,
                    urgent: true,
                };
                if let Some(state) = self.groups.groups.get_mut(&id) {
                    state.spare = Some(spare);
                }
            } else if let Some(spare) = self
                .groups
                .groups
                .get_mut(&id)
                .and_then(|g| g.spare.as_mut())
            {
                spare.urgent = true;
            }
            asked = asked.saturating_add(1);
        }
        Ok(asked)
    }

    /// Adopte la boîte de réserve d'un groupe une fois créée par le facteur (M7) : elle devient la
    /// boîte du groupe, l'ancienne passe en retrait. La clé d'envoi enregistrée par le facteur (celle
    /// de la réserve) devient la graine de la carte annoncée, comme pour une boîte créée ici.
    fn adopt_group_spare(
        &mut self,
        link: &mut dyn RelayLink,
        id: &GroupId,
        ready: &[pm_courier::SpareIds],
        now: u64,
    ) {
        let Some(state) = self.groups.groups.get_mut(id) else {
            return;
        };
        if state.retiring.is_some() {
            return;
        }
        let Some(spare) = &state.spare else {
            return;
        };
        let public = spare.auth.key().public();
        let Some(ids) = ready.iter().find(|s| s.recipient_pub == public) else {
            return;
        };
        let Some(own) = state.mls.own_leaf_node().and_then(MemberCard::of_leaf) else {
            return;
        };
        // Numéro de l'annonce : supérieur à celui de la précédente (G6). Épuisé : pas de déplacement.
        let previous = state.own_card.as_ref().map_or(0, |(card, _)| card.seq);
        let Some(seq) = previous.checked_add(1) else {
            return;
        };
        let Ok(key) = crate::secrets::QueueKey::random() else {
            return;
        };
        let Some(spare) = state.spare.take() else {
            return;
        };
        let inbox = RecvQueue {
            relay: spare.relay.clone(),
            recv_id: ids.recv_id,
            send_id: ids.send_id,
            auth: crate::secrets::AuthSeed::from_bytes(spare.auth.expose()),
            key: key.clone(),
        };
        let card = MemberCard {
            relay: spare.relay.clone(),
            send_id: ids.send_id,
            queue_key: key,
            sender_seed: Zeroizing::new(*spare.sender.expose()),
            name: own.name,
            seq,
        };
        let _ = self.install_box(link, id, inbox, card, now);
    }

    /// Annonce notre boîte déplacée aux membres du groupe (message chiffré du groupe, signé par notre
    /// feuille MLS), et note l'époque de l'annonce.
    fn announce_box(&mut self, link: &mut dyn RelayLink, id: &GroupId) -> Result<()> {
        let groups = &mut self.groups;
        let state = groups.groups.get_mut(id).ok_or(Error::NotFound)?;
        let Some((card, _)) = &state.own_card else {
            return Ok(());
        };
        let notice = AppMessage::new(
            crate::message::MessageId::random()?,
            None,
            0,
            Body::GroupBox {
                leaf: state.mls.own_leaf_index().u32(),
                seq: card.seq,
                card: card.encode()?.to_vec(),
            },
        )?;
        let plain = notice.encode()?;
        let recipients = epoch_targets(
            &state.mls,
            &groups.provider,
            &state.moved,
            &[state.mls.own_leaf_index()],
        )?;
        let out = state
            .mls
            .create_message(&groups.provider, &state.signer, &plain)
            .map_err(|_| Error::Crypto)?;
        let bytes = out.tls_serialize_detached().map_err(|_| Error::Crypto)?;
        let epoch = state.mls.epoch().as_u64();
        if let Some((_, announced)) = &mut state.own_card {
            *announced = epoch;
        }
        link.checkpoint(self)?;
        let state = self.groups.groups.get_mut(id).ok_or(Error::NotFound)?;
        fan_out(
            link,
            &mut state.outbox,
            &state.previous,
            &recipients,
            &bytes,
        )
    }

    /// Entretien des groupes, appelé par l'application et jamais par un message réseau (règle A4) :
    /// détruit l'ancienne boîte en fin de grâce, et ré-annonce une boîte déplacée quand l'époque a
    /// changé depuis la dernière annonce (un membre ajouté entre-temps ne la connaît pas), ou une
    /// fois par jour tant que l'ancienne boîte est relevée (relecture indépendante, G6 : une annonce
    /// perdue est réparée avant la destruction de l'ancienne boîte).
    pub(crate) fn maintain_groups(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
        ready: &[pm_courier::SpareIds],
    ) {
        self.flush_all_kept_media(link);
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        for id in ids {
            self.adopt_group_spare(link, &id, ready, now);
            let Some(state) = self.groups.groups.get_mut(&id) else {
                continue;
            };
            if state.retiring.as_ref().is_some_and(|old| now >= old.until)
                && let Some(old) = state.retiring.take()
            {
                // Au pire, elle expirera d'elle-même sur le relais.
                let _ = delete_queue(link, &old.inbox);
            }
            state.expire_media(now);
            let epoch = state.mls.epoch().as_u64();
            let daily = state.retiring.as_mut().is_some_and(|old| {
                let due = now >= old.announced_at.saturating_add(REANNOUNCE_SECS);
                if due {
                    old.announced_at = now;
                }
                due
            });
            if state
                .own_card
                .as_ref()
                .is_some_and(|(_, announced)| daily || *announced != epoch)
            {
                let _ = self.announce_box(link, &id);
            }
        }
    }

    /// Relève des boîtes de groupe et des clés en attente ; renvoie les dépôts en attente. Appelée par
    /// [`Messenger::poll`].
    pub(crate) fn poll_groups(
        &mut self,
        link: &mut dyn RelayLink,
        now: u64,
        events: &mut Vec<Event>,
    ) -> Result<()> {
        self.flush_all_kept_media(link);
        let provider = &self.groups.provider;
        // G3 : relais injoignables pendant cette relève.
        let mut down: Vec<RelayAddress> = Vec::new();
        for state in self.groups.groups.values_mut() {
            // Clé de l'époque sur sa boîte (si un essai précédent a échoué faute de réseau).
            let _ = rekey_inbox(link, provider, state);
            let pending = std::mem::take(&mut state.outbox);
            let left = deposit_waiting(link, provider, state, pending, &mut down);
            state.outbox = left;
        }
        let ids: Vec<GroupId> = self.groups.groups.keys().cloned().collect();
        for id in ids {
            // Blob traité, à acquitter par la relève suivante de la même boîte.
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(state) = self.groups.groups.get_mut(&id) else {
                    break;
                };
                let Some(bytes) =
                    next_message(link, &state.inbox, &mut state.reassembly, &mut ack)?
                else {
                    break;
                };
                if let Some(bytes) = bytes {
                    self.on_group_message(link, &id, bytes, now, events);
                }
                // M1 : état (réassemblage compris) et événements enregistrés avant l'acquittement,
                // porté par la relève suivante.
                link.deliver(self, events)?;
            }
            if let (Some(blob_id), Some(state)) = (ack, self.groups.groups.get(&id)) {
                crate::messenger::acknowledge(link, &state.inbox, blob_id)?;
            }
            // Ancienne boîte (après un déplacement) : relevée de la même façon pendant la grâce.
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(old) = self
                    .groups
                    .groups
                    .get_mut(&id)
                    .and_then(|s| s.retiring.as_mut())
                    .filter(|old| now < old.until)
                else {
                    break;
                };
                let Some(bytes) = next_message(link, &old.inbox, &mut old.reassembly, &mut ack)?
                else {
                    break;
                };
                if let Some(bytes) = bytes {
                    self.on_group_message(link, &id, bytes, now, events);
                }
                link.deliver(self, events)?;
            }
            let old = self
                .groups
                .groups
                .get(&id)
                .and_then(|s| s.retiring.as_ref());
            if let (Some(blob_id), Some(old)) = (ack, old) {
                crate::messenger::acknowledge(link, &old.inbox, blob_id)?;
            }
        }
        let mut i = 0usize;
        while i < self.groups.pending.len() {
            let mut joined = None;
            let mut ack = None;
            for _ in 0..MAX_BLOBS_PER_POLL {
                let Some(pending) = self.groups.pending.get_mut(i) else {
                    break;
                };
                let Some(bytes) =
                    next_message(link, &pending.inbox, &mut pending.reassembly, &mut ack)?
                else {
                    break;
                };
                if let Some(bytes) = bytes {
                    match try_welcome(&self.groups.provider, &bytes) {
                        Some(mls) => {
                            joined = Some(mls);
                            break;
                        }
                        None => {
                            if pending.early.len() < MAX_EARLY {
                                pending.early.push(bytes);
                            }
                        }
                    }
                }
                // M1 : trames en attente enregistrées avant l'acquittement (relève suivante).
                link.deliver(self, events)?;
            }
            let Some(mls) = joined else {
                if let (Some(blob_id), Some(pending)) = (ack, self.groups.pending.get(i)) {
                    crate::messenger::acknowledge(link, &pending.inbox, blob_id)?;
                }
                i = i.saturating_add(1);
                continue;
            };
            // M1 : l'invitation n'est acquittée qu'une fois le groupe rejoint et enregistré. Si elle
            // est refusée, sa boîte est détruite : rien à acquitter.
            let pending = self.groups.pending.remove(i);
            let recv_id = pending.inbox.recv_id;
            self.join(link, mls, pending, now, events);
            link.deliver(self, events)?;
            let inbox = self
                .groups
                .groups
                .values()
                .map(|s| &s.inbox)
                .find(|q| q.recv_id == recv_id);
            if let (Some(blob_id), Some(inbox)) = (ack, inbox) {
                crate::messenger::acknowledge(link, inbox, blob_id)?;
            }
        }
        Ok(())
    }
}
