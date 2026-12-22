//! Carte de membre : adresse et clés de la boîte de groupe d'un membre, portées par l'extension de sa
//! feuille MLS, avec leur lecture stricte.

use openmls::prelude::{
    Extension, Extensions, LeafNode, LeafNodeIndex, MlsGroup, UnknownExtension,
};
use pm_proto::SendId;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::messenger::RelayAddress;
use crate::secrets::QueueKey;

use super::{CARD_VERSION, KEY_LEN, MAX_MEMBER_NAME_LEN, MEMBER_EXTENSION, Reader, SEED_LEN};

/// Carte de membre : sa boîte de groupe et son nom affiché, dans l'extension de sa feuille.
#[derive(Clone)]
pub(crate) struct MemberCard {
    pub(super) relay: RelayAddress,
    pub(super) send_id: SendId,
    pub(super) queue_key: QueueKey,
    pub(super) sender_seed: Zeroizing<[u8; SEED_LEN]>,
    pub(super) name: String,
    /// Numéro de l'annonce `GroupBox` qui a donné cette carte (0 : carte de la feuille MLS). Gardé
    /// localement, jamais écrit dans la carte encodée : une annonce dont le numéro n'est pas supérieur
    /// est ignorée (relecture indépendante, G6).
    pub(super) seq: u32,
}

impl MemberCard {
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let relay = self.relay.as_str().as_bytes();
        let mut out = Zeroizing::new(Vec::new());
        out.push(CARD_VERSION);
        out.push(u8::try_from(relay.len()).map_err(|_| Error::InvalidParams)?);
        out.extend_from_slice(relay);
        out.extend_from_slice(self.send_id.as_bytes());
        out.extend_from_slice(self.queue_key.expose());
        out.extend_from_slice(&*self.sender_seed);
        out.push(u8::try_from(self.name.len()).map_err(|_| Error::InvalidParams)?);
        out.extend_from_slice(self.name.as_bytes());
        Ok(out)
    }

    /// Lecture stricte (contenu fourni par un autre membre ou par un contact).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != CARD_VERSION {
            return Err(Error::Malformed);
        }
        let relay_len = usize::from(r.u8()?);
        let relay = std::str::from_utf8(r.take(relay_len)?).map_err(|_| Error::Malformed)?;
        let relay = RelayAddress::new(relay).map_err(|_| Error::Malformed)?;
        let send_id = SendId::from_bytes(r.array()?);
        let queue_key = QueueKey::from_bytes(&r.array::<KEY_LEN>()?);
        let sender_seed = Zeroizing::new(r.array::<SEED_LEN>()?);
        let name_len = usize::from(r.u8()?);
        let name = std::str::from_utf8(r.take(name_len)?).map_err(|_| Error::Malformed)?;
        check_name(name).map_err(|_| Error::Malformed)?;
        if !r.0.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            relay,
            send_id,
            queue_key,
            sender_seed,
            name: name.to_owned(),
            seq: 0,
        })
    }

    pub(super) fn extensions(&self) -> Result<Extensions<LeafNode>> {
        let ext = Extension::Unknown(MEMBER_EXTENSION, UnknownExtension(self.encode()?.to_vec()));
        Extensions::single(ext).map_err(|_| Error::Crypto)
    }

    pub(super) fn of_leaf(leaf: &LeafNode) -> Option<Self> {
        let ext = leaf.extensions().unknown(MEMBER_EXTENSION)?;
        Self::parse(&ext.0).ok()
    }
}

impl std::fmt::Debug for MemberCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberCard(<masqué>)")
    }
}

pub(super) fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_MEMBER_NAME_LEN || name.chars().any(char::is_control) {
        return Err(Error::InvalidParams);
    }
    Ok(())
}

/// Vérifie qu'une carte de membre (extension de feuille) est bien formée, sans rien en exposer.
pub fn check_member_card(bytes: &[u8]) -> Result<()> {
    MemberCard::parse(bytes).map(|_| ())
}

/// Carte où déposer pour chaque membre (sauf `except`) : celle de sa feuille MLS, ou celle qu'il a
/// annoncée après avoir déplacé sa boîte.
pub(super) fn member_cards(
    mls: &MlsGroup,
    moved: &[(u32, MemberCard)],
    except: &[LeafNodeIndex],
) -> Vec<MemberCard> {
    mls.members()
        .filter(|m| !except.contains(&m.index))
        .filter_map(|m| member_card(mls, moved, m.index))
        .collect()
}

pub(super) fn member_card(
    mls: &MlsGroup,
    moved: &[(u32, MemberCard)],
    index: LeafNodeIndex,
) -> Option<MemberCard> {
    let leaf = mls
        .public_group()
        .leaf(index)
        .and_then(MemberCard::of_leaf)?;
    Some(
        moved
            .iter()
            .find(|(l, _)| *l == index.u32())
            .map_or(leaf, |(_, card)| card.clone()),
    )
}
