//! Groupes MLS (RFC 9420, OpenMLS) — tâche 18, PROTOCOL §8.
//!
//! - **Clés de groupe** : uniquement MLS (règle C10) ; suite hybride post-quantique
//!   `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (ML-KEM-768 + X25519, RustCrypto). Tout message
//!   MLS est chiffré (`PrivateMessage`, y compris les commits).
//! - **Administrateur** : le créateur (feuille 0) est le seul à valider des commits (ajout, retrait,
//!   rotation des clés) ; un commit d'un autre membre est ignoré. Cela évite aussi les bifurcations
//!   d'époque sans serveur d'ordonnancement.
//! - **Consentement** : on n'entre dans un groupe qu'avec une clé de groupe (`KeyPackage`) que l'on a
//!   soi-même partagée avec l'administrateur ([`Messenger::share_key_package`]).
//! - **Transport** : chaque membre a, par groupe, une boîte (file) dont l'adresse, la clé de file et la
//!   clé d'envoi partagée sont dans l'extension de sa feuille MLS (« carte de membre »), connue des seuls
//!   membres. Un message MLS est découpé en blocs déposés dans la boîte de chaque autre membre : le relais
//!   ne voit que des blobs de taille fixe, déposés sous une clé d'envoi commune à tout le groupe ; il
//!   n'apprend ni la liste ni la taille du groupe, ni qui écrit.
//! - Messages d'une époque pas encore connue gardés de côté (bornés) ; dépôts échoués faute de réseau
//!   réessayés à la relève suivante (bornés).
//!
//! # Organisation du module
//!
//! - ce fichier : constantes, [`GroupId`], [`MemberInfo`], accesseurs publics des groupes ;
//! - `card` : carte de membre (extension de la feuille MLS) et sa lecture stricte ;
//! - `frames` : découpage d'un message MLS en blocs de taille fixe et réassemblage ;
//! - `state` : état des groupes (`Groups`, `GroupState`, clés en attente) et son format d'instantané ;
//! - `attachments` : photos et messages vocaux de groupe (envoi étalé, réassemblage), durée éphémère ;
//! - `transport` : boîtes de groupe, graines d'époque, dépôts vers les membres, relève, messages en avance ;
//! - `membership` : création, ajout, retrait, départ, invitation (`Welcome`) et traitement des commits ;
//! - `tests` : tests unitaires.

mod attachments;
mod card;
mod frames;
mod membership;
mod state;
#[cfg(test)]
mod tests;
mod transport;

use openmls::prelude::Ciphersuite;

use crate::error::{Error, Result};
use crate::message::CHUNK_LEN;
use crate::messenger::Messenger;
use crate::queue::MAX_BLOB_PAYLOAD;
use crate::session::ContactId;

pub(crate) use card::MemberCard;
pub use card::check_member_card;
pub use frames::{FrameReader, frames_of};
pub(crate) use state::Groups;

/// Suite MLS des groupes (hybride ML-KEM-768 + X25519).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// Nombre maximal de membres d'un groupe (taille des messages MLS bornée).
pub const MAX_GROUP_MEMBERS: usize = 32;
/// Longueur maximale (octets UTF-8) du nom affiché d'un membre.
pub const MAX_MEMBER_NAME_LEN: usize = 64;
/// Clés de groupe partagées en attente d'une invitation (au-delà, la plus ancienne est détruite).
pub const MAX_PENDING_JOINS: usize = 4;

/// Type d'extension de feuille privé (plage 0xF000–0xFFFF de la RFC 9420) : carte de membre.
const MEMBER_EXTENSION: u16 = 0xF0A1;
const CARD_VERSION: u8 = 1;
/// Longueur d'un identifiant de groupe.
pub const GROUP_ID_LEN: usize = 16;
const SEED_LEN: usize = 32;
const KEY_LEN: usize = 32;
const MAX_PAST_EPOCHS: usize = 3;
/// Blocs : `[genre][id 16][indice][nombre][données]` ; genre 1 = données, 0 = factice.
const FRAME_DATA: u8 = 1;
const FRAME_NOISE: u8 = 0;
const FRAME_HEADER: usize = 1 + 16 + 1 + 1;
const FRAME_CAPACITY: usize = MAX_BLOB_PAYLOAD - FRAME_HEADER;
/// Blocs au plus par message MLS (puissance de deux : les rafales sont arrondies à une puissance de deux).
const MAX_FRAMES: usize = 8;
const MAX_PARTIALS: usize = 8;
const MAX_EARLY: usize = 32;
/// Avance maximale (en époques) d'un message mis de côté en attendant son commit (relecture
/// indépendante, G4) : au-delà, le message est jeté — il ne pourrait être lu qu'après autant de
/// changements de membres, et un tampon plein de messages d'époques lointaines ne se viderait jamais.
const MAX_EARLY_AHEAD: u64 = 4;
const MAX_OUTBOX: usize = 512;
/// Dépôts en attente au-delà desquels un nouveau texte est refusé : le reste de [`MAX_OUTBOX`] est gardé pour
/// les changements de membres, qui sinon écarteraient des textes déjà acceptés (RT-39).
const MAX_WAITING_DEPOSITS: usize = 256;
/// Majorant de ce que MLS ajoute à un message, pour compter ses blocs avant de le chiffrer.
const MLS_OVERHEAD: usize = 1024;
/// Relèves au plus pendant lesquelles un dépôt refusé est retenté (la boîte du destinataire n'a peut-être
/// pas encore adopté la clé de l'époque ; au-delà, le membre est considéré comme parti).
const MAX_DEPOSIT_TRIES: u8 = 32;
/// Intervalle entre deux annonces d'une boîte déplacée pendant que l'ancienne est encore relevée (G6).
const REANNOUNCE_SECS: u64 = 86_400;
/// Époques passées dont les graines d'envoi sont gardées pour atteindre un membre en retard.
const PAST_SEED_EPOCHS: usize = 3;
/// Borne de la liste des graines passées.
const MAX_PREVIOUS: usize = PAST_SEED_EPOCHS * MAX_GROUP_MEMBERS;
/// Dépôts d'une photo ou d'un message vocal dans la boîte de chaque membre : toujours ce nombre (en-tête,
/// blocs, puis blocs factices), pour que le relais n'apprenne rien de la taille (RT-24).
pub const GROUP_MEDIA_DEPOSITS: usize = 32;
/// Médias gardés par groupe faute d'avoir pu être confiés au facteur ; au-delà, un nouvel envoi est refusé.
const MAX_KEPT_MEDIA: usize = 4;
/// Taille maximale d'une photo ou d'un message vocal de groupe, métadonnées retirées.
pub const MAX_GROUP_MEDIA_LEN: usize = (GROUP_MEDIA_DEPOSITS - 1) * CHUNK_LEN;
/// Durée pendant laquelle les boîtes des membres restent confiées au facteur après un envoi étalé, et
/// pendant laquelle un média reçu en partie est gardé.
const SPREAD_SECS: u64 = 3 * 86_400;
/// Messages d'un même membre qui peuvent en doubler d'autres (un texte part tout de suite, un média
/// s'étale sur une heure) : clés de message sautées gardées par OpenMLS. Seize médias en route (la file
/// d'un membre dans le facteur), et autant de textes par-dessus.
const OUT_OF_ORDER: u32 = 1024;
/// Avance maximale d'un message sur le dernier lu du même membre.
const MAX_FORWARD: u32 = 2048;
/// Libellé de l'exporteur MLS qui dérive la graine d'envoi d'une boîte pour l'époque courante (RT-12).
const INBOX_SENDER_LABEL: &str = "pm-inbox-sender-v1";
/// Nombre maximal de groupes relus d'un instantané (garde-fou).
const MAX_GROUPS: usize = 4096;

/// Identifiant d'un groupe (identifiant MLS aléatoire, commun aux membres, jamais envoyé au relais).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GroupId([u8; GROUP_ID_LEN]);

impl GroupId {
    /// Octets de l'identifiant (identifiant de groupe MLS, aléatoire ; pour l'application locale).
    pub fn as_bytes(&self) -> &[u8; GROUP_ID_LEN] {
        &self.0
    }

    /// Reconstruit un identifiant (fourni par l'application locale).
    pub fn from_bytes(bytes: [u8; GROUP_ID_LEN]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for GroupId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupId(<masqué>)")
    }
}

/// Membre d'un groupe tel qu'affiché.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    /// Indice de feuille MLS (expéditeur des [`Event::GroupMessage`](crate::messenger::Event::GroupMessage)).
    pub index: u32,
    /// Nom choisi par le membre lui-même (non vérifié).
    pub name: String,
    /// Administrateur du groupe.
    pub admin: bool,
    /// L'utilisateur lui-même.
    pub me: bool,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }
}

impl Messenger {
    /// Vrai si ce contact a partagé sa clé de groupe (il a consenti à être ajouté) et qu'elle n'a pas
    /// encore servi.
    pub fn group_key_received(&self, contact: &ContactId) -> bool {
        self.groups.received.contains_key(contact)
    }

    /// Groupes dont l'utilisateur est membre.
    pub fn groups(&self) -> Vec<GroupId> {
        self.groups.groups.keys().cloned().collect()
    }

    /// Membres d'un groupe, par indice de feuille.
    pub fn group_members(&self, group: &GroupId) -> Result<Vec<MemberInfo>> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        let me = state.mls.own_leaf_index();
        let mut members: Vec<MemberInfo> = state
            .mls
            .members()
            .map(|m| MemberInfo {
                index: m.index.u32(),
                name: state
                    .mls
                    .public_group()
                    .leaf(m.index)
                    .and_then(MemberCard::of_leaf)
                    .map(|c| c.name)
                    .unwrap_or_default(),
                admin: m.index.u32() == 0,
                me: m.index == me,
            })
            .collect();
        members.sort_by_key(|m| m.index);
        Ok(members)
    }

    /// Époque MLS courante du groupe (augmente à chaque changement de membres).
    pub fn group_epoch(&self, group: &GroupId) -> Result<u64> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        Ok(state.mls.epoch().as_u64())
    }

    /// Nombre de dépôts en attente de réseau pour ce groupe.
    pub fn group_outbox_len(&self, group: &GroupId) -> Result<usize> {
        let state = self.groups.groups.get(group).ok_or(Error::NotFound)?;
        Ok(state.outbox.len())
    }
}
