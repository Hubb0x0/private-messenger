//! Protocole client ↔ relais (voir `docs/PROTOCOL.md` §3.2 et §5).
//!
//! Tout message échangé avec un relais est un bloc de taille fixe, parmi deux tailles seulement :
//! [`SMALL_BLOCK_LEN`] octets (une cellule Tor) pour les commandes de contrôle et leurs réponses,
//! [`BLOCK_LEN`] octets pour un dépôt, une inscription de réveil et **toute** réponse à une relève
//! (blob, « vide » ou erreur). La taille d'une commande est fixée par son code, celle d'une réponse par
//! la commande à laquelle elle répond : jamais par le contenu. Format :
//! `version(u8) ‖ cmd(u8) ‖ body_len(u16, big-endian) ‖ corps ‖ zéros`. Le décodage est strict.
//! Les commandes authentifiées sont signées en Ed25519 (`ed25519-dalek`, vérification stricte) sur
//! `"pm-relay-v2" ‖ nonce_de_session ‖ cmd ‖ corps_sans_signature`. Le corps encodé d'une commande est
//! `corps ‖ signature (64) ‖ preuve de travail (u64)` ; la preuve n'est exigée que pour les commandes non
//! authentifiées (voir [`pow`]).

pub mod pow;
pub mod secrets;

pub use secrets::AuthKey;
pub use wake::{CoverRate, PushTarget};

use ed25519_dalek::{Signature, VerifyingKey};

/// Taille d'un grand bloc (octets) : dépôt, inscription de réveil, réponse à une relève.
pub const BLOCK_LEN: usize = 16 * 1024;
/// Taille d'un petit bloc (octets) : exactement la charge utile d'une cellule Tor `RELAY_DATA`.
pub const SMALL_BLOCK_LEN: usize = 498;
/// Version du protocole de blocs.
pub const VERSION: u8 = 2;
/// Taille des identifiants de file.
pub const QUEUE_ID_LEN: usize = 32;
/// Taille d'un identifiant de réveil.
pub const WAKE_ID_LEN: usize = 32;
/// Taille d'un identifiant de blob.
pub const BLOB_ID_LEN: usize = 16;
/// Taille d'une clé publique Ed25519.
pub const PUB_LEN: usize = 32;
/// Taille d'une signature Ed25519.
pub const SIG_LEN: usize = 64;
/// Taille du nonce de session.
pub const NONCE_LEN: usize = 32;
/// Taille du clair paddé avant chiffrement de file (voir PROTOCOL §3.3).
pub const PADDED_LEN: usize = 12 * 1024;
/// Taille fixe d'un blob : nonce XChaCha20 (24) + clair paddé + étiquette Poly1305 (16).
pub const BLOB_LEN: usize = 24 + PADDED_LEN + 16;

const HEADER_LEN: usize = 4;
const SIGN_CONTEXT: &[u8] = b"pm-relay-v2";
const POW_LEN: usize = 8;

const CMD_NEW: u8 = 0x01;
const CMD_KEY: u8 = 0x02;
const CMD_SEND: u8 = 0x03;
const CMD_RECV: u8 = 0x04;
const CMD_DEL: u8 = 0x06;
const CMD_WAKE_REGISTER: u8 = 0x10;
const CMD_WAKE: u8 = 0x11;
const CMD_WAKE_TOUCH: u8 = 0x12;
const CMD_WAKE_DEL: u8 = 0x13;

const RESP_HELLO: u8 = 0x80;
const RESP_OK: u8 = 0x81;
const RESP_IDS: u8 = 0x82;
const RESP_MSG: u8 = 0x83;
const RESP_EMPTY: u8 = 0x84;
const RESP_ERR: u8 = 0x85;
const RESP_WAKE_ID: u8 = 0x86;

/// Erreur de protocole (volontairement sans détail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Bloc ou champ mal formé.
    Malformed,
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bloc mal formé")
    }
}

impl std::error::Error for ProtoError {}

/// Longueur maximale d'une adresse de relais.
pub const MAX_RELAY_ADDRESS_LEN: usize = 255;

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
            Err(ProtoError::Malformed)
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

/// Résultat du protocole.
pub type Result<T> = std::result::Result<T, ProtoError>;

macro_rules! opaque_id {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Construit l'identifiant à partir de ses octets.
            pub fn from_bytes(b: [u8; $len]) -> Self {
                Self(b)
            }

            /// Octets de l'identifiant.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Vrai si tous les octets sont nuls.
            pub fn is_zero(&self) -> bool {
                self.0 == [0; $len]
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                // Jamais d'identifiant de file dans une sortie de débogage (règle 5).
                f.write_str(concat!(stringify!($name), "(<masqué>)"))
            }
        }
    };
}

opaque_id!(
    /// Identifiant de lecture d'une file (connu du seul destinataire).
    RecvId,
    QUEUE_ID_LEN
);
opaque_id!(
    /// Identifiant de dépôt d'une file (connu de l'expéditeur).
    SendId,
    QUEUE_ID_LEN
);
opaque_id!(
    /// Identifiant d'un blob dans une file.
    BlobId,
    BLOB_ID_LEN
);
opaque_id!(
    /// Nonce de session envoyé par le relais à l'ouverture de la connexion.
    SessionNonce,
    NONCE_LEN
);
opaque_id!(
    /// Identifiant d'une file de réveil (connu de l'appareil et de ses contacts).
    WakeId,
    WAKE_ID_LEN
);

pub mod wake;

/// Blob chiffré de taille fixe [`BLOB_LEN`] (opaque pour le relais).
#[derive(Clone, PartialEq, Eq)]
pub struct Blob(Box<[u8; BLOB_LEN]>);

impl Blob {
    /// Construit un blob ; la taille doit être exactement [`BLOB_LEN`].
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let arr: &[u8; BLOB_LEN] = b.try_into().map_err(|_| ProtoError::Malformed)?;
        Ok(Self(Box::new(*arr)))
    }

    /// Octets du blob.
    pub fn as_bytes(&self) -> &[u8; BLOB_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Blob(<masqué>)")
    }
}

/// Durée d'inactivité au terme de laquelle le relais efface une file que son destinataire ne relève plus
/// (expiration de l'identité). Trois classes seulement : une durée libre ferait de la valeur un marqueur
/// reliant les files d'un même utilisateur. Le relais applique toujours sa propre limite si elle est plus
/// courte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueLifetime {
    /// Limite du relais.
    Relay,
    /// 7 jours.
    Week,
    /// 30 jours.
    Month,
}

impl QueueLifetime {
    /// Durée en heures demandée par le destinataire (`None` : celle du relais).
    pub fn hours(self) -> Option<u64> {
        match self {
            Self::Relay => None,
            Self::Week => Some(7 * 24),
            Self::Month => Some(30 * 24),
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Relay => 0,
            Self::Week => 1,
            Self::Month => 2,
        }
    }

    fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Relay),
            1 => Ok(Self::Week),
            2 => Ok(Self::Month),
            _ => Err(ProtoError::Malformed),
        }
    }
}

/// Commande client → relais.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Crée une file pour le destinataire détenteur de `recipient_pub`.
    New {
        /// Clé publique d'authentification du destinataire.
        recipient_pub: [u8; PUB_LEN],
        /// Durée d'inactivité avant effacement de la file.
        lifetime: QueueLifetime,
    },
    /// Enregistre la clé d'envoi de l'expéditeur.
    Key {
        /// File concernée.
        recv_id: RecvId,
        /// Clé publique d'authentification de l'expéditeur.
        sender_pub: [u8; PUB_LEN],
    },
    /// Dépose un blob.
    Send {
        /// File de destination.
        send_id: SendId,
        /// Blob chiffré.
        blob: Blob,
    },
    /// Acquitte (supprime) le blob `ack` s'il est en tête de la file, puis demande le plus ancien blob
    /// restant. Il n'existe pas de commande d'acquittement séparée : un blob reçu est acquitté par la
    /// relève suivante, ce qui donne à toute relève la même forme, file vide ou non.
    Recv {
        /// File lue.
        recv_id: RecvId,
        /// Blob reçu à la relève précédente, à supprimer (`None` : aucun).
        ack: Option<BlobId>,
    },
    /// Détruit la file.
    Del {
        /// File détruite.
        recv_id: RecvId,
    },
    /// Inscrit une file de réveil (relais de réveil uniquement ; signée par `owner_pub`, preuve de
    /// travail exigée).
    WakeRegister {
        /// Clé publique propre au réveil (aucun lien avec les clés des files de messages).
        owner_pub: [u8; PUB_LEN],
        /// Service de push à contacter.
        target: PushTarget,
        /// Réveils factices.
        cover: CoverRate,
    },
    /// Demande un réveil (non signée, preuve de travail exigée ; sans contenu).
    Wake {
        /// File de réveil.
        wake_id: WakeId,
    },
    /// Prolonge l'inscription (signée par le propriétaire).
    WakeTouch {
        /// File de réveil.
        wake_id: WakeId,
    },
    /// Supprime l'inscription (signée par le propriétaire).
    WakeDel {
        /// File de réveil.
        wake_id: WakeId,
    },
}

/// Taille du bloc qui porte la commande de code `code` (`None` : code inconnu).
fn command_len(code: u8) -> Option<usize> {
    match code {
        CMD_SEND | CMD_WAKE_REGISTER => Some(BLOCK_LEN),
        CMD_NEW | CMD_KEY | CMD_RECV | CMD_DEL | CMD_WAKE | CMD_WAKE_TOUCH | CMD_WAKE_DEL => {
            Some(SMALL_BLOCK_LEN)
        }
        _ => None,
    }
}

/// Taille totale du bloc de commande dont `start` est le début (au moins deux octets : version et code).
/// Sert au relais à savoir combien d'octets lire ; refuse une version ou un code inconnus.
pub fn command_block_len(start: &[u8]) -> Result<usize> {
    match start {
        [VERSION, code, ..] => command_len(*code).ok_or(ProtoError::Malformed),
        _ => Err(ProtoError::Malformed),
    }
}

impl Command {
    /// Taille du bloc qui porte cette commande ([`SMALL_BLOCK_LEN`] ou [`BLOCK_LEN`]).
    pub fn block_len(&self) -> usize {
        command_len(self.code()).unwrap_or(BLOCK_LEN)
    }

    /// Taille du bloc de la réponse à cette commande : toujours [`BLOCK_LEN`] pour une relève (blob,
    /// « vide » ou erreur, indistinguables par la taille), [`SMALL_BLOCK_LEN`] sinon.
    pub fn response_len(&self) -> usize {
        match self {
            Command::Recv { .. } => BLOCK_LEN,
            _ => SMALL_BLOCK_LEN,
        }
    }

    pub(crate) fn code(&self) -> u8 {
        match self {
            Command::New { .. } => CMD_NEW,
            Command::Key { .. } => CMD_KEY,
            Command::Send { .. } => CMD_SEND,
            Command::Recv { .. } => CMD_RECV,
            Command::Del { .. } => CMD_DEL,
            Command::WakeRegister { .. } => CMD_WAKE_REGISTER,
            Command::Wake { .. } => CMD_WAKE,
            Command::WakeTouch { .. } => CMD_WAKE_TOUCH,
            Command::WakeDel { .. } => CMD_WAKE_DEL,
        }
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match self {
            Command::New {
                recipient_pub,
                lifetime,
            } => {
                b.extend_from_slice(recipient_pub);
                b.push(lifetime.code());
            }
            Command::Key {
                recv_id,
                sender_pub,
            } => {
                b.extend_from_slice(&recv_id.0);
                b.extend_from_slice(sender_pub);
            }
            Command::Send { send_id, blob } => {
                b.extend_from_slice(&send_id.0);
                b.extend_from_slice(&blob.0[..]);
            }
            Command::Recv { recv_id, ack } => {
                b.extend_from_slice(&recv_id.0);
                // Identifiant nul : aucun acquittement (le relais n'attribue jamais l'identifiant nul).
                b.extend_from_slice(&ack.map_or([0; BLOB_ID_LEN], |a| a.0));
            }
            Command::Del { recv_id } => b.extend_from_slice(&recv_id.0),
            Command::WakeRegister {
                owner_pub,
                target,
                cover,
            } => {
                b.extend_from_slice(owner_pub);
                b.push(cover.code());
                target.encode(&mut b);
            }
            Command::Wake { wake_id }
            | Command::WakeTouch { wake_id }
            | Command::WakeDel { wake_id } => b.extend_from_slice(&wake_id.0),
        }
        b
    }

    fn parse(code: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader(body);
        let cmd = match code {
            CMD_NEW => Command::New {
                recipient_pub: r.array()?,
                lifetime: QueueLifetime::from_code(u8::from_be_bytes(r.array()?))?,
            },
            CMD_KEY => Command::Key {
                recv_id: RecvId(r.array()?),
                sender_pub: r.array()?,
            },
            CMD_SEND => Command::Send {
                send_id: SendId(r.array()?),
                blob: Blob(Box::new(r.array()?)),
            },
            CMD_RECV => Command::Recv {
                recv_id: RecvId(r.array()?),
                ack: Some(BlobId(r.array()?)).filter(|a| !a.is_zero()),
            },
            CMD_DEL => Command::Del {
                recv_id: RecvId(r.array()?),
            },
            CMD_WAKE_REGISTER => {
                let owner_pub = r.array()?;
                let [cover] = r.array::<1>()?;
                let [kind] = r.array::<1>()?;
                let len = usize::from(u16::from_be_bytes(r.array()?));
                Command::WakeRegister {
                    owner_pub,
                    cover: CoverRate::from_code(cover)?,
                    target: PushTarget::decode(kind, r.take(len)?)?,
                }
            }
            CMD_WAKE => Command::Wake {
                wake_id: WakeId(r.array()?),
            },
            CMD_WAKE_TOUCH => Command::WakeTouch {
                wake_id: WakeId(r.array()?),
            },
            CMD_WAKE_DEL => Command::WakeDel {
                wake_id: WakeId(r.array()?),
            },
            _ => return Err(ProtoError::Malformed),
        };
        r.finish()?;
        Ok(cmd)
    }
}

/// Commande accompagnée de sa signature (nulle pour un dépôt non signé).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCommand {
    command: Command,
    signature: [u8; SIG_LEN],
    pow: u64,
}

impl SignedCommand {
    /// Signe la commande pour la session donnée.
    pub fn sign(command: Command, key: &AuthKey, nonce: &SessionNonce) -> Self {
        let msg = signed_message(&command, nonce);
        let signature = key.sign(&msg).to_bytes();
        Self {
            command,
            signature,
            pow: 0,
        }
    }

    /// Commande sans signature (signature nulle) : seul le premier dépôt dans une file sans clé d'envoi
    /// est accepté sous cette forme.
    pub fn unsigned(command: Command) -> Self {
        Self {
            command,
            signature: [0; SIG_LEN],
            pow: 0,
        }
    }

    /// Assemble une commande et une signature quelconque (tests, relais).
    pub fn from_parts(command: Command, signature: [u8; SIG_LEN]) -> Self {
        Self {
            command,
            signature,
            pow: 0,
        }
    }

    /// Remplace la preuve de travail.
    pub fn with_pow(mut self, solution: u64) -> Self {
        self.pow = solution;
        self
    }

    /// Calcule et joint une preuve de travail pour la session donnée (`None` si `bits` est hors bornes).
    pub fn solve_pow(self, nonce: &SessionNonce, bits: u8) -> Option<Self> {
        let solution = pow::solve(nonce, &self.command, bits)?;
        Some(self.with_pow(solution))
    }

    /// Preuve de travail jointe.
    pub fn pow(&self) -> u64 {
        self.pow
    }

    /// Vrai si le relais exige une preuve de travail pour cette commande : création de file, dépôt non
    /// signé, inscription et demande de réveil, les seules commandes que n'importe qui peut émettre.
    pub fn needs_pow(&self) -> bool {
        match self.command {
            Command::New { .. } | Command::WakeRegister { .. } | Command::Wake { .. } => true,
            Command::Send { .. } => self.is_unsigned(),
            Command::Key { .. }
            | Command::Recv { .. }
            | Command::Del { .. }
            | Command::WakeTouch { .. }
            | Command::WakeDel { .. } => false,
        }
    }

    /// Vérifie la preuve de travail jointe pour la session et la difficulté données.
    pub fn check_pow(&self, nonce: &SessionNonce, bits: u8) -> bool {
        pow::check(nonce, &self.command, self.pow, bits)
    }

    /// Commande.
    pub fn command(&self) -> &Command {
        &self.command
    }

    /// Signature.
    pub fn signature(&self) -> &[u8; SIG_LEN] {
        &self.signature
    }

    /// Vrai si la signature est nulle.
    pub fn is_unsigned(&self) -> bool {
        self.signature == [0; SIG_LEN]
    }

    /// Vérifie strictement la signature pour la clé publique et la session données.
    pub fn verify(&self, public: &[u8; PUB_LEN], nonce: &SessionNonce) -> bool {
        if self.is_unsigned() {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(public) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&signed_message(&self.command, nonce), &sig)
            .is_ok()
    }

    /// Encode en un bloc de [`Command::block_len`] octets.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = self.command.body();
        body.extend_from_slice(&self.signature);
        body.extend_from_slice(&self.pow.to_be_bytes());
        encode_block(self.command.code(), &body, self.command.block_len())
    }

    /// Décode strictement un bloc de commande.
    pub fn decode(block: &[u8]) -> Result<Self> {
        let (code, body) = decode_block(block)?;
        if command_len(code) != Some(block.len()) {
            return Err(ProtoError::Malformed);
        }
        let split = body
            .len()
            .checked_sub(SIG_LEN.saturating_add(POW_LEN))
            .ok_or(ProtoError::Malformed)?;
        let (cmd_body, trailer) = body.split_at_checked(split).ok_or(ProtoError::Malformed)?;
        let (sig, pow) = trailer
            .split_at_checked(SIG_LEN)
            .ok_or(ProtoError::Malformed)?;
        let signature: [u8; SIG_LEN] = sig.try_into().map_err(|_| ProtoError::Malformed)?;
        let pow: [u8; POW_LEN] = pow.try_into().map_err(|_| ProtoError::Malformed)?;
        Ok(Self {
            command: Command::parse(code, cmd_body)?,
            signature,
            pow: u64::from_be_bytes(pow),
        })
    }
}

fn signed_message(command: &Command, nonce: &SessionNonce) -> Vec<u8> {
    let body = command.body();
    let mut m = Vec::with_capacity(
        SIGN_CONTEXT
            .len()
            .saturating_add(NONCE_LEN)
            .saturating_add(1)
            .saturating_add(body.len()),
    );
    m.extend_from_slice(SIGN_CONTEXT);
    m.extend_from_slice(&nonce.0);
    m.push(command.code());
    m.extend_from_slice(&body);
    m
}

/// Code d'erreur renvoyé par le relais.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// Refusé : file inexistante, signature invalide ou opération non permise (indistinguables).
    Refused,
    /// Bloc mal formé.
    Malformed,
    /// Quota atteint.
    Quota,
}

/// Réponse relais → client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Ouverture de session : nonce et difficulté de la preuve de travail exigée.
    Hello {
        /// Nonce de session (lié aux signatures et aux preuves de travail).
        nonce: SessionNonce,
        /// Difficulté (0 à [`pow::MAX_POW_BITS`]).
        pow_bits: u8,
    },
    /// Succès.
    Ok,
    /// Identifiants d'une file créée.
    Ids {
        /// Identifiant de lecture.
        recv_id: RecvId,
        /// Identifiant de dépôt.
        send_id: SendId,
    },
    /// Blob reçu.
    Msg {
        /// Identifiant du blob (pour l'acquittement).
        blob_id: BlobId,
        /// Blob.
        blob: Blob,
    },
    /// Aucun blob en attente.
    Empty,
    /// Erreur.
    Err(ErrorCode),
    /// File de réveil inscrite.
    WakeId {
        /// Identifiant à partager avec les contacts.
        wake_id: WakeId,
    },
}

impl Response {
    /// Encode en un bloc de `len` octets ([`Command::response_len`] de la commande à laquelle on
    /// répond ; [`SMALL_BLOCK_LEN`] pour l'ouverture de session). Un blob et « vide » occupent toujours
    /// [`BLOCK_LEN`] octets, quelle que soit la taille demandée.
    pub fn encode(&self, len: usize) -> Vec<u8> {
        let len = match self {
            Response::Msg { .. } | Response::Empty => BLOCK_LEN,
            _ if len == BLOCK_LEN => BLOCK_LEN,
            _ => SMALL_BLOCK_LEN,
        };
        let mut body = Vec::new();
        let code = match self {
            Response::Hello { nonce, pow_bits } => {
                body.extend_from_slice(&nonce.0);
                body.push(*pow_bits);
                RESP_HELLO
            }
            Response::Ok => RESP_OK,
            Response::Ids { recv_id, send_id } => {
                body.extend_from_slice(&recv_id.0);
                body.extend_from_slice(&send_id.0);
                RESP_IDS
            }
            Response::Msg { blob_id, blob } => {
                body.extend_from_slice(&blob_id.0);
                body.extend_from_slice(&blob.0[..]);
                RESP_MSG
            }
            Response::Empty => RESP_EMPTY,
            Response::WakeId { wake_id } => {
                body.extend_from_slice(&wake_id.0);
                RESP_WAKE_ID
            }
            Response::Err(e) => {
                body.push(match e {
                    ErrorCode::Refused => 1,
                    ErrorCode::Malformed => 2,
                    ErrorCode::Quota => 3,
                });
                RESP_ERR
            }
        };
        encode_block(code, &body, len)
    }

    /// Décode strictement un bloc de réponse (l'appelant a lu [`Command::response_len`] octets).
    pub fn decode(block: &[u8]) -> Result<Self> {
        let (code, body) = decode_block(block)?;
        let large = block.len() == BLOCK_LEN;
        match code {
            RESP_MSG | RESP_EMPTY if !large => return Err(ProtoError::Malformed),
            RESP_HELLO | RESP_OK | RESP_IDS | RESP_WAKE_ID if large => {
                return Err(ProtoError::Malformed);
            }
            _ => {}
        }
        let mut r = Reader(body);
        let resp = match code {
            RESP_HELLO => {
                let nonce = SessionNonce(r.array()?);
                let [pow_bits] = r.array::<1>()?;
                if pow_bits > pow::MAX_POW_BITS {
                    return Err(ProtoError::Malformed);
                }
                Response::Hello { nonce, pow_bits }
            }
            RESP_OK => Response::Ok,
            RESP_IDS => Response::Ids {
                recv_id: RecvId(r.array()?),
                send_id: SendId(r.array()?),
            },
            RESP_MSG => {
                let blob_id = BlobId(r.array()?);
                // L'identifiant nul signifie « aucun acquittement » : un blob ne peut pas le porter.
                if blob_id.is_zero() {
                    return Err(ProtoError::Malformed);
                }
                Response::Msg {
                    blob_id,
                    blob: Blob(Box::new(r.array()?)),
                }
            }
            RESP_EMPTY => Response::Empty,
            RESP_WAKE_ID => Response::WakeId {
                wake_id: WakeId(r.array()?),
            },
            RESP_ERR => Response::Err(match r.array::<1>()? {
                [1] => ErrorCode::Refused,
                [2] => ErrorCode::Malformed,
                [3] => ErrorCode::Quota,
                _ => return Err(ProtoError::Malformed),
            }),
            _ => return Err(ProtoError::Malformed),
        };
        r.finish()?;
        Ok(resp)
    }
}

fn encode_block(code: u8, body: &[u8], len: usize) -> Vec<u8> {
    // Les corps produits ici tiennent toujours dans le bloc (tailles fixes connues à la compilation,
    // vérifiées par les tests de format).
    debug_assert!(body.len().saturating_add(HEADER_LEN) <= len);
    let mut block = vec![0u8; len];
    let n = u16::try_from(body.len()).unwrap_or(0).to_be_bytes();
    if let Some((header, rest)) = block.split_at_mut_checked(HEADER_LEN) {
        header.copy_from_slice(&[VERSION, code, n[0], n[1]]);
        if let Some(dst) = rest.get_mut(..body.len()) {
            dst.copy_from_slice(body);
        }
    }
    block
}

fn decode_block(block: &[u8]) -> Result<(u8, &[u8])> {
    if block.len() != SMALL_BLOCK_LEN && block.len() != BLOCK_LEN {
        return Err(ProtoError::Malformed);
    }
    let (header, rest) = block
        .split_at_checked(HEADER_LEN)
        .ok_or(ProtoError::Malformed)?;
    let [version, code, l0, l1] =
        <[u8; HEADER_LEN]>::try_from(header).map_err(|_| ProtoError::Malformed)?;
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    if version != VERSION {
        return Err(ProtoError::Malformed);
    }
    let (body, padding) = rest.split_at_checked(len).ok_or(ProtoError::Malformed)?;
    if padding.iter().any(|&b| b != 0) {
        return Err(ProtoError::Malformed);
    }
    Ok((code, body))
}

/// Lecteur séquentiel borné.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_at_checked(N).ok_or(ProtoError::Malformed)?;
        self.0 = rest;
        head.try_into().map_err(|_| ProtoError::Malformed)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(ProtoError::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Malformed)
        }
    }
}
