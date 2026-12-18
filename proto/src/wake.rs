//! Réveils groupés (PROTOCOL.md §11, option c des notifications).
//!
//! Une seule « file de réveil » par appareil, sur un relais de réveil (`pm-wake`) distinct des relais de
//! messages. Un réveil ne transporte **rien** : ni contenu, ni identifiant de conversation, ni compteur.
//! Il dit seulement à l'appareil « relève tes files » ; l'appareil le fait ensuite via Tor comme
//! d'habitude.
//!
//! Ce module définit la cible de push (où le relais de réveil envoie le push vide) et la classe de
//! réveils factices. Les commandes elles-mêmes sont des variantes de [`crate::Command`].

use crate::{ProtoError, Result};

/// Longueur maximale de l'URL UnifiedPush (octets).
pub const MAX_ENDPOINT_LEN: usize = 1000;
/// Clé publique P-256 non compressée du destinataire WebPush (RFC 8291 `p256dh`).
pub const P256DH_LEN: usize = 65;
/// Secret d'authentification WebPush (RFC 8291 `auth`).
pub const WEBPUSH_AUTH_LEN: usize = 16;
/// Longueur minimale d'un jeton APNs (octets).
pub const MIN_APNS_TOKEN_LEN: usize = 16;
/// Longueur maximale d'un jeton APNs (octets).
pub const MAX_APNS_TOKEN_LEN: usize = 128;

const KIND_UNIFIED_PUSH: u8 = 1;
const KIND_APNS: u8 = 2;
const KIND_APNS_SANDBOX: u8 = 3;

/// Service de push qui réveille l'appareil. Il voit **quand** l'appareil est réveillé (jamais pourquoi
/// ni par qui) ; voir THREAT_MODEL.
#[derive(Clone, PartialEq, Eq)]
pub enum PushTarget {
    /// Point de terminaison UnifiedPush (distributeur choisi par l'utilisateur, Android) : URL `https://`
    /// en ASCII imprimable, sans espace, et clés WebPush du destinataire. La spécification UnifiedPush
    /// (AND_3) impose un message chiffré RFC 8291 d'au moins un octet : le relais chiffre pour cette clé
    /// un octet **constant**, identique pour tous les réveils (aucune information), dont l'appareil a
    /// jeté la partie privée : personne ne peut le lire, et il n'y a rien à lire.
    UnifiedPush {
        /// URL du point de terminaison.
        endpoint: String,
        /// Clé publique P-256 non compressée (`0x04 ‖ x ‖ y`).
        p256dh: [u8; P256DH_LEN],
        /// Secret d'authentification.
        auth: [u8; WEBPUSH_AUTH_LEN],
    },
    /// Jeton d'appareil Apple Push Notification service (iOS).
    Apns {
        /// Jeton fourni par iOS.
        token: Vec<u8>,
        /// Environnement de développement d'Apple (builds de développement).
        sandbox: bool,
    },
}

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // La cible identifie l'appareil auprès du service de push : jamais dans une sortie (règle 5).
        match self {
            Self::UnifiedPush { .. } => f.write_str("PushTarget::UnifiedPush(<masqué>)"),
            Self::Apns { .. } => f.write_str("PushTarget::Apns(<masqué>)"),
        }
    }
}

impl PushTarget {
    /// Point de terminaison UnifiedPush validé (la validité de la clé comme point de la courbe est
    /// vérifiée par le relais de réveil à l'inscription).
    pub fn unified_push(
        endpoint: &str,
        p256dh: [u8; P256DH_LEN],
        auth: [u8; WEBPUSH_AUTH_LEN],
    ) -> Result<Self> {
        let ok = p256dh.first() == Some(&0x04)
            && endpoint.len() <= MAX_ENDPOINT_LEN
            && endpoint
                .strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            && endpoint.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if ok {
            Ok(Self::UnifiedPush {
                endpoint: endpoint.to_owned(),
                p256dh,
                auth,
            })
        } else {
            Err(ProtoError::Malformed)
        }
    }

    /// Jeton APNs validé.
    pub fn apns(token: &[u8], sandbox: bool) -> Result<Self> {
        if (MIN_APNS_TOKEN_LEN..=MAX_APNS_TOKEN_LEN).contains(&token.len()) {
            Ok(Self::Apns {
                token: token.to_vec(),
                sandbox,
            })
        } else {
            Err(ProtoError::Malformed)
        }
    }

    /// Encodage : type (u8) ‖ longueur (u16) ‖ octets ; UnifiedPush : `p256dh ‖ auth ‖ URL`.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let (kind, bytes) = match self {
            Self::UnifiedPush {
                endpoint,
                p256dh,
                auth,
            } => {
                let mut b = Vec::with_capacity(
                    endpoint.len().saturating_add(P256DH_LEN + WEBPUSH_AUTH_LEN),
                );
                b.extend_from_slice(p256dh);
                b.extend_from_slice(auth);
                b.extend_from_slice(endpoint.as_bytes());
                (KIND_UNIFIED_PUSH, b)
            }
            Self::Apns { token, sandbox } => (
                if *sandbox {
                    KIND_APNS_SANDBOX
                } else {
                    KIND_APNS
                },
                token.clone(),
            ),
        };
        out.push(kind);
        // Longueurs bornées par la validation (≤ 1024) : la conversion ne peut pas échouer.
        let len = u16::try_from(bytes.len()).unwrap_or(0);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
    }

    pub(crate) fn decode(kind: u8, bytes: &[u8]) -> Result<Self> {
        match kind {
            KIND_UNIFIED_PUSH => {
                let (p256dh, rest) = bytes
                    .split_at_checked(P256DH_LEN)
                    .ok_or(ProtoError::Malformed)?;
                let (auth, url) = rest
                    .split_at_checked(WEBPUSH_AUTH_LEN)
                    .ok_or(ProtoError::Malformed)?;
                let s = std::str::from_utf8(url).map_err(|_| ProtoError::Malformed)?;
                Self::unified_push(
                    s,
                    p256dh.try_into().map_err(|_| ProtoError::Malformed)?,
                    auth.try_into().map_err(|_| ProtoError::Malformed)?,
                )
            }
            KIND_APNS => Self::apns(bytes, false),
            KIND_APNS_SANDBOX => Self::apns(bytes, true),
            _ => Err(ProtoError::Malformed),
        }
    }
}

/// Réveils factices envoyés par le relais de réveil, indiscernables des vrais pour le service de push.
/// Trois classes seulement (une fréquence libre serait un marqueur).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverRate {
    /// Aucun.
    Off,
    /// 6 par jour en moyenne.
    Low,
    /// 24 par jour en moyenne.
    High,
}

impl CoverRate {
    /// Nombre moyen de réveils factices par jour.
    pub fn per_day(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Low => 6,
            Self::High => 24,
        }
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Low => 1,
            Self::High => 2,
        }
    }

    pub(crate) fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Off),
            1 => Ok(Self::Low),
            2 => Ok(Self::High),
            _ => Err(ProtoError::Malformed),
        }
    }
}
