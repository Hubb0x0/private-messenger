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

/// Seul type de cible : UnifiedPush (le projet est Android uniquement ; les anciens types 2 et 3,
/// APNs, sont refusés comme tout type inconnu).
const KIND_UNIFIED_PUSH: u8 = 1;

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
}

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // La cible identifie l'appareil auprès du service de push : jamais dans une sortie (règle 5).
        match self {
            Self::UnifiedPush { .. } => f.write_str("PushTarget::UnifiedPush(<masqué>)"),
        }
    }
}

/// Vrai si l'hôte de l'URL (après `https://`) est un nom de domaine ordinaire : ni adresse IP littérale
/// (y compris les formes numériques que les résolveurs lisent comme IPv4, `127.1`, `2130706433`,
/// `0x7f000001`), ni `localhost`, ni nom sans point (résolu par les domaines de recherche locaux), ni
/// identifiants dans l'URL. Le relais de réveil vérifie en plus chaque adresse résolue (red team RT-05).
fn public_host(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.starts_with('[') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => authority,
    }
    .to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    let numeric = |label: &str| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    !host.is_empty()
        && !numeric(last)
        && last != "localhost"
        && host
            .split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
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
            && endpoint.strip_prefix("https://").is_some_and(|rest| {
                !rest.is_empty() && !rest.starts_with('/') && public_host(rest)
            })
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
