//! Red team — tests de propriétés (proptest) : chiffrement des files, expiration, ratchet, invitations.
//! Chaque propriété est vérifiée sur des entrées tirées au hasard (graine aléatoire à chaque exécution,
//! cas en échec réduits automatiquement par proptest).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::HashSet;

use pm_core::Error;
use pm_core::bundle::FINGERPRINT_LEN;
use pm_core::invitation::Invitation;
use pm_core::message::{AppMessage, Body, MAX_EXPIRY_SECS, MIN_EXPIRY_SECS, MessageId};
use pm_core::messenger::{Messenger, RelayAddress, RelayLink};
use pm_core::queue::{MAX_BLOB_PAYLOAD, open_blob, seal_blob};
use pm_core::secrets::{Identity, QUEUE_KEY_LEN, QueueKey};
use pm_core::session::{Client, ContactId};
use pm_proto::{AuthKey, BLOB_LEN, Blob, Command, QUEUE_ID_LEN, Response, SendId};
use proptest::prelude::*;

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------- chiffrement des files

proptest! {
    #![proptest_config(config(256))]

    /// Tout message filaire admis revient intact ; un blob a toujours la taille fixe.
    #[test]
    fn queue_blob_roundtrips(
        sid in any::<[u8; QUEUE_ID_LEN]>(),
        wire in proptest::collection::vec(any::<u8>(), 0..=MAX_BLOB_PAYLOAD),
    ) {
        // Les clés de file ne sont constructibles qu'au hasard hors du cœur (secret, règle A1).
        let (k, s) = (QueueKey::random().unwrap(), SendId::from_bytes(sid));
        let blob = seal_blob(&k, &s, &wire).unwrap();
        prop_assert_eq!(blob.as_bytes().len(), BLOB_LEN);
        let opened = open_blob(&k, &s, &blob).unwrap();
        prop_assert_eq!(opened.as_slice(), wire.as_slice());
    }

    /// Un seul octet modifié, n'importe où dans le blob, est toujours détecté.
    #[test]
    fn queue_blob_tampering_is_always_detected(
        wire in proptest::collection::vec(any::<u8>(), 0..64),
        at in 0..BLOB_LEN,
        flip in 1u8..=255,
    ) {
        let (k, s) = (QueueKey::random().unwrap(), SendId::from_bytes([3; QUEUE_ID_LEN]));
        let mut bytes = seal_blob(&k, &s, &wire).unwrap().as_bytes().to_vec();
        bytes[at] ^= flip;
        let tampered = Blob::from_bytes(&bytes).unwrap();
        prop_assert!(open_blob(&k, &s, &tampered).is_err());
    }

    /// Un blob est lié à sa file et à sa clé : ni déplaçable vers une autre file, ni lisible avec une
    /// autre clé.
    #[test]
    fn queue_blob_is_bound_to_its_queue_and_key(
        sid in any::<[u8; QUEUE_ID_LEN]>(),
        other_sid in any::<[u8; QUEUE_ID_LEN]>(),
    ) {
        prop_assume!(sid != other_sid);
        let (k, s) = (QueueKey::random().unwrap(), SendId::from_bytes(sid));
        let blob = seal_blob(&k, &s, b"x").unwrap();
        prop_assert!(open_blob(&k, &SendId::from_bytes(other_sid), &blob).is_err());
        prop_assert!(open_blob(&QueueKey::random().unwrap(), &s, &blob).is_err());
    }

    /// Trop long : refusé, jamais tronqué.
    #[test]
    fn oversized_wire_is_refused(extra in 1usize..1024) {
        let wire = vec![0u8; MAX_BLOB_PAYLOAD + extra];
        prop_assert!(seal_blob(&QueueKey::random().unwrap(), &SendId::from_bytes([2; 32]), &wire).is_err());
    }
}

// ---------------------------------------------------------------- expiration

proptest! {
    #![proptest_config(config(512))]

    /// L'échéance est exactement « instant local + durée » (saturée), jamais avant l'instant local,
    /// croissante avec lui, et la durée survit à l'encodage.
    #[test]
    fn expiry_is_relative_monotonic_and_survives_encoding(
        secs in prop_oneof![Just(0u32), MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS],
        now in any::<u64>(),
        later in any::<u64>(),
    ) {
        let m = AppMessage::new(MessageId::from_bytes([1; 16]), None, secs, Body::Text("x".into())).unwrap();
        match m.expires_at(now) {
            None => prop_assert_eq!(secs, 0),
            Some(t) => {
                prop_assert!(t >= now);
                prop_assert_eq!(t, now.saturating_add(u64::from(secs)));
                let later = now.max(later);
                prop_assert!(m.expires_at(later).unwrap() >= t);
            }
        }
        let back = AppMessage::decode(&m.encode().unwrap()).unwrap();
        prop_assert_eq!(back.expire_secs(), secs);
    }

    /// Une durée hors bornes est refusée à la construction (aucun message « éternel » ou débordant, ni
    /// plus court que 5 min).
    #[test]
    fn out_of_range_expiry_is_refused(
        secs in prop_oneof![1..MIN_EXPIRY_SECS, (MAX_EXPIRY_SECS + 1)..=u32::MAX],
    ) {
        prop_assert!(AppMessage::new(MessageId::from_bytes([1; 16]), None, secs, Body::Text("x".into())).is_err());
    }
}

// ---------------------------------------------------------------- ratchet

fn client() -> Client {
    Client::new(&Identity::generate().unwrap()).unwrap()
}

proptest! {
    #![proptest_config(config(24))]

    /// Livraison dans le désordre, avec doublons, dans les deux sens : chaque message est déchiffré
    /// exactement une fois, avec le bon contenu ; tout doublon est refusé.
    #[test]
    fn ratchet_delivers_each_message_exactly_once_whatever_the_order(
        n in 1usize..16,
        order in proptest::collection::vec(any::<prop::sample::Index>(), 1..48),
        replies in 0usize..4,
    ) {
        let (mut alice, mut bob) = (client(), client());
        let (b, a) = (ContactId::random().unwrap(), ContactId::random().unwrap());
        alice.start_session(&b, &bob.prekey_bundle().unwrap()).unwrap();
        let sent: Vec<Vec<u8>> = (0..n)
            .map(|i| alice.encrypt(&b, format!("m{i}").as_bytes()).unwrap())
            .collect();
        let mut seen = HashSet::new();
        // Doublons tirés au hasard, puis chaque message au moins une fois.
        let deliveries = order.iter().map(|ix| ix.index(n)).chain(0..n);
        for i in deliveries {
            match bob.decrypt(&a, &sent[i]) {
                Ok(plain) => {
                    prop_assert_eq!(plain, format!("m{i}").into_bytes());
                    prop_assert!(seen.insert(i), "message {} déchiffré deux fois", i);
                }
                Err(_) => prop_assert!(seen.contains(&i), "message {} jamais reçu refusé", i),
            }
        }
        prop_assert_eq!(seen.len(), n);
        // Le ratchet continue dans l'autre sens après le désordre.
        for r in 0..replies {
            let w = bob.encrypt(&a, format!("r{r}").as_bytes()).unwrap();
            prop_assert_eq!(alice.decrypt(&b, &w).unwrap(), format!("r{r}").into_bytes());
        }
    }
}

// ---------------------------------------------------------------- invitations

/// Lien qui compte les requêtes : une invitation refusée ne doit en déclencher aucune.
#[derive(Default)]
struct Counter(usize);

impl RelayLink for Counter {
    fn request(
        &mut self,
        _: &RelayAddress,
        _: Command,
        _: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        self.0 += 1;
        Err(Error::Network)
    }
}

fn invitation(expires_at: u64, relay: &str, sid: [u8; 32]) -> Invitation {
    let mut owner = client();
    Invitation::new(
        expires_at,
        RelayAddress::new(relay).unwrap(),
        SendId::from_bytes(sid),
        QueueKey::random().unwrap(),
        owner.prekey_bundle().unwrap(),
    )
    .unwrap()
}

const RELAYS: [&str; 3] = [
    "relais.test:5223",
    "abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcd.onion:443",
    "r.example:1",
];

proptest! {
    #![proptest_config(config(48))]

    /// Encodage et lien : aller-retour exact.
    #[test]
    fn invitation_roundtrips(
        expires_at in any::<u64>(),
        relay in prop::sample::select(&RELAYS[..]),
        sid in any::<[u8; 32]>(),
    ) {
        let inv = invitation(expires_at, relay, sid);
        let back = Invitation::from_link(&inv.to_link()).unwrap();
        prop_assert_eq!(back.expires_at(), expires_at);
        prop_assert_eq!(back.relay().as_str(), relay);
        prop_assert_eq!(back.send_id(), inv.send_id());
        prop_assert_eq!(back.identity_fingerprint(), inv.identity_fingerprint());
        let (x, y) = (back.encode(), inv.encode());
        prop_assert_eq!(x.as_slice(), y.as_slice());
    }

    /// Lien d'invitation altéré (règle C11) : toute modification de l'empreinte ou de la clé d'identité
    /// fait refuser l'invitation au décodage ; toute modification d'une clé signée (pré-clé signée,
    /// pré-clé Kyber, leurs signatures) fait échouer l'ouverture de session. Les champs non signés
    /// (identifiants, pré-clé unique) ne sont pas authentifiés, comme dans Signal : les altérer ne peut
    /// qu'empêcher la session d'aboutir (voir REDTEAM.md). Toute troncature est refusée.
    #[test]
    fn tampered_or_truncated_invitations_are_refused(
        relay in prop::sample::select(&RELAYS[..]),
        at in any::<prop::sample::Index>(),
        flip in 1u8..=255,
        cut in any::<prop::sample::Index>(),
    ) {
        let inv = invitation(u64::MAX, relay, [1; 32]);
        let bytes = inv.encode().to_vec();
        let fp = 1 + 8 + 1 + relay.len() + QUEUE_ID_LEN + QUEUE_KEY_LEN;
        let bundle = fp + FINGERPRINT_LEN;
        let identity = bytes.len() - 33;
        // Empreinte et clé d'identité : refus au décodage.
        let checked: Vec<usize> = (fp..bundle).chain(identity..bytes.len()).collect();
        let pos = checked[at.index(checked.len())];
        let mut tampered = bytes.clone();
        tampered[pos] ^= flip;
        prop_assert!(Invitation::decode(&tampered).is_err(), "octet {} (identité) modifié accepté", pos);
        // Clés signées : refus au décodage ou à l'ouverture de session.
        let signed: Vec<usize> = (bundle + 46..bundle + 143).chain(bundle + 149..identity).collect();
        let pos = signed[at.index(signed.len())];
        let mut tampered = bytes.clone();
        tampered[pos] ^= flip;
        if let Ok(inv) = Invitation::decode(&tampered) {
            let mut peer = client();
            prop_assert!(
                peer.start_session(&ContactId::random().unwrap(), inv.bundle()).is_err(),
                "octet {} (clé signée) modifié accepté", pos
            );
        }
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(Invitation::decode(short).is_err());
    }

    /// Une invitation échue est refusée sans aucune requête au relais, quel que soit l'écart.
    #[test]
    fn expired_invitation_is_refused_without_any_request(
        expires_at in any::<u64>(),
        late in any::<u64>(),
    ) {
        let inv = invitation(expires_at, RELAYS[0], [1; 32]);
        let now = expires_at.saturating_add(late);
        let mut link = Counter::default();
        let mut m = Messenger::new(&Identity::generate().unwrap()).unwrap();
        let r = m.accept_invitation(&mut link, &inv, &RelayAddress::new(RELAYS[0]).unwrap(), "", now);
        prop_assert!(matches!(r, Err(Error::Expired)));
        prop_assert_eq!(link.0, 0);
    }
}
