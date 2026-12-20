//! Tâche 14 — bout en bout complet **via le vrai réseau Tor**.
//!
//! Trois clients aux coffres SQLCipher réels, chacun avec son propre client Arti (`tor_link`), et **deux
//! relais différents** publiés en service onion : relais A déployé par `relay/compose.yml` (conteneurs
//! Docker), relais B lancé directement derrière le démon `tor` du système. Les files d'Alice sont sur A,
//! celles de Bob sur B : chaque sens de la conversation traverse un relais différent (relais
//! interchangeables, règle E16).
//!
//! Exécuté par le job CI `tor` (`--features tor-network-tests`), qui fournit `PM_TEST_ONION_A` et
//! `PM_TEST_ONION_B` (`<56 car.>.onion:5223`).
#![cfg(feature = "tor-network-tests")]
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pm_core::Error;
use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, AttachmentKind, Body, MessageId};
use pm_core::messenger::{Event, Messenger, OutgoingAttachment, RelayAddress};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::{ContactId, Trust};
use pm_core::store::Store;
use pm_e2e::CoreLink;
use pm_transport::tor::{TorConnector, TorDirs, tor_link};

/// Délai maximal pour l'amorçage d'Arti et la disponibilité des services onion.
const PATIENCE: Duration = Duration::from_secs(15 * 60);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn onion(var: &str) -> RelayAddress {
    RelayAddress::new(&std::env::var(var).unwrap_or_else(|_| panic!("{var} absent"))).unwrap()
}

/// Réessaie tant que le réseau n'est pas prêt. Réservé aux opérations sans effet si elles échouent
/// (création d'invitation, relève) : un envoi n'est jamais répété, pour ne pas dupliquer un message.
fn patiently<T>(what: &str, mut op: impl FnMut() -> pm_core::Result<T>) -> T {
    let deadline = Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        match op() {
            Ok(v) => return v,
            Err(Error::Network) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_secs(10));
            }
            Err(e) => panic!("{what} : {e}"),
        }
    }
}

/// Client : coffre chiffré réel, identité tirée du coffre, Arti dans son propre dossier.
struct Client {
    _dir: tempfile::TempDir,
    messenger: Messenger,
    link: CoreLink<TorConnector>,
}

fn client(device: u8) -> Client {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(
        dir.path(),
        &Passphrase::new(b"phrase de passe").unwrap(),
        &DeviceSecret::from_bytes(&mut [device; 32]),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let messenger = Messenger::new(&store.identity().unwrap()).unwrap();
    let link = CoreLink(tor_link(&TorDirs::under(&dir.path().join("tor"))).unwrap());
    Client {
        _dir: dir,
        messenger,
        link,
    }
}

impl Client {
    /// Relève jusqu'à obtenir `n` événements (les messages déposés peuvent arriver en plusieurs fois).
    fn events(&mut self, n: usize) -> Vec<Event> {
        let mut all = Vec::new();
        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        while all.len() < n {
            match self.messenger.poll(&mut self.link, now()) {
                Ok(ev) => all.extend(ev),
                Err(Error::Network) => {}
                Err(e) => panic!("relève : {e}"),
            }
            if all.len() < n {
                assert!(Instant::now() < deadline, "attendus {n}, reçus {all:?}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
        assert_eq!(all.len(), n, "{all:?}");
        all
    }

    fn messages(&mut self, n: usize) -> Vec<AppMessage> {
        self.events(n)
            .into_iter()
            .map(|e| match e {
                Event::Message { message, .. } => message,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// Plus rien en attente (une relève complète, sans événement).
    fn nothing_pending(&mut self) {
        let ev = patiently("relève", || self.messenger.poll(&mut self.link, now()));
        assert_eq!(ev, vec![]);
    }

    fn send(&mut self, to: &ContactId, body: Body, reply_to: Option<MessageId>) -> AppMessage {
        let m = AppMessage::new(MessageId::random().unwrap(), reply_to, 0, body).unwrap();
        self.messenger.send(&mut self.link, to, &m).unwrap();
        m
    }
}

#[test]
fn full_conversation_through_tor_on_two_onion_relays() {
    let (relay_a, relay_b) = (onion("PM_TEST_ONION_A"), onion("PM_TEST_ONION_B"));
    assert_ne!(relay_a, relay_b);
    let (mut alice, mut bob, mut carol) = (client(1), client(2), client(3));

    // Invitation à usage unique transmise par lien texte (Alice, relais A).
    let started = Instant::now();
    let text = patiently("invitation", || {
        alice
            .messenger
            .create_invitation(&mut alice.link, &relay_a, now())
    })
    .to_link();
    eprintln!(
        "amorçage d'Arti + première requête via Tor : {:?}",
        started.elapsed()
    );
    assert!(alice.link.0.connector().is_bootstrapped());
    let invitation = Invitation::from_link(&text).unwrap();

    // Bob accepte (ses files sur le relais B). Carol ne peut pas réutiliser l'invitation.
    let a = patiently("acceptation", || {
        bob.messenger
            .accept_invitation(&mut bob.link, &invitation, &relay_b, "Alice", now())
    });
    let ev = alice.events(1);
    let [Event::ContactRequested { contact: b }] = &ev[..] else {
        panic!("{ev:?}")
    };
    let b = b.clone();
    assert_eq!(
        bob.events(1),
        vec![Event::ContactConnected { contact: a.clone() }]
    );
    assert_eq!(
        alice.events(1),
        vec![Event::ContactConnected { contact: b.clone() }]
    );
    // Refus par le relais (et non panne du réseau) : on réessaie tant que l'erreur est `Network`.
    let deadline = Instant::now().checked_add(PATIENCE).unwrap();
    let reuse = loop {
        match carol.messenger.accept_invitation(
            &mut carol.link,
            &invitation,
            &relay_b,
            "Alice",
            now(),
        ) {
            Err(Error::Network) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_secs(10));
            }
            other => break other,
        }
    };
    assert!(
        matches!(reuse, Err(ref e) if !matches!(e, Error::Network)),
        "invitation à usage unique : {reuse:?}"
    );
    alice.nothing_pending();

    // Vérification des clés : numéros de sécurité identiques, QR scanné → vérifié.
    let sa = alice.messenger.client_mut().safety_number(&b).unwrap();
    let sb = bob.messenger.client_mut().safety_number(&a).unwrap();
    assert_eq!(sa.displayable(), sb.displayable());
    assert!(
        alice
            .messenger
            .client_mut()
            .verify_scanned(&b, sb.scannable())
            .unwrap()
    );
    assert_eq!(
        alice.messenger.client_mut().trust(&b).unwrap(),
        Trust::Verified
    );

    // Conversation complète, dans les deux sens, à travers deux relais onion différents.
    let hello = alice.send(&b, Body::Text("Salut Bob, par Tor !".into()), None);
    assert_eq!(bob.messages(1), vec![hello.clone()]);
    let reply = bob.send(&a, Body::Text("Salut Alice.".into()), Some(hello.id()));
    let edit = bob.send(
        &a,
        Body::Edit {
            target: reply.id(),
            text: "Bonjour Alice.".into(),
        },
        None,
    );
    let receipt = bob.send(&a, Body::Receipt { target: hello.id() }, None);
    assert_eq!(alice.messages(3), vec![reply, edit, receipt]);
    let delete = alice.send(&b, Body::Delete { target: hello.id() }, None);
    let long = alice.send(&b, Body::Text("é".repeat(2000)), None);
    assert_eq!(bob.messages(2), vec![delete, long]);

    // Rafale mêlée de bruit de trafic : seuls les vrais messages arrivent, dans l'ordre.
    let mut sent = Vec::new();
    for i in 0..5 {
        sent.push(alice.send(&b, Body::Text(format!("message {i}")), None));
        assert!(alice.messenger.send_noise(&mut alice.link).unwrap());
    }
    assert_eq!(bob.messages(5), sent);
    assert!(bob.messenger.send_noise(&mut bob.link).unwrap());
    alice.nothing_pending();

    // Pièce jointe via Tor (tâche 15) : image dont les métadonnées sont retirées avant l'envoi.
    let photo = include_bytes!("../../core/tests/fixtures/gps.jpg");
    let out = OutgoingAttachment {
        kind: AttachmentKind::Image,
        mime: "image/jpeg",
        name: Some("photo.jpg"),
        data: photo,
        reply_to: None,
        view_once: false,
    };
    let id = alice
        .messenger
        .send_attachment(&mut alice.link, &b, &out)
        .unwrap();
    let ev = bob.events(1);
    let [Event::Attachment { header, data, .. }] = &ev[..] else {
        panic!("{ev:?}")
    };
    assert_eq!(header.id(), id.header.id());
    assert_eq!(data, &pm_core::media::sanitize(photo).unwrap());
    assert!(!data.windows(6).any(|w| w == b"Secret"));

    // Bob supprime Alice : sa file est détruite sur le relais B, Alice ne peut plus lui écrire.
    bob.messenger.delete_contact(&mut bob.link, &a).unwrap();
    let m = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text("?".into()),
    )
    .unwrap();
    assert!(alice.messenger.send(&mut alice.link, &b, &m).is_err());
    bob.nothing_pending();
    eprintln!("scénario complet via Tor : {:?}", started.elapsed());
}
