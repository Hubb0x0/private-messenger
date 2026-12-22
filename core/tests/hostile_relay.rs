//! Tâche 10 bis — test « relais hostile » (règles anti-compromission A, B, C ; CLAUDE.md §1 bis).
//!
//! Un relais simulé, bâti sur le vrai état de relais (`pm_relay::state::RelayState`), enregistre tout le
//! trafic, forge des blobs, rejoue d'anciens messages, « demande des clés » (blobs forgés et réponses
//! incohérentes) et remplace la clé d'un contact (il a intercepté le lien d'invitation). On vérifie :
//! 1. qu'aucun secret ne sort de l'appareil (octets bruts de tout ce qui part vers le relais) ;
//! 2. qu'aucun message forgé ou rejoué ne déclenche d'action ni d'événement ;
//! 3. que l'envoi est bloqué au changement de clé, jusqu'à validation explicite ;
//! 4. qu'après le vol de l'état courant d'un appareil, les anciens messages enregistrés restent
//!    illisibles.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::{HashMap, VecDeque};

use libsignal_protocol::IdentityKeyPair;
use pm_core::Error;
use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::queue::{open_blob, seal_blob};
use pm_core::secrets::{AuthKey, DeviceSecret, Identity, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_proto::{BLOB_LEN, Blob, BlobId, Command, RecvId, Response, SendId, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY_A: &str = "relais-a.test:5223";
const RELAY_B: &str = "relais-b.test:5223";
const PASSPHRASE: &[u8] = b"une phrase de passe tres longue et unique";
const DEVICE: [u8; 32] = [0xD7; 32];

/// Réponse incohérente que le relais renvoie au prochain `RECV` (tentative de déstabiliser le client).
#[derive(Clone)]
enum Bogus {
    Hello,
    Ids,
    Err,
}

/// Relais hostile : délègue au vrai état de relais, mais enregistre tout, forge et rejoue.
struct Hostile {
    relays: HashMap<String, RelayState>,
    /// Octets bruts de chaque bloc envoyé par un client (ce que verrait l'opérateur du relais).
    wire: Vec<Vec<u8>>,
    /// Toutes les commandes reçues.
    log: Vec<Command>,
    /// Tous les blobs déposés, par file de dépôt (enregistrement intégral du trafic).
    recorded: Vec<(SendId, Blob)>,
    /// Correspondance dépôt → réception, apprise à la création des files.
    queues: HashMap<SendId, RecvId>,
    /// Blobs forgés ou rejoués à livrer en priorité, par file de réception.
    inject: HashMap<RecvId, VecDeque<Blob>>,
    /// Identifiants de blobs inventés par le relais (leur acquittement est absorbé).
    next_fake: u8,
    bogus: Option<Bogus>,
    /// File de dépôt dont le relais retient les dépôts : enregistrés, acquittés, jamais livrés.
    withhold: Option<SendId>,
}

impl Hostile {
    fn new() -> Self {
        let mut relays = HashMap::new();
        for name in [RELAY_A, RELAY_B] {
            let limits = Limits {
                pow_bits: 8,
                ..Limits::default()
            };
            relays.insert(name.to_owned(), RelayState::new(limits).unwrap());
        }
        Self {
            relays,
            wire: Vec::new(),
            log: Vec::new(),
            recorded: Vec::new(),
            queues: HashMap::new(),
            inject: HashMap::new(),
            next_fake: 0,
            bogus: None,
            withhold: None,
        }
    }

    /// Livre `blob` dans la file de dépôt `send_id`, sans aucune autorisation.
    fn inject(&mut self, send_id: &SendId, blob: Blob) {
        let recv = self.queues[send_id];
        self.inject.entry(recv).or_default().push_back(blob);
    }

    /// Rejoue dans sa file chaque blob jamais déposé.
    fn replay_everything(&mut self) {
        for (send_id, blob) in self.recorded.clone() {
            self.inject(&send_id, blob);
        }
    }

    fn sends(&self) -> usize {
        self.log
            .iter()
            .filter(|c| matches!(c, Command::Send { .. }))
            .count()
    }
}

impl RelayLink for Hostile {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        self.log.push(command.clone());
        let st = self.relays.get_mut(relay.as_str()).ok_or(Error::Network)?;
        let nonce = st.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command.clone(), k, &nonce),
            None => SignedCommand::unsigned(command.clone()),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, st.pow_bits()).unwrap();
        }
        self.wire.push(signed.encode().to_vec());

        match &command {
            Command::Send { send_id, blob } => {
                self.recorded.push((*send_id, blob.clone()));
                if self.withhold == Some(*send_id) {
                    return Ok(Response::Ok);
                }
            }
            Command::Recv { recv_id, .. } => {
                if let Some(bogus) = self.bogus.take() {
                    return Ok(match bogus {
                        Bogus::Hello => Response::Hello { nonce, pow_bits: 0 },
                        Bogus::Ids => Response::Ids {
                            recv_id: *recv_id,
                            send_id: SendId::from_bytes([0xEE; 32]),
                        },
                        Bogus::Err => Response::Err(pm_proto::ErrorCode::Refused),
                    });
                }
                if let Some(blob) = self.inject.get_mut(recv_id).and_then(VecDeque::pop_front) {
                    self.next_fake = self.next_fake.wrapping_add(1);
                    let blob_id = BlobId::from_bytes([self.next_fake; 16]);
                    return Ok(Response::Msg { blob_id, blob });
                }
            }
            _ => {}
        }
        let response = st.handle(&signed, &nonce, NOW / 3600);
        if let Response::Ids { recv_id, send_id } = &response {
            self.queues.insert(*send_id, *recv_id);
        }
        Ok(response)
    }
}

fn relay(s: &str) -> RelayAddress {
    RelayAddress::new(s).unwrap()
}

fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Parties de la scène : Alice (identité dont le test connaît la clé privée, pour la chercher dans le
/// trafic) et Bob (identité issue d'un vrai coffre SQLCipher).
struct Scene {
    net: Hostile,
    alice: Messenger,
    bob: Messenger,
    /// Bob chez Alice, Alice chez Bob.
    b: ContactId,
    a: ContactId,
    invitation: Invitation,
    alice_private: Vec<u8>,
    _vault: tempfile::TempDir,
}

fn scene() -> Scene {
    let mut net = Hostile::new();
    let pair = IdentityKeyPair::generate(&mut rand::rng());
    let alice_private = pair.private_key().serialize().to_vec();
    let mut alice = Messenger::new(&Identity::from(pair)).unwrap();

    let vault = tempfile::tempdir().unwrap();
    let store = Store::create(
        vault.path(),
        &Passphrase::new(PASSPHRASE).unwrap(),
        &DeviceSecret::from_bytes(&mut DEVICE.clone()),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let mut bob = Messenger::new(&store.identity().unwrap()).unwrap();

    let invitation = alice
        .create_invitation(&mut net, &relay(RELAY_A), NOW)
        .unwrap();
    let a = bob
        .accept_invitation(&mut net, &invitation, &relay(RELAY_B), "Alice", NOW)
        .unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    Scene {
        net,
        alice,
        bob,
        b,
        a,
        invitation,
        alice_private,
        _vault: vault,
    }
}

/// Conversation de référence, enregistrée intégralement par le relais.
fn converse(s: &mut Scene) -> Vec<String> {
    let mut texts = Vec::new();
    for i in 0..5 {
        let t = format!("message confidentiel numero {i}");
        s.alice.send(&mut s.net, &s.b, &text(&t)).unwrap();
        texts.push(t);
        let r = format!("reponse confidentielle numero {i}");
        s.bob.poll(&mut s.net, NOW).unwrap();
        s.bob.send(&mut s.net, &s.a, &text(&r)).unwrap();
        texts.push(r);
        s.alice.poll(&mut s.net, NOW).unwrap();
    }
    texts
}

/// Cas 1 : Rien de secret ne quitte l'appareil : ni clé privée d'identité, ni phrase de passe, ni secret
/// d'appareil, ni clé de file, ni texte clair — dans aucun octet envoyé au relais.
#[test]
fn no_secret_ever_reaches_the_relay() {
    let mut s = scene();
    let texts = converse(&mut s);

    let inv = s.invitation.encode();
    let offset = 1 + 8 + 1 + RELAY_A.len() + 32;
    let invitation_queue_key = inv[offset..offset + 32].to_vec();
    let mut secrets: Vec<(&str, Vec<u8>)> = vec![
        ("clé privée d'identité", s.alice_private.clone()),
        ("phrase de passe", PASSPHRASE.to_vec()),
        ("secret d'appareil", DEVICE.to_vec()),
        ("clé de file d'invitation", invitation_queue_key),
    ];
    for t in &texts {
        secrets.push(("texte clair", t.as_bytes().to_vec()));
    }

    assert!(s.net.wire.len() > 40);
    for block in &s.net.wire {
        assert!(matches!(
            block.len(),
            pm_proto::BLOCK_LEN | pm_proto::SMALL_BLOCK_LEN
        ));
        for (what, secret) in &secrets {
            assert!(!contains(block, secret), "fuite vers le relais : {what}");
        }
    }
    for (_, blob) in &s.net.recorded {
        assert_eq!(blob.as_bytes().len(), BLOB_LEN);
    }
}

/// Cas 2 : Blobs forgés, « demandes de clés », réponses incohérentes et rejeu intégral : aucun événement,
/// aucune action (seulement `RECV`/`ACK`), et la conversation reste saine.
#[test]
fn forged_and_replayed_traffic_triggers_nothing() {
    let mut s = scene();
    converse(&mut s);
    // Dernier dépôt : réponse de Bob dans la file d'Alice ; avant-dernier : message d'Alice dans celle
    // de Bob.
    let (alice_queue, old_blob) = s.net.recorded.last().cloned().unwrap();
    let bob_queue = s.net.recorded[s.net.recorded.len() - 2].0;

    // Blobs forgés : aléatoires, nuls, et un ancien blob altéré. Le relais n'a aucune clé : il ne peut
    // que deviner. Une « demande de clé » ne peut prendre que cette forme.
    for target in [alice_queue, bob_queue] {
        let mut random = vec![0u8; BLOB_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut random);
        s.net.inject(&target, Blob::from_bytes(&random).unwrap());
        s.net
            .inject(&target, Blob::from_bytes(&[0u8; BLOB_LEN]).unwrap());
        let mut altered = old_blob.as_bytes().to_vec();
        altered[BLOB_LEN / 2] ^= 0x80;
        s.net.inject(&target, Blob::from_bytes(&altered).unwrap());
    }
    // Rejeu de tout le trafic enregistré, poignée de main comprise.
    s.net.replay_everything();

    s.net.log.clear();
    let mut events = s.alice.poll(&mut s.net, NOW).unwrap();
    events.extend(s.bob.poll(&mut s.net, NOW).unwrap());
    assert!(events.is_empty(), "événement déclenché : {events:?}");
    for cmd in &s.net.log {
        assert!(
            matches!(cmd, Command::Recv { .. }),
            "action déclenchée : {cmd:?}"
        );
    }

    // Réponses incohérentes du relais : erreur ou arrêt de la relève, jamais de commande.
    for bogus in [Bogus::Hello, Bogus::Ids] {
        s.net.bogus = Some(bogus);
        s.net.log.clear();
        let _ = s.alice.poll(&mut s.net, NOW);
        assert!(s.net.log.iter().all(|c| matches!(c, Command::Recv { .. })));
    }
    // « Refusé » à la relève : le relais prétend que la file d'Alice a disparu. Seule action prévue
    // (RT-13, PROTOCOL §4.2) : un rétablissement, et un seul par lancement — nouvelle file sur le même
    // relais, sa clé d'envoi, l'annonce dans la file de Bob, destruction de l'ancienne file. Le relais
    // ne peut pas le répéter à volonté (DECISIONS, RT-13, règle 6).
    s.net.bogus = Some(Bogus::Err);
    s.net.log.clear();
    assert_eq!(
        s.alice.poll(&mut s.net, NOW).unwrap(),
        vec![Event::QueueRestored {
            contact: s.b.clone()
        }]
    );
    let restore: Vec<_> = s
        .net
        .log
        .iter()
        .filter(|c| !matches!(c, Command::Recv { .. }))
        .collect();
    assert!(
        matches!(
            restore.as_slice(),
            [Command::New { .. }, Command::Key { .. }, Command::Send { send_id, .. }, Command::Del { .. }]
                if *send_id == bob_queue
        ),
        "rétablissement attendu : {restore:?}"
    );
    // S'il continue de mentir : la perte est signalée une fois, et plus rien n'est tenté.
    for round in 0..3 {
        s.net.bogus = Some(Bogus::Err);
        s.net.log.clear();
        let expected = if round == 0 {
            vec![Event::QueueLost {
                contact: s.b.clone(),
            }]
        } else {
            vec![]
        };
        assert_eq!(
            s.alice.poll(&mut s.net, NOW).unwrap(),
            expected,
            "une seule fois"
        );
        assert!(s.net.log.iter().all(|c| matches!(c, Command::Recv { .. })));
    }
    s.net.bogus = None;

    // La conversation légitime continue.
    let m = text("toujours la");
    s.alice.send(&mut s.net, &s.b, &m).unwrap();
    assert_eq!(
        s.bob.poll(&mut s.net, NOW).unwrap(),
        vec![Event::Message {
            contact: s.a.clone(),
            message: m
        }]
    );
}

/// Cas 3 : Le relais a intercepté le lien d'invitation (déjà utilisé par Bob) et livre à Alice un
/// message de Mallory avec la clé d'identité de Mallory. Ce message vise des pré-clés déjà effacées : il
/// ne peut pas ouvrir de session et ne prouve rien. Il est écarté sans fausse alerte de changement de
/// clé et sans bloquer la conversation (red team RT-09 ; la règle C9 sur un vrai changement est
/// couverte par `verify.rs`).
#[test]
fn replayed_invitation_with_another_key_is_dropped_without_false_alert() {
    let mut s = scene();
    converse(&mut s);

    // Mallory « accepte » l'invitation interceptée ; le vrai relais refuse (usage unique), mais le
    // relais hostile garde le blob et le livre quand même dans la file d'invitation d'Alice.
    let mut mallory = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let before = s.net.recorded.len();
    assert!(
        mallory
            .accept_invitation(&mut s.net, &s.invitation, &relay(RELAY_B), "Alice", NOW)
            .is_err()
    );
    let forged = s.net.recorded[before..]
        .iter()
        .find(|(sid, _)| sid == s.invitation.send_id())
        .cloned()
        .unwrap();
    s.net.inject(&forged.0, forged.1);

    let events = s.alice.poll(&mut s.net, NOW).unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::IdentityChanged { .. })),
        "{events:?}"
    );
    assert!(!s.alice.client_mut().identity_changed(&s.b).unwrap());
    assert!(
        s.alice
            .client_mut()
            .pending_identity_change(&s.b)
            .unwrap()
            .is_none()
    );

    // La conversation continue dans les deux sens.
    let m = text("toujours toi ?");
    let sends = s.net.sends();
    s.alice.send(&mut s.net, &s.b, &m).unwrap();
    assert_eq!(s.net.sends(), sends + 1);
    assert_eq!(
        s.bob.poll(&mut s.net, NOW).unwrap(),
        vec![Event::Message {
            contact: s.a.clone(),
            message: m
        }]
    );
    s.bob
        .send(&mut s.net, &s.a, &text("c'est bien moi"))
        .unwrap();
    assert_eq!(s.alice.poll(&mut s.net, NOW).unwrap().len(), 1);
}

/// Cas 4 : Le relais a tout enregistré ; il vole ensuite l'état **courant** complet de l'appareil de Bob
/// (sessions, clés de file, clés d'authentification). Les anciens messages restent illisibles.
#[test]
fn stealing_current_state_does_not_reveal_past_messages() {
    let mut s = scene();
    let texts = converse(&mut s);
    let recorded_for_bob: Vec<(SendId, Blob)> = s
        .net
        .recorded
        .iter()
        .filter(|(sid, _)| sid != s.invitation.send_id())
        .cloned()
        .collect();
    assert!(recorded_for_bob.len() >= texts.len() / 2);

    // Vol : l'attaquant dispose de l'état courant de Bob (ici, l'objet lui-même) et rejoue tout ce
    // qu'il a enregistré dans les files de Bob.
    let mut stolen = s.bob;
    for (sid, blob) in recorded_for_bob {
        s.net.inject(&sid, blob);
    }
    let events = stolen.poll(&mut s.net, NOW).unwrap();
    assert!(
        events.is_empty(),
        "message passé relu après le vol : {events:?}"
    );

    // Les pré-clés de l'invitation n'existent plus nulle part : impossible de rejouer l'établissement.
    assert_eq!(stolen.client_mut().stored_prekeys(), 0);
    assert_eq!(s.alice.client_mut().stored_prekeys(), 0);
}

/// Cas 5 (relevé par le modèle formel, `formal/README.md` §6 point 1) : l'attaquant tient le relais et a
/// lu **deux** invitations d'Alice (il a donc les deux clés de file). Il retient la demande que Bob
/// dépose pour l'invitation 1, la rescelle pour la file de l'invitation 2 et l'y livre. Les pré-clés de
/// l'appareil étant communes à toutes les invitations en attente, la demande se déchiffrait : Bob
/// apparaissait dans le contact prévu pour quelqu'un d'autre. Une demande qui ne vise pas les pré-clés
/// de **cette** invitation doit être ignorée, sans rien consommer : livrée ensuite dans la bonne file,
/// elle aboutit normalement.
#[test]
fn a_request_moved_to_another_invitation_is_ignored() {
    let mut net = Hostile::new();
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let first = alice
        .create_invitation(&mut net, &relay(RELAY_A), NOW)
        .unwrap();
    let second = alice
        .create_invitation(&mut net, &relay(RELAY_A), NOW)
        .unwrap();

    net.withhold = Some(*first.send_id());
    bob.accept_invitation(&mut net, &first, &relay(RELAY_B), "Alice", NOW)
        .unwrap();
    let (queue, request) = net.recorded.last().cloned().unwrap();
    assert_eq!(&queue, first.send_id());
    let wire = open_blob(first.queue_key(), first.send_id(), &request).unwrap();
    let moved = seal_blob(second.queue_key(), second.send_id(), &wire).unwrap();
    net.inject(second.send_id(), moved);

    let events = alice.poll(&mut net, NOW).unwrap();
    assert!(
        events.is_empty(),
        "demande acceptée sur une autre invitation : {events:?}"
    );
    assert_eq!(alice.pending_invitations(), 2);
    assert!(alice.contacts().is_empty());

    // Rien n'a été consommé : la même demande, livrée dans sa file, aboutit.
    net.inject(first.send_id(), request);
    let events = alice.poll(&mut net, NOW).unwrap();
    assert!(matches!(
        events.as_slice(),
        [Event::ContactRequested { .. }]
    ));
    assert_eq!(alice.pending_invitations(), 1);
}

/// Relecture indépendante, G6 : le relais retient l'annonce de la nouvelle file d'Alice (`Move`), puis
/// la livre après une annonce plus récente. Sans fraîcheur, Bob reviendrait à une file qu'Alice détruit
/// ensuite : le relais qui porte un sens de la conversation couperait l'autre. Chaque annonce porte un
/// numéro croissant ; une annonce plus ancienne que la dernière suivie est ignorée.
#[test]
fn g6_an_older_move_delivered_late_does_not_revert_the_queue() {
    const GRACE: u64 = pm_core::courier::RETIRE_GRACE_SECS + 1;
    let mut s = scene();
    s.alice.set_rotation(None).unwrap();
    s.bob.set_rotation(None).unwrap();
    // La file où Alice écrit à Bob.
    s.alice.send(&mut s.net, &s.b, &text("un")).unwrap();
    let ab = s.net.recorded.last().unwrap().0;
    s.bob.poll(&mut s.net, NOW).unwrap();

    // Première annonce : acceptée par le relais, retenue.
    let before = s.net.recorded.len();
    s.net.withhold = Some(ab);
    assert_eq!(s.alice.renew_all_queues(&mut s.net, NOW).unwrap(), 1);
    s.net.withhold = None;
    let (queue, old_move) = s.net.recorded[before].clone();
    assert_eq!(queue, ab);

    // Fin de la grâce : seconde annonce, livrée normalement. Bob la suit.
    let t1 = NOW + GRACE;
    s.alice.poll(&mut s.net, t1).unwrap();
    s.alice.maintain(&mut s.net, t1);
    assert_eq!(s.alice.renew_all_queues(&mut s.net, t1).unwrap(), 1);
    s.bob.poll(&mut s.net, t1).unwrap();
    s.alice.poll(&mut s.net, t1).unwrap();

    // Le relais livre maintenant l'ancienne annonce.
    s.net.inject(&ab, old_move);
    s.bob.poll(&mut s.net, t1).unwrap();

    // Fin de la seconde grâce : Alice détruit la file de la première annonce.
    let t2 = t1 + GRACE;
    s.alice.poll(&mut s.net, t2).unwrap();
    s.alice.maintain(&mut s.net, t2);
    let _ = s.bob.send(&mut s.net, &s.a, &text("toujours joignable"));
    let events = s.alice.poll(&mut s.net, t2).unwrap();
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::Message { message, .. } if matches!(message.body(), Body::Text(t) if t == "toujours joignable")
        )),
        "le message de Bob est parti dans une file détruite : {events:?}"
    );
}
