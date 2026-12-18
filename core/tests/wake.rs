//! Réveils groupés côté appareil (PROTOCOL §11) : désactivés par défaut, adresse partagée par le canal
//! chiffré, réveil après chaque dépôt, réception d'un réveil = relève normale et rien d'autre (A4),
//! relais de réveil distinct des relais de messages.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::Error;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::{DeviceSecret, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;
use pm_core::wake::{TOUCH_INTERVAL_SECS, WakeAddress};
use pm_proto::{AuthKey, Command, CoverRate, PushTarget, Response, SignedCommand, WakeId};
use pm_relay::state::{Limits, RelayState};
use pm_wake::state::{WakeLimits, WakeState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais-a.test:5223";
const WAKE: &str = "reveil.test:5224";

/// Réseau local : un relais de messages, un relais de réveil, journal de toutes les commandes.
struct Local {
    relay: RelayState,
    wake: WakeState,
    log: Vec<(String, Command)>,
    now: u64,
}

impl RelayLink for Local {
    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        self.log.push((relay.as_str().to_owned(), command.clone()));
        let is_wake = relay.as_str() == WAKE;
        if !is_wake && relay.as_str() != RELAY {
            return Err(Error::Network);
        }
        let nonce = if is_wake {
            self.wake.session_nonce()
        } else {
            self.relay.session_nonce()
        };
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, 4).unwrap();
        }
        Ok(if is_wake {
            self.wake.handle(&signed, &nonce, self.now)
        } else {
            self.relay.handle(&signed, &nonce, self.now / 3600)
        })
    }
}

fn net() -> Local {
    Local {
        relay: RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .unwrap(),
        wake: WakeState::with_seed(
            WakeLimits {
                pow_bits: 4,
                min_delay_secs: 1,
                max_delay_secs: 5,
                ..WakeLimits::default()
            },
            [1; 32],
        )
        .unwrap(),
        log: Vec::new(),
        now: NOW,
    }
}

fn relay() -> RelayAddress {
    RelayAddress::new(RELAY).unwrap()
}
fn wake_relay() -> RelayAddress {
    RelayAddress::new(WAKE).unwrap()
}
/// Cible de Bob, générée une fois par processus de test (clés neuves à chaque appel de
/// `unified_push_target`, donc mise en cache pour pouvoir comparer ce que le relais pousse).
fn target() -> PushTarget {
    static TARGET: std::sync::OnceLock<PushTarget> = std::sync::OnceLock::new();
    TARGET
        .get_or_init(|| pm_core::wake::unified_push_target("https://push.example/up/bob").unwrap())
        .clone()
}
fn messenger() -> Messenger {
    Messenger::new(&libsignal_protocol::IdentityKeyPair::generate(&mut rand::rng()).into()).unwrap()
}
fn text(t: &str) -> AppMessage {
    AppMessage::new(MessageId::random().unwrap(), None, 0, Body::Text(t.into())).unwrap()
}

/// Alice et Bob connectés ; renvoie (alice, bob, Bob chez Alice, Alice chez Bob).
fn pair(net: &mut Local) -> (Messenger, Messenger, ContactId, ContactId) {
    let (mut alice, mut bob) = (messenger(), messenger());
    let inv = alice.create_invitation(net, &relay(), NOW).unwrap();
    let a = bob
        .accept_invitation(net, &inv, &relay(), "Alice", NOW)
        .unwrap();
    let Some(Event::ContactRequested { contact: b }) =
        alice.poll(net, NOW).unwrap().first().cloned()
    else {
        panic!()
    };
    bob.poll(net, NOW).unwrap();
    alice.poll(net, NOW).unwrap();
    (alice, bob, b, a)
}

fn wake_commands(log: &[(String, Command)]) -> Vec<(String, Command)> {
    log.iter()
        .filter(|(_, c)| {
            matches!(
                c,
                Command::WakeRegister { .. }
                    | Command::Wake { .. }
                    | Command::WakeTouch { .. }
                    | Command::WakeDel { .. }
            )
        })
        .cloned()
        .collect()
}

fn pushes(net: &mut Local, seconds: u64) -> Vec<PushTarget> {
    let mut out = Vec::new();
    for t in net.now..net.now + seconds {
        out.extend(net.wake.due(t).into_iter().map(|d| d.target));
    }
    out
}

/// Bob active ses réveils ; Alice relève et apprend son adresse.
fn bob_enables(net: &mut Local, alice: &mut Messenger, bob: &mut Messenger) -> WakeId {
    bob.enable_wake(net, &wake_relay(), target(), CoverRate::Off, &[], NOW)
        .unwrap();
    let id = bob.wake_address().unwrap().wake_id();
    alice.poll(net, NOW).unwrap();
    id
}

#[test]
fn wakes_are_disabled_by_default_and_nothing_is_sent() {
    let mut net = net();
    let (mut alice, mut bob, b, a) = pair(&mut net);
    assert!(alice.wake_address().is_none() && bob.wake_address().is_none());
    alice.send(&mut net, &b, &text("salut")).unwrap();
    bob.poll(&mut net, NOW).unwrap();
    bob.send(&mut net, &a, &text("re")).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    assert!(wake_commands(&net.log).is_empty());
    assert_eq!(net.wake.registration_count(), 0);
}

#[test]
fn enabling_shares_the_address_and_each_deposit_wakes_the_contact() {
    let mut net = net();
    let (mut alice, mut bob, b, _a) = pair(&mut net);
    let id = bob_enables(&mut net, &mut alice, &mut bob);
    assert_eq!(net.wake.registration_count(), 1);
    // L'adresse n'est pas un message pour l'utilisateur : la relève ne produit aucun événement.
    net.log.clear();
    alice.send(&mut net, &b, &text("tu dors ?")).unwrap();
    let cmds: Vec<_> = net.log.iter().map(|(r, c)| (r.as_str(), c)).collect();
    assert!(matches!(cmds[0], (RELAY, Command::Send { .. })));
    assert_eq!(cmds[1], (WAKE, &Command::Wake { wake_id: id }));
    assert_eq!(cmds.len(), 2);
    // Le relais de réveil pousse une fois, vers la cible de Bob, après le délai.
    assert_eq!(pushes(&mut net, 60), [target()]);
    // Le réveil de Bob = relève normale : il reçoit le message.
    let events = bob.handle_wake(&mut net, NOW).unwrap();
    assert!(events.iter().any(|e| matches!(
        e,
        Event::Message { message, .. } if message.body() == &Body::Text("tu dors ?".into())
    )));
}

#[test]
fn a_message_relay_cannot_be_used_as_wake_relay() {
    let mut net = net();
    let (_alice, mut bob, _b, _a) = pair(&mut net);
    net.log.clear();
    assert!(matches!(
        bob.enable_wake(&mut net, &relay(), target(), CoverRate::Off, &[], NOW),
        Err(Error::InvalidParams)
    ));
    // Relais par défaut de l'application (pas encore utilisé par une file) : refusé aussi.
    let default = RelayAddress::new("defaut.test:5223").unwrap();
    assert!(matches!(
        bob.enable_wake(
            &mut net,
            &default,
            target(),
            CoverRate::Off,
            std::slice::from_ref(&default),
            NOW
        ),
        Err(Error::InvalidParams)
    ));
    assert!(net.log.is_empty(), "rien n'est envoyé");
    assert!(bob.wake_address().is_none());
    assert_eq!(bob.message_relays(), [relay()]);
}

/// Lien qui répond « vide » à tout et journalise : rend deux relèves comparables.
struct Recorder(Vec<Vec<u8>>);

impl RelayLink for Recorder {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        _key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let ok = !matches!(command, Command::Recv { .. });
        self.0
            .push(SignedCommand::unsigned(command).encode().to_vec());
        Ok(if ok { Response::Ok } else { Response::Empty })
    }
}

#[test]
fn a_received_wake_triggers_exactly_a_normal_fetch_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(
        dir.path(),
        &Passphrase::new(b"phrase").unwrap(),
        &DeviceSecret::from_bytes(&mut [3; 32]),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let mut net = net();
    let (mut alice, mut bob, _b, _a) = pair(&mut net);
    bob_enables(&mut net, &mut alice, &mut bob);
    bob.save(&store).unwrap();

    // Deux copies identiques de Bob : l'une relève, l'autre reçoit un réveil.
    for at in [NOW + 60, NOW + TOUCH_INTERVAL_SECS + 60] {
        let mut polled = Messenger::load(&store).unwrap();
        let mut woken = Messenger::load(&store).unwrap();
        let (mut p, mut w) = (Recorder(Vec::new()), Recorder(Vec::new()));
        polled.poll(&mut p, at).unwrap();
        woken.handle_wake(&mut w, at).unwrap();
        p.0.sort();
        w.0.sort();
        assert_eq!(p.0, w.0, "un réveil fait exactement ce que fait une relève");
        // Rien d'autre que relever ses files (et, une fois par jour, prolonger l'inscription).
        for block in &w.0 {
            let cmd = SignedCommand::decode(block).unwrap();
            assert!(
                matches!(
                    cmd.command(),
                    Command::Recv { .. } | Command::WakeTouch { .. }
                ),
                "{:?}",
                cmd.command()
            );
        }
    }
    let _ = alice;
}

#[test]
fn disabling_clears_the_address_at_contacts() {
    let mut net = net();
    let (mut alice, mut bob, b, _a) = pair(&mut net);
    let id = bob_enables(&mut net, &mut alice, &mut bob);
    net.log.clear();
    bob.disable_wake(&mut net);
    assert!(bob.wake_address().is_none());
    assert_eq!(net.wake.registration_count(), 0);
    assert!(
        net.log
            .iter()
            .any(|(r, c)| r == WAKE && c == &Command::WakeDel { wake_id: id })
    );
    alice.poll(&mut net, NOW).unwrap();
    net.log.clear();
    alice.send(&mut net, &b, &text("encore là ?")).unwrap();
    assert!(wake_commands(&net.log).is_empty(), "adresse oubliée");
}

#[test]
fn enabling_again_rotates_the_address() {
    let mut net = net();
    let (mut alice, mut bob, b, _a) = pair(&mut net);
    let old = bob_enables(&mut net, &mut alice, &mut bob);
    let new = bob_enables(&mut net, &mut alice, &mut bob);
    assert_ne!(old, new);
    assert_eq!(net.wake.registration_count(), 1, "l'ancienne est supprimée");
    net.log.clear();
    alice.send(&mut net, &b, &text("nouvelle adresse")).unwrap();
    assert_eq!(
        wake_commands(&net.log),
        [(WAKE.to_owned(), Command::Wake { wake_id: new })]
    );
}

#[test]
fn an_unknown_registration_is_reported_and_withdrawn() {
    let mut net = net();
    let (mut alice, mut bob, b, _a) = pair(&mut net);
    let id = bob_enables(&mut net, &mut alice, &mut bob);
    // Le relais de réveil a oublié l'inscription (expirée, redémarré…).
    net.wake.forget(&id);
    let later = NOW + TOUCH_INTERVAL_SECS;
    net.now = later;
    let events = bob.poll(&mut net, later).unwrap();
    assert!(events.contains(&Event::WakeLost));
    assert!(bob.wake_address().is_none());
    alice.poll(&mut net, later).unwrap();
    net.log.clear();
    alice.send(&mut net, &b, &text("?")).unwrap();
    assert!(wake_commands(&net.log).is_empty());
}

#[test]
fn the_registration_is_touched_once_a_day() {
    let mut net = net();
    let (mut alice, mut bob, _b, _a) = pair(&mut net);
    let id = bob_enables(&mut net, &mut alice, &mut bob);
    net.log.clear();
    bob.poll(&mut net, NOW + 3600).unwrap();
    assert!(wake_commands(&net.log).is_empty());
    bob.poll(&mut net, NOW + TOUCH_INTERVAL_SECS).unwrap();
    assert_eq!(
        wake_commands(&net.log),
        [(WAKE.to_owned(), Command::WakeTouch { wake_id: id })]
    );
    net.log.clear();
    bob.poll(&mut net, NOW + TOUCH_INTERVAL_SECS + 3600)
        .unwrap();
    assert!(wake_commands(&net.log).is_empty());
}

#[test]
fn the_wake_key_is_distinct_from_every_queue_key() {
    let mut net = net();
    let (mut alice, mut bob, _b, _a) = pair(&mut net);
    bob_enables(&mut net, &mut alice, &mut bob);
    let mut pubs = Vec::new();
    for (_, c) in &net.log {
        match c {
            Command::New { recipient_pub, .. } => pubs.push(*recipient_pub),
            Command::Key { sender_pub, .. } => pubs.push(*sender_pub),
            Command::WakeRegister { owner_pub, .. } => pubs.push(*owner_pub),
            _ => {}
        }
    }
    let mut unique = pubs.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), pubs.len());
}

#[test]
fn wake_settings_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let pass = Passphrase::new(b"phrase").unwrap();
    let store = Store::create(
        dir.path(),
        &pass,
        &DeviceSecret::from_bytes(&mut [3; 32]),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let mut net = net();
    let (mut alice, mut bob, b, _a) = pair(&mut net);
    let id = bob_enables(&mut net, &mut alice, &mut bob);
    alice.save(&store).unwrap();
    let mut alice = Messenger::load(&store).unwrap();
    net.log.clear();
    alice
        .send(&mut net, &b, &text("après redémarrage"))
        .unwrap();
    assert_eq!(
        wake_commands(&net.log),
        [(WAKE.to_owned(), Command::Wake { wake_id: id })]
    );
    bob.save(&store).unwrap();
    let bob = Messenger::load(&store).unwrap();
    assert_eq!(bob.wake_address().map(WakeAddress::wake_id), Some(id));
}

#[test]
fn wake_messages_are_strict() {
    let address = WakeAddress::new(wake_relay(), WakeId::from_bytes([5; 32]));
    for body in [Body::WakeAddress(address.clone()), Body::WakeClear] {
        let m = AppMessage::new(MessageId::random().unwrap(), None, 0, body.clone()).unwrap();
        assert_eq!(AppMessage::decode(&m.encode().unwrap()).unwrap(), m);
        assert!(!m.is_content());
        // Jamais éphémères ni en réponse : ce sont des étapes de protocole.
        assert!(AppMessage::new(MessageId::random().unwrap(), None, 300, body.clone()).is_err());
        assert!(
            AppMessage::new(
                MessageId::random().unwrap(),
                Some(MessageId::random().unwrap()),
                0,
                body
            )
            .is_err()
        );
    }
    // Adresse de relais invalide dans un message forgé : rejeté.
    let m = AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::WakeAddress(address),
    )
    .unwrap();
    let mut bytes = m.encode().unwrap().to_vec();
    let relay_start = 42 + 32 + 1;
    bytes[relay_start] = b'A';
    assert!(AppMessage::decode(&bytes).is_err());
    // Retrait avec une charge utile : rejeté.
    let clear = AppMessage::new(MessageId::random().unwrap(), None, 0, Body::WakeClear).unwrap();
    let mut bytes = clear.encode().unwrap().to_vec();
    bytes[41] = 1;
    bytes[42] = 1;
    assert!(AppMessage::decode(&bytes).is_err());
    assert!(
        !format!(
            "{:?}",
            WakeAddress::new(wake_relay(), WakeId::from_bytes([5; 32]))
        )
        .contains("reveil")
    );
}

#[test]
fn each_unified_push_target_gets_fresh_device_keys() {
    let url = "https://push.example/up/bob";
    let a = pm_core::wake::unified_push_target(url).unwrap();
    let b = pm_core::wake::unified_push_target(url).unwrap();
    let (
        PushTarget::UnifiedPush {
            endpoint: ea,
            p256dh: ka,
            auth: aa,
        },
        PushTarget::UnifiedPush {
            endpoint: eb,
            p256dh: kb,
            auth: ab,
        },
    ) = (&a, &b)
    else {
        panic!("cible UnifiedPush attendue");
    };
    assert_eq!((ea.as_str(), eb.as_str()), (url, url));
    // Point P-256 non compressé valide, clé et secret d'authentification neufs à chaque fois.
    assert_eq!((ka.len(), ka.first()), (65, Some(&4)));
    assert!(p256::PublicKey::from_sec1_bytes(ka.as_slice()).is_ok());
    assert_ne!(ka, kb);
    assert_ne!(aa, ab);
    assert!(pm_core::wake::unified_push_target("http://push.example/up").is_err());
}
