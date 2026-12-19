//! Le facteur dans son propre processus (binaire `pm-courier-child`), comme le processus `:facteur`
//! de l'app, et le relais dans un troisième processus (`pm-test-relay`). Le processus de test joue le
//! processus principal : il tient le cœur (`Messenger`) et ne parle au facteur que par trames IPC.
//!
//! Vérifie les conditions du propriétaire :
//! - app verrouillée (cœur fermé) + facteur actif → dépôts et relèves continuent ;
//! - aucune clé d'identité, de session, de file ni de coffre dans la mémoire du facteur, ni le clair
//!   des messages (fouille de `/proc/<pid>/mem`, avec témoins positifs) ;
//! - le processus principal n'ouvre aucune connexion réseau (aucun descripteur `socket:`).
#![cfg(target_os = "linux")]
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use pm_core::courier::{Channel, ChannelClosed, ChannelLink, Mode};
use pm_core::invitation::Invitation;
use pm_core::keys::KdfParams;
use pm_core::message::{AppMessage, Body, MessageId};
use pm_core::messenger::{Event, Messenger, RelayAddress};
use pm_core::secrets::{DeviceSecret, Identity, Passphrase};
use pm_core::session::ContactId;
use pm_core::store::Store;

const PASSPHRASE: &[u8] = b"phrase de passe du coffre de Bob, jamais dans le facteur";
const DEVICE: [u8; 32] = [0x5a; 32];

/// Processus fils tué à la fin du test, même en cas d'échec.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn start_relay() -> (Proc, RelayAddress) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pm-test-relay"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (Proc(child), RelayAddress::new(line.trim()).unwrap())
}

/// Le facteur, vu du processus principal.
struct Courier {
    proc: Proc,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Courier {
    fn start() -> Rc<RefCell<Self>> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pm-courier-child"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Rc::new(RefCell::new(Self {
            proc: Proc(child),
            stdin,
            stdout,
        }))
    }

    fn frame(&mut self, op: u8, body: &[u8]) -> Vec<u8> {
        let mut head = vec![op];
        head.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        self.stdin.write_all(&head).unwrap();
        self.stdin.write_all(body).unwrap();
        self.stdin.flush().unwrap();
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).unwrap();
        let mut reply = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
        self.stdout.read_exact(&mut reply).unwrap();
        reply
    }

    /// Exécute `n` créneaux ; renvoie (en attente, relevés non remis).
    fn slots(&mut self, n: u32) -> (u32, u32) {
        let r = self.frame(2, &n.to_be_bytes());
        (
            u32::from_be_bytes(r[..4].try_into().unwrap()),
            u32::from_be_bytes(r[4..].try_into().unwrap()),
        )
    }

    fn pid(&self) -> u32 {
        self.proc.0.id()
    }
}

#[derive(Clone)]
struct Pipe(Rc<RefCell<Courier>>);

impl Channel for Pipe {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ChannelClosed> {
        Ok(self.0.borrow_mut().frame(1, request))
    }
}

/// Toute la mémoire lisible d'un processus (régions de `/proc/<pid>/maps`).
fn memory(pid: &str) -> Vec<Vec<u8>> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut regions = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (range, perms) = (fields.next().unwrap(), fields.next().unwrap());
        let name = fields.nth(3).unwrap_or("");
        if !perms.starts_with('r') || name == "[vvar]" || name == "[vsyscall]" {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let start = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        let mut buf = vec![0u8; usize::try_from(end - start).unwrap()];
        if mem.seek(SeekFrom::Start(start)).is_ok() && mem.read_exact(&mut buf).is_ok() {
            regions.push(buf);
        }
    }
    assert!(!regions.is_empty(), "mémoire du processus {pid} illisible");
    regions
}

fn contains(regions: &[Vec<u8>], needle: &[u8]) -> bool {
    let (first, rest) = needle.split_first().unwrap();
    regions.iter().any(|r| {
        r.iter()
            .enumerate()
            .any(|(i, b)| b == first && r.get(i + 1..i + needle.len()).is_some_and(|w| w == rest))
    })
}

/// Connexions réseau (descripteurs `socket:`) du processus courant. Celles héritées du lanceur (shell,
/// CI) existent avant le test : on compare donc à l'ensemble relevé au départ.
fn sockets() -> std::collections::BTreeSet<String> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .map(|t| t.to_string_lossy().into_owned())
        .filter(|t| t.starts_with("socket:"))
        .collect()
}

struct Phone {
    m: Messenger,
    link: ChannelLink<Pipe>,
    courier: Rc<RefCell<Courier>>,
}

impl Phone {
    fn new(identity: &Identity) -> Self {
        let courier = Courier::start();
        Self {
            m: Messenger::new(identity).unwrap(),
            link: ChannelLink::new(Pipe(courier.clone())),
            courier,
        }
    }

    fn sync(&mut self) {
        let table = self.m.courier_table(Mode::Balanced);
        self.link.set_table(table).unwrap();
    }

    fn poll(&mut self) -> Vec<Event> {
        self.m.poll(&mut self.link, now()).unwrap()
    }
}

fn message(text: &str) -> AppMessage {
    AppMessage::new(
        MessageId::random().unwrap(),
        None,
        0,
        Body::Text(text.into()),
    )
    .unwrap()
}

#[test]
fn locked_app_courier_keeps_working_without_any_secret_and_main_process_has_no_socket() {
    let inherited = sockets();
    let (_relay, relay) = start_relay();

    // Alice : identité dont le test connaît la clé privée.
    let pair = IdentityKeyPair::generate(&mut rand::rng());
    let alice_private = pair.private_key().serialize();
    let mut alice = Phone::new(&Identity::from(pair));
    // Bob : identité tirée d'un vrai coffre (phrase de passe + secret d'appareil connus du test).
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(
        dir.path(),
        &Passphrase::new(PASSPHRASE).unwrap(),
        &DeviceSecret::from_bytes(&mut DEVICE.clone()),
        KdfParams::new(256, 1, 1).unwrap(),
    )
    .unwrap();
    let mut bob = Phone::new(&store.identity().unwrap());
    drop(store);

    // Poignée de main (commandes signées dans le principal, envoyées par le facteur).
    let inv = alice
        .m
        .create_invitation(&mut alice.link, &relay, now())
        .unwrap();
    let encoded = inv.encode();
    let relay_len = usize::from(encoded[9]);
    let queue_key = encoded[10 + relay_len + 32..10 + relay_len + 64].to_vec();
    let inv = Invitation::decode(&encoded).unwrap();
    let a: ContactId = bob
        .m
        .accept_invitation(&mut bob.link, &inv, &relay, "Alice", now())
        .unwrap();
    let Event::ContactRequested { contact: b } = alice.poll()[0].clone() else {
        panic!()
    };
    assert_eq!(
        bob.poll(),
        vec![Event::ContactConnected { contact: a.clone() }]
    );
    assert_eq!(
        alice.poll(),
        vec![Event::ContactConnected { contact: b.clone() }]
    );
    alice.sync();
    bob.sync();
    assert_eq!(
        sockets(),
        inherited,
        "poignée de main sans connexion dans le principal"
    );

    // Alice écrit (chiffré au moment de l'écriture, posé dans la sortie scellée), puis verrouille :
    // son cœur est fermé, seul son facteur reste.
    let texts = [
        "premier message très secret : rendez-vous sous le pont Mirabeau",
        "second message très secret : apporte les documents du coffre",
    ];
    for t in texts {
        alice.m.send(&mut alice.link, &b, &message(t)).unwrap();
    }
    let Phone {
        m,
        link,
        courier: alice_courier,
    } = alice;
    drop(link);
    drop(m);
    // Bob est verrouillé aussi : on ne garde que son facteur pendant les créneaux.
    let Phone {
        m: bob_m,
        link: bob_link,
        courier: bob_courier,
    } = bob;

    // Dépôts et relèves continuent sans aucun cœur ouvert.
    let mut delivered = false;
    for _ in 0..2_000 {
        let (pending, _) = alice_courier.borrow_mut().slots(1);
        let (_, inbox) = bob_courier.borrow_mut().slots(1);
        if pending == 0 && inbox >= 2 {
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "les messages ont été déposés puis relevés, app verrouillée"
    );

    // Fouille de la mémoire des deux facteurs.
    let witness = relay.as_str().as_bytes().to_vec();
    for (who, courier) in [("Alice", &alice_courier), ("Bob", &bob_courier)] {
        let regions = memory(&courier.borrow().pid().to_string());
        assert!(
            contains(&regions, &witness),
            "témoin : l'adresse du relais est trouvée chez {who}"
        );
        assert!(
            !contains(&regions, &alice_private),
            "clé privée d'identité chez le facteur de {who}"
        );
        assert!(
            !contains(&regions, &queue_key),
            "clé de file chez le facteur de {who}"
        );
        assert!(
            !contains(&regions, PASSPHRASE),
            "phrase de passe chez le facteur de {who}"
        );
        assert!(
            !contains(&regions, &DEVICE),
            "secret d'appareil chez le facteur de {who}"
        );
        for t in texts {
            assert!(
                !contains(&regions, t.as_bytes()),
                "clair d'un message chez le facteur de {who}"
            );
        }
    }

    // Bob déverrouille : les blobs, restés chiffrés dans son facteur, sont traités maintenant.
    let mut bob = Phone {
        m: bob_m,
        link: bob_link,
        courier: bob_courier,
    };
    let got: Vec<String> = bob
        .poll()
        .into_iter()
        .filter_map(|e| match e {
            Event::Message { message, .. } => match message.body() {
                Body::Text(t) => Some(t.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(got, texts.map(str::to_owned).to_vec());

    // Témoins positifs dans le processus principal : la fouille trouve bien clair et clé privée là où
    // ils sont.
    let own = memory("self");
    assert!(
        contains(&own, texts[0].as_bytes()),
        "témoin : clair dans le principal"
    );
    assert!(
        contains(&own, &alice_private),
        "témoin : clé privée dans le principal"
    );

    assert_eq!(
        sockets(),
        inherited,
        "le processus principal n'a ouvert aucune connexion réseau"
    );
}
