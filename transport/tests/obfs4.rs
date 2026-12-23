//! Ponts obfs4 de bout en bout : le vrai client Tor (Arti), le vrai programme `pm-obfs4` et un vrai pont
//! obfs4 sur cette machine, avec un espion sur la ligne. Aucun réseau extérieur.
//!
//! Demande Go (docs/BUILD.md) : les deux programmes sont construits depuis `bridge-helper/`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use pm_transport::Link;
use pm_transport::tor::{Bridges, TorConnector, TorDirs, tor_link};

const FINGERPRINT: &str = "8C00000DFE0046ABCDFAD191144399CB520C29E8";

/// Un test à la fois : [`outside`] regarde tout le processus.
static ALONE: Mutex<()> = Mutex::new(());

/// (pm-obfs4, pont de test), construits une fois.
fn programs() -> &'static (PathBuf, PathBuf) {
    static BUILT: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bridge-helper");
        let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let build = |name: &str, package: &str| {
            let exe = out.join(name);
            let status = Command::new("go")
                .current_dir(&src)
                .env("CGO_ENABLED", "0")
                .args(["build", "-mod=readonly", "-o"])
                .arg(&exe)
                .arg(package)
                .status()
                .expect("Go est nécessaire (docs/BUILD.md)");
            assert!(status.success());
            exe
        };
        (
            build("pm-obfs4", "."),
            build("testbridge", "./internal/testbridge"),
        )
    })
}

/// Destination derrière le pont : garde ce qui arrive.
fn relay() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = c.read(&mut b) {
                    log.lock().unwrap().extend_from_slice(&b[..n]);
                }
            });
        }
    });
    (addr, seen)
}

/// Espion sur la ligne : relaie vers `to` et garde les octets envoyés par le téléphone.
fn spy(to: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut up = TcpStream::connect(to).unwrap();
            let (mut c2, mut up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut up2, &mut c2);
                let _ = c2.shutdown(Shutdown::Both);
            });
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = c.read(&mut b) {
                    log.lock().unwrap().extend_from_slice(&b[..n]);
                    if up.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
                let _ = up.shutdown(Shutdown::Both);
            });
        }
    });
    (addr, seen)
}

struct Bridge(Child, SocketAddr, String);

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bridge(state: &Path, to: SocketAddr) -> Bridge {
    let mut child = Command::new(&programs().1)
        .arg(state)
        .arg(to.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (addr, cert) = line.trim().split_once(' ').unwrap();
    Bridge(child, addr.parse().unwrap(), cert.to_owned())
}

fn start(dir: &Path, lines: &str, helper: Option<PathBuf>) -> Link<TorConnector> {
    let dirs = TorDirs::under(dir)
        .with_bridges(Bridges::parse(lines).unwrap())
        .with_obfs4_helper(helper);
    let link = tor_link(&dirs).unwrap();
    TorConnector::start_in_background(
        &link,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(true)),
    );
    link
}

fn wait(what: &str, seconds: u64, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// Premier message TLS d'un client : enregistrement « handshake » (22), version 3.x.
fn is_tls(b: &[u8]) -> bool {
    b.len() > 5 && b[0] == 22 && b[1] == 3
}

/// Connexions de ce processus vers l'extérieur (hors 127.0.0.1), en cours ou établies.
fn outside() -> Vec<String> {
    let mine: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter_map(|l| {
            Some(
                l.to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .to_owned(),
            )
        })
        .collect();
    let mut out = Vec::new();
    for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        for l in text.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (remote, inode) = (f[2], f[9]);
            let local = remote.starts_with("0100007F")
                || remote.starts_with("0000000000000000FFFF00000100007F");
            let none = remote.trim_start_matches('0').starts_with(':');
            if !local && !none && mine.iter().any(|i| i == inode) {
                out.push(remote.to_owned());
            }
        }
    }
    out
}

#[test]
fn a_watcher_sees_tor_on_a_plain_bridge_but_not_on_an_obfs4_bridge() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();

    // Pont simple : l'espion voit un client TLS, celui de Tor.
    let (relay_addr, _) = relay();
    let (line, seen) = spy(relay_addr);
    let _plain = start(
        &dir.path().join("a"),
        &format!("{line} {FINGERPRINT}"),
        None,
    );
    wait("aucune connexion au pont simple", 60, || {
        seen.lock().unwrap().len() > 5
    });
    assert!(is_tls(&seen.lock().unwrap()));

    // Pont obfs4 : Tor arrive au bout, l'espion ne voit que du bruit.
    let (relay_addr, received) = relay();
    std::fs::create_dir(dir.path().join("pont")).unwrap();
    let bridge = bridge(&dir.path().join("pont"), relay_addr);
    let (line, seen) = spy(bridge.1);
    let _hidden = start(
        &dir.path().join("b"),
        &format!("obfs4 {line} {FINGERPRINT} cert={} iat-mode=0", bridge.2),
        Some(programs().0.clone()),
    );
    wait("rien n'arrive au bout du pont obfs4", 60, || {
        received.lock().unwrap().len() > 100
    });
    let (received, seen) = (received.lock().unwrap(), seen.lock().unwrap());
    assert!(is_tls(&received), "Tor arrive intact");
    assert!(!is_tls(&seen));
    // Aucun morceau du message de Tor en clair sur la ligne.
    for piece in received[..100].windows(12) {
        assert!(!seen.windows(12).any(|w| w == piece));
    }
    // Octets répartis comme du hasard : aucune valeur ne domine.
    let mut count = [0usize; 256];
    for b in seen.iter() {
        count[usize::from(*b)] += 1;
    }
    assert!(*count.iter().max().unwrap() < seen.len() / 32 + 20);
    assert_eq!(outside(), Vec::<String>::new());
}

/// Le programme manque, plante ou le pont est muet : Tor n'est joint par aucun autre chemin.
#[test]
fn a_broken_helper_or_bridge_never_leads_to_a_direct_connection() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    // Le témoin fonctionne : une connexion vers une adresse autre que 127.0.0.1 est vue (ici, l'adresse de
    // cette machine sur son réseau ; `connect` en UDP n'envoie rien, il choisit seulement l'interface).
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let here = TcpListener::bind((probe.local_addr().unwrap().ip(), 0)).unwrap();
    let witness = TcpStream::connect(here.local_addr().unwrap()).unwrap();
    assert_eq!(outside().len(), 1);
    drop(witness);

    let dir = tempfile::tempdir().unwrap();
    let (relay_addr, received) = relay();
    std::fs::create_dir(dir.path().join("pont")).unwrap();
    let bridge = bridge(&dir.path().join("pont"), relay_addr);
    let (line, seen) = spy(bridge.1);
    let ok = format!("obfs4 {line} {FINGERPRINT} cert={} iat-mode=0", bridge.2);
    // Port fermé : pont injoignable.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let dead = ok.replace(&line.to_string(), &closed.to_string());
    let links = [
        start(&dir.path().join("a"), &ok, Some("/absent/pm-obfs4".into())),
        start(&dir.path().join("b"), &ok, Some("/bin/false".into())),
        start(&dir.path().join("c"), &dead, Some(programs().0.clone())),
    ];
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        assert_eq!(outside(), Vec::<String>::new());
        thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.lock().unwrap().is_empty() && received.lock().unwrap().is_empty());
    assert!(links.iter().all(|l| !l.connector().is_bootstrapped()));
}

// --- Relecture indépendante (RT-35) ---

/// Processus `pm-obfs4` encore en marche dont ce processus est le parent.
fn helpers() -> Vec<u32> {
    let me = std::process::id().to_string();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            // « pid (nom) état parent … »
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let Some((head, tail)) = stat.rsplit_once(") ") else {
                return false;
            };
            let f: Vec<&str> = tail.split(' ').collect();
            head.ends_with("(pm-obfs4") && f[0] != "Z" && f[1] == me
        })
        .collect()
}

/// Ponts retirés, changés ou réseau bloqué : le client Tor est abandonné (`TorNet::link`), son programme
/// doit s'arrêter aussi.
#[test]
fn rt35_the_helper_stops_when_its_tor_client_is_dropped() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let before = helpers();
    let dir = tempfile::tempdir().unwrap();
    let (relay_addr, received) = relay();
    std::fs::create_dir(dir.path().join("pont")).unwrap();
    let bridge = bridge(&dir.path().join("pont"), relay_addr);
    let line = format!(
        "obfs4 {} {FINGERPRINT} cert={} iat-mode=0",
        bridge.1, bridge.2
    );
    let link = start(&dir.path().join("a"), &line, Some(programs().0.clone()));
    wait("rien n'arrive au bout du pont", 60, || {
        received.lock().unwrap().len() > 100
    });
    let mine: Vec<u32> = helpers()
        .into_iter()
        .filter(|p| !before.contains(p))
        .collect();
    assert_eq!(mine.len(), 1);
    drop(link);
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end && helpers().contains(&mine[0]) {
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !helpers().contains(&mine[0]),
        "pm-obfs4 tourne encore 20 s après l'abandon du client Tor"
    );
}

/// Programme tué en pleine marche : aucune connexion directe, et il est relancé.
#[test]
fn rt35_a_helper_killed_while_running_is_replaced_without_a_direct_connection() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let before = helpers();
    let dir = tempfile::tempdir().unwrap();
    let (relay_addr, received) = relay();
    std::fs::create_dir(dir.path().join("pont")).unwrap();
    let bridge = bridge(&dir.path().join("pont"), relay_addr);
    let line = format!(
        "obfs4 {} {FINGERPRINT} cert={} iat-mode=0",
        bridge.1, bridge.2
    );
    let link = start(&dir.path().join("a"), &line, Some(programs().0.clone()));
    wait("rien n'arrive au bout du pont", 60, || {
        received.lock().unwrap().len() > 100
    });
    let new =
        |old: &[u32]| -> Vec<u32> { helpers().into_iter().filter(|p| !old.contains(p)).collect() };
    let first = new(&before);
    assert_eq!(first.len(), 1);
    assert!(
        Command::new("kill")
            .args(["-9", &first[0].to_string()])
            .status()
            .unwrap()
            .success()
    );
    let killed = Instant::now();
    received.lock().unwrap().clear();
    let mut old = before.clone();
    old.extend(&first);
    let end = Instant::now() + Duration::from_secs(400);
    while Instant::now() < end && received.lock().unwrap().len() < 100 {
        assert_eq!(outside(), Vec::<String>::new());
        TorConnector::start_in_background(
            &link,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        );
        thread::sleep(Duration::from_millis(500));
    }
    println!("relancé après {:?}", killed.elapsed());
    assert!(received.lock().unwrap().len() >= 100, "jamais relancé");
    assert_eq!(new(&old).len(), 1);
}

/// docs/THREAT_MODEL.md : les lignes de pont sont dans un fichier scellé par le keystore. Tor ne doit donc pas
/// les laisser en clair à côté, surtout après leur retrait.
#[test]
fn rt35_no_bridge_is_left_in_clear_after_it_is_removed() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let (relay_addr, received) = relay();
    std::fs::create_dir(dir.path().join("pont")).unwrap();
    let bridge = bridge(&dir.path().join("pont"), relay_addr);
    let line = format!(
        "obfs4 {} {FINGERPRINT} cert={} iat-mode=0",
        bridge.1, bridge.2
    );
    let tor = dir.path().join("a");
    let link = start(&tor, &line, Some(programs().0.clone()));
    wait("rien n'arrive au bout du pont", 60, || {
        received.lock().unwrap().len() > 100
    });
    // Témoin : tant que le pont sert, Tor l'écrit bien en clair.
    let addr = bridge.1.to_string();
    wait("Tor n'a pas écrit son état", 30, || in_clear(&tor, &addr));
    drop(link);
    // Ponts retirés : nouveau client, sans pont, sur les mêmes dossiers (jamais démarré : aucun réseau).
    let plain = tor_link(&TorDirs::under(&tor)).unwrap();
    // L'ancien client finit de s'arrêter en arrière-plan : il ne doit rien réécrire.
    thread::sleep(Duration::from_secs(3));
    drop(plain);
    assert!(!in_clear(&tor, &addr), "adresse du pont en clair");
    assert!(!in_clear(&tor, &bridge.2), "certificat du pont en clair");
}

/// Vrai si un fichier sous `dir` contient `what`.
fn in_clear(dir: &Path, what: &str) -> bool {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let path = e.path();
            if path.is_dir() {
                return in_clear(&path, what);
            }
            std::fs::read(&path).is_ok_and(|b| b.windows(what.len()).any(|w| w == what.as_bytes()))
        })
}

/// Lignes que `pm-obfs4` refuserait toujours : refusées dès la saisie.
#[test]
fn rt35_lines_the_helper_can_never_accept_are_refused() {
    let cert = "A".repeat(70);
    let mut accepted = Vec::new();
    for bad in [
        // Zone IPv6 : écartée de l'empreinte ici, refusée par `isAllowed`.
        format!("obfs4 [fe80::1%5]:443 {FINGERPRINT} cert={cert} iat-mode=0"),
        format!("obfs4 [fe80::1%0]:443 {FINGERPRINT} cert={cert} iat-mode=0"),
    ] {
        if Bridges::parse(&bad).is_ok() {
            accepted.push(bad);
        }
    }
    assert_eq!(accepted, Vec::<String>::new());
}
