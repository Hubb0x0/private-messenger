//! Red team — attaques contre le relais de réveil `pm-wake` (docs/REDTEAM.md, section « Relais »).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{AuthKey, Command, CoverRate, PushTarget, Response, SMALL_BLOCK_LEN, SignedCommand};
use pm_wake::config::Config;
use pm_wake::push::PushOutcome;
use pm_wake::server::{PushSink, bind};
use pm_wake::state::DuePush;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone)]
struct Sink;

impl PushSink for Sink {
    async fn push(&self, _due: &DuePush, _now: u64) -> PushOutcome {
        PushOutcome::Delivered
    }
}

fn target() -> PushTarget {
    let mut p256dh = [0u8; 65];
    p256dh[0] = 0x04;
    // Point P-256 valide : le générateur de la courbe.
    p256dh[1..33].copy_from_slice(&[
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ]);
    p256dh[33..].copy_from_slice(&[
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ]);
    PushTarget::unified_push("https://push.example/up/me", p256dh, [9; 16]).unwrap()
}

/// RT-01 (relais de réveil) — une preuve de travail d'inscription rejouée dans la même session ne
/// doit pas créer d'autres inscriptions (épuisement de `max_registrations` sans travail).
#[tokio::test]
async fn rt01_wake_registration_proof_cannot_be_replayed() {
    let config = Config::parse("listen = \"127.0.0.1:0\"\npow_bits = 12\n").unwrap();
    let (addr, server) = bind(config, Sink).await.unwrap();
    tokio::spawn(server);
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    s.read_exact(&mut buf).await.unwrap();
    let Response::Hello { nonce, pow_bits } = Response::decode(&buf).unwrap() else {
        panic!()
    };
    let owner = AuthKey::from_seed(&mut [3; 32]);
    let reg = SignedCommand::sign(
        Command::WakeRegister {
            owner_pub: owner.public(),
            target: target(),
            cover: CoverRate::Off,
        },
        &owner,
        &nonce,
    )
    .solve_pow(&nonce, pow_bits)
    .unwrap()
    .encode();
    let mut registered = 0;
    for _ in 0..20 {
        s.write_all(&reg[..]).await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
        if let Response::WakeId { .. } = Response::decode(&buf).unwrap() {
            registered += 1;
        }
    }
    assert_eq!(
        registered, 1,
        "{registered} inscriptions pour une seule preuve"
    );
}

/// RT-04 (relais de réveil) — `pm-wake` refuse une difficulté que les clients refuseraient de calculer
/// (au-delà de `MAX_WAKE_POW_BITS`) : sinon tous les réveils échoueraient en silence.
#[test]
fn rt04_wake_relay_refuses_a_difficulty_clients_would_reject() {
    let max = pm_proto::pow::MAX_WAKE_POW_BITS;
    assert!(Config::parse(&format!("pow_bits = {max}\n")).is_ok());
    assert!(Config::parse(&format!("pow_bits = {}\n", max + 1)).is_err());
}

/// RT-05 — SSRF par le relais de réveil : un client anonyme inscrit un « point de terminaison » qui
/// vise le réseau interne de l'hébergeur (bouclage, plages privées, lien local) ; le relais y enverrait
/// des POST à chaque réveil et révélerait par l'oubli de l'inscription (404/410) ce qui y répond.
#[test]
fn rt05_push_endpoints_cannot_target_internal_addresses() {
    let t = target();
    let PushTarget::UnifiedPush { p256dh, auth, .. } = t;
    for url in [
        "https://127.0.0.1/x",
        "https://127.1/x",
        "https://[::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://10.0.0.1/x",
        "https://192.168.1.1:8443/x",
        "https://169.254.169.254/latest",
        "https://localhost/x",
        "https://relay.localhost/x",
        "https://2130706433/x",
        "https://0x7f000001/x",
    ] {
        assert!(
            PushTarget::unified_push(url, p256dh, auth).is_err(),
            "{url} accepté"
        );
    }
    assert!(PushTarget::unified_push("https://ntfy.sh/up/abc", p256dh, auth).is_ok());
}

/// RT-05 (résolution) — même avec un nom d'hôte ordinaire, le relais de réveil ne se connecte qu'à des
/// adresses publiques : un nom qui résout vers le bouclage ou une plage privée est refusé (rebinding
/// DNS compris, puisque l'adresse vérifiée est celle utilisée).
#[test]
fn rt05_only_public_addresses_are_ever_contacted() {
    use pm_wake::push::is_public;
    use std::net::IpAddr;
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2001:db8::1",
        "198.18.0.1",
        "192.0.2.1",
    ] {
        assert!(
            !is_public(ip.parse::<IpAddr>().unwrap()),
            "{ip} jugée publique"
        );
    }
    for ip in ["1.1.1.1", "2606:4700:4700::1111", "93.184.216.34"] {
        assert!(
            is_public(ip.parse::<IpAddr>().unwrap()),
            "{ip} jugée privée"
        );
    }
}

/// RT-05 (résolution réelle) — le résolveur du relais de réveil refuse un nom qui ne résout que vers le
/// bouclage (`localhost`, résolu localement sans réseau).
#[tokio::test]
async fn rt05_resolver_refuses_names_resolving_to_loopback() {
    assert!(pm_wake::push::resolve_public("localhost").await.is_err());
}

/// Relais de réveil à `slots` places, difficulté faible.
async fn rt21_wake_relay(slots: usize) -> std::net::SocketAddr {
    let config = Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\npow_bits = 4\nmax_connections = {slots}\n"
    ))
    .unwrap();
    let (addr, server) = bind(config, Sink).await.unwrap();
    tokio::spawn(server);
    addr
}

/// Ouvre une connexion ; `None` si `Hello` n'arrive pas.
async fn hello(addr: std::net::SocketAddr) -> Option<(TcpStream, pm_proto::SessionNonce)> {
    let mut s = TcpStream::connect(addr).await.ok()?;
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    tokio::time::timeout(std::time::Duration::from_secs(2), s.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    match Response::decode(&buf).unwrap() {
        Response::Hello { nonce, .. } => Some((s, nonce)),
        r => panic!("{r:?}"),
    }
}

async fn exchange(s: &mut TcpStream, cmd: &SignedCommand) -> Option<Response> {
    s.write_all(&cmd.encode()).await.ok()?;
    let mut buf = vec![0u8; SMALL_BLOCK_LEN];
    s.read_exact(&mut buf).await.ok()?;
    Some(Response::decode(&buf).unwrap())
}

/// Clients légitimes servis sur 5 pendant que l'attaquant garde ses connexions.
async fn wake_clients_served(addr: std::net::SocketAddr) -> usize {
    let mut served = 0;
    for _ in 0..5 {
        served += usize::from(hello(addr).await.is_some());
    }
    served
}

/// RT-21 (relais de réveil) — des connexions muettes, sans aucun calcul, bloquaient tout nouveau venu :
/// il attendait qu'une place se libère. Vu en échec : 0 servi sur 5.
#[tokio::test]
async fn rt21_silent_connections_do_not_lock_the_wake_relay() {
    const SLOTS: usize = 64;
    let addr = rt21_wake_relay(SLOTS).await;
    let mut held = Vec::new();
    for _ in 0..SLOTS {
        held.push(hello(addr).await.unwrap());
    }
    assert_eq!(wake_clients_served(addr).await, 5);
}

/// RT-21 (relais de réveil) — même attaque que sur le relais de messages : une inscription (une preuve),
/// puis des `WAKE_TOUCH` gratuits sur chaque connexion. Vu en échec : 0 servi sur 5. Le propriétaire
/// d'une autre inscription garde sa connexion.
#[tokio::test]
async fn rt21_one_registration_does_not_lock_the_wake_relay() {
    const SLOTS: usize = 64;
    let addr = rt21_wake_relay(SLOTS).await;
    let register = |seed: u8, nonce: &pm_proto::SessionNonce| {
        let owner = AuthKey::from_seed(&mut [seed; 32]);
        let cmd = SignedCommand::sign(
            Command::WakeRegister {
                owner_pub: owner.public(),
                target: target(),
                cover: CoverRate::Off,
            },
            &owner,
            nonce,
        )
        .solve_pow(nonce, 4)
        .unwrap();
        (owner, cmd)
    };
    let touch = |wake_id, owner: &AuthKey, nonce: &pm_proto::SessionNonce| {
        SignedCommand::sign(Command::WakeTouch { wake_id }, owner, nonce)
    };

    let (mut victim, victim_nonce) = hello(addr).await.unwrap();
    let (victim_key, cmd) = register(1, &victim_nonce);
    let Some(Response::WakeId { wake_id: mine }) = exchange(&mut victim, &cmd).await else {
        panic!()
    };

    let (mut first, nonce) = hello(addr).await.unwrap();
    let (owner, cmd) = register(2, &nonce);
    let Some(Response::WakeId { wake_id }) = exchange(&mut first, &cmd).await else {
        panic!()
    };
    let mut held = vec![first];
    while held.len() < SLOTS - 1 {
        let (mut s, nonce) = hello(addr).await.unwrap();
        let free = touch(wake_id, &owner, &nonce);
        assert!(!free.needs_pow());
        assert_eq!(exchange(&mut s, &free).await, Some(Response::Ok));
        held.push(s);
    }
    assert_eq!(wake_clients_served(addr).await, 5);
    assert_eq!(
        exchange(&mut victim, &touch(mine, &victim_key, &victim_nonce)).await,
        Some(Response::Ok),
        "connexion légitime évincée"
    );
}
