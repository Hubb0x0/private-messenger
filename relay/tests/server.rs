//! Tests du serveur TCP du relais : session, blocs de taille fixe, entrées invalides.
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::time::Duration;

use pm_proto::{
    AuthKey, BLOCK_LEN, Command, ErrorCode, QueueLifetime, Response, SessionNonce, SignedCommand,
};
use pm_relay::config::Config;
use pm_relay::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Difficulté réduite pour la rapidité des tests (la valeur par défaut est 20).
const BITS: u8 = 8;

async fn start() -> std::net::SocketAddr {
    let config = Config {
        listen: "127.0.0.1:0".into(),
        idle_timeout_secs: 2,
        pow_bits: BITS,
        ..Config::default()
    };
    let (addr, fut) = server::bind(config).await.unwrap();
    tokio::spawn(fut);
    addr
}

async fn read_block(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK_LEN];
    match s.read_exact(&mut buf).await {
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}

async fn hello(s: &mut TcpStream) -> SessionNonce {
    match Response::decode(&read_block(s).await.unwrap()).unwrap() {
        Response::Hello { nonce, pow_bits } => {
            assert_eq!(pow_bits, BITS);
            nonce
        }
        r => panic!("{r:?}"),
    }
}

#[tokio::test]
async fn session_nonce_then_fixed_size_responses() {
    let addr = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let n = hello(&mut s).await;
    let key = AuthKey::from_seed(&mut [1; 32]);
    let cmd = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        &n,
    )
    .solve_pow(&n, BITS)
    .unwrap();
    s.write_all(&cmd.encode()[..]).await.unwrap();
    let resp = Response::decode(&read_block(&mut s).await.unwrap()).unwrap();
    let Response::Ids { recv_id, .. } = resp else {
        panic!("{resp:?}")
    };
    let cmd = SignedCommand::sign(Command::Recv { recv_id }, &key, &n);
    s.write_all(&cmd.encode()[..]).await.unwrap();
    assert_eq!(
        Response::decode(&read_block(&mut s).await.unwrap()).unwrap(),
        Response::Empty
    );
}

#[tokio::test]
async fn each_connection_gets_a_fresh_nonce() {
    let addr = start().await;
    let mut a = TcpStream::connect(addr).await.unwrap();
    let mut b = TcpStream::connect(addr).await.unwrap();
    assert_ne!(hello(&mut a).await, hello(&mut b).await);
}

#[tokio::test]
async fn signature_from_another_session_is_refused() {
    let addr = start().await;
    let mut a = TcpStream::connect(addr).await.unwrap();
    let na = hello(&mut a).await;
    let mut b = TcpStream::connect(addr).await.unwrap();
    let _nb = hello(&mut b).await;
    let key = AuthKey::from_seed(&mut [1; 32]);
    let cmd = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        &na,
    )
    .solve_pow(&na, BITS)
    .unwrap();
    b.write_all(&cmd.encode()[..]).await.unwrap();
    assert_eq!(
        Response::decode(&read_block(&mut b).await.unwrap()).unwrap(),
        Response::Err(ErrorCode::Refused)
    );
}

#[tokio::test]
async fn malformed_block_gets_error_then_connection_closes() {
    let addr = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    hello(&mut s).await;
    s.write_all(&vec![0xffu8; BLOCK_LEN]).await.unwrap();
    assert_eq!(
        Response::decode(&read_block(&mut s).await.unwrap()).unwrap(),
        Response::Err(ErrorCode::Malformed)
    );
    assert!(read_block(&mut s).await.is_none());
}

#[tokio::test]
async fn idle_connection_is_closed() {
    let addr = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    hello(&mut s).await;
    let r = tokio::time::timeout(Duration::from_secs(5), read_block(&mut s))
        .await
        .unwrap();
    assert!(r.is_none());
}

#[tokio::test]
async fn partial_block_then_close_does_not_crash_server() {
    let addr = start().await;
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        hello(&mut s).await;
        s.write_all(&[1, 2, 3]).await.unwrap();
    }
    let mut s = TcpStream::connect(addr).await.unwrap();
    hello(&mut s).await;
}
