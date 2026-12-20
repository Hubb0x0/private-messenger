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
    AuthKey, BLOB_LEN, BLOCK_LEN, Blob, Command, ErrorCode, QueueLifetime, Response,
    SMALL_BLOCK_LEN, SessionNonce, SignedCommand,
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

/// Lit un petit bloc (réponse à toute commande autre qu'une relève, ouverture de session).
async fn read_block(s: &mut TcpStream) -> Option<Vec<u8>> {
    read_sized(s, SMALL_BLOCK_LEN).await
}

async fn read_sized(s: &mut TcpStream, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    match s.read_exact(&mut buf).await {
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}

/// Envoie une commande et lit la réponse de la taille que cette commande impose ; vérifie que le
/// relais n'envoie rien de plus.
async fn exchange(s: &mut TcpStream, cmd: &SignedCommand) -> Response {
    s.write_all(&cmd.encode()).await.unwrap();
    let block = read_sized(s, cmd.command().response_len()).await.unwrap();
    let mut extra = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), s.read(&mut extra))
            .await
            .is_err(),
        "octets en trop après la réponse"
    );
    Response::decode(&block).unwrap()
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
    s.write_all(&cmd.encode()).await.unwrap();
    let resp = Response::decode(&read_block(&mut s).await.unwrap()).unwrap();
    let Response::Ids { recv_id, .. } = resp else {
        panic!("{resp:?}")
    };
    let cmd = SignedCommand::sign(Command::Recv { recv_id, ack: None }, &key, &n);
    assert_eq!(cmd.encode().len(), SMALL_BLOCK_LEN);
    assert_eq!(exchange(&mut s, &cmd).await, Response::Empty);
}

/// RT-18 : sur le fil, une relève a la même forme (petite commande, grande réponse) que la file soit
/// vide, pleine, ou refusée ; l'acquittement voyage dans la relève suivante ; seul le dépôt est grand
/// vers le relais.
#[tokio::test]
async fn a_collection_has_the_same_shape_whatever_the_queue_holds() {
    let addr = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let n = hello(&mut s).await;
    let key = AuthKey::from_seed(&mut [1; 32]);
    let new = SignedCommand::sign(
        Command::New {
            recipient_pub: key.public(),
            lifetime: QueueLifetime::Relay,
        },
        &key,
        &n,
    )
    .solve_pow(&n, BITS)
    .unwrap();
    assert_eq!(new.encode().len(), SMALL_BLOCK_LEN);
    let Response::Ids { recv_id, send_id } = exchange(&mut s, &new).await else {
        panic!()
    };
    let recv = |ack| SignedCommand::sign(Command::Recv { recv_id, ack }, &key, &n);
    // File vide : grande réponse.
    assert_eq!(recv(None).command().response_len(), BLOCK_LEN);
    assert_eq!(exchange(&mut s, &recv(None)).await, Response::Empty);
    for fill in [1u8, 2] {
        let send = SignedCommand::unsigned(Command::Send {
            send_id,
            blob: Blob::from_bytes(&[fill; BLOB_LEN]).unwrap(),
        })
        .solve_pow(&n, BITS)
        .unwrap();
        assert_eq!(send.encode().len(), BLOCK_LEN);
        // Le premier dépôt non signé est accepté, le second refusé : petite réponse dans les deux cas.
        let r = exchange(&mut s, &send).await;
        assert_eq!(r == Response::Ok, fill == 1);
    }
    // Relève non vide, sans acquittement : le même blob est rendu tant qu'il n'est pas acquitté.
    let Response::Msg { blob_id, blob } = exchange(&mut s, &recv(None)).await else {
        panic!()
    };
    assert_eq!(blob.as_bytes(), &[1u8; BLOB_LEN]);
    assert!(matches!(
        exchange(&mut s, &recv(None)).await,
        Response::Msg { blob_id: b, .. } if b == blob_id
    ));
    // La relève suivante acquitte : la file est vide ; un acquittement répété ne change rien.
    assert_eq!(
        exchange(&mut s, &recv(Some(blob_id))).await,
        Response::Empty
    );
    assert_eq!(
        exchange(&mut s, &recv(Some(blob_id))).await,
        Response::Empty
    );
    // Relève refusée (mauvaise clé) : grande réponse aussi.
    let other = AuthKey::from_seed(&mut [9; 32]);
    let refused = SignedCommand::sign(Command::Recv { recv_id, ack: None }, &other, &n);
    assert_eq!(
        exchange(&mut s, &refused).await,
        Response::Err(ErrorCode::Refused)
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
    b.write_all(&cmd.encode()).await.unwrap();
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
    // Version et code inconnus : le relais répond dès le premier petit bloc, sans rien lire de plus.
    s.write_all(&vec![0xffu8; SMALL_BLOCK_LEN]).await.unwrap();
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
