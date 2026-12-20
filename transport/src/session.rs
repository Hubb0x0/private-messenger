//! Session de blocs avec un relais sur un flux quelconque (PROTOCOL.md §3.2, §5).

use pm_proto::{AuthKey, Command, Response, SMALL_BLOCK_LEN, SessionNonce, SignedCommand};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{MAX_WAKE_POW_BITS, OPERATION_TIMEOUT};

/// Échec d'une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Le flux a été fermé avant le moindre octet de réponse (relais ayant fermé une connexion inactive).
    Closed,
    /// Toute autre erreur (délai, réponse mal formée, coupure en cours de réponse).
    Broken,
}

/// Session ouverte : nonce et difficulté lus dans le `HELLO` du relais.
pub struct BlockSession<S> {
    stream: S,
    nonce: SessionNonce,
    pow_bits: u8,
}

impl<S> std::fmt::Debug for BlockSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BlockSession(<masqué>)")
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> BlockSession<S> {
    /// Lit le `HELLO` du relais.
    pub async fn open(mut stream: S) -> Result<Self, Failure> {
        let Response::Hello { nonce, pow_bits } =
            read_response(&mut stream, SMALL_BLOCK_LEN).await?
        else {
            return Err(Failure::Broken);
        };
        Ok(Self {
            stream,
            nonce,
            pow_bits,
        })
    }

    /// Nonce de la session.
    pub fn nonce(&self) -> SessionNonce {
        self.nonce
    }

    /// Difficulté de preuve de travail annoncée par le relais.
    pub fn pow_bits(&self) -> u8 {
        self.pow_bits
    }

    /// Signe (si `key`), ajoute la preuve de travail exigée, envoie la commande et lit la réponse.
    pub async fn request(
        &mut self,
        command: Command,
        key: Option<&AuthKey>,
    ) -> Result<Response, Failure> {
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &self.nonce),
            None => SignedCommand::unsigned(command),
        };
        // Réveil vers un relais choisi par un contact : difficulté plafonnée (red team RT-04).
        if matches!(signed.command(), Command::Wake { .. }) && self.pow_bits > MAX_WAKE_POW_BITS {
            return Err(Failure::Broken);
        }
        if signed.needs_pow() {
            signed = signed
                .solve_pow(&self.nonce, self.pow_bits)
                .ok_or(Failure::Broken)?;
        }
        self.request_signed(&signed).await
    }

    /// Envoie une commande déjà signée (et munie de sa preuve) pour cette session, et lit la réponse.
    pub async fn request_signed(&mut self, signed: &SignedCommand) -> Result<Response, Failure> {
        // Réveil vers un relais choisi par un contact : difficulté plafonnée (red team RT-04).
        if matches!(signed.command(), Command::Wake { .. }) && self.pow_bits > MAX_WAKE_POW_BITS {
            return Err(Failure::Broken);
        }
        let block = signed.encode();
        // `flush` obligatoire : le flux d'Arti retient une cellule partielle jusqu'au `flush`.
        let send = async {
            self.stream.write_all(&block[..]).await?;
            self.stream.flush().await
        };
        match tokio::time::timeout(OPERATION_TIMEOUT, send).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(Failure::Closed),
            Err(_) => return Err(Failure::Broken),
        }
        // La taille de la réponse est fixée par la commande envoyée, jamais par ce que le relais répond.
        read_response(&mut self.stream, signed.command().response_len()).await
    }
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    len: usize,
) -> Result<Response, Failure> {
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    let read_all = async {
        while filled < len {
            let dst = buf.get_mut(filled..).ok_or(Failure::Broken)?;
            let n = stream.read(dst).await.map_err(|_| {
                if filled == 0 {
                    Failure::Closed
                } else {
                    Failure::Broken
                }
            })?;
            if n == 0 {
                return Err(if filled == 0 {
                    Failure::Closed
                } else {
                    Failure::Broken
                });
            }
            filled = filled.saturating_add(n);
        }
        Ok(())
    };
    tokio::time::timeout(OPERATION_TIMEOUT, read_all)
        .await
        .map_err(|_| Failure::Broken)??;
    Response::decode(&buf).map_err(|_| Failure::Broken)
}
