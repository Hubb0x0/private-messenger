//! Fuzzing des messages entre le processus principal et le facteur : décodage strict sans panique,
//! réencodage identique de tout message accepté, et traitement complet par le facteur (réseau simulé
//! qui accepte tout) sans panique ni dépassement des plafonds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pm_courier::courier::{MAX_INBOX_TOTAL, MAX_PENDING_TOTAL, Network, Prepared, Unreachable};
use pm_courier::{Courier, Reply, Request};
use pm_proto::secrets::AuthKey;
use pm_proto::{BLOB_LEN, Blob, BlobId, Command, RelayAddress, Response, SessionNonce, SignedCommand};

/// Réseau qui accepte tout ; une relève sur deux rend un blob neuf, pour exercer l'entrée et les
/// acquittements différés.
#[derive(Default)]
struct Accept(u8);

impl Network for Accept {
    fn request(&mut self, _: &RelayAddress, c: Command, _: Option<&AuthKey>) -> Result<Response, Unreachable> {
        if !matches!(c, Command::Recv { .. }) {
            return Ok(Response::Ok);
        }
        self.0 = self.0.wrapping_add(1);
        if self.0 % 2 == 0 {
            return Ok(Response::Empty);
        }
        let blob = Blob::from_bytes(&[self.0; BLOB_LEN]).map_err(|_| Unreachable)?;
        Ok(Response::Msg { blob_id: BlobId::from_bytes([self.0; 16]), blob })
    }
    fn prepare(&mut self, _: &RelayAddress, _: &Command) -> Result<Prepared, Unreachable> {
        Ok(Prepared { ticket: 1, nonce: SessionNonce::from_bytes([0; 32]), pow_bits: 0 })
    }
    fn submit(&mut self, _: u64, _: &SignedCommand) -> Result<Response, Unreachable> {
        Ok(Response::Ok)
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Request::decode(data) {
        assert_eq!(r.encode().unwrap(), data);
    }
    if let Ok(r) = Reply::decode(data) {
        assert_eq!(r.encode().unwrap(), data);
    }
    // Suite de messages séparés par une longueur sur 2 octets.
    let mut c = Courier::new();
    let mut net = Accept::default();
    let mut rest = data;
    let mut now = 0u64;
    while rest.len() >= 2 {
        let n = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
        let (msg, tail) = rest.split_at(n.min(rest.len()));
        rest = tail;
        let reply = c.handle(&mut net, msg, now);
        assert!(Reply::decode(&reply).is_ok());
        now = now.saturating_add(1_000_000);
        c.tick(&mut net, now);
        // Un enregistrement sur deux : les acquittements partent tantôt, tantôt non.
        if n % 2 == 0 {
            let _ = c.save();
            c.saved(n % 4 == 0);
        }
        assert!(c.inbox_len() <= MAX_INBOX_TOTAL && c.pending_len() <= MAX_PENDING_TOTAL);
    }
    if let Ok(saved) = c.save() {
        assert!(Courier::load(&saved, 0).is_ok());
    }
});
