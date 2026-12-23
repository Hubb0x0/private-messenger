//! Fuzzing de la relecture d'un état enregistré (`Messenger::restore`) : jamais de panique, et rien n'est
//! accepté sans empreinte juste. L'empreinte n'est pas un secret : ce qui la porte doit être relu aussi
//! strictement. On part donc d'un état réel (un contact, un groupe, une photo encore gardée, RT-38, une file
//! remplacée pas encore reprise, RT-40), on en change un endroit, on recalcule l'empreinte, et ce qui est accepté doit pouvoir être réécrit et relu.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pm_core::Error;
use pm_core::message::AttachmentKind;
use pm_core::messenger::{Event, Messenger, OutgoingAttachment, RelayAddress, RelayLink};
use pm_core::secrets::Identity;
use pm_proto::{AuthKey, Blob, Command, Response, SendId, SignedCommand};
use pm_relay::state::{Limits, RelayState};
use sha2::{Digest, Sha256};

/// Magie, version, empreinte.
const HEADER: usize = 4 + 1 + 32;
const NOW: u64 = 1_800_000_000;
const PHOTO: &[u8] = include_bytes!("../../tests/fixtures/gps.jpg");

/// Un relais en mémoire, et un facteur qui prend trois blocs puis plus rien, et ne rend jamais ce qui attend
/// dans une file remplacée (demandes comptées).
struct Net(RelayState, u8, usize);

impl RelayLink for Net {
    fn request(
        &mut self,
        _: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let nonce = self.0.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed.solve_pow(&nonce, self.0.pow_bits()).expect("preuve");
        }
        Ok(self.0.handle(&signed, &nonce, NOW / 3600))
    }

    fn keeps_unsent(&self) -> bool {
        true
    }

    fn take_pending(&mut self, _: &SendId) -> pm_core::Result<Vec<Blob>> {
        self.2 += 1;
        Err(Error::Network)
    }

    fn spread_room(&mut self, _: &[SendId]) -> pm_core::Result<Option<usize>> {
        Ok(Some(512))
    }

    fn spread(&mut self, _: &SendId, _: Blob) -> pm_core::Result<()> {
        self.1 = self.1.checked_sub(1).ok_or(Error::Network)?;
        Ok(())
    }
}

struct World {
    identity: Identity,
    state: Vec<u8>,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let limits = Limits { pow_bits: 1, ..Limits::default() };
        let mut net = Net(RelayState::new(limits).expect("relais"), 3, 0);
        let relay = RelayAddress::new("un.test:5223").expect("adresse");
        let identity = Identity::generate().expect("identité");
        let mut alice = Messenger::new(&identity).expect("Alice");
        let mut bob = Messenger::new(&Identity::generate().expect("identité")).expect("Bob");
        let inv = alice.create_invitation(&mut net, &relay, NOW).expect("invitation");
        let seen = bob.accept_invitation(&mut net, &inv, &relay, "", NOW).expect("acceptée");
        let events = alice.poll(&mut net, NOW).expect("relève");
        let Some(Event::ContactRequested { contact }) = events.first().cloned() else {
            panic!("demande de contact attendue")
        };
        bob.poll(&mut net, NOW).expect("relève");
        alice.poll(&mut net, NOW).expect("relève");
        bob.share_key_package(&mut net, &seen, &relay, "Bob").expect("clé");
        alice.poll(&mut net, NOW).expect("relève");
        bob.renew_all_queues(&mut net, NOW).expect("nouvelle file");
        alice.poll(&mut net, NOW).expect("relève");
        assert!(net.2 > 0, "la file remplacée est à reprendre");
        let group = alice.create_group(&mut net, &relay, "Alice").expect("groupe");
        alice.add_member(&mut net, &group, &contact).expect("membre");
        alice.open_group_spread(&group, NOW).expect("boîtes");
        let photo = OutgoingAttachment {
            kind: AttachmentKind::Image,
            mime: "",
            name: None,
            data: PHOTO,
            reply_to: None,
            view_once: false,
        };
        alice.send_group_attachment(&mut net, &group, &photo).expect("photo");
        assert!(alice.has_unsent(), "la photo est gardée");
        let state = alice.fuzzing_snapshot().expect("état").to_vec();
        assert!(Messenger::restore(&identity, &state).is_ok());
        World { identity, state }
    })
}

/// Recalcule l'empreinte.
fn seal(state: &mut [u8]) {
    let digest = Sha256::digest(&state[HEADER..]);
    state[5..HEADER].copy_from_slice(digest.as_slice());
}

fuzz_target!(|data: &[u8]| {
    let w = world();
    // Tel quel : accepté seulement avec l'empreinte juste.
    if Messenger::restore(&w.identity, data).is_ok() {
        assert_eq!(Sha256::digest(&data[HEADER..]).as_slice(), &data[5..HEADER]);
    }
    let Some((&[how, a, b, c], patch)) = data.split_first_chunk::<4>() else { return };
    let len = w.state.len() - HEADER;
    let at = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
    // Un endroit quelconque, ou la fin (boîtes encore à servir, réglages).
    let at = HEADER + if how & 1 == 0 { at % len } else { len - 1 - at % len.min(4096) };
    let mut state = w.state.clone();
    match how >> 1 & 3 {
        0 | 1 => state.iter_mut().skip(at).zip(patch).for_each(|(old, new)| *old = *new),
        2 => drop(state.splice(at..at, patch.iter().copied())),
        _ => drop(state.drain(at..(at + patch.len()).min(HEADER + len))),
    }
    if how & 8 != 0 {
        state[4] = if how & 16 == 0 { 13 } else { 14 };
    }
    seal(&mut state);
    if let Ok(m) = Messenger::restore(&w.identity, &state) {
        let again = m.fuzzing_snapshot().expect("réécriture");
        assert!(Messenger::restore(&w.identity, &again).is_ok(), "relecture");
    }
});
