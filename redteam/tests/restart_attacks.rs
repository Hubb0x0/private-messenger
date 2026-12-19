//! Red team — relais redémarré ou qui a perdu ses files (docs/REDTEAM.md, constat RT-13).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_core::Error;
use pm_core::messenger::{Event, Messenger, RelayAddress, RelayLink};
use pm_core::secrets::Identity;
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "relais.test:5223";

struct Net(RelayState);

fn fresh() -> RelayState {
    RelayState::new(Limits {
        pow_bits: 4,
        ..Limits::default()
    })
    .unwrap()
}

impl RelayLink for Net {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        let nonce = self.0.session_nonce();
        let mut signed = match key {
            Some(k) => SignedCommand::sign(command, k, &nonce),
            None => SignedCommand::unsigned(command),
        };
        if signed.needs_pow() {
            signed = signed
                .solve_pow(&nonce, self.0.pow_bits())
                .ok_or(Error::Crypto)?;
        }
        Ok(self.0.handle(&signed, &nonce, NOW / 3600))
    }
}

/// RT-13 — Le relais (sans état durable, par conception) redémarre : toutes les files disparaissent.
/// Le client recevait « refusé » à chaque relève de sa propre file et le traitait comme une file vide :
/// la conversation était morte sans que personne ne le sache (le contact ne pouvait plus écrire, et
/// l'utilisateur attendait des messages qui n'arriveraient jamais). La perte doit être signalée, une
/// seule fois par contact.
#[test]
fn rt13_a_lost_queue_is_reported_instead_of_looking_empty() {
    let relay = RelayAddress::new(RELAY).unwrap();
    let mut net = Net(fresh());
    let mut alice = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(&Identity::generate().unwrap()).unwrap();
    let inv = alice.create_invitation(&mut net, &relay, NOW).unwrap();
    let a = bob
        .accept_invitation(&mut net, &inv, &relay, "", NOW)
        .unwrap();
    let ev = alice.poll(&mut net, NOW).unwrap();
    let Some(Event::ContactRequested { contact: b }) = ev.first().cloned() else {
        panic!("{ev:?}")
    };
    bob.poll(&mut net, NOW).unwrap();
    alice.poll(&mut net, NOW).unwrap();
    assert!(alice.is_connected(&b).unwrap() && bob.is_connected(&a).unwrap());

    net.0 = fresh(); // redémarrage du relais
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueLost { contact: b.clone() }]
    );
    assert_eq!(
        alice.poll(&mut net, NOW).unwrap(),
        vec![],
        "signalé une fois"
    );
    assert_eq!(
        bob.poll(&mut net, NOW).unwrap(),
        vec![Event::QueueLost { contact: a }]
    );
}
