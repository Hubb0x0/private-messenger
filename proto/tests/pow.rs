//! Tests de la preuve de travail anti-spam (PROTOCOL.md §9).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pm_proto::pow::{self, MAX_POW_BITS};
use pm_proto::{
    AuthKey, BLOB_LEN, Blob, Command, QueueLifetime, Response, SendId, SessionNonce, SignedCommand,
};

fn nonce(b: u8) -> SessionNonce {
    SessionNonce::from_bytes([b; 32])
}

fn new_cmd() -> Command {
    Command::New {
        recipient_pub: AuthKey::from_seed(&mut [5; 32]).public(),
        lifetime: QueueLifetime::Relay,
    }
}

fn send_cmd(b: u8) -> Command {
    Command::Send {
        send_id: SendId::from_bytes([b; 32]),
        blob: Blob::from_bytes(&[b; BLOB_LEN]).unwrap(),
    }
}

#[test]
fn solved_proof_is_valid_only_for_its_session_and_command() {
    let bits = 12;
    let sol = pow::solve(&nonce(1), &new_cmd(), bits).unwrap();
    assert!(pow::check(&nonce(1), &new_cmd(), sol, bits));
    assert!(
        !pow::check(&nonce(2), &new_cmd(), sol, bits),
        "autre session"
    );
    assert!(
        !pow::check(&nonce(1), &send_cmd(1), sol, bits),
        "autre commande"
    );
    let sol2 = pow::solve(&nonce(1), &send_cmd(1), bits).unwrap();
    assert!(pow::check(&nonce(1), &send_cmd(1), sol2, bits));
    assert!(!pow::check(&nonce(1), &send_cmd(2), sol2, bits));
}

#[test]
fn difficulty_is_enforced() {
    // Une solution trouvée pour 4 bits a très peu de chances de valoir pour 20 bits ; on cherche une
    // solution à exactement 4 bits (et pas 5) pour rendre le test déterministe.
    let mut found = None;
    for s in 0u64..1_000_000 {
        if pow::check(&nonce(3), &new_cmd(), s, 4) && !pow::check(&nonce(3), &new_cmd(), s, 5) {
            found = Some(s);
            break;
        }
    }
    let s = found.unwrap();
    assert!(!pow::check(&nonce(3), &new_cmd(), s, 20));
    // Difficulté nulle : toute solution est valide.
    assert!(pow::check(&nonce(3), &new_cmd(), 0, 0));
    // Au-delà du maximum : toujours refusé, et `solve` refuse de chercher.
    assert!(!pow::check(&nonce(3), &new_cmd(), s, MAX_POW_BITS + 1));
    assert!(pow::solve(&nonce(3), &new_cmd(), MAX_POW_BITS + 1).is_none());
}

#[test]
fn pow_field_roundtrips_in_blocks() {
    let c = SignedCommand::unsigned(new_cmd()).with_pow(0x0102_0304_0506_0708);
    assert_eq!(c.pow(), 0x0102_0304_0506_0708);
    let d = SignedCommand::decode(&c.encode()[..]).unwrap();
    assert_eq!(d, c);
    let k = AuthKey::from_seed(&mut [1; 32]);
    let s = SignedCommand::sign(new_cmd(), &k, &nonce(1))
        .solve_pow(&nonce(1), 8)
        .unwrap();
    assert!(pow::check(&nonce(1), s.command(), s.pow(), 8));
    // La preuve ne fait pas partie du message signé : la signature reste valide.
    assert!(s.verify(&k.public(), &nonce(1)));
}

#[test]
fn hello_announces_difficulty() {
    let h = Response::Hello {
        nonce: nonce(9),
        pow_bits: 20,
    };
    assert_eq!(
        Response::decode(&h.encode(pm_proto::SMALL_BLOCK_LEN)[..]).unwrap(),
        h
    );
    let mut raw = h.encode(pm_proto::SMALL_BLOCK_LEN);
    raw[4 + 32] = MAX_POW_BITS + 1; // difficulté hors bornes
    assert!(Response::decode(&raw).is_err());
}

#[test]
fn only_unauthenticated_commands_need_a_proof() {
    let k = AuthKey::from_seed(&mut [1; 32]);
    let n = nonce(1);
    assert!(SignedCommand::sign(new_cmd(), &k, &n).needs_pow());
    assert!(SignedCommand::unsigned(send_cmd(1)).needs_pow());
    assert!(!SignedCommand::sign(send_cmd(1), &k, &n).needs_pow());
    let r = pm_proto::RecvId::from_bytes([1; 32]);
    assert!(
        !SignedCommand::sign(
            Command::Recv {
                recv_id: r,
                ack: None,
            },
            &k,
            &n
        )
        .needs_pow()
    );
    assert!(!SignedCommand::sign(Command::Del { recv_id: r }, &k, &n).needs_pow());
}

// ---- Campagne red team : tests ajoutés pour les mutations survivantes (cargo-mutants, REDTEAM.md).

/// Commande et solution précalculées : SHA-256(défi ‖ solution) commence par 30 bits nuls (recherche
/// hors ligne, ~2^30 hachages ; recalculée pour le corps de `RECV` du protocole v2) ; permet de tester la difficulté maximale sans calcul.
fn hard_cmd() -> Command {
    Command::Recv {
        recv_id: pm_proto::RecvId::from_bytes([7; 32]),
        ack: None,
    }
}
const HARD_SOLUTION: u64 = 1_313_216_837;

#[test]
fn the_maximum_difficulty_is_usable_and_nothing_above() {
    assert!(pow::check(
        &nonce(9),
        &hard_cmd(),
        HARD_SOLUTION,
        MAX_POW_BITS
    ));
    assert!(pow::check(&nonce(9), &hard_cmd(), HARD_SOLUTION, 20));
    // Au-delà du plafond : toujours faux, même pour une solution qui aurait assez de bits nuls.
    assert!(!pow::check(
        &nonce(9),
        &hard_cmd(),
        HARD_SOLUTION,
        MAX_POW_BITS + 1
    ));
    assert!(!pow::check(&nonce(9), &hard_cmd(), HARD_SOLUTION, u8::MAX));
    assert!(pow::solve(&nonce(9), &hard_cmd(), MAX_POW_BITS + 1).is_none());
}

#[test]
fn a_proof_is_admitted_once_per_session() {
    let k = AuthKey::from_seed(&mut [5; 32]);
    let n = nonce(1);
    let new = SignedCommand::sign(new_cmd(), &k, &n);
    let mut ledger = pow::PowLedger::new();
    assert!(ledger.admit(&n, &new));
    assert!(!ledger.admit(&n, &new), "rejeu admis");
    // Nouvelle session : nouveau registre (et nouveau nonce côté relais).
    assert!(pow::PowLedger::new().admit(&n, &new));
    // Les commandes sans preuve sont toujours admises, autant de fois qu'elles arrivent.
    let recv = SignedCommand::sign(hard_cmd(), &k, &n);
    for _ in 0..3 {
        assert!(ledger.admit(&n, &recv));
    }
}

#[test]
fn a_session_admits_a_bounded_number_of_proofs() {
    let n = nonce(1);
    let mut ledger = pow::PowLedger::new();
    let distinct = |i: usize| {
        let mut pk = [0u8; 32];
        pk[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
        SignedCommand::unsigned(Command::New {
            recipient_pub: pk,
            lifetime: QueueLifetime::Relay,
        })
    };
    for i in 0..pow::MAX_POW_PER_SESSION {
        assert!(ledger.admit(&n, &distinct(i)), "preuve {i} refusée");
    }
    assert!(!ledger.admit(&n, &distinct(pow::MAX_POW_PER_SESSION)));
}

/// Le client sait résoudre à la difficulté maximale : identifiant choisi hors ligne pour que la première
/// solution à 28 bits soit petite (267), donc trouvée instantanément.
#[test]
fn the_client_solves_at_the_maximum_difficulty() {
    let mut id = [7u8; 32];
    id[..8].copy_from_slice(&76_903u64.to_be_bytes());
    let cmd = Command::Recv {
        recv_id: pm_proto::RecvId::from_bytes(id),
        ack: None,
    };
    assert_eq!(pow::solve(&nonce(9), &cmd, MAX_POW_BITS), Some(267));
}
