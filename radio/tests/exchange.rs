//! Échange par Bluetooth (partie 2, module 5) : poignée de main, séries, attaques, formats.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{BLOB_LEN, Blob};
use pm_radio::{
    Action, DayKey, Exchange, HANDSHAKE_LEN, MAX_BLOBS, Plan, ROUND_LEN, RadioError, Slot,
    decode_blobs, encode_blobs, first_key, next_key, slot,
};

fn blob(n: usize) -> Blob {
    Blob::from_bytes(&[u8::try_from(n).unwrap(); BLOB_LEN]).unwrap()
}

fn blobs(n: usize) -> Vec<Blob> {
    (0..n).map(blob).collect()
}

fn key() -> DayKey {
    first_key(&[1; 32], &[2; 32]).unwrap()
}

/// Fait dialoguer les deux côtés ; rend les reçus de chacun et ce qu'un observateur voit passer (qui
/// parle, combien d'octets).
type Seen = Vec<(bool, usize)>;
fn talk(a: &mut Exchange, b: &mut Exchange) -> Result<(Vec<Blob>, Vec<Blob>, Seen), RadioError> {
    let mut seen = Vec::new();
    let mut wire: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut want = [None, None];
    let mut done = [false, false];
    while !(done[0] && done[1]) {
        for side in 0..2 {
            let ex: &mut Exchange = if side == 0 { a } else { b };
            let input = match want[side] {
                Some(n) if wire[side].len() < n => continue,
                Some(n) => wire[side].drain(..n).collect(),
                None => Vec::new(),
            };
            want[side] = None;
            if done[side] {
                continue;
            }
            match ex.step(&input)? {
                Action::Write(bytes) => {
                    seen.push((side == 0, bytes.len()));
                    wire[1 - side].extend(bytes);
                }
                Action::Read(n) => want[side] = Some(n),
                Action::Done => done[side] = true,
            }
        }
    }
    assert!(wire[0].is_empty() && wire[1].is_empty());
    Ok((a.take_received(), b.take_received(), seen))
}

fn pair(s: &Slot, from_a: usize, from_b: usize) -> (Exchange, Exchange) {
    (
        Exchange::new(s, true, blobs(from_a)).unwrap(),
        Exchange::new(s, false, blobs(from_b)).unwrap(),
    )
}

#[test]
fn every_blob_arrives_in_order_both_ways() {
    let s = slot(&key(), 7).unwrap();
    for (x, y) in [
        (0, 0),
        (1, 0),
        (0, 1),
        (8, 3),
        (9, 0),
        (0, 17),
        (24, 24),
        (24, 1),
        (16, 9),
    ] {
        let (mut a, mut b) = pair(&s, x, y);
        let (at_a, at_b, _) = talk(&mut a, &mut b).unwrap();
        assert!(at_a == blobs(y) && at_b == blobs(x), "{x} et {y}");
    }
    assert!(Exchange::new(&s, true, blobs(MAX_BLOBS + 1)).is_err());
}

/// Un observateur sur place ne voit pas s'il y avait des messages, ni dans quel sens.
#[test]
fn an_exchange_looks_the_same_with_or_without_messages() {
    let s = slot(&key(), 7).unwrap();
    let shape = |x, y| {
        let (mut a, mut b) = pair(&s, x, y);
        talk(&mut a, &mut b).unwrap().2
    };
    let quiet = shape(0, 0);
    assert_eq!(
        quiet,
        [
            (true, HANDSHAKE_LEN),
            (false, HANDSHAKE_LEN),
            (true, ROUND_LEN),
            (false, ROUND_LEN)
        ]
    );
    assert_eq!(shape(8, 0), quiet);
    assert_eq!(shape(1, 8), quiet);
    // Au-delà de huit : une série de plus, la même quel que soit le sens.
    assert_eq!(shape(9, 0), shape(0, 12));
}

/// Attaque : se connecter sans le secret, rejouer une poignée de main captée, modifier un octet.
#[test]
fn a_stranger_gets_nothing_and_changes_nothing() {
    let s = slot(&key(), 7).unwrap();
    let other = slot(&key(), 8).unwrap();
    // Mauvais secret : refus au premier message, sans aucune réponse.
    let mut stranger = Exchange::new(&other, true, blobs(1)).unwrap();
    let Action::Write(hello) = stranger.step(&[]).unwrap() else {
        panic!()
    };
    let mut b = Exchange::new(&s, false, blobs(3)).unwrap();
    assert_eq!(b.step(&[]).unwrap(), Action::Read(HANDSHAKE_LEN));
    assert_eq!(b.step(&hello), Err(RadioError::Refused));
    assert_eq!(b.step(&[]), Err(RadioError::Refused));
    // Rejeu : le téléphone répond à la poignée de main, puis attend, et n'envoie aucun blob.
    let (mut a, _) = pair(&s, 1, 0);
    let Action::Write(hello) = a.step(&[]).unwrap() else {
        panic!()
    };
    let mut b = Exchange::new(&s, false, blobs(3)).unwrap();
    b.step(&[]).unwrap();
    let Action::Write(answer) = b.step(&hello).unwrap() else {
        panic!()
    };
    assert_eq!(answer.len(), HANDSHAKE_LEN);
    assert_eq!(b.step(&[]).unwrap(), Action::Read(ROUND_LEN));
    assert_eq!(b.step(&vec![0; ROUND_LEN]), Err(RadioError::Refused));
    assert!(b.take_received().is_empty());
    // Octet modifié dans la troisième trame : les deux premières restent, la suite est refusée.
    let (mut a, mut b) = pair(&s, 5, 0);
    let write = |action: Result<Action, RadioError>| match action {
        Ok(Action::Write(bytes)) => bytes,
        other => panic!("{other:?}"),
    };
    b.step(&[]).unwrap();
    let answer = write(b.step(&write(a.step(&[]))));
    b.step(&[]).unwrap();
    a.step(&[]).unwrap();
    let mut series = write(a.step(&answer));
    series[2 * ROUND_LEN / 8 + 100] ^= 1;
    assert_eq!(b.step(&series), Err(RadioError::Refused));
    assert!(b.take_received() == blobs(2));
    // Longueur fausse.
    let mut b = Exchange::new(&s, false, vec![]).unwrap();
    b.step(&[]).unwrap();
    assert!(b.step(&[0; 10]).is_err());
}

#[test]
fn adverts_change_at_each_window_and_only_the_pair_reads_them() {
    let k = key();
    let s = slot(&k, 100).unwrap();
    for port in [0x80u8, 0xc1, 0xff] {
        assert_eq!(s.port(&s.advert(port)), Some(port));
    }
    let next = slot(&k, 101).unwrap();
    assert_ne!(s.advert(0x80)[..15], next.advert(0x80)[..15]);
    assert_eq!(next.port(&s.advert(0x80)), None);
    assert_eq!(s.port(&s.advert(0x80)[..15]), None);
    // Le port lui-même est masqué : le même port ne donne pas toujours le même octet.
    let masked: std::collections::HashSet<u8> = (0..40)
        .map(|w| slot(&k, w).unwrap().advert(0x80)[15])
        .collect();
    assert!(masked.len() > 20);
    // Même clé quel que soit l'ordre des moitiés ; autre jour ou autre paire, autres valeurs.
    assert_eq!(first_key(&[2; 32], &[1; 32]).unwrap(), k);
    let tomorrow = next_key(&k).unwrap();
    let stranger = first_key(&[1; 32], &[3; 32]).unwrap();
    for other in [&tomorrow, &stranger] {
        assert_eq!(slot(other, 100).unwrap().port(&s.advert(0x80)), None);
        assert!(slot(other, 100).unwrap() != s);
    }
    assert_eq!(format!("{s:?}"), "Slot(<masqué>)");
}

#[test]
fn plans_are_strict() {
    let slots = |r: std::ops::Range<u64>| r.map(|w| slot(&key(), w).unwrap()).collect::<Vec<_>>();
    let plan = Plan {
        advertiser: true,
        slots: slots(5..9),
        blobs: blobs(2),
    };
    let bytes = plan.encode().unwrap();
    assert!(Plan::decode(&bytes).unwrap() == plan);
    assert_eq!(format!("{plan:?}"), "Plan(<masqué>)");
    for cut in [0, 1, 2, 3, 40, bytes.len() - 1] {
        assert!(Plan::decode(&bytes[..cut]).is_err());
    }
    for (at, value) in [(0, 2), (1, 2), (2, 0), (2, 3), (3 + 7, 4)] {
        let mut bad = bytes.to_vec();
        bad[at] = value;
        assert!(Plan::decode(&bad).is_err(), "octet {at}");
    }
    let mut long = bytes.to_vec();
    long.push(0);
    assert!(Plan::decode(&long).is_err());
    let with = |slots| Plan {
        advertiser: false,
        slots,
        blobs: vec![],
    };
    assert!(with(slots(0..16)).encode().is_ok());
    assert!(with(slots(0..17)).encode().is_err());
    assert!(with(vec![]).encode().is_err());
    let mut hole = slots(0..3);
    hole.remove(1);
    assert!(with(hole).encode().is_err());
    let mut end = slots(1..3);
    end[0].window = u64::MAX;
    assert!(with(end).encode().is_err());

    assert!(encode_blobs(&blobs(MAX_BLOBS + 1)).is_err());
    let list = encode_blobs(&blobs(3)).unwrap();
    assert!(decode_blobs(&list).unwrap() == blobs(3));
    assert!(decode_blobs(&list[..list.len() - 1]).is_err());
    assert!(decode_blobs(&[]).is_err());
    let mut many = vec![25u8];
    many.resize(1 + 25 * BLOB_LEN, 0);
    assert!(decode_blobs(&many).is_err());
}

/// Une liaison refusée ne peut jamais passer pour un échange terminé, même si l'appelant insiste.
#[test]
fn an_error_is_final_and_never_looks_like_success() {
    let key = first_key(&[1; 32], &[2; 32]).unwrap();
    let mut side = Exchange::new(&slot(&key, 7).unwrap(), false, vec![]).unwrap();
    assert!(matches!(side.step(&[]), Ok(Action::Read(_))));
    assert!(side.step(&[9; HANDSHAKE_LEN]).is_err());
    for _ in 0..3 {
        assert!(side.step(&[]).is_err());
    }
    assert!(side.take_received().is_empty());
}

/// La clé du lendemain dépend de celle du jour, ne lui ressemble pas et n'est pas une constante.
#[test]
fn the_next_key_depends_on_the_current_one() {
    let (k, other) = (key(), first_key(&[1; 32], &[3; 32]).unwrap());
    let next = next_key(&k).unwrap();
    assert_eq!(*next, *next_key(&k).unwrap());
    assert_ne!(*next, *k);
    assert_ne!(*next, [0; 32]);
    assert_ne!(*next, *next_key(&other).unwrap());
    assert_ne!(*next, *next_key(&next).unwrap());
}

/// Celui qui cherche (rôle 0) et un plan plein passent ; le tampon qui porte les secrets n'est jamais
/// agrandi en route, ce qui laisserait une copie non effacée en mémoire.
#[test]
fn a_full_plan_passes_and_its_secrets_are_never_moved() {
    let plan = Plan {
        advertiser: false,
        slots: (0..16).map(|w| slot(&key(), w).unwrap()).collect(),
        blobs: blobs(MAX_BLOBS),
    };
    let bytes = plan.encode().unwrap();
    assert_eq!(bytes.capacity(), bytes.len());
    let read = Plan::decode(&bytes).unwrap();
    assert!(read == plan && !read.advertiser);
    assert_eq!(
        decode_blobs(&encode_blobs(&plan.blobs).unwrap())
            .unwrap()
            .len(),
        24
    );
}

/// Ce qui peut finir dans un journal ne montre que des tailles.
#[test]
fn debug_output_shows_sizes_only() {
    let secret = Action::Write(vec![171; 3]);
    assert_eq!(format!("{secret:?}"), "Write(3 octets)");
    assert_eq!(
        format!("{:?} {:?}", Action::Read(5), Action::Done),
        "Read(5) Done"
    );
    let side = Exchange::new(&slot(&key(), 7).unwrap(), true, blobs(1)).unwrap();
    assert_eq!(format!("{side:?}"), "Exchange(<masqué>)");
    assert_eq!(RadioError::Malformed.to_string(), "données radio invalides");
    assert_eq!(RadioError::Refused.to_string(), "liaison radio refusée");
}
