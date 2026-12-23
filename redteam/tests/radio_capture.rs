//! RT-31 : reconnaître un téléphone d'une capture radio à l'autre (partie 2, module 5).
//!
//! L'attaquant pose un récepteur à deux endroits. À chaque fois, il capte tout ce que nos données donnent à
//! voir : les annonces, puis l'échange complet. Il compare octet par octet et cherche, pour chaque
//! téléphone de la première capture, le même dans la seconde. Le numéro de port Bluetooth, choisi par le
//! système, est ici le pire cas : toujours le même pour un téléphone donné.
//!
//! Hors de portée de ce test, et écrit dans THREAT_MODEL : l'adresse radio (gérée par Android), la
//! puissance et l'empreinte physique de l'émetteur, et le suivi à vue pendant une même activation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use pm_proto::{BLOB_LEN, Blob};
use pm_radio::{Action, DayKey, Exchange, first_key, next_key, slot};
use rand::Rng;

const PHONES: usize = 60;
const WINDOW: u64 = 15_000_000;

struct Phone {
    today: DayKey,
    later: DayKey,
    port: u8,
    /// Témoin : ce que donnerait un identifiant fixe.
    fixed: [u8; 15],
}

/// Tout ce qui passe en clair pour un observateur.
fn capture(phone: &Phone, key: &DayKey, window: u64, fixed: bool) -> Vec<u8> {
    let mut seen = Vec::new();
    for w in window..window + 2 {
        let mut advert = slot(key, w).unwrap().advert(phone.port);
        if fixed {
            advert[..15].copy_from_slice(&phone.fixed);
        }
        seen.extend(advert);
    }
    let s = slot(key, window).unwrap();
    // Mêmes messages en attente aux deux moments : le cas le plus favorable à l'attaquant.
    let waiting = vec![Blob::from_bytes(&[phone.port; BLOB_LEN]).unwrap(); 2];
    let mut a = Exchange::new(&s, true, vec![]).unwrap();
    let mut b = Exchange::new(&s, false, waiting).unwrap();
    let mut wires = [Vec::new(), Vec::new()];
    let mut wants: [Option<usize>; 2] = [None, None];
    let mut done = [false, false];
    while done != [true, true] {
        for i in 0..2 {
            let need = wants[i].unwrap_or(0);
            if wires[i].len() < need {
                continue;
            }
            wants[i] = None;
            let input: Vec<u8> = wires[i].drain(..need).collect();
            let side = if i == 0 { &mut a } else { &mut b };
            match side.step(&input).unwrap() {
                Action::Write(w) => {
                    // Le début suffit : la suite est du même chiffré.
                    seen.extend(&w[..w.len().min(400)]);
                    wires[1 - i].extend(w);
                }
                Action::Read(n) => wants[i] = Some(n),
                Action::Done => done[i] = true,
            }
        }
    }
    seen
}

/// Part des téléphones retrouvés d'une capture à l'autre.
fn recognised(phones: &[Phone], fixed: bool) -> f64 {
    let first: Vec<_> = phones
        .iter()
        .map(|p| capture(p, &p.today, WINDOW, fixed))
        .collect();
    let second: Vec<_> = phones
        .iter()
        .map(|p| capture(p, &p.later, WINDOW + 5 * 720, fixed))
        .collect();
    let found = first
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            let score = |b: &Vec<u8>| {
                assert_eq!(a.len(), b.len(), "même taille pour tous");
                a.iter().zip(b).filter(|(x, y)| x == y).count()
            };
            let best = (0..second.len())
                .max_by_key(|j| score(&second[*j]))
                .unwrap();
            best == *i
        })
        .count();
    f64::from(u32::try_from(found).unwrap()) / f64::from(u32::try_from(phones.len()).unwrap())
}

#[test]
fn rt31_two_radio_captures_do_not_show_the_same_phone() {
    let mut rng = rand::rng();
    let phones: Vec<Phone> = (0..PHONES)
        .map(|_| {
            let today = first_key(&rng.random(), &rng.random()).unwrap();
            let mut later = today.clone();
            for _ in 0..5 {
                later = next_key(&later).unwrap();
            }
            Phone {
                today,
                later,
                port: rng.random_range(0x80..=0xff),
                fixed: rng.random(),
            }
        })
        .collect();
    let (ours, naive) = (recognised(&phones, false), recognised(&phones, true));
    println!(
        "téléphones reconnus : {:.0} % ; avec un identifiant fixe : {:.0} % ; hasard : {:.1} %",
        ours * 100.0,
        naive * 100.0,
        100.0 / 60.0
    );
    assert!(
        naive > 0.95,
        "témoin : l'attaque sait reconnaître un téléphone"
    );
    assert!(ours < 0.15, "mieux que le hasard : {ours}");
}

/// Un téléphone saisi aujourd'hui ne permet pas de relire les captures d'hier et d'avant : la clé d'un jour
/// ne donne que les suivantes.
#[test]
fn rt31_todays_key_does_not_recognise_past_captures() {
    let old = first_key(&[3; 32], &[4; 32]).unwrap();
    let advert = slot(&old, WINDOW).unwrap().advert(0x90);
    let mut key = next_key(&next_key(&old).unwrap()).unwrap();
    for _ in 0..50 {
        assert_eq!(slot(&key, WINDOW).unwrap().port(&advert), None);
        key = next_key(&key).unwrap();
    }
}
