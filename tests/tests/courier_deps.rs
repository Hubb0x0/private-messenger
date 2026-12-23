//! Le facteur ne peut pas détenir ce qu'il ne sait pas manipuler : ni `pm-courier`, ni `pm-transport`
//! (son accès réseau), ni `pm-radio` (échange par Bluetooth) ne dépendent du cœur, de libsignal, d'OpenMLS ni de la dérivation de la clé du
//! coffre (Argon2) ; `pm-courier` ne dépend d'aucune base SQLite. `pm-transport` en contient une, mais
//! uniquement par Arti (`tor-dirmgr`, cache public de l'annuaire Tor) : c'est vérifié aussi. Vérifié sur
//! l'arbre réel des dépendances (`cargo tree`, dépendances normales, toutes fonctionnalités).
// Code de test uniquement (politique de clippy.toml étendue aux utilitaires des tests d'intégration).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::process::Command;

const FORBIDDEN: [&str; 5] = [
    "pm-core",
    "libsignal-protocol",
    "libsignal-core",
    "openmls",
    "argon2",
];

const SQLITE: [&str; 2] = ["rusqlite", "libsqlite3-sys"];

fn cargo_tree(args: &[&str]) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "tree",
            "--locked",
            "--offline",
            "-e",
            "normal",
            "--all-features",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(out.status.success(), "cargo tree a échoué : {args:?}");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

fn tree(package: &str) -> Vec<String> {
    cargo_tree(&["-p", package])
}

#[test]
fn courier_and_transport_never_link_the_core_or_its_secrets() {
    for package in ["pm-courier", "pm-transport", "pm-radio"] {
        let deps = tree(package);
        assert!(deps.iter().any(|d| d == package), "arbre lu pour {package}");
        for f in FORBIDDEN {
            assert!(!deps.iter().any(|d| d == f), "{package} dépend de {f}");
        }
    }
    for package in ["pm-courier", "pm-radio"] {
        let found = tree(package).iter().any(|d| SQLITE.contains(&d.as_str()));
        assert!(!found, "{package} dépend de SQLite");
    }
    // Dans le transport, SQLite n'est atteint que par le cache d'annuaire d'Arti.
    let users = cargo_tree(&["-p", "pm-transport", "-i", "rusqlite", "--depth", "1"]);
    assert_eq!(
        users,
        ["rusqlite", "tor-dirmgr"],
        "seul tor-dirmgr utilise SQLite"
    );
    // Témoin : le cœur, lui, dépend bien de libsignal.
    assert!(tree("pm-core").iter().any(|d| d == "libsignal-protocol"));
}

/// Le transport reste séparé du cœur (décision du propriétaire, 2026-12-22 : on garde les relais, mais un
/// mode direct doit pouvoir s'ajouter plus tard sans réécrire l'application). Le cœur ne voit le réseau
/// qu'à travers `RelayLink` et la table du facteur, le facteur qu'à travers `Network` : ni l'un ni
/// l'autre ne dépend du transport, de Tor ou d'une pile réseau.
#[test]
fn the_core_and_the_courier_never_link_a_transport() {
    let network = |d: &String| {
        d == "pm-transport"
            || d == "arti-client"
            || d.starts_with("tor-")
            || ["mio", "socket2", "hyper", "reqwest", "rustls", "quinn"].contains(&d.as_str())
    };
    for package in ["pm-core", "pm-courier", "pm-radio"] {
        let found: Vec<String> = tree(package).into_iter().filter(network).collect();
        assert!(found.is_empty(), "{package} dépend du réseau : {found:?}");
    }
    // Témoin : le filtre reconnaît bien une pile réseau quand il y en a une.
    assert!(tree("pm-transport").iter().any(network));
}
