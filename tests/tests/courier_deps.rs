//! Le facteur ne peut pas détenir ce qu'il ne sait pas manipuler : ni `pm-courier` ni `pm-transport`
//! (son accès réseau) ne dépendent du cœur, de libsignal, d'OpenMLS ni de la dérivation de la clé du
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
    for package in ["pm-courier", "pm-transport"] {
        let deps = tree(package);
        assert!(deps.iter().any(|d| d == package), "arbre lu pour {package}");
        for f in FORBIDDEN {
            assert!(!deps.iter().any(|d| d == f), "{package} dépend de {f}");
        }
    }
    assert!(
        !tree("pm-courier")
            .iter()
            .any(|d| SQLITE.contains(&d.as_str()))
    );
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
