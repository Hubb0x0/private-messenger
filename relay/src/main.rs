//! Binaire du relais.
//!
//! - `pm-relay --version` : affiche la version.
//! - `pm-relay --config <fichier.toml>` : démarre le relais avec cette configuration.
//!
//! Le relais n'écrit rien sur la sortie standard en fonctionnement (aucune journalisation).

use std::ffi::OsStr;
use std::io::Write;
use std::process::ExitCode;

use pm_relay::config::{Config, MAX_CONFIG_LEN};

fn main() -> ExitCode {
    // `args_os` plutôt que `args` : ce dernier panique sur un argument non UTF-8.
    // argv[0] (non fiable, cf. règle semgrep args-os) est ignoré par `skip(1)` et les arguments ne
    // servent à aucune décision de sécurité : exemption ciblée justifiée dans DECISIONS.md.
    // nosemgrep: rust.lang.security.args-os.args-os
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == OsStr::new("--version") => {
            let mut out = std::io::stdout().lock();
            match writeln!(out, "pm-relay {}", env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        [flag, path] if flag == OsStr::new("--config") => run(std::path::Path::new(path)),
        _ => fail(
            "usage : pm-relay --version | pm-relay --config <fichier.toml>",
            2,
        ),
    }
}

fn run(path: &std::path::Path) -> ExitCode {
    let Ok(text) = read_bounded(path) else {
        return fail("configuration illisible", 1);
    };
    let Ok(config) = Config::parse(&text) else {
        return fail("configuration invalide", 1);
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return fail("démarrage impossible", 1);
    };
    runtime.block_on(async {
        match pm_relay::server::bind(config).await {
            Ok((_addr, server)) => {
                server.await;
                ExitCode::SUCCESS
            }
            Err(_) => fail("démarrage impossible", 1),
        }
    })
}

fn read_bounded(path: &std::path::Path) -> Result<String, ()> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| ())?;
    let mut text = String::new();
    let limit = u64::try_from(MAX_CONFIG_LEN)
        .map_err(|_| ())?
        .saturating_add(1);
    file.take(limit).read_to_string(&mut text).map_err(|_| ())?;
    Ok(text)
}

/// Message d'erreur générique (jamais de chemin ni de détail), puis code de sortie.
fn fail(msg: &str, code: u8) -> ExitCode {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{msg}");
    ExitCode::from(code)
}
