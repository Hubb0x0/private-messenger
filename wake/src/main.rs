//! Binaire du relais de réveil.
//!
//! - `pm-wake --version` : affiche la version.
//! - `pm-wake --config <fichier.toml>` : démarre le relais de réveil.
//!
//! Rien n'est écrit sur la sortie standard en fonctionnement (aucune journalisation).

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::process::ExitCode;

use pm_wake::config::{Config, MAX_CONFIG_LEN, MAX_KEY_FILE_LEN};
use pm_wake::push::{ApnsAuth, Pusher};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    // `args_os` plutôt que `args` (qui panique sur un argument non UTF-8). argv[0] est ignoré et les
    // arguments ne servent à aucune décision de sécurité : même exemption ciblée que `pm-relay`
    // (DECISIONS.md).
    // nosemgrep: rust.lang.security.args-os.args-os
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == OsStr::new("--version") => {
            let mut out = std::io::stdout().lock();
            match writeln!(out, "pm-wake {}", env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        [flag, path] if flag == OsStr::new("--config") => run(std::path::Path::new(path)),
        _ => fail(
            "usage : pm-wake --version | pm-wake --config <fichier.toml>",
            2,
        ),
    }
}

fn run(path: &std::path::Path) -> ExitCode {
    let Ok(text) = read_bounded(path, MAX_CONFIG_LEN) else {
        return fail("configuration illisible", 1);
    };
    let Ok(config) = Config::parse(&text) else {
        return fail("configuration invalide", 1);
    };
    let apns = match &config.apns {
        None => None,
        Some(a) => {
            let Ok(pem) = read_bounded(std::path::Path::new(&a.key_file), MAX_KEY_FILE_LEN) else {
                return fail("clé APNs illisible", 1);
            };
            let pem = Zeroizing::new(pem);
            match ApnsAuth::new(&a.team_id, &a.key_id, &a.topic, &pem) {
                Ok(auth) => Some(auth),
                Err(_) => return fail("clé APNs invalide", 1),
            }
        }
    };
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return fail("démarrage impossible", 1);
    };
    runtime.block_on(async {
        let Ok(pusher) = Pusher::new(apns) else {
            return fail("démarrage impossible", 1);
        };
        match pm_wake::server::bind(config, pusher).await {
            Ok((_addr, server)) => {
                server.await;
                ExitCode::SUCCESS
            }
            Err(_) => fail("démarrage impossible", 1),
        }
    })
}

fn read_bounded(path: &std::path::Path, max: usize) -> Result<String, ()> {
    let file = std::fs::File::open(path).map_err(|_| ())?;
    let mut text = String::new();
    let limit = u64::try_from(max).map_err(|_| ())?.saturating_add(1);
    file.take(limit).read_to_string(&mut text).map_err(|_| ())?;
    if text.len() > max {
        return Err(());
    }
    Ok(text)
}

/// Message d'erreur générique (jamais de chemin ni de détail), puis code de sortie.
fn fail(msg: &str, code: u8) -> ExitCode {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{msg}");
    ExitCode::from(code)
}
