//! Relais de la messagerie privée.
//!
//! Pour l'instant, le binaire ne fait qu'afficher sa version (`--version`). Le service de files
//! sera ajouté en Phase 2 : voir `docs/FEATURES.md`.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    // `args_os` plutôt que `args` : ce dernier panique sur un argument non UTF-8.
    // argv[0] (non fiable, cf. règle semgrep args-os) est ignoré par `skip(1)` et les arguments ne
    // servent à aucune décision de sécurité : exemption ciblée justifiée dans DECISIONS.md.
    // nosemgrep: rust.lang.security.args-os.args-os
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let is_version = first.as_deref() == Some(std::ffi::OsStr::new("--version"));
    match (is_version, args.next()) {
        (true, None) => {
            let mut out = std::io::stdout().lock();
            match writeln!(out, "pm-relay {}", env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        _ => {
            // Aucun détail n'est renvoyé sur l'argument fourni : rien de l'entrée n'est journalisé.
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "usage : pm-relay --version");
            ExitCode::from(2)
        }
    }
}
