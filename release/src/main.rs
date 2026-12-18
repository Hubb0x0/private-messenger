//! `pm-release` : signature hors ligne des releases, vérification et témoins du journal de
//! transparence (tâche 24). Voir `docs/RELEASE.md` et `pm_release::cli`.

use std::io::Write;
use std::process::ExitCode;

use pm_release::cli::{Failure, USAGE, run};

fn main() -> ExitCode {
    // Arguments non UTF-8 : refusés (usage), jamais convertis avec perte. argv[0] (non fiable) est
    // ignoré par `skip(1)` ; les arguments ne désignent que des fichiers et une version : même
    // exemption ciblée que le relais (DECISIONS.md, tâche 24).
    // nosemgrep: rust.lang.security.args-os.args-os
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    let refs: Vec<&str> = args.iter().flatten().map(String::as_str).collect();
    let result = if args.is_some() {
        run(&refs)
    } else {
        Err(Failure::Usage)
    };
    match result {
        Ok(message) => {
            let _ = writeln!(std::io::stdout().lock(), "{message}");
            ExitCode::SUCCESS
        }
        Err(Failure::Usage) => {
            let _ = writeln!(std::io::stderr().lock(), "{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Refused(message)) => {
            let _ = writeln!(std::io::stderr().lock(), "ÉCHEC : {message}");
            ExitCode::FAILURE
        }
    }
}
