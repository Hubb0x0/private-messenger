//! Relais de test dans son propre processus : écoute sur un port local libre, écrit l'adresse obtenue
//! sur sa sortie standard puis sert jusqu'à sa fin. Sert aux tests où le processus de test (le
//! « processus principal » de l'app) ne doit ouvrir aucune connexion réseau. Outil de test, jamais livré.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    let config = pm_relay::config::Config {
        listen: "127.0.0.1:0".into(),
        pow_bits: 8,
        idle_timeout_secs: 60,
        ..pm_relay::config::Config::default()
    };
    let Ok((addr, server)) = rt.block_on(pm_relay::server::bind(config)) else {
        return ExitCode::FAILURE;
    };
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{addr}").and_then(|()| out.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    drop(out);
    rt.block_on(server);
    ExitCode::SUCCESS
}
