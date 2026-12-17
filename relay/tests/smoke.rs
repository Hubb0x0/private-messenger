//! Test de fumée : le binaire du relais démarre et se termine proprement.

use std::process::Command;

#[test]
fn relay_binary_runs_and_exits_successfully() {
    let output = Command::new(env!("CARGO_BIN_EXE_pm-relay"))
        .arg("--version")
        .output()
        .expect("le binaire du relais doit pouvoir être lancé");
    assert!(output.status.success(), "statut : {:?}", output.status);
    let stdout = String::from_utf8(output.stdout).expect("sortie UTF-8");
    assert_eq!(
        stdout.trim(),
        format!("pm-relay {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn relay_binary_rejects_unknown_arguments() {
    let output = Command::new(env!("CARGO_BIN_EXE_pm-relay"))
        .arg("--inconnu")
        .output()
        .expect("le binaire du relais doit pouvoir être lancé");
    assert!(!output.status.success());
}

#[cfg(unix)]
#[test]
fn relay_binary_does_not_panic_on_non_utf8_argument() {
    use std::os::unix::ffi::OsStrExt;
    let arg = std::ffi::OsStr::from_bytes(&[0x66, 0x6f, 0x80]);
    let output = Command::new(env!("CARGO_BIN_EXE_pm-relay"))
        .arg(arg)
        .output()
        .expect("le binaire du relais doit pouvoir être lancé");
    assert_eq!(output.status.code(), Some(2));
}
