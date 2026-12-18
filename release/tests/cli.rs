//! Démonstration de bout en bout des commandes de `pm-release` (tâche 24) : clé hors ligne, deux releases
//! inscrites, vérification des artefacts, artefact piégé refusé, témoin qui détecte une réécriture.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn run(args: &[&Path]) -> (bool, String) {
    let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
    match pm_release::cli::run(&args) {
        Ok(text) => (true, text),
        Err(pm_release::cli::Failure::Refused(text)) => (false, text),
        Err(pm_release::cli::Failure::Usage) => (false, "usage".into()),
    }
}

fn p(s: &str) -> &Path {
    Path::new(s)
}

fn sums(dir: &Path, files: &[(&str, &[u8])]) -> std::path::PathBuf {
    let mut text = String::new();
    for (name, bytes) in files {
        fs::write(dir.join(name), bytes).unwrap();
        text.push_str(&format!(
            "{}  {name}\n",
            pm_release::to_hex(&pm_release::sha256(bytes))
        ));
    }
    let path = dir.join("SHA256SUMS");
    fs::write(&path, text).unwrap();
    path
}

#[test]
fn offline_key_signed_releases_witnesses_and_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let tmp = dir.path().to_path_buf();
    let (secret, public, log) = (
        tmp.join("release.key"),
        tmp.join("release.pub"),
        tmp.join("releases.log"),
    );

    // Clé générée une fois, lisible du seul propriétaire ; jamais écrasée.
    assert!(run(&[p("keygen"), &secret, &public]).0);
    assert_eq!(
        fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!run(&[p("keygen"), &secret, &public]).0);

    let r1 = tmp.join("r1");
    fs::create_dir(&r1).unwrap();
    let sums1 = sums(
        &r1,
        &[
            ("pm-relay-x86_64-linux", b"relais v1"),
            ("app.apk", b"apk v1"),
        ],
    );
    let (ok, text) = run(&[p("sign"), &secret, &public, &log, p("0.1.0"), &sums1]);
    assert!(ok, "{text}");
    let witness_copy = tmp.join("copie-du-temoin.log");
    fs::copy(&log, &witness_copy).unwrap();

    let r2 = tmp.join("r2");
    fs::create_dir(&r2).unwrap();
    let sums2 = sums(&r2, &[("app.apk", b"apk v2")]);
    assert!(run(&[p("sign"), &secret, &public, &log, p("0.2.0"), &sums2]).0);
    // Une version ne se publie qu'une fois.
    assert!(!run(&[p("sign"), &secret, &public, &log, p("0.2.0"), &sums1]).0);

    // Vérification d'une release et de ses artefacts.
    let (ok, text) = run(&[p("verify"), &public, &log, p("0.1.0"), &sums1, &r1]);
    assert!(ok, "{text}");
    let (ok, text) = run(&[p("check"), &public, &log]);
    assert!(ok && text.contains("2 entrées"), "{text}");

    // Artefact piégé (même nom, autre contenu) : refusé.
    fs::write(r1.join("app.apk"), b"apk piege").unwrap();
    let (ok, text) = run(&[p("verify"), &public, &log, p("0.1.0"), &sums1, &r1]);
    assert!(!ok && text.contains("app.apk"), "{text}");
    // Manifeste piégé pour une version publiée, ou version jamais publiée : refusés.
    assert!(!run(&[p("verify"), &public, &log, p("0.1.0"), &sums2]).0);
    assert!(!run(&[p("verify"), &public, &log, p("9.9.9"), &sums2]).0);

    // Le témoin accepte la croissance honnête…
    assert!(run(&[p("witness"), &public, &witness_copy, &log]).0);
    // …et refuse une histoire réécrite avec la vraie clé.
    let rewritten = tmp.join("reecrit.log");
    assert!(run(&[p("sign"), &secret, &public, &rewritten, p("0.1.0"), &sums2]).0);
    let (ok, text) = run(&[p("witness"), &public, &witness_copy, &rewritten]);
    assert!(!ok && text.contains("réécrite"), "{text}");

    // Journal modifié à la main : refusé partout.
    let edited = fs::read_to_string(&log).unwrap().replace("0.2.0", "0.2.1");
    fs::write(&log, edited).unwrap();
    assert!(!run(&[p("check"), &public, &log]).0);
}
