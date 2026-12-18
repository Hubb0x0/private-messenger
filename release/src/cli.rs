//! Commandes de l'outil `pm-release` (tâche 24), appelées par le binaire et par les tests.
//!
//! ```text
//! pm-release keygen  <clé-secrète> <clé-publique>                       (machine hors ligne)
//! pm-release sign    <clé-secrète> <clé-publique> <journal> <version> <SHA256SUMS>
//! pm-release verify  <clé-publique> <journal> <version> <SHA256SUMS> [dossier des artefacts]
//! pm-release witness <clé-publique> <ancien journal> <nouveau journal>
//! pm-release check   <clé-publique> <journal>
//! ```

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::{Log, ReleaseSigningKey, ReleaseVerifyingKey, sha256, to_hex};

/// Aide affichée pour un appel invalide.
pub const USAGE: &str = "usage :
  pm-release keygen  <clé-secrète> <clé-publique>
  pm-release sign    <clé-secrète> <clé-publique> <journal> <version> <SHA256SUMS>
  pm-release verify  <clé-publique> <journal> <version> <SHA256SUMS> [dossier des artefacts]
  pm-release witness <clé-publique> <ancien journal> <nouveau journal>
  pm-release check   <clé-publique> <journal>";

/// Résultat d'une commande : message de succès, ou erreur.
pub enum Failure {
    /// Arguments invalides (code de sortie 2).
    Usage,
    /// Vérification ou opération refusée (code de sortie 1), avec un message sans secret.
    Refused(String),
}

/// Exécute une commande `pm-release` (arguments sans le nom du programme).
pub fn run(args: &[&str]) -> Result<String, Failure> {
    let result = match args {
        ["keygen", secret, public] => keygen(secret, public),
        ["sign", secret, public, log, version, sums] => sign(secret, public, log, version, sums),
        ["verify", public, log, version, sums] => verify(public, log, version, sums, None),
        ["verify", public, log, version, sums, dir] => {
            verify(public, log, version, sums, Some(dir))
        }
        ["witness", public, old, new] => witness(public, old, new),
        ["check", public, log] => check(public, log),
        _ => return Err(Failure::Usage),
    };
    result.map_err(Failure::Refused)
}

type Outcome = Result<String, String>;

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|_| format!("lecture impossible : {path}"))
}

fn read_text(path: &str) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|_| format!("texte invalide : {path}"))
}

fn public_key(path: &str) -> Result<ReleaseVerifyingKey, String> {
    let text = read_text(path)?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    ReleaseVerifyingKey::from_hex(line).map_err(|e| format!("clé publique : {e}"))
}

fn log(public: &ReleaseVerifyingKey, path: &str) -> Result<Log, String> {
    let text = if Path::new(path).exists() {
        read_text(path)?
    } else {
        String::new()
    };
    Log::parse(&text, public).map_err(|e| format!("journal {path} : {e}"))
}

fn keygen(secret: &str, public: &str) -> Outcome {
    let key = ReleaseSigningKey::generate();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(secret)
        .map_err(|_| format!("création impossible (fichier existant ?) : {secret}"))?;
    file.write_all(key.to_seed().as_ref())
        .and_then(|()| file.sync_all())
        .map_err(|_| format!("écriture impossible : {secret}"))?;
    let pk = key.verifying_key().to_hex();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(public)
        .and_then(|mut f| f.write_all(format!("{pk}\n").as_bytes()))
        .map_err(|_| format!("création impossible (fichier existant ?) : {public}"))?;
    Ok(format!("clé publique : {pk}"))
}

fn sign(secret: &str, public: &str, log_path: &str, version: &str, sums: &str) -> Outcome {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    let raw = zeroize::Zeroizing::new(read(secret)?);
    if raw.len() != 32 {
        return Err("clé secrète invalide".into());
    }
    seed.copy_from_slice(&raw);
    let key = ReleaseSigningKey::from_seed(&mut seed);
    let pk = public_key(public)?;
    let current = log(&pk, log_path)?;
    let manifest = read(sums)?;
    let line = current
        .append(&key, version, &manifest)
        .map_err(|e| format!("signature refusée : {e}"))?;
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(log_path)
        .and_then(|mut f| f.write_all(line.as_bytes()).and_then(|()| f.sync_all()))
        .map_err(|_| format!("écriture impossible : {log_path}"))?;
    let grown = log(&pk, log_path)?;
    Ok(format!(
        "version {version} inscrite (entrée {}), tête du journal : {}",
        grown.len().saturating_sub(1),
        to_hex(&grown.head())
    ))
}

fn verify(public: &str, log_path: &str, version: &str, sums: &str, dir: Option<&str>) -> Outcome {
    let pk = public_key(public)?;
    let current = log(&pk, log_path)?;
    let manifest = current
        .verify_release(version, &read(sums)?)
        .map_err(|e| format!("release {version} : {e}"))?;
    if let Some(dir) = dir {
        for (hash, name) in manifest.entries() {
            let bytes = read(&Path::new(dir).join(name).to_string_lossy())?;
            if sha256(&bytes) != *hash {
                return Err(format!("artefact différent de la release : {name}"));
            }
        }
    }
    Ok(format!(
        "OK : release {version} inscrite au journal ({} artefacts{}), tête : {}",
        manifest.entries().len(),
        if dir.is_some() { " vérifiés" } else { "" },
        to_hex(&current.head())
    ))
}

fn witness(public: &str, old: &str, new: &str) -> Outcome {
    let pk = public_key(public)?;
    let (old, new) = (log(&pk, old)?, log(&pk, new)?);
    if !new.extends(&old) {
        return Err("le nouveau journal ne prolonge pas l'ancien : histoire réécrite".into());
    }
    Ok(format!(
        "OK : {} nouvelles entrées, tête : {}",
        new.len().saturating_sub(old.len()),
        to_hex(&new.head())
    ))
}

fn check(public: &str, log_path: &str) -> Outcome {
    let pk = public_key(public)?;
    let current = log(&pk, log_path)?;
    let mut out = format!(
        "OK : {} entrées, tête : {}",
        current.len(),
        to_hex(&current.head())
    );
    for e in current.entries() {
        out.push_str(&format!(
            "\n  {} {} {}",
            e.seq,
            e.version,
            to_hex(&e.manifest)
        ));
    }
    Ok(out)
}
