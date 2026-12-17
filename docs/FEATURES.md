# Fonctionnalités

Liste exhaustive de ce que fait le logiciel (règle 8 de `CLAUDE.md` : aucune fonction cachée).
Toute fonctionnalité ajoutée au code doit être décrite ici dans le même commit.

## Relais (`pm-relay`)

- `pm-relay --version` : affiche la version et se termine. Tout autre argument provoque l'affichage
  de l'usage et le code de sortie 2. Aucune connexion réseau, aucun fichier lu ou écrit.

## Cœur (`pm-core`)

### Coffre local (`pm_core::store`, `pm_core::keys`)
- `Store::create(dossier, phrase_de_passe, secret_appareil, paramètres)` : crée un coffre chiffré
  (`vault.params` + `vault.db` SQLCipher, mode 0600) et génère l'identité libsignal de l'utilisateur.
  Aucune inscription, aucune donnée envoyée sur le réseau.
- `Store::open(dossier, phrase_de_passe, secret_appareil)` : ouvre le coffre ; erreur unique
  `WrongCredentials` si l'un des deux facteurs est faux.
- `Store::identity_key_pair()` : relit la paire de clés d'identité.
- `derive_storage_key` : dérivation Argon2id + HKDF de la clé de la base (deux facteurs).
- `VaultParams::parse` / `to_bytes` : lecture et écriture strictes de l'en-tête du coffre.

## Transport (`pm-transport`)

- Aucune fonctionnalité pour l'instant (crate vide, documentée).
