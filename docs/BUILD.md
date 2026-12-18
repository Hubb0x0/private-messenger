# Construction et vérifications

## Prérequis
- Rust via `rustup` ; la version exacte est fixée par `rust-toolchain.toml` (installée automatiquement).
- Outils de vérification : `cargo install --locked cargo-audit@0.23.0 cargo-deny@0.22.3` et
  `pip install semgrep==1.189.0`.

## Boucle de vérification locale (identique à la CI)

```sh
cargo build --all-targets --locked
cargo test --all --locked
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo audit --deny warnings
cargo deny check
semgrep --test --metrics=off --config .semgrep/rules.yml .semgrep/rules.rs
semgrep scan --metrics=off --error --config .semgrep/rules.yml --config .semgrep/dynamic-code.yml --config p/rust --config p/dockerfile --config p/docker-compose .
```

## Builds reproductibles
Prévus en Phase 6 (tâche 23) : script `scripts/` de construction et de vérification d'empreinte.

## Relais en service onion (Docker)

```sh
docker compose -f relay/compose.yml up -d --build
scripts/check-onion-relay.sh            # vérifie le déploiement et affiche PM_TEST_ONION=<adresse>:5223
docker compose -f relay/compose.yml down   # arrêt (ajouter -v efface la clé, donc l'adresse onion)
```

- Le relais n'a aucun port publié : seul le conteneur Tor le joint, sur le réseau interne `onion`.
- Sauvegarder le volume `pm-relay_tor-data` (clé du service onion) : le perdre change l'adresse du relais,
  et les contacts devront être réinvités. Le protéger : sa copie permet d'usurper cette adresse.
- Configuration du relais : `relay/docker.toml` ; de Tor : `relay/tor/torrc`.
