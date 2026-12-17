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
semgrep scan --metrics=off --error --config .semgrep/rules.yml --config p/rust .
```

## Builds reproductibles
Prévus en Phase 6 (tâche 23) : script `scripts/` de construction et de vérification d'empreinte.
