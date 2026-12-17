# Journal des décisions techniques

Chaque entrée : date, décision, raison, alternatives écartées, impact sécurité.

## 2026-12-17 — Licence AGPL-3.0
- Raison : compatibilité avec libsignal (AGPL-3.0) et garantie que toute version modifiée diffusée reste ouverte.
- Alternatives écartées : MIT / Apache-2.0 (incompatibles avec libsignal).

## 2026-12-17 — Toolchain Rust figée (1.97.0, édition 2024)
- Raison : builds reproductibles (même compilateur partout, CI comprise) ; édition 2024 = dernière édition stable.
- Mise à jour : uniquement par un commit dédié, consigné ici.

## 2026-12-17 — Workspace sans dépendance externe en Phase 0
- Les crates `pm-core`, `pm-transport` et `pm-relay` n'ont aucune dépendance. Les crates `ffi`, `android`
  et `ios` ne sont créées qu'à leur phase (règle 8 : pas de code mort).
- Le relais n'utilise pas encore de parseur d'arguments (ex. `clap`) : un seul argument (`--version`)
  ne justifie pas une dépendance.

## 2026-12-17 — Lints stricts au niveau du workspace
- `unsafe_code = forbid` (sera assoupli uniquement pour `ffi`, avec justification).
- `missing_docs = deny`, clippy `all = deny` + `unwrap_used`, `expect_used`, `panic`, `todo`,
  `unimplemented`, `dbg_macro`, `print_stdout`, `print_stderr`, `indexing_slicing`,
  `arithmetic_side_effects`, `as_conversions` interdits.
- `clippy.toml` les autorise dans le code de test uniquement (données non externes).
- Raison : les données réseau ne doivent jamais provoquer de panique (checklist section 7) ; les
  impressions directes sont un risque de fuite (règle 5).

## 2026-12-17 — Profil release
- `codegen-units = 1`, `lto = true`, `panic = "abort"`, `strip = "symbols"`, pas d'infos de debug.
- Raison : reproductibilité, binaire plus petit, pas de déroulement de pile exploitable.

## 2026-12-17 — CI : GitHub Actions
- Raison : le dépôt est hébergé sur GitHub. Une migration vers Forgejo reste possible (workflows similaires).
- Actions figées par SHA de commit (vérifiés avec `git ls-remote`) : `actions/checkout` v4.2.2,
  `actions/setup-python` v5.6.0. `permissions: contents: read`, `persist-credentials: false`.
- Outils figés : `cargo-audit` 0.23.0, `cargo-deny` 0.22.3, `semgrep` 1.189.0.

## 2026-12-17 — Politique de dépendances (`deny.toml`)
- Licences autorisées : compatibles AGPL-3.0 (MIT, Apache-2.0, BSD-2/3, ISC, Zlib, MPL-2.0,
  Unicode-3.0, LGPL, AGPL). Toute autre licence bloque la CI.
- Vulnérabilités, crates non maintenues, `unsound` ou retirées (yanked) : bloquantes.
- Sources : registre crates.io et organisation GitHub `signalapp` uniquement.
- Versions multiples d'une même crate : avertissement (inévitable avec libsignal/Arti), revu à chaque ajout.

## 2026-12-17 — Semgrep
- Exécuté avec `--metrics=off` (règle 3 : aucune télémétrie, même des outils).
- Règles : registre `p/rust` + règles du projet (`.semgrep/rules.yml`) testées par `semgrep --test`.
  - `no-stdout-stderr-print`, `no-unwrap-expect-in-production`, `no-direct-network-outside-transport`.
  - Convention : les tests unitaires sont dans un module nommé `tests` (seul cas exempté de
    `no-unwrap-expect-in-production` ; clippy applique la même règle indépendamment).
- `.semgrepignore` exclut `.semgrep/` (fichiers de test contenant volontairement du code interdit).
- Exemption ciblée n°1 : `rust.lang.security.args-os.args-os` sur `relay/src/main.rs`. La règle met en
  garde contre `argv[0]` (non fiable) ; il est ignoré par `skip(1)`, et les arguments ne servent à
  aucune décision de sécurité. La règle reste active partout ailleurs. `args_os` remplace `args`, qui
  panique sur un argument non UTF-8 (test `relay_binary_does_not_panic_on_non_utf8_argument`).
