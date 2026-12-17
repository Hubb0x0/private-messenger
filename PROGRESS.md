# Suivi des tâches

Format de chaque entrée : voir `CLAUDE.md`, section 9.

## Phase 0 — Fondations

- [x] Tâche 1 — Initialiser le dépôt, workspace Cargo, licence, CI
- [x] Tâche 2 — Rédiger THREAT_MODEL, PROTOCOL (v0), DECISIONS, PROGRESS

---

## Tâche 1 — Initialiser le dépôt, workspace Cargo, licence AGPL, CI
Statut : terminée
Plan :
- Workspace Cargo (`core`, `transport`, `relay`), sans aucune dépendance externe.
- `rust-toolchain.toml` figé (reproductibilité).
- Lints stricts au niveau du workspace (`unsafe_code = forbid`, clippy
  `unwrap_used`/`expect_used`/`panic`/`todo`/`dbg_macro`/`print_stdout`/`print_stderr` interdits hors tests).
- `deny.toml` (licences compatibles AGPL, sources restreintes, advisories bloquants).
- Règles semgrep du projet (`.semgrep/`) avec fichiers de test.
- CI GitHub Actions : fmt, clippy, build, test, audit, deny, semgrep.
- `docs/FEATURES.md` (squelette).
Fichiers touchés : `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `core/`, `transport/`,
`relay/`, `.semgrep/`, `.github/workflows/ci.yml`, `docs/FEATURES.md`, `DECISIONS.md`, `PROGRESS.md`.
Risques sécurité : chaîne d'approvisionnement CI (actions figées par SHA, `permissions: contents: read`),
télémétrie des outils (`semgrep --metrics=off`). Aucun secret ni réseau à ce stade.
Tests prévus : `semgrep --test --config .semgrep/rules.yml .semgrep/rules.rs` (règles détectent les cas interdits) ; test de fumée du binaire
`relay` (démarre et sort avec le code 0) ; démonstration qu'un `unwrap()` / `println!` volontaire est refusé.
Résultat boucle : build ✅ tests ✅ (3 tests relais) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ (0 finding,
tests des règles 3/3) fuzz n.a. (aucun parseur) revue ✅ démo ✅
Revue (checklist section 7) : aucune crypto ; seule entrée externe = arguments CLI du relais, bornés
(comparaison exacte à `--version`), sans panique (test non UTF-8) ; aucun unwrap/expect/panic hors tests ;
aucun secret ni journalisation de l'entrée ; aucun réseau ; aucune métadonnée exposée.
Démo : un `unwrap()` + `println!` volontaires dans `pm-core` sont refusés par clippy (2 erreurs) et par
semgrep (2 findings bloquants, code de sortie 1), puis retirés.
Notes : semgrep `p/rust` a signalé `std::env::args` → remplacé par `args_os` (évite une panique) ; exemption
ciblée justifiée dans DECISIONS.md pour le faux positif `args-os` sur argv[0].

## Tâche 2 — Rédiger THREAT_MODEL, PROTOCOL (v0), DECISIONS, PROGRESS
Statut : terminée
Plan : rédiger `docs/THREAT_MODEL.md` (biens, hypothèses, 6 adversaires couverts avec protections et risques
résiduels, hors périmètre, tableau des fuites de métadonnées), `docs/PROTOCOL.md` v0 (files, invitations,
poignée de main, formats, groupes, anti-spam, expiration, questions ouvertes), `docs/SECURITY.md`,
`docs/BUILD.md`, `docs/AUDIT.md` (revue de phase 0) ; compléter `DECISIONS.md` et le README.
Risques sécurité : une conception erronée se propagerait au code → valeurs marquées provisoires, questions
ouvertes listées, relecture interne effectuée.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. revue ✅ démo n.a. (documentation)
Revue : correction en cours de rédaction — la v0 initiale transmettait une clé privée d'envoi dans
l'invitation ; remplacé par une clé générée par l'expéditeur dont seule la partie publique est transmise.
Notes : CI mise à jour (actions v7, Node 24).

## Revue de phase 0
Tous les contrôles au vert, localement et sur GitHub Actions. Risques restants : `docs/AUDIT.md`.
