# Audit interne et risques restants

Document mis à jour à chaque revue de phase. Il ne remplace **pas** un audit externe, obligatoire avant
toute diffusion publique.

## État des protections

| Protection (THREAT_MODEL) | État |
|---|---|
| Chiffrement de bout en bout (libsignal / MLS) | non implémenté (Phases 1 et 4) |
| Files anonymes par contact | non implémenté (Phase 2) |
| Tor, padding, bruit de trafic | non implémenté (Phase 3) |
| Stockage local chiffré | non implémenté (Phase 1) |
| Builds reproductibles, mises à jour signées | non implémenté (Phase 6) |
| Garde-fous de développement (lints, audit des dépendances, semgrep, CI) | **en place** (tâche 1) |

## Revue de phase 0 — Fondations (2026-12-17)

**Livré** : workspace Rust sans dépendance, lints stricts, politique de dépendances (`deny.toml`), règles
semgrep testées, CI GitHub Actions (fmt, clippy, build, test, audit, deny, semgrep), modèle de menace v0,
protocole v0, politique de divulgation.

**Résultats** : tous les contrôles au vert (voir `PROGRESS.md`).

**Risques restants / points d'attention**
1. Le protocole v0 est une **conception non revue par un tiers** ; plusieurs valeurs sont provisoires
   (`docs/PROTOCOL.md` §12).
2. Dépendances majeures à venir (libsignal via git, Arti, OpenMLS) : surface importante, versions multiples
   probables ; chaque ajout sera évalué (licence, advisories, maintenance).
3. La règle semgrep `no-unwrap-expect-in-production` repose sur la convention « tests dans `mod tests` » ;
   clippy (`unwrap_used`, `expect_used`) reste la protection principale.
4. Une exemption semgrep ciblée existe (`args-os`, `relay/src/main.rs`), justifiée dans `DECISIONS.md`.
5. Le signalement privé de vulnérabilités GitHub doit être activé dans les réglages du dépôt (action du
   propriétaire).
