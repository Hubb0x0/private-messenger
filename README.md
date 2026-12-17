# private-messenger

Messagerie privée open source : sans numéro de téléphone ni e-mail, chiffrée de bout en bout, avec protection des métadonnées via Tor.

> ⚠️ **Prototype en développement.** Ce logiciel n'a fait l'objet d'aucun audit de sécurité externe. Ne l'utilisez pas pour des communications sensibles.

## Principes

- Aucune cryptographie maison : libsignal, OpenMLS, SQLCipher.
- Aucun identifiant global, aucune télémétrie.
- Sécurité vérifiable : code ouvert et builds reproductibles.

## Documentation

- `docs/THREAT_MODEL.md` — modèle de menace (ce qui est protégé, contre qui, et ce qui ne l'est pas).
- `docs/PROTOCOL.md` — description du protocole pour les auditeurs.
- `docs/FEATURES.md` — liste exhaustive de ce que fait le logiciel.
- `docs/SECURITY.md` — signaler une vulnérabilité.
- `docs/BUILD.md` — construction et vérifications.
- `docs/AUDIT.md` — risques restants, état des protections.
- `CLAUDE.md` — spécification complète et plan de travail ; `PROGRESS.md`, `DECISIONS.md` — suivi.

> **Un audit de sécurité externe par des spécialistes est obligatoire avant toute diffusion publique.**

## Licence

AGPL-3.0 — voir `LICENSE`.
