# Politique de sécurité

> **Prototype non audité.** N'utilisez pas ce logiciel pour des communications sensibles tant qu'un
> audit de sécurité externe n'a pas été réalisé et publié.

## Signaler une vulnérabilité

- Utilisez le **signalement privé de vulnérabilités de GitHub** (onglet *Security* du dépôt →
  *Report a vulnerability*). N'ouvrez **pas** de ticket public.
- Décrivez : version ou commit, composant (`core`, `transport`, `relay`, app), impact, étapes de
  reproduction. N'incluez aucune donnée personnelle réelle.

## Engagements

| Étape | Délai visé |
|---|---|
| Accusé de réception | 7 jours |
| Évaluation initiale (gravité, périmètre) | 14 jours |
| Correctif pour une faille critique | 30 jours |
| Divulgation publique coordonnée | 90 jours au plus après le signalement, ou dès la publication du correctif |

- Les signalements de bonne foi ne feront l'objet d'aucune poursuite.
- Le déroulé suivi de notre côté (reproduction par un test, classement, correctif en privé,
  publication, avis) est décrit dans `docs/MAINTENANCE.md`, §1.
- Chaque faille corrigée est documentée dans `docs/AUDIT.md` (cause, correctif, test de non-régression).

## Périmètre

Dans le périmètre : tout le code de ce dépôt, le protocole (`docs/PROTOCOL.md`), les builds et le
processus de mise à jour. Hors périmètre : les cas listés comme tels dans `docs/THREAT_MODEL.md` §4, et
les vulnérabilités des dépendances amont (à signaler à leurs projets ; prévenez-nous si elles nous
affectent).
