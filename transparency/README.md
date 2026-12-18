# Journal de transparence des releases

- `releases.log` : une ligne par release publiée, signée par la clé de release (gardée hors ligne)
  et chaînée à la précédente par SHA-256. Format et vérification : `docs/RELEASE.md`.
- `release-key.pub` : clé publique de release. **Absente tant que le propriétaire du projet ne l'a
  pas générée sur une machine hors ligne** ; aucune release n'est publiée avant.

Le journal n'est jamais réécrit : toute modification autre qu'un ajout en fin de fichier est
détectée par `pm-release check` (signatures, chaînage) et par les témoins (`pm-release witness`).
