# Publier et vérifier une release (tâche 24)

Règles D13 et D14 : aucun canal de mise à jour propre à l'application ; clés de signature hors ligne ;
empreinte de chaque release publiée dans un journal de transparence. L'outil `pm-release`
(`release/`, jamais livré dans les applications) signe, vérifie et témoigne.

## Format du journal (`transparency/releases.log`)

Une ligne ASCII par release, terminée par `\n`, champs séparés par une espace :

```
pm-release-log v1 <n°> <version> <sha256 du SHA256SUMS> <sha256 de la ligne précédente> <signature>
```

- `n°` : 0, 1, 2… sans trou ; la première ligne pointe sur 64 zéros.
- Signature Ed25519 (`ed25519-dalek`, vérification stricte) de la ligne sans la signature ; le
  préfixe `pm-release-log v1` sépare le domaine. Hexadécimal minuscule, aucune variante acceptée.
- Une version n'apparaît qu'une fois. Retirer, insérer, réordonner ou modifier une ligne casse une
  signature ou le chaînage ; `pm-release check` refuse le journal entier.
- Tête du journal = SHA-256 de la dernière ligne : ce que les témoins publient et comparent.

## Publier (propriétaire, machine hors ligne)

0. **Obligatoire avant chaque release : job CI iOS** (macOS, manuel car facturé) sur le commit à
   étiqueter : `gh workflow run ci.yml --ref <branche>` (ou « Run workflow » dans l'onglet Actions), puis
   vérifier que le job « App iOS (xcframework, simulateur) » est vert (xcframework, tests du paquet
   Swift sur simulateur, compilation de l'application). Pas de release si ce job n'a pas réussi sur ce
   commit précis. Les autres jobs (Rust, Android, Tor réel, semgrep, OSV) doivent aussi être verts.
   À chaque montée de version d'arti : vérifier si son `sysinfo` compile pour iOS sans correctif et,
   si oui, retirer `third_party/sysinfo-0.38.4` et le `[patch.crates-io]` (DECISIONS.md, « sysinfo iOS »).
1. Une fois : `pm-release keygen release.key transparency/release-key.pub` sur une machine hors ligne
   (fichier secret en `0600`, jamais copié ailleurs que sur un support hors ligne de secours) ; la clé
   publique est versionnée.
2. Construire le commit étiqueté sur **au moins deux machines indépendantes** :
   `scripts/reproducible-build.sh out relay android` ; les `SHA256SUMS` doivent être identiques.
3. Hors ligne : `pm-release sign release.key transparency/release-key.pub transparency/releases.log
   <version> SHA256SUMS`, puis versionner la nouvelle ligne et publier `SHA256SUMS` et les artefacts.
4. Signature de l'APK (clé Android, elle aussi hors ligne) : le bloc de signature est le seul écart
   avec l'APK non signé reproductible (comparaison : `apksigcopier compare`).

## Vérifier (utilisateur, distributeur)

```sh
pm-release verify transparency/release-key.pub transparency/releases.log <version> SHA256SUMS <dossier>
scripts/verify-build.sh SHA256SUMS      # reconstruction indépendante (build reproductible)
```

Une version absente du journal, un manifeste différent ou un artefact modifié sont refusés.

## Témoigner (n'importe qui)

Garder une copie du journal ; à chaque mise à jour du dépôt :
`pm-release witness transparency/release-key.pub copie.log transparency/releases.log`, puis remplacer
la copie. Une histoire réécrite (même signée par la vraie clé) est refusée. Publier la tête du journal
ailleurs (miroirs, forums) rend une réécriture visible à tous.

## Limites

- Les applications ne consultent pas le journal (pas de canal de mise à jour, règle D13) : la
  vérification est faite par les distributeurs (F-Droid, Accrescent) et les utilisateurs avertis.
- Journal à chaînage simple (pas d'arbre de Merkle) : vérifier l'inclusion demande le journal
  entier (quelques kilo-octets par an) ; pas de témoins indépendants organisés à ce jour.
- Vol de la clé de release : l'attaquant peut ajouter des versions, mais pas effacer l'histoire sans
  être vu des témoins ; rotation de clé non prévue dans le format v1.
