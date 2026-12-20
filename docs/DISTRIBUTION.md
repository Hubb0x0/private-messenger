# Distribution : F-Droid, Accrescent, releases GitHub

> **Rien n'est publié sans l'accord du propriétaire.** Tout ce qui suit est une préparation : aucun
> dépôt n'a été rendu public, aucune demande n'a été envoyée à F-Droid ou à Accrescent, aucune release
> n'existe. Avant toute diffusion, l'audit externe est obligatoire (CLAUDE.md §10).

Règle D13 : l'application n'a pas de canal de mise à jour à elle. Elle arrive par un magasin
(F-Droid, Accrescent) ou par une release GitHub que l'utilisateur vérifie lui-même.

## 1. Avant la première version (une fois)

1. Audit externe terminé et publié ; failles critiques corrigées.
2. Clé de release (journal de transparence) et clé de signature de l'APK créées **hors ligne**
   (`docs/OWNER_CHECKLIST.md`, §3).
3. `versionName` et `versionCode` relevés dans `android/app/build.gradle.kts`.
4. Dépôt rendu public (la recette F-Droid et la vérification par des tiers l'exigent).

## 2. Release GitHub avec SHA256SUMS

Sur le commit étiqueté, CI entièrement verte :

```sh
git tag -s v0.1.0 -m "v0.1.0" && git push origin v0.1.0
scripts/reproducible-build.sh sortie relay android       # sur deux machines : SHA256SUMS identiques
# hors ligne : signature de l'APK, puis inscription au journal (docs/RELEASE.md)
apksigner sign --ks <magasin de clés hors ligne> --out sortie/private-messenger.apk \
    sortie/private-messenger-unsigned.apk
pm-release sign release.key transparency/release-key.pub transparency/releases.log 0.1.0 sortie/SHA256SUMS
# brouillon de release : rien n'est visible tant que le propriétaire ne clique pas sur « Publier »
gh release create v0.1.0 --draft --title "v0.1.0" --notes-file notes.md \
    sortie/SHA256SUMS sortie/private-messenger.apk sortie/private-messenger-unsigned.apk \
    sortie/pm-relay-x86_64-linux sortie/libpm_ffi-arm64-v8a.so
```

`SHA256SUMS` contient les empreintes des fichiers **non signés** (ceux que tout le monde peut
reconstruire) ; l'APK signé s'y compare avec `apksigcopier` (`docs/REBUILD.md`, §5). Les notes de
version rappellent le statut (prototype, audit) et donnent la tête du journal de transparence.

## 3. F-Droid

- Brouillon de recette : `distribution/fdroid/app.privatemessenger.yml`. Textes de la fiche :
  `fastlane/metadata/android/` (français et anglais), que F-Droid lit directement dans le dépôt.
- Mode visé : **build reproductible avec la signature de l'éditeur** (`Binaries` et
  `AllowedAPKSigningKeys`). F-Droid reconstruit l'APK, vérifie qu'il est identique à celui de la release
  à la signature près, et distribue alors l'APK signé par l'éditeur. Les utilisateurs de F-Droid et ceux
  de GitHub ont ainsi le même fichier, et F-Droid sert de vérificateur indépendant.
- Marche à suivre le moment venu : dupliquer `fdroiddata` sur GitLab, y copier la recette, lancer
  `fdroid lint` et `fdroid build` en local, ouvrir une demande de fusion.

**Ce qui n'est pas vérifié** (je n'ai pas pu lancer `fdroidserver` ici) :
- que le serveur de construction de F-Droid sait fournir Gradle 9.6, le SDK 37 et le NDK
  29.0.14206865 ; la recette devra sans doute être ajustée ;
- que la bibliothèque native sort identique sur leur machine (Debian) : notre CI le prouve sur Ubuntu,
  dans deux dossiers différents, pas entre deux distributions ;
- les « anti-fonctionnalités » que F-Droid pourrait afficher. À ma connaissance aucune ne s'applique
  (pas de service non libre, pas de traqueur), mais c'est F-Droid qui décide.

## 4. Accrescent

Exigences lues sur le site d'Accrescent (page « Publishing requirements », consultée le 2026-12-20) et
situation de l'application :

| Exigence | Situation |
|---|---|
| Signature v2, v3 ou v3.1 ; pas de certificat de debug ; un seul signataire | À respecter à la signature (hors ligne). |
| Code natif 64 bits | Oui : arm64-v8a seulement. |
| `targetSdk` au niveau exigé par Google Play | Oui aujourd'hui (API 37) ; à suivre chaque année, Accrescent **retire** les applications en retard. |
| Ni `debuggable`, ni `testOnly` | Oui dans l'APK de release. |
| Pas d'ADB, pas de root, pas de mise à jour par l'application elle-même | Oui (règle D13). |
| Permissions sensibles revues à la main | `CAMERA` (scan du QR) et `RECORD_AUDIO` (messages vocaux) déclencheront une revue ; leur usage est décrit dans `docs/FEATURES.md`. |
| Envoi sous forme de **jeu d'APK** (`.apks`, produit par `bundletool`), icône PNG 512 × 512 | **Pas prêt** : le projet produit aujourd'hui un APK unique. Il faudra produire un bundle (`bundleRelease`) puis le jeu d'APK, et vérifier que le résultat reste reproductible. Pas d'icône définitive. |

Accrescent n'accepte les envois que depuis un compte développeur ouvert chez eux : c'est une démarche du
propriétaire.

## 5. Après chaque version

- Vérifier depuis une autre machine : `scripts/verify-build.sh SHA256SUMS` et `pm-release verify`.
- Garder une copie du journal de transparence ailleurs que sur GitHub (`pm-release witness`).
- Noter la version dans `docs/AUDIT.md` (ce qui a changé côté sécurité).
