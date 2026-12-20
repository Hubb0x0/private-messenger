# Recompiler l'application soi-même et comparer avec la version publiée

But : permettre à n'importe qui de vérifier que l'APK publié correspond bien au code source public,
sans faire confiance à l'éditeur. Si votre reconstruction donne la même empreinte que celle publiée,
l'APK ne contient rien d'autre que ce code.

> État : aucune version n'est encore publiée. Cette page décrit la marche à suivre telle qu'elle est
> vérifiée par la CI (le job « Builds reproductibles » construit chaque commit deux fois, dans deux
> dossiers différents, et exige des empreintes identiques). Elle n'a pas encore été suivie par une
> personne extérieure sur une autre machine : c'est un des tests demandés au propriétaire
> (`docs/OWNER_CHECKLIST.md`).

## 1. Ce qu'il faut

Une machine **Linux x86_64** (la bibliothèque native dépend de la plate-forme de compilation ; macOS et
Windows donneront une autre empreinte), environ 25 Go libres, et :

| Outil | Version | Comment |
|---|---|---|
| Git | toute version récente | paquet du système |
| Rust | celle de `rust-toolchain.toml` | installer `rustup` ; la bonne version s'installe seule |
| Cible Android de Rust | | `rustup target add aarch64-linux-android` |
| Java | 21 | paquet du système (OpenJDK) |
| Gradle | 9.6 | archive officielle, à mettre dans le `PATH` |
| SDK Android | `platforms;android-37.0`, `build-tools;37.0.0`, `ndk;29.0.14206865` | `sdkmanager`, dossier désigné par `ANDROID_HOME` |

Les versions exactes comptent : une autre version du NDK ou de Gradle donne un autre fichier.

## 2. Reconstruire

```sh
git clone <adresse du dépôt> && cd private-messenger
git checkout <étiquette de la version, par exemple v0.1.0>
export ANDROID_HOME=/chemin/vers/le/sdk
scripts/reproducible-build.sh sortie android
```

Le script refuse un dossier modifié, compile toujours dans `/tmp/pm-repro` (qu'il vide d'abord) et écrit
`sortie/SHA256SUMS`, avec deux lignes : la bibliothèque native (`libpm_ffi-arm64-v8a.so`) et l'APK non
signé (`private-messenger-unsigned.apk`). Comptez 20 à 40 minutes.

## 3. Comparer avec la version publiée

Chaque version publiée est accompagnée d'un fichier `SHA256SUMS`.

```sh
scripts/verify-build.sh /chemin/vers/SHA256SUMS-publié
```

- « OK : les artefacts reconstruits sont identiques à ceux publiés » : la version publiée vient bien de
  ce code.
- « ÉCHEC » : les lignes qui diffèrent sont affichées. Vérifiez d'abord les versions des outils (§1) et
  que vous êtes sur la bonne étiquette. Si l'écart persiste, signalez-le (`docs/SECURITY.md`) : c'est
  exactement le genre de problème que cette vérification doit révéler.

## 4. Vérifier que `SHA256SUMS` est bien celui de l'éditeur

Une empreinte ne vaut que si le fichier `SHA256SUMS` lui-même est authentique. Il est inscrit dans le
journal de transparence du dépôt (`transparency/releases.log`), signé par la clé de release :

```sh
cargo run --release -p pm-release -- verify transparency/release-key.pub transparency/releases.log \
    <version> SHA256SUMS <dossier des fichiers téléchargés>
```

Détails et limites : `docs/RELEASE.md`.

## 5. Et l'APK signé que j'installe ?

L'APK installé sur un téléphone est **signé** ; l'APK reconstruit ne l'est pas. Les deux ne diffèrent
que par le bloc de signature. Pour le vérifier, on copie la signature de l'APK publié sur l'APK
reconstruit, puis on contrôle que le résultat est valide :

```sh
pip install apksigcopier
apksigcopier compare private-messenger-signé.apk --unsigned sortie/private-messenger-unsigned.apk && echo identiques
```

C'est la méthode qu'utilise F-Droid pour ses builds reproductibles.

Pour comparer l'APK déjà installé sur un téléphone : `adb shell pm path app.privatemessenger`, puis
`adb pull <chemin affiché>` et la même commande.

## 6. Ce que cette vérification ne couvre pas

- Le binaire du relais se vérifie de la même façon (`scripts/reproducible-build.sh sortie relay`), mais
  pas l'image Docker du relais (ses images de base ne sont pas figées par empreinte).
- Elle prouve que l'APK vient du code, pas que le code est sans faille : c'est le rôle des revues et de
  l'audit externe.
- Le compilateur, le SDK et les dépendances téléchargées sont tenus pour sains. Les dépendances Gradle
  sont vérifiées par empreinte (`android/gradle/verification-metadata.xml`), les crates Rust par
  `Cargo.lock`.
