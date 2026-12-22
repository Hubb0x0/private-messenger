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
semgrep --test --metrics=off --config .semgrep/android.yml .semgrep/android.kt
semgrep --test --metrics=off --config .semgrep/sandbox.yml .semgrep/sandbox.kt
semgrep scan --metrics=off --error --config .semgrep/rules.yml --config .semgrep/dynamic-code.yml --config .semgrep/android.yml --config .semgrep/sandbox.yml --config p/rust --config p/kotlin --config p/dockerfile --config p/docker-compose .
```

## Application Android (tâche 20)

Prérequis : Java 21, Gradle 9.6 (Android Gradle Plugin 9.5), SDK Android (`platforms;android-37.0`,
`build-tools;37.0.0`, `ndk;29.0.14206865`) désigné par `ANDROID_HOME`, cible Rust `aarch64-linux-android`
(`rustup target add aarch64-linux-android`).

```sh
scripts/android-build.sh    # bibliothèque Rust (NDK), liaisons Kotlin, APK de release non signé,
                            # tests Robolectric (testDebugUnitTest) et lint (erreurs bloquantes)
```

APK : `android/app/build/outputs/apk/release/app-release-unsigned.apk` (signature et build
reproductible : tâches 23–24). La bibliothèque native et les liaisons générées sont produites dans
`android/app/build/rust/` et ne sont jamais versionnées.

L'application cible **Android 17 (API 37)**, minimum Android 9 (API 28). Elle n'utilise aucun service
Google : la CI refuse toute dépendance Google Play Services, Firebase ou Play Core dans l'APK, une règle
semgrep les interdit dans le code, et un test Robolectric vérifie que l'application démarre sans ces
classes. Système recommandé : GrapheneOS. Les tests Robolectric tournent sur l'API 36, la plus récente
prise en charge par Robolectric stable.

Il n'y a pas d'application iOS (DECISIONS.md, « Abandon d'iOS » ; code d'origine dans la branche
`claude/ios-archive`).

## Builds reproductibles (tâche 23)

```sh
scripts/reproducible-build.sh out relay android   # construit le commit courant, écrit out/SHA256SUMS
git checkout <tag> && scripts/verify-build.sh SHA256SUMS   # reconstruit et compare à une release
```

Artefacts couverts : binaire du relais `pm-relay` (Linux x86_64), bibliothèque native Android
(`libpm_ffi.so`, arm64-v8a) et APK **non signé**. Prérequis : ceux de l'application Android pour
`android`, et rien d'autre que la chaîne Rust pour `relay`. Le script refuse un arbre de travail
modifié, compile toujours sous `/tmp/pm-repro` (vidé à chaque fois : l'OpenSSL embarqué par SQLCipher
grave son dossier de compilation et le chemin du compilateur dans la bibliothèque), réécrit le chemin
du dépôt (`--remap-path-prefix`), fixe `RUSTFLAGS` et `SOURCE_DATE_EPOCH` (date du commit) ; versions
figées par `rust-toolchain.toml`, `Cargo.lock`, Gradle, le SDK et `verification-metadata.xml`.

Un APK signé diffère de l'APK non signé par son seul bloc de signature : pour le comparer, retirer la
signature (`apksigcopier compare` ou équivalent) ; la signature et la publication des empreintes sont
l'objet de la tâche 24. La CI (job `reproducible`) construit chaque commit deux fois, depuis deux
dossiers différents, et exige des empreintes identiques. Non couverte : l'image Docker du relais (images
de base non figées par empreinte).

## Compagnon « voix anonymisée » (module, facultatif)

```sh
scripts/voix-build.sh host && scripts/voix-test.sh   # essai de bout en bout sur l'ordinateur (cmake, ninja, strace)
scripts/voix-build.sh fuzz                           # cible de fuzzing (clang)
scripts/voix-android.sh                              # APK non signé, lint et audit (SDK Android)
scripts/reproducible-build.sh out voix               # version reproductible
```

Les sources de whisper.cpp et d'espeak-ng et le modèle (57 Mio) sont téléchargés puis vérifiés par empreinte ; les
données d'espeak-ng sont reconstruites et comparées à `voix/native/data.sha256`. L'application principale n'a besoin de
rien de tout cela. Le compagnon doit être signé **par la même clé** que l'application.

## Relais en service onion (Docker)

```sh
docker compose -f relay/compose.yml up -d --build
scripts/check-onion-relay.sh            # vérifie le déploiement et affiche PM_TEST_ONION=<adresse>:5223
docker compose -f relay/compose.yml down   # arrêt (ajouter -v efface la clé, donc l'adresse onion)
```

- Le relais n'a aucun port publié : seul le conteneur Tor le joint, sur le réseau interne `onion`.
- Sauvegarder le volume `pm-relay_tor-data` (clé du service onion) : le perdre change l'adresse du relais,
  et les contacts devront être réinvités. Le protéger : sa copie permet d'usurper cette adresse.
- Configuration du relais : `relay/docker.toml` ; de Tor : `relay/tor/torrc`.
- Installation complète d'un serveur loué, sans commande à taper (cloud-init, pare-feu, mises à jour) :
  `docs/RELAY_DEPLOY.md`.
