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
semgrep scan --metrics=off --error --config .semgrep/rules.yml --config .semgrep/dynamic-code.yml --config .semgrep/android.yml --config p/rust --config p/kotlin --config p/dockerfile --config p/docker-compose .
```

## Application Android (tâche 20)

Prérequis : Java 21, Gradle 8.14, SDK Android (`platforms;android-36`, `build-tools;36.1.0`,
`ndk;29.0.14206865`) désigné par `ANDROID_HOME`, cible Rust `aarch64-linux-android`
(`rustup target add aarch64-linux-android`).

```sh
scripts/android-build.sh    # bibliothèque Rust (NDK), liaisons Kotlin, APK de release non signé,
                            # tests Robolectric (testDebugUnitTest) et lint (erreurs bloquantes)
```

APK : `android/app/build/outputs/apk/release/app-release-unsigned.apk` (signature et build
reproductible : tâches 23–24). La bibliothèque native et les liaisons générées sont produites dans
`android/app/build/rust/` et ne sont jamais versionnées.

## Application iOS (tâche 22)

```sh
scripts/swift-install.sh /opt/swift   # Linux : chaîne Swift officielle, signature GPG vérifiée
SWIFT=/opt/swift/usr/bin/swift scripts/swift-test.sh   # liaisons Swift + tests du paquet PMKit
scripts/ios-build.sh                  # macOS + Xcode + XcodeGen : xcframework, tests sur simulateur,
                                      # compilation de l'application (non signée)
```

Le xcframework (`ios/build/`), les liaisons générées et le projet Xcode ne sont jamais versionnés.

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
dossiers différents, et exige des empreintes identiques. Non couverts : l'image Docker du relais (images
de base non figées par empreinte) et l'application iOS (Xcode n'est pas reproductible bit à bit ; App
Store re-signe).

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
