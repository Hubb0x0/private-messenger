#!/usr/bin/env bash
# Tâche 20 : compile la bibliothèque Rust pour Android (arm64-v8a), génère les liaisons Kotlin, puis
# construit l'APK, exécute les tests (Robolectric) et le lint.
# Prérequis : ANDROID_HOME (SDK avec platforms;android-37.0, build-tools;37.0.0, ndk;29.0.14206865),
# cible Rust aarch64-linux-android, Java 21, Gradle 9.6.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
NDK_VERSION="${NDK_VERSION:-29.0.14206865}"
API=28
NDK="${NDK:-$ANDROID_HOME/ndk/$NDK_VERSION}"
# Outils du NDK pour l'ordinateur qui construit (macOS : le même dossier sert aux deux processeurs), et
# suffixe de la bibliothèque compilée pour cet ordinateur. La CI et les versions publiées : Linux.
HOST_TAG=linux-x86_64
HOST_LIB=so
if [ "$(uname -s)" = Darwin ]; then
  HOST_TAG=darwin-x86_64
  HOST_LIB=dylib
fi
TC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
TARGET=aarch64-linux-android

export CC_aarch64_linux_android="$TC/${TARGET}${API}-clang"
export CXX_aarch64_linux_android="$TC/${TARGET}${API}-clang++"
export AR_aarch64_linux_android="$TC/llvm-ar"
export RANLIB_aarch64_linux_android="$TC/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TC/${TARGET}${API}-clang"

cargo build -p pm-ffi --release --locked --target "$TARGET"

out=android/app/build/rust
rm -rf "$out"
mkdir -p "$out/jniLibs/arm64-v8a" "$out/bindings"
cp "${CARGO_TARGET_DIR:-target}/$TARGET/release/libpm_ffi.so" "$out/jniLibs/arm64-v8a/"

# Émulateurs (docs/LOCAL_EMULATOR.md) : PM_EMULATOR_ABI=x86_64 ajoute la même bibliothèque pour x86_64,
# dans un dossier lu par la seule variante de debug. Sans cette variable, rien ne change.
if [ "${PM_EMULATOR_ABI:-}" = "x86_64" ]; then
  ET=x86_64-linux-android
  export CC_x86_64_linux_android="$TC/${ET}${API}-clang"
  export CXX_x86_64_linux_android="$TC/${ET}${API}-clang++"
  export AR_x86_64_linux_android="$TC/llvm-ar"
  export RANLIB_x86_64_linux_android="$TC/llvm-ranlib"
  export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TC/${ET}${API}-clang"
  cargo build -p pm-ffi --release --locked --target "$ET"
  mkdir -p "$out/jniLibs-emulator/x86_64"
  cp "${CARGO_TARGET_DIR:-target}/$ET/release/libpm_ffi.so" "$out/jniLibs-emulator/x86_64/"
elif [ -n "${PM_EMULATOR_ABI:-}" ]; then
  echo "PM_EMULATOR_ABI : seule la valeur x86_64 est prise en charge" >&2
  exit 1
fi
# Programme des ponts obfs4 (bridge-helper/), en Go : seul exécutable de l'APK, lancé par Arti dans son propre
# processus. Il porte un nom de bibliothèque, faute de quoi Android ne l'installe pas. Son empreinte est
# versionnée : même code, même compilateur, mêmes options donnent le même fichier sur tout ordinateur.
export GOTOOLCHAIN="$(sed -n 's/^go /go/p' bridge-helper/go.mod)"
build_helper() { # <GOOS> <GOARCH> <sortie>
  (cd bridge-helper && CGO_ENABLED=0 GOOS="$1" GOARCH="$2" GOFLAGS="-trimpath -mod=readonly" GOWORK=off \
    go build -buildmode=pie -buildvcs=false -ldflags="-s -w -buildid= -bindnow" -o "$3" .)
}
build_helper android arm64 "$PWD/$out/jniLibs/arm64-v8a/libpm_obfs4.so"
got="$(sha256sum "$out/jniLibs/arm64-v8a/libpm_obfs4.so" | cut -d' ' -f1)"
if [ "$got" != "$(cat bridge-helper/arm64.sha256)" ]; then
  echo "pm-obfs4 : empreinte $got, différente de bridge-helper/arm64.sha256" >&2
  exit 1
fi
if [ -d "$out/jniLibs-emulator/x86_64" ]; then
  # Go exige un compilateur C pour android/amd64 ; un binaire Linux statique convient à l'émulateur.
  build_helper linux amd64 "$PWD/$out/jniLibs-emulator/x86_64/libpm_obfs4.so"
fi

# La bibliothèque de release est dépouillée de ses symboles (profil release) : les métadonnées UniFFI
# sont lues dans la même bibliothèque compilée pour l'hôte, sans fonctionnalité de test (même interface).
cargo build -p pm-ffi --locked
cargo run -q -p pm-ffi-bindgen -- generate --library "${CARGO_TARGET_DIR:-target}/debug/libpm_ffi.$HOST_LIB" \
    --language kotlin --no-format --config android/uniffi-android.toml --out-dir "$out/bindings"

cd android
# ANDROID_CHECKS="" : APK seul (build reproductible, scripts/reproducible-build.sh).
# shellcheck disable=SC2086
# Nouvelle tentative de la CI après une panne de réseau (scripts/ci-retry.sh) : Gradle garde en cache
# le souvenir d'un greffon ou d'un module « introuvable », ce qui condamnait les tentatives suivantes.
# La vérification des empreintes (verification-metadata.xml) reste appliquée à tout ce qui est téléchargé.
refresh=()
[ "${CI_RETRY_ATTEMPT:-1}" -gt 1 ] && refresh=(--refresh-dependencies)
code=0
gradle --no-daemon "${refresh[@]}" "${@:-assembleRelease}" ${ANDROID_CHECKS-testDebugUnitTest lintDebug} || code=$?
if [ "$code" -ne 0 ] && [ -n "${CI:-}" ]; then
  # Aide au diagnostic des pannes de dépôt en CI : état HTTP du greffon Kotlin dans les trois dépôts.
  p=org/jetbrains/kotlin/android/org.jetbrains.kotlin.android.gradle.plugin/maven-metadata.xml
  for repo in https://dl.google.com/dl/android/maven2 https://repo.maven.apache.org/maven2 https://plugins.gradle.org/m2; do
    echo "dépôt $repo : HTTP $(curl -s -o /dev/null -m 20 -w '%{http_code}' "$repo/$p" || echo erreur)" >&2
  done
fi
exit "$code"
