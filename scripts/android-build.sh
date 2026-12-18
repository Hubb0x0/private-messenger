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
TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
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
# La bibliothèque de release est dépouillée de ses symboles (profil release) : les métadonnées UniFFI
# sont lues dans la même bibliothèque compilée pour l'hôte, sans fonctionnalité de test (même interface).
cargo build -p pm-ffi --locked
cargo run -q -p pm-ffi-bindgen -- generate --library "${CARGO_TARGET_DIR:-target}/debug/libpm_ffi.so" \
    --language kotlin --no-format --config android/uniffi-android.toml --out-dir "$out/bindings"

cd android
# ANDROID_CHECKS="" : APK seul (build reproductible, scripts/reproducible-build.sh).
# shellcheck disable=SC2086
gradle --no-daemon "${@:-assembleRelease}" ${ANDROID_CHECKS-testDebugUnitTest lintDebug}
