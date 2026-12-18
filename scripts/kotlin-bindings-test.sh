#!/usr/bin/env bash
# Tâche 19 : génère les liaisons Kotlin depuis la bibliothèque compilée et exécute le scénario Kotlin
# (ffi/kotlin-test) sur la JVM. Relais en mémoire : aucun accès réseau pendant le test.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -p pm-ffi --features in-process-relay
out=ffi/kotlin-test/build/generated/uniffi
rm -rf "$out"
cargo run -q -p pm-ffi-bindgen -- generate --library target/debug/libpm_ffi.so \
    --language kotlin --no-format --out-dir "$out"
cd ffi/kotlin-test
gradle --no-daemon -q test -PnativeDir="$(cd ../../target/debug && pwd)"
