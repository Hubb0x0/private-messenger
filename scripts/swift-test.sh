#!/usr/bin/env bash
# Tâche 22 : compile le paquet Swift de l'application iOS (liaisons, modèle) pour l'hôte (Linux ou
# macOS) et exécute ses tests avec la bibliothèque Rust de l'hôte. Les vues SwiftUI et le code propre à
# iOS (Secure Enclave, caméra) ne sont compilés que par scripts/ios-build.sh (macOS + Xcode).
set -euo pipefail
cd "$(dirname "$0")/.."
SWIFT="${SWIFT:-swift}"

cargo build -p pm-ffi
lib="$(pwd)/target/debug"
gen=target/swift-bindings
rm -rf "$gen"
ext=so
[ "$(uname)" = Darwin ] && ext=dylib
cargo run -q -p pm-ffi-bindgen -- generate --library "$lib/libpm_ffi.$ext" \
    --language swift --no-format --out-dir "$gen"
mkdir -p ios/Sources/pm_ffiFFI/include  # dossier vide, absent du dépôt (en-tête généré)
cp "$gen/pm_ffi.swift" ios/Sources/PmFFI/pm_ffi.swift
cp "$gen/pm_ffiFFI.h" ios/Sources/pm_ffiFFI/include/pm_ffiFFI.h

cd ios
LD_LIBRARY_PATH="$lib" DYLD_LIBRARY_PATH="$lib" "$SWIFT" test -Xlinker -L"$lib" -Xlinker -rpath -Xlinker "$lib"
