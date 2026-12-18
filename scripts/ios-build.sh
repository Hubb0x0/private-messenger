#!/usr/bin/env bash
# Tâche 22 : build iOS (macOS + Xcode uniquement).
#  1. bibliothèque Rust pour l'appareil (aarch64-apple-ios) et le simulateur (aarch64-apple-ios-sim) ;
#  2. liaisons Swift générées depuis la bibliothèque de l'hôte (métadonnées UniFFI non strippées) ;
#  3. xcframework `ios/build/PmFFI.xcframework` (module C `pm_ffiFFI`) ;
#  4. tests du paquet Swift sur le simulateur, puis compilation de l'application (projet XcodeGen).
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(uname)" = Darwin ] || { echo "macOS requis" >&2; exit 1; }

# Même version minimale pour Rust et pour le code C des dépendances (SQLCipher, OpenSSL, zstd, lzma) :
# sans elle, `cc` compile pour la version du SDK et rustc lie pour iOS 10, d'où des symboles
# introuvables (`___chkstk_darwin`). Valeurs = `deploymentTarget` de project.yml et Package.swift.
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export MACOSX_DEPLOYMENT_TARGET=14.0

rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build -p pm-ffi --release --locked --target aarch64-apple-ios
cargo build -p pm-ffi --release --locked --target aarch64-apple-ios-sim
cargo build -p pm-ffi --locked

gen=target/swift-bindings
rm -rf "$gen"
cargo run -q -p pm-ffi-bindgen -- generate --library target/debug/libpm_ffi.dylib \
    --language swift --no-format --out-dir "$gen"
mkdir -p ios/Sources/pm_ffiFFI/include  # dossier vide, absent du dépôt (en-tête généré)
cp "$gen/pm_ffi.swift" ios/Sources/PmFFI/pm_ffi.swift
cp "$gen/pm_ffiFFI.h" ios/Sources/pm_ffiFFI/include/pm_ffiFFI.h

headers=target/ios-headers
rm -rf "$headers" ios/build/PmFFI.xcframework
mkdir -p "$headers" ios/build
cp "$gen/pm_ffiFFI.h" "$headers/"
cp "$gen/pm_ffiFFI.modulemap" "$headers/module.modulemap"
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libpm_ffi.a -headers "$headers" \
    -library target/aarch64-apple-ios-sim/release/libpm_ffi.a -headers "$headers" \
    -output ios/build/PmFFI.xcframework

sim="platform=iOS Simulator,name=${IOS_SIMULATOR:-iPhone 16}"
(cd ios && xcodebuild test -scheme PrivateMessenger-Package -destination "$sim")
(cd ios && xcodegen generate && xcodebuild build -project PrivateMessenger.xcodeproj \
    -scheme PrivateMessenger -destination "$sim" CODE_SIGNING_ALLOWED=NO)
