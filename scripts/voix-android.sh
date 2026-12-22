#!/usr/bin/env bash
# APK compagnon « voix anonymisée » (non signé) : bibliothèque native, lint, APK, audit.
# Le module Gradle `:voix` n'existe que si la propriété `voix` est donnée : l'application principale se
# construit sans télécharger le modèle.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/voix-build.sh android
(cd android && gradle --no-daemon -Pvoix "$@" :voix:assembleRelease ${ANDROID_CHECKS-:voix:lintRelease})
python3 scripts/apk-audit.py --companion android/voix/build/outputs/apk/release/voix-release-unsigned.apk
