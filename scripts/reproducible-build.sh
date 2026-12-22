#!/usr/bin/env bash
# Tâche 23 : build reproductible. Construit les artefacts publiés depuis le commit courant et écrit
# leurs empreintes dans <sortie>/SHA256SUMS. Deux constructions du même commit, dans des dossiers
# différents, doivent donner des empreintes identiques (vérification : scripts/verify-build.sh).
#
#   scripts/reproducible-build.sh <sortie> [relay] [android] [voix]     (défaut : relay)
#
# Sources de variation neutralisées : chemin du dépôt (--remap-path-prefix), chemins de compilation,
# dates (SOURCE_DATE_EPOCH = date du commit), versions (rust-toolchain.toml, Cargo.lock --locked,
# Gradle et SDK figés, dépendances Gradle vérifiées par empreinte). L'OpenSSL embarqué par SQLCipher
# grave dans la bibliothèque son dossier de compilation et le chemin du compilateur C : la compilation
# se fait donc toujours sous un dossier absolu fixe, /tmp/pm-repro (vidé à chaque build : cibles, CARGO_HOME,
# lien symbolique vers le NDK).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$(mkdir -p "${1:?usage : $0 <sortie> [relay] [android] [voix]}" && cd "$1" && pwd)"
shift
parts=("$@")
[ ${#parts[@]} -gt 0 ] || parts=(relay)
cd "$root"

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "arbre de travail modifié : un build reproductible part d'un commit propre" >&2
    exit 1
fi
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
fixed=/tmp/pm-repro
rm -rf "$fixed"
mkdir -p "$fixed"
export CARGO_TARGET_DIR="$fixed/target"
# Dépendances téléchargées dans un CARGO_HOME au chemin fixe (le code C des crates y est compilé).
export CARGO_HOME="$fixed/cargo"
# RUSTFLAGS fixé ici (l'environnement de l'appelant est ignoré) pour que tous obtiennent le même binaire.
export RUSTFLAGS="--remap-path-prefix=$root=/pm --remap-path-prefix=$CARGO_HOME=/cargo"
export CARGO_INCREMENTAL=0

: > "$out/SHA256SUMS"
for part in "${parts[@]}"; do
    case "$part" in
        relay)
            cargo build --release --locked -p pm-relay
            cp "$CARGO_TARGET_DIR/release/pm-relay" "$out/pm-relay-x86_64-linux"
            (cd "$out" && sha256sum pm-relay-x86_64-linux >> SHA256SUMS)
            ;;
        android)
            : "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
            ln -sfn "$ANDROID_HOME/ndk/${NDK_VERSION:-29.0.14206865}" "$fixed/ndk"
            # Pas de `gradle clean` : il effacerait la bibliothèque et les liaisons produites par le script.
            rm -rf android/app/build android/build android/.gradle
            NDK="$fixed/ndk" ANDROID_CHECKS="" scripts/android-build.sh assembleRelease
            cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libpm_ffi.so" "$out/libpm_ffi-arm64-v8a.so"
            cp android/app/build/outputs/apk/release/app-release-unsigned.apk "$out/private-messenger-unsigned.apk"
            (cd "$out" && sha256sum libpm_ffi-arm64-v8a.so private-messenger-unsigned.apk >> SHA256SUMS)
            ;;
        voix)
            : "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
            rm -rf android/voix/build android/build android/.gradle
            VOIX_WORK="$fixed/voix" ANDROID_CHECKS="" scripts/voix-android.sh
            cp android/voix/build/outputs/apk/release/voix-release-unsigned.apk "$out/private-messenger-voix-unsigned.apk"
            (cd "$out" && sha256sum private-messenger-voix-unsigned.apk >> SHA256SUMS)
            ;;
        *) echo "artefact inconnu : $part" >&2; exit 1 ;;
    esac
done
cat "$out/SHA256SUMS"
