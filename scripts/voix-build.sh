#!/usr/bin/env bash
# Voix anonymisée (application compagnon) : télécharge les sources et le modèle figés (empreintes
# vérifiées), produit les données d'espeak-ng, puis compile.
#   scripts/voix-build.sh host      programme de test pour cet ordinateur
#   scripts/voix-build.sh fuzz      cible de fuzzing de la lecture de texte (clang)
#   scripts/voix-build.sh android   bibliothèque arm64-v8a et modèle dans android/voix/build/native
set -euo pipefail
cd "$(dirname "$0")/.."
mode="${1:?host, fuzz ou android}"
root="$PWD"
work="${VOIX_WORK:-$root/voix/build}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN)}"

WHISPER_VERSION=1.9.6
WHISPER_SHA256=7ab15dc88022d2425ad94dcffd8abbf1b6d7018089b4e48d6b40780738e0b445
ESPEAK_VERSION=1.52.0
ESPEAK_SHA256=bb4338102ff3b49a81423da8a1a158b420124b055b60fa76cfb4b18677130a23
MODEL=ggml-base-q5_1.bin
MODEL_SHA256=422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# fetch URL FICHIER EMPREINTE : rien n'est utilisé avant que l'empreinte soit bonne.
fetch() {
  if [ ! -f "$2" ] || [ "$(sha "$2")" != "$3" ]; then
    curl -fsSL --retry 3 -o "$2.part" "$1"
    [ "$(sha "$2.part")" = "$3" ] || { rm -f "$2.part"; echo "empreinte inattendue : $1" >&2; exit 1; }
    mv "$2.part" "$2"
  fi
}
mkdir -p "$work/dl"
fetch "https://codeload.github.com/ggml-org/whisper.cpp/tar.gz/refs/tags/v$WHISPER_VERSION" "$work/dl/whisper.tgz" "$WHISPER_SHA256"
fetch "https://github.com/espeak-ng/espeak-ng/archive/refs/tags/$ESPEAK_VERSION.tar.gz" "$work/dl/espeak.tgz" "$ESPEAK_SHA256"
fetch "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/$MODEL" "$work/dl/$MODEL" "$MODEL_SHA256"
for n in whisper espeak; do
  rm -rf "${work:?}/$n"
  mkdir -p "$work/$n"
  tar -xzf "$work/dl/$n.tgz" -C "$work/$n" --strip-components=1
done

# Données d'espeak-ng, produites par l'outil compilé depuis les mêmes sources (français et anglais).
common=(-G Ninja -DCMAKE_BUILD_TYPE=Release -DPM_WHISPER="$work/whisper" -DPM_ESPEAK="$work/espeak" -DPM_ESPEAK_DATA="$work/data/espeak-ng-data")
env -u CC -u CXX cmake -S voix/native -B "$work/tool" "${common[@]}" -DPM_DATA_TOOL=ON >/dev/null
cmake --build "$work/tool" -j "$JOBS" >/dev/null
d="$work/data"
rm -rf "$d"
mkdir -p "$d/espeak-ng-data/voices"
cp -R "$work/espeak/espeak-ng-data/lang" "$d/espeak-ng-data/"
cp -R "$work/espeak/phsource" "$work/espeak/dictsource" "$d/"
(
  export ESPEAK_DATA_PATH="$d" LC_ALL=C
  cd "$d/phsource"
  "$work/tool/espeak-data" --compile-intonations >/dev/null 2>&1
  "$work/tool/espeak-data" --compile-phonemes >/dev/null 2>&1
  cd "$d/dictsource"
  "$work/tool/espeak-data" --compile=fr >/dev/null 2>&1
  "$work/tool/espeak-data" --compile=en >/dev/null 2>&1
)
(cd "$d/espeak-ng-data" && for f in phontab phonindex phondata intonations fr_dict en_dict; do echo "$(sha $f)  $f"; done) > "$work/data.sha256"
diff -u voix/native/data.sha256 "$work/data.sha256" || { echo "données d'espeak-ng inattendues" >&2; exit 1; }

# Même binaire quel que soit le dossier de compilation.
map="-ffile-prefix-map=$work=/voix -ffile-prefix-map=$root/voix/native=/voix/native -DNDEBUG -ffunction-sections -fdata-sections"
case "$mode" in
  host)
    cmake -S voix/native -B "$work/host" "${common[@]}" -DCMAKE_C_FLAGS="$map ${VOIX_CFLAGS:-}" -DCMAKE_CXX_FLAGS="$map ${VOIX_CFLAGS:-}" >/dev/null
    cmake --build "$work/host" -j "$JOBS" --target pm-voix-test
    ;;
  fuzz)
    san="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize=fuzzer-no-link -g -O1"
    cmake -S voix/native -B "$work/fuzz" "${common[@]}" -DPM_FUZZ=ON -DCMAKE_C_COMPILER="${CC:-clang}" -DCMAKE_CXX_COMPILER="${CXX:-clang++}" \
      -DCMAKE_C_FLAGS="$san" -DCMAKE_CXX_FLAGS="$san" >/dev/null
    cmake --build "$work/fuzz" -j "$JOBS" --target pm-voix-fuzz
    ;;
  android)
    : "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
    NDK="${NDK:-$ANDROID_HOME/ndk/${NDK_VERSION:-29.0.14206865}}"
    # dotprod et fp16 : tout téléphone arm64 récent ; sans eux, la transcription est bien trop lente.
    cmake -S voix/native -B "$work/android" "${common[@]}" -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 -DANDROID_STL=c++_static \
      -DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod+fp16 -DCMAKE_C_FLAGS="$map" -DCMAKE_CXX_FLAGS="$map" >/dev/null
    cmake --build "$work/android" -j "$JOBS" --target pm_voix
    out="$root/android/voix/build/native"
    rm -rf "$out"
    mkdir -p "$out/jniLibs/arm64-v8a" "$out/assets"
    cp "$work/android/libpm_voix.so" "$out/jniLibs/arm64-v8a/"
    cp "$work/dl/$MODEL" "$out/assets/model.bin"
    ;;
  *) echo "host, fuzz ou android" >&2; exit 2 ;;
esac
