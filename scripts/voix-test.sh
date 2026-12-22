#!/usr/bin/env bash
# Voix anonymisée : test de bout en bout sur l'ordinateur (après scripts/voix-build.sh host).
#  1. Deux voix différentes disant la même phrase donnent exactement le même son.
#  2. Le son rendu ne dépend que du texte reconnu : rien d'autre ne traverse.
#  3. Aucun fichier n'est ouvert en écriture, aucune connexion n'est ouverte (strace).
#  4. Un bruit sans parole, un fichier vide : échec, jamais de son rendu.
set -euo pipefail
cd "$(dirname "$0")/.."
work="${VOIX_WORK:-$PWD/voix/build}"
bin="$work/host/pm-voix-test"
model="$work/dl/ggml-base-q5_1.bin"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
fail() { echo "ECHEC : $1" >&2; exit 1; }

"$bin" self
# Enregistrement fourni avec whisper.cpp (archive figée), et la même phrase par une « autre » voix :
# hauteur et timbre décalés de 6 %, plus un léger bruit de fond.
python3 - "$work/whisper/samples/jfk.wav" "$t" <<'P'
import array, random, sys, wave
w = wave.open(sys.argv[1]); assert (w.getframerate(), w.getnchannels(), w.getsampwidth()) == (16000, 1, 2)
a = array.array("h", w.readframes(w.getnframes()))
random.seed(1)
b = array.array("h", (max(-32768, min(32767, int(a[int(i * 1.06)] * 0.7 + random.gauss(0, 10)))) for i in range(int(len(a) / 1.06))))
open(sys.argv[2] + "/a", "wb").write(a.tobytes()); open(sys.argv[2] + "/b", "wb").write(b.tobytes())
open(sys.argv[2] + "/bruit", "wb").write(array.array("h", (int(random.gauss(0, 300)) for _ in range(48000))).tobytes())
P
for v in a b; do
  "$bin" transcribe "$model" en < "$t/$v" > "$t/$v.txt" || fail "transcription de $v"
  "$bin" convert "$model" en < "$t/$v" > "$t/$v.out" || fail "conversion de $v"
  tr -d '\n' < "$t/$v.txt" | "$bin" speak en > "$t/$v.ref"
  cmp "$t/$v.out" "$t/$v.ref" || fail "le son dépend d'autre chose que du texte ($v)"
done
cat "$t/a.txt"
cmp "$t/a.txt" "$t/b.txt" || { cat "$t/b.txt"; fail "textes différents : comparaison des voix impossible"; }
cmp "$t/a.out" "$t/b.out" || fail "deux voix, deux sons"
if cmp -s "$t/a" "$t/a.out"; then fail "voix d'origine rendue"; fi
for v in bruit vide; do
  : > "$t/vide"
  if "$bin" convert "$model" en < "$t/$v" > "$t/x"; then echo "note : $v a donné un texte"; else [ ! -s "$t/x" ] || fail "son rendu malgré l'échec"; fi
done
if command -v strace >/dev/null; then
  strace -f -o "$t/trace" -e trace=openat,open,creat,socket,connect,rename,mkdir,unlink "$bin" convert "$model" en < "$t/a" > /dev/null
  if grep -E 'O_WRONLY|O_RDWR|O_CREAT|creat\(|socket\(|connect\(|rename|mkdir|unlink' "$t/trace"; then fail "écriture ou réseau"; fi
  echo "aucune écriture, aucun réseau"
else
  echo "strace absent : contrôle des écritures non fait" >&2
  [ -z "${CI:-}" ] || exit 1
fi
echo "voix : tout est vérifié"
