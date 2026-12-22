#!/usr/bin/env bash
# Crée (si besoin) et démarre les deux émulateurs des scénarios (docs/LOCAL_EMULATOR.md) :
#   A : Android 14 (API 34), port 5554  → emulator-5554
#   B : Android 16 (API 36), port 5556 (API 37 : défaut de l'émulateur, voir docs/LOCAL_EMULATOR.md §6)  → emulator-5556
# Images AOSP « default », sans services Google. Prérequis : ANDROID_HOME avec cmdline-tools, emulator,
# platform-tools et les deux images système ; accélération matérielle (KVM sous Linux, Hypervisor sur Mac).
# Un émulateur pm-a ou pm-b déjà en marche est réutilisé ; un autre émulateur n'est jamais touché.
#   scripts/emulator-start.sh         démarre et attend la fin du démarrage
#   scripts/emulator-start.sh stop    arrête les deux émulateurs
set -euo pipefail

: "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
ADB="$ANDROID_HOME/platform-tools/adb"
AVD="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
EMU="$ANDROID_HOME/emulator/emulator"
ABI=x86_64
[ "$(uname -m)" = arm64 ] && ABI=arm64-v8a # Mac à puce Apple
IMAGE_A="${PM_EMU_IMAGE_A:-system-images;android-34;default;$ABI}"
IMAGE_B="${PM_EMU_IMAGE_B:-system-images;android-36;default;$ABI}"
LOGS="${PM_E2E_OUT:-e2e-out}/emulators"

# Nom de l'appareil virtuel qui occupe ce port ; vide si aucun.
running() { # port
  "$ADB" -s "emulator-$1" emu avd name 2> /dev/null | head -n 1 | tr -d '\r' || true
}
name_for() { if [ "$1" = 5554 ]; then echo pm-a; else echo pm-b; fi; }

if [ "${1:-}" = "stop" ]; then
  for port in 5554 5556; do
    [ "$(running "$port")" = "$(name_for "$port")" ] || continue
    "$ADB" -s "emulator-$port" emu kill 2> /dev/null || true
  done
  exit 0
fi

mkdir -p "$LOGS"
# avdmanager et l'émulateur ne cherchent pas toujours les appareils au même endroit (dossier de
# configuration XDG pour l'un, ~/.android pour l'autre) : on fixe le dossier pour les deux.
export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.android/avd}"
mkdir -p "$ANDROID_AVD_HOME"
create() { # nom image
  "$AVD" list avd -c | grep -qx "$1" && return 0
  echo no | "$AVD" create avd --force -n "$1" -k "$2" -d pixel_6 > /dev/null
}
create pm-a "$IMAGE_A"
create pm-b "$IMAGE_B"

start() { # nom port
  local current
  current=$(running "$2")
  if [ "$current" = "$1" ]; then return 0; fi
  if [ -n "$current" ]; then
    echo "emulator-$2 est déjà occupé par « $current » : fermez cet émulateur, puis relancez" >&2
    exit 1
  fi
  # -no-snapshot : démarrage à froid, état connu. -no-window : sans écran (CI) sauf PM_EMU_WINDOW=1.
  local window=(-no-window)
  [ "${PM_EMU_WINDOW:-}" = "1" ] && window=()
  # Session à part (setsid) : nohup ne protège que l'émulateur, pas netsimd qu'il lance et qui rétablit
  # SIGHUP. Sans cela, fermer le terminal qui a lancé l'essai (ou la fin de `script`) tue netsimd, et
  # l'émulateur s'arrête derrière lui (« Netsim Wifi … is gone »), même avec PM_E2E_KEEP=1.
  local detach=()
  command -v setsid > /dev/null && detach=(setsid)
  "${detach[@]}" nohup "$EMU" -avd "$1" -port "$2" "${window[@]}" -no-snapshot -no-boot-anim -no-audio -no-metrics \
    -gpu swiftshader_indirect -memory 3072 -cores 2 < /dev/null > "$LOGS/$1.log" 2>&1 &
  PIDS[$2]=$!
}
declare -A PIDS
start pm-a 5554
start pm-b 5556

# Échec net, avec le journal de l'émulateur, plutôt qu'une attente sans fin.
give_up() { # port message
  echo "emulator-$1 : $2" >&2
  tail -n 40 "$LOGS/$(name_for "$1").log" >&2 || true
  exit 1
}

for port in 5554 5556; do
  serial="emulator-$port"
  booted=""
  for _ in $(seq 1 600); do
    [ -z "${PIDS[$port]:-}" ] || kill -0 "${PIDS[$port]}" 2> /dev/null || give_up "$port" "l'émulateur s'est arrêté"
    if [ "$("$ADB" -s "$serial" shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = "1" ]; then
      booted=1
      break
    fi
    sleep 2
  done
  [ -n "$booted" ] || give_up "$port" "démarrage non terminé après 20 minutes"
  echo "$serial prêt (API $("$ADB" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r'))"
done
