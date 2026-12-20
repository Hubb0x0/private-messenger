#!/usr/bin/env bash
# Crée (si besoin) et démarre les deux émulateurs des scénarios (docs/LOCAL_EMULATOR.md) :
#   A : Android 14 (API 34), port 5554  → emulator-5554
#   B : Android 17 (API 37), port 5556  → emulator-5556
# Images AOSP « default », sans services Google. Prérequis : ANDROID_HOME avec cmdline-tools, emulator,
# platform-tools et les deux images système ; accélération matérielle (KVM sous Linux).
#   scripts/emulator-start.sh         démarre et attend la fin du démarrage
#   scripts/emulator-start.sh stop    arrête les deux émulateurs
set -euo pipefail

: "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
ADB="$ANDROID_HOME/platform-tools/adb"
AVD="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
EMU="$ANDROID_HOME/emulator/emulator"
IMAGE_A="${PM_EMU_IMAGE_A:-system-images;android-34;default;x86_64}"
IMAGE_B="${PM_EMU_IMAGE_B:-system-images;android-37.0;default;x86_64}"
LOGS="${PM_E2E_OUT:-e2e-out}/emulators"

if [ "${1:-}" = "stop" ]; then
  for port in 5554 5556; do "$ADB" -s "emulator-$port" emu kill 2> /dev/null || true; done
  exit 0
fi

mkdir -p "$LOGS"
create() { # nom image
  "$AVD" list avd -c | grep -qx "$1" && return 0
  echo no | "$AVD" create avd --force -n "$1" -k "$2" -d pixel_6 > /dev/null
}
create pm-a "$IMAGE_A"
create pm-b "$IMAGE_B"

start() { # nom port
  # -no-snapshot : démarrage à froid, état connu. -no-window : sans écran (CI) sauf PM_EMU_WINDOW=1.
  local window=(-no-window)
  [ "${PM_EMU_WINDOW:-}" = "1" ] && window=()
  nohup "$EMU" -avd "$1" -port "$2" "${window[@]}" -no-snapshot -no-boot-anim -no-audio -no-metrics \
    -gpu swiftshader_indirect -memory 3072 -cores 2 > "$LOGS/$1.log" 2>&1 &
}
start pm-a 5554
start pm-b 5556

for port in 5554 5556; do
  serial="emulator-$port"
  "$ADB" -s "$serial" wait-for-device
  for _ in $(seq 1 600); do
    [ "$("$ADB" -s "$serial" shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = "1" ] && break
    sleep 2
  done
  [ "$("$ADB" -s "$serial" shell getprop sys.boot_completed | tr -d '\r')" = "1" ] \
    || { echo "$serial n'a pas fini de démarrer" >&2; exit 1; }
  echo "$serial prêt (API $("$ADB" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r'))"
done
