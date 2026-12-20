#!/usr/bin/env bash
# Commande unique des scénarios sur émulateur (docs/LOCAL_EMULATOR.md) : construit l'application et les
# étapes, démarre deux relais onion dans Docker, démarre deux émulateurs, attend que les relais soient
# joignables par Tor, puis lance les scénarios (tous, ou ceux donnés en argument).
# Prérequis : voir docs/LOCAL_EMULATOR.md (SDK Android avec émulateur et images, Rust, Docker, tor).
#   PM_E2E_KEEP=1 : laisse relais et émulateurs en marche à la fin (pour relancer un scénario).
set -euo pipefail
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:?ANDROID_HOME doit pointer vers le SDK Android}"
export PM_E2E_OUT="${PM_E2E_OUT:-e2e-out}"
mkdir -p "$PM_E2E_OUT"

cleanup() {
  [ "${PM_E2E_KEEP:-}" = "1" ] && return 0
  scripts/emulator-start.sh stop || true
  scripts/emulator-relays.sh down || true
  [ -n "${TOR_PID:-}" ] && kill "$TOR_PID" 2> /dev/null || true
}
trap cleanup EXIT

if [ "${PM_E2E_SKIP_BUILD:-}" != "1" ]; then
  PM_EMULATOR_ABI=x86_64 ANDROID_CHECKS="" scripts/android-build.sh assembleDebug assembleDebugAndroidTest
fi

eval "$(scripts/emulator-relays.sh up)"
export PM_RELAY_1 PM_RELAY_2
scripts/emulator-start.sh

# Les relais viennent de naître : on attend que leur descripteur onion soit lisible, depuis un client
# Tor indépendant de l'application.
tor_dir=$(mktemp -d)
tor --SocksPort 127.0.0.1:9150 --DataDirectory "$tor_dir" --quiet &
TOR_PID=$!
python3 scripts/wait-onion.py "$PM_RELAY_1" 900 127.0.0.1:9150
python3 scripts/wait-onion.py "$PM_RELAY_2" 900 127.0.0.1:9150
kill "$TOR_PID" 2> /dev/null || true
TOR_PID=""
rm -rf "$tor_dir"

scripts/emulator-e2e.sh "$@"
