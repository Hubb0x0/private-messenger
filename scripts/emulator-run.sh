#!/usr/bin/env bash
# Commande unique des scénarios sur émulateur (docs/LOCAL_EMULATOR.md), sous Linux, macOS et Ubuntu dans
# WSL 2 : vérifie l'ordinateur et installe les outils Android (scripts/emulator-setup.sh), construit
# l'application et les étapes, démarre deux relais onion dans Docker, démarre deux émulateurs, attend que les relais soient
# joignables par Tor, puis lance les scénarios (tous, ou ceux donnés en argument).
# Prérequis : docs/LOCAL_EMULATOR.md, § 1 et 2 ; ce qui manque est dit avant de commencer.
#   PM_E2E_KEEP=1 : laisse relais et émulateurs en marche à la fin (pour relancer un scénario).
set -euo pipefail
cd "$(dirname "$0")/.."

# Affectation séparée : avec `eval "$(…)"`, un échec passerait inaperçu.
tools=$(scripts/emulator-setup.sh)
eval "$tools"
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
  # Mac à puce Apple : l'émulateur est arm64, comme un téléphone ; la bibliothèque ordinaire suffit.
  abi=x86_64
  [ "$(uname -m)" = arm64 ] && abi=""
  PM_EMULATOR_ABI=$abi ANDROID_CHECKS="" scripts/android-build.sh assembleDebug assembleDebugAndroidTest
fi

relays=$(scripts/emulator-relays.sh up)
eval "$relays"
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
