#!/usr/bin/env bash
# Commande unique des scénarios sur émulateur (docs/LOCAL_EMULATOR.md), sous Linux, macOS et Ubuntu dans
# WSL 2 : vérifie l'ordinateur et installe les outils Android (scripts/emulator-setup.sh), construit
# l'application et les étapes, démarre deux relais onion dans Docker, démarre deux émulateurs, attend que les relais soient
# joignables par Tor, puis lance les scénarios (tous, ou ceux donnés en argument).
# Après une coupure ou un échec : mêmes scénarios avec --reprendre (relance ce qui n'a pas réussi) ou
# --suivant (saute aussi les échecs). --continuer : sans surveillance, passe à la suite après chaque échec.
# --mesure-invitation [n] : chronomètre la première invitation (scripts/emulator-e2e.sh).
# Refuse de démarrer sur batterie. Résultats : e2e-out/resultats.md.
# Les relais ne sont effacés que si ce script les a démarrés et que tout a réussi : ils servent à la reprise,
# et des téléphones les utilisent peut-être (scripts/test-relays.sh).
# Prérequis : docs/LOCAL_EMULATOR.md, § 1 et 2 ; ce qui manque est dit avant de commencer.
#   PM_E2E_KEEP=1 : laisse relais et émulateurs en marche à la fin (pour relancer un scénario).
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=""
CONTINUE=""
case "${1:-}" in
  --reprendre | --suivant) MODE=$1; shift ;;
  --mesure-invitation) MODE=$1; shift ;;
  --continuer) MODE=--reprendre; CONTINUE=1; shift ;;
esac
scripts/pc-power.sh

# Affectation séparée : avec `eval "$(…)"`, un échec passerait inaperçu.
tools=$(scripts/emulator-setup.sh)
eval "$tools"
export PM_E2E_OUT="${PM_E2E_OUT:-e2e-out}"
mkdir -p "$PM_E2E_OUT"

RELAYS_OURS=""
ALL_PASSED=""
cleanup() {
  [ "${PM_E2E_KEEP:-}" = "1" ] && return 0
  scripts/emulator-start.sh stop || true
  [ -n "${TOR_PID:-}" ] && kill "$TOR_PID" 2> /dev/null || true
  if [ -n "$RELAYS_OURS" ] && [ -n "$ALL_PASSED" ]; then
    scripts/emulator-relays.sh down || true
  else
    echo "Relais laissés en marche. Pour les effacer : scripts/emulator-relays.sh down" >&2
  fi
}
trap cleanup EXIT

if [ "${PM_E2E_SKIP_BUILD:-}" != "1" ]; then
  # Mac à puce Apple : l'émulateur est arm64, comme un téléphone ; la bibliothèque ordinaire suffit.
  abi=x86_64
  [ "$(uname -m)" = arm64 ] && abi=""
  PM_EMULATOR_ABI=$abi ANDROID_CHECKS="" scripts/android-build.sh assembleDebug assembleDebugAndroidTest
fi

scripts/emulator-relays.sh running || RELAYS_OURS=1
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

# Codes de scripts/emulator-e2e.sh : 0 réussi, 1 échec d'un scénario, 3 ordinateur sur batterie.
code=0
scripts/emulator-e2e.sh ${MODE:+"$MODE"} "$@" || code=$?
if [ -n "$CONTINUE" ]; then
  failed=$code
  # Chaque passage marque un scénario de plus en échec : treize suffisent. Sans contact, rien ne peut suivre.
  for _ in $(seq 1 13); do
    [ "$code" = 1 ] || break
    if grep -Eq '^\| (coffres|contact) \| échec' "$PM_E2E_OUT/resultats.md"; then break; fi
    code=0
    scripts/emulator-e2e.sh --suivant "$@" || code=$?
  done
  [ "$code" != 0 ] || code=$failed
fi
[ "$code" != 0 ] || ALL_PASSED=1
exit "$code"
