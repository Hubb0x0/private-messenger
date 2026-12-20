#!/usr/bin/env bash
# Deux relais pm-relay en service onion dans Docker, pour les scénarios sur émulateur
# (docs/LOCAL_EMULATOR.md). Relais de test, jetables : rien ici ne sert en production.
#   scripts/emulator-relays.sh up     construit, démarre, attend les deux adresses et les affiche :
#                                     PM_RELAY_1=<adresse>.onion:5223 et PM_RELAY_2=…
#   scripts/emulator-relays.sh down   arrête et efface tout (adresses comprises)
# Prérequis : Docker avec le greffon compose.
set -euo pipefail
cd "$(dirname "$0")/.."

first=(docker compose -f relay/compose.yml)
second=(docker compose -f relay/tests/compose.second.yml)

address() { # commande compose… → adresse onion du service, attendue 3 minutes
  local host=""
  for _ in $(seq 1 180); do
    host=$("$@" exec -T tor cat /var/lib/tor/pm-relay/hostname 2>/dev/null || true)
    [ -n "$host" ] && break
    sleep 1
  done
  [[ "$host" =~ ^[a-z2-7]{56}\.onion$ ]] || { echo "adresse onion absente ou mal formée" >&2; return 1; }
  echo "$host:5223"
}

case "${1:-}" in
  up)
    "${first[@]}" up -d --build >&2
    "${second[@]}" up -d >&2
    # Le premier relais est vérifié comme un déploiement réel (aucun port publié, réseau interne…).
    scripts/check-onion-relay.sh relay/compose.yml > /dev/null
    echo "PM_RELAY_1=$(address "${first[@]}")"
    echo "PM_RELAY_2=$(address "${second[@]}")"
    ;;
  down)
    "${second[@]}" down -v >&2 || true
    "${first[@]}" down -v >&2 || true
    ;;
  *)
    echo "usage : $0 up|down" >&2
    exit 2
    ;;
esac
