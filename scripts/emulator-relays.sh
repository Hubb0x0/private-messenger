#!/usr/bin/env bash
# Deux relais pm-relay en service onion dans Docker, pour les scénarios sur émulateur
# (docs/LOCAL_EMULATOR.md). Relais de test, jetables : rien ici ne sert en production.
#   scripts/emulator-relays.sh up     construit, démarre, attend les deux adresses et les affiche :
#                                     PM_RELAY_1=<adresse>.onion:5223 et PM_RELAY_2=…
#   scripts/emulator-relays.sh down   arrête et efface tout (adresses comprises)
# Prérequis : Docker avec le greffon compose.
set -euo pipefail
cd "$(dirname "$0")/.."

# Projet Docker propre aux essais : `down` efface les volumes, donc la clé du service onion. Sous le nom
# ordinaire (pm-relay), il détruirait un vrai relais hébergé sur cet ordinateur.
E2E=pm-e2e-1
first=(docker compose -p "$E2E" -f relay/compose.yml)
second=(docker compose -f relay/tests/compose.second.yml)

address() { # commande compose… → adresse onion du service, attendue 3 minutes
  local host=""
  for _ in $(seq 1 180); do
    host=$("$@" exec -T tor cat /var/lib/tor/pm-relay/hostname 2>/dev/null || true)
    [ -n "$host" ] && break
    sleep 1
  done
  if [[ ! "$host" =~ ^[a-z2-7]{56}\.onion$ ]]; then
    echo "adresse onion absente ou mal formée ; état et journal du service tor :" >&2
    "$@" ps -a >&2 || true
    "$@" logs --tail 30 tor >&2 || true
    return 1
  fi
  echo "$host:5223"
}

case "${1:-}" in
  up)
    # Le second torrc doit rester la copie du premier, à l'adresse interne près.
    sed 's/172\.30\.53\.10/172.30.54.10/' relay/tor/torrc | cmp -s - relay/tests/torrc.second \
      || { echo "relay/tests/torrc.second ne correspond plus à relay/tor/torrc" >&2; exit 1; }
    "${first[@]}" up -d --build >&2
    "${second[@]}" up -d >&2
    # Le premier relais est vérifié comme un déploiement réel (aucun port publié, réseau interne…).
    COMPOSE_PROJECT_NAME=$E2E scripts/check-onion-relay.sh relay/compose.yml > /dev/null
    # Affectations séparées : avec `echo "…$(…)"`, un échec de `address` passerait inaperçu.
    one=$(address "${first[@]}")
    two=$(address "${second[@]}")
    echo "PM_RELAY_1=$one"
    echo "PM_RELAY_2=$two"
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
