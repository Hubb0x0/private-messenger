#!/usr/bin/env bash
# Deux relais pm-relay en service onion dans Docker, pour les scénarios sur émulateur
# (docs/LOCAL_EMULATOR.md). Relais de test, jetables : rien ici ne sert en production.
#   scripts/emulator-relays.sh up     construit, démarre, attend les deux adresses et les affiche :
#                                     PM_RELAY_1=<adresse>.onion:5223 et PM_RELAY_2=…
#                                     Déjà en marche : rien n'est reconstruit ni redémarré.
#   scripts/emulator-relays.sh running   code 0 si les deux relais et leurs deux Tor sont en marche
#   scripts/emulator-relays.sh sessions  une ligne par relais : son démarrage en cours
#   scripts/emulator-relays.sh down   arrête et efface tout (adresses comprises)
# Un relais garde ses files en mémoire vive seulement : chaque redémarrage les efface, à adresse égale.
# « sessions » change dans ce cas, et dans ce cas seulement.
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

up_count() { "$@" ps --status running -q 2> /dev/null | wc -l; }
running() { [ "$(up_count "${first[@]}")" -eq 2 ] && [ "$(up_count "${second[@]}")" -eq 2 ]; }
session() { # commande compose… → conteneur du relais et instant de son démarrage
  local id
  id=$("$@" ps --status running -q pm-relay 2> /dev/null)
  [ -n "$id" ] || return 1
  docker inspect -f '{{.Id}} {{.State.StartedAt}}' "$id"
}

case "${1:-}" in
  running) running ;;
  sessions)
    session "${first[@]}"
    session "${second[@]}"
    ;;
  up)
    # Le second torrc doit rester la copie du premier, à l'adresse interne près.
    sed 's/172\.30\.53\.10/172.30.54.10/' relay/tor/torrc | cmp -s - relay/tests/torrc.second \
      || { echo "relay/tests/torrc.second ne correspond plus à relay/tor/torrc" >&2; exit 1; }
    # Reconstruire l'image d'un relais en marche le remplacerait, donc effacerait ses files.
    if ! running; then
      "${first[@]}" up -d --build >&2
      "${second[@]}" up -d >&2
    fi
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
    echo "usage : $0 up|running|sessions|down" >&2
    exit 2
    ;;
esac
