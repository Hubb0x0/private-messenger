#!/usr/bin/env bash
# Vérifie un déploiement relay/compose.yml en cours d'exécution (tâche 12) et affiche l'adresse onion :
#   - le relais n'a aucun port publié sur l'hôte ;
#   - le relais n'est relié qu'au réseau interne (sans route vers Internet) ;
#   - conteneurs durcis : système de fichiers en lecture seule, aucune capacité, pas de root pour le relais ;
#   - adresse de service onion v3 bien formée, dossier du service privé (aucun accès groupe/autres).
# Usage : scripts/check-onion-relay.sh [fichier compose…]   (défaut : relay/compose.yml)
# Sortie : « PM_TEST_ONION=<adresse>.onion:5223 » sur la sortie standard ; code ≠ 0 au premier écart.
set -euo pipefail

files=("$@")
[ "${#files[@]}" -gt 0 ] || files=(relay/compose.yml)
compose=(docker compose)
for f in "${files[@]}"; do compose+=(-f "$f"); done

fail() { echo "ÉCHEC : $*" >&2; exit 1; }

relay=$("${compose[@]}" ps -q pm-relay)
tor=$("${compose[@]}" ps -q tor)
[ -n "$relay" ] && [ -n "$tor" ] || fail "conteneurs pm-relay et tor non démarrés"

# 1. Aucun port publié pour le relais.
[ -z "$(docker port "$relay")" ] || fail "le relais publie un port sur l'hôte"

# 2. Le relais n'est relié qu'à des réseaux internes.
nets=$(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' "$relay")
[ -n "$nets" ] || fail "relais sans réseau"
for n in $nets; do
  [ "$(docker network inspect -f '{{.Internal}}' "$n")" = "true" ] \
    || fail "le relais est relié au réseau non interne $n"
done

# 3. Durcissement.
for c in "$relay" "$tor"; do
  [ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$c")" = "true" ] || fail "système de fichiers modifiable"
  docker inspect -f '{{.HostConfig.CapDrop}}' "$c" | grep -qw ALL || fail "capacités non retirées"
  docker inspect -f '{{.HostConfig.SecurityOpt}}' "$c" | grep -q 'no-new-privileges:true' \
    || fail "no-new-privileges absent"
done
user=$(docker inspect -f '{{.Config.User}}' "$relay")
case "$user" in ""|root|0|0:*) fail "le relais tourne en root" ;; esac

# 4. Service onion : attendre la clé, vérifier le format et les droits.
host=""
for _ in $(seq 1 120); do
  host=$("${compose[@]}" exec -T tor cat /var/lib/tor/pm-relay/hostname 2>/dev/null || true)
  [ -n "$host" ] && break
  sleep 1
done
[[ "$host" =~ ^[a-z2-7]{56}\.onion$ ]] || fail "adresse onion v3 absente ou mal formée"
read -r mode owner < <("${compose[@]}" exec -T tor stat -c '%a %U' /var/lib/tor/pm-relay)
[ "$owner" = "debian-tor" ] && (( (8#$mode & 8#077) == 0 )) \
  || fail "dossier du service onion accessible à d'autres : $mode $owner"

echo "PM_TEST_ONION=$host:5223"
