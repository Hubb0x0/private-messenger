#!/usr/bin/env bash
# Les deux relais d'essai, SEULS (sans émulateur), pour un essai sur de vrais téléphones
# (docs/FIRST_DEVICE_TEST.md). Ce sont les relais de scripts/emulator-relays.sh : deux services onion dans
# Docker, joints par le vrai réseau Tor. Aucun port n'est ouvert ; les téléphones peuvent être n'importe où.
#   scripts/test-relays.sh            démarre (ou retrouve) les relais, puis affiche leurs QR codes
#   scripts/test-relays.sh etat       dit s'ils tournent et s'ils ont redémarré depuis le dernier affichage
#   scripts/test-relays.sh arreter    les arrête et efface leurs adresses (demande confirmation)
# Un redémarrage (ordinateur éteint, Docker relancé) garde les adresses mais efface les messages en
# attente et les conversations en cours : il faut refaire l'invitation entre les téléphones.
set -euo pipefail
cd "$(dirname "$0")/.."

SEEN="${PM_DEV_HOME:-$HOME/.private-messenger-dev}/relais-essai"
say() { echo "$*" >&2; }

compare() { # dit si les relais ont redémarré depuis le dernier affichage
  local now
  now=$(scripts/emulator-relays.sh sessions) || { say "Relais arrêtés."; return 1; }
  if [ -f "$SEEN" ] && [ "$(cat "$SEEN")" != "$now" ]; then
    say "ATTENTION : au moins un relais a redémarré depuis le dernier affichage. Ses files sont vides :"
    say "  sur les téléphones, supprimez le contact et refaites l'invitation. Les adresses n'ont pas changé."
  else
    say "Relais en marche, sans redémarrage depuis le dernier affichage."
  fi
}

show() { # titre adresse
  echo
  echo "=== $1 ==="
  qrencode -t ANSIUTF8 -m 2 "$2"
  echo "$2"
}

case "${1:-}" in
  "") ;;
  etat) compare; exit ;;
  arreter)
    say "Ceci efface les relais d'essai, leurs adresses et les messages en attente."
    read -r -p "Tapez « effacer » pour confirmer : " answer
    [ "$answer" = effacer ] || { say "Rien n'a été fait."; exit 1; }
    scripts/emulator-relays.sh down
    rm -f "$SEEN"
    exit
    ;;
  *) say "usage : $0 [etat|arreter]"; exit 2 ;;
esac

# Tout ce qui manque est dit avant de commencer.
command -v qrencode > /dev/null || { say "qrencode absent : sudo apt-get install -y qrencode"; exit 1; }
docker info > /dev/null 2>&1 || { say "Docker ne répond pas : ouvrez Docker Desktop, attendez qu'il soit prêt, puis relancez."; exit 1; }
scripts/pc-power.sh || say "Les relais s'arrêteront quand l'ordinateur s'éteindra."

say "Démarrage des relais (la première fois : plusieurs minutes de construction)…"
relays=$(scripts/emulator-relays.sh up)
one=$(sed -n 's/^PM_RELAY_1=//p' <<< "$relays")
two=$(sed -n 's/^PM_RELAY_2=//p' <<< "$relays")
for address in "$one" "$two"; do
  [[ "$address" =~ ^[a-z2-7]{56}\.onion:5223$ ]] || { say "Adresse de relais inattendue ; rien n'est affiché."; exit 1; }
done
compare
mkdir -p "$(dirname "$SEEN")"
scripts/emulator-relays.sh sessions > "$SEEN"

# Un relais tout neuf met quelques minutes à être joignable : on l'attend avec un client Tor à part.
if command -v tor > /dev/null; then
  say "Attente des relais sur le réseau Tor (15 minutes au plus)…"
  port="${PM_TEST_SOCKS_PORT:-9250}"
  dir=$(mktemp -d)
  tor --SocksPort "127.0.0.1:$port" --DataDirectory "$dir" --quiet &
  pid=$!
  trap 'kill "$pid" 2> /dev/null || true; rm -rf "$dir"' EXIT
  for address in "$one" "$two"; do
    python3 scripts/wait-onion.py "$address" 900 "127.0.0.1:$port" >&2 \
      || { say "Un relais n'est pas joignable par Tor : Tor est peut-être bloqué sur ce réseau."; exit 1; }
  done
else
  say "tor absent : la joignabilité n'est pas vérifiée. Attendez cinq minutes avant de commencer."
fi

show "Relais 1" "$one"
# Un QR code à la fois : l'appareil photo pourrait lire l'autre.
if [ -t 0 ]; then read -r -p "Relais 1 copié ? Appuyez sur Entrée pour le relais 2. " _; clear; fi
show "Relais 2" "$two"
echo
echo "Les relais tournent. Laissez l'ordinateur allumé, branché, Docker ouvert."
echo "Pour revoir les QR codes : relancez cette commande, rien ne redémarre."
