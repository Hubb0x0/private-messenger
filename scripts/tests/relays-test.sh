#!/usr/bin/env bash
# Tests des relais d'essai et du contrôle d'alimentation, avec de faux docker, tor et PowerShell : rien
# n'est démarré. scripts/tests/relays-test.sh ; code 0 si tout passe.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/supply"
export FAKE="$W" PM_DEV_HOME="$W/dev" PM_POWER_SUPPLY="$W/supply" PATH="$W/bin:$PATH"

A1=$(printf 'a%.0s' $(seq 56)); A2=$(printf 'b%.0s' $(seq 56))
# Faux docker : l'état est dans $FAKE/up (absent : arrêté) et $FAKE/start (instant de démarrage).
cat > "$W/bin/docker" <<'D'
#!/usr/bin/env bash
echo "$*" >> "$FAKE/docker.log"
second=""; [[ "$*" == *compose.second* ]] && second=2
case "$*" in
  info) [ ! -f "$FAKE/dead" ] ;;
  *" up -d"*) touch "$FAKE/up"; date +%N > "$FAKE/start" ;;
  *" down -v"*) rm -f "$FAKE/up" ;;
  *"ps --status running -q pm-relay") [ -f "$FAKE/up" ] && echo "relay$second" ;;
  *"ps --status running -q") [ -f "$FAKE/up" ] && printf 'relay\ntor\n' ;;
  inspect*StartedAt*) echo "${!#} $(cat "$FAKE/start")" ;;
  *"exec -T tor cat "*) if [ -n "$second" ]; then echo "$FAKE_A2.onion"; else echo "$FAKE_A1.onion"; fi ;;
esac
D
printf '#!/bin/sh\nexec sleep 60\n' > "$W/bin/tor"
# Faux PowerShell : alimentation dans $FAKE/line, veille (hexadécimal) dans $FAKE/veille.
cat > "$W/bin/powershell.exe" <<'D'
#!/usr/bin/env bash
case "$*" in
  *PowerLineStatus*) cat "$FAKE/line" ;;
  *powercfg*) printf 'Minimum : 0x00000000\r\nMaximum : 0xffffffff\r\nSecteur : %s\r\nBatterie : 0x00000708\r\n' "$(cat "$FAKE/veille")" ;;
esac
D
command -v qrencode > /dev/null || printf '#!/bin/sh\necho QR\n' > "$W/bin/qrencode"
chmod +x "$W/bin/"*
export FAKE_A1=$A1 FAKE_A2=$A2
# check-onion-relay.sh et wait-onion.py ont leurs propres vérifications en CI : neutralisés dans une copie.
cp -r scripts relay "$W/" 2> /dev/null
printf '#!/bin/sh\nexit 0\n' > "$W/scripts/check-onion-relay.sh"
printf 'print("joignable")\n' > "$W/scripts/wait-onion.py"
cd "$W" || exit 1

fails=0
ok() { if [ "$1" = 0 ]; then echo "  ok : $2"; else echo "  ÉCHEC : $2"; fails=$((fails + 1)); fi; }
has() { grep -q -- "$1" "$W/out"; ok $? "$2"; }
hasnt() { ! grep -q -- "$1" "$W/out"; ok $? "$2"; }
run() { "$@" > "$W/out" 2>&1 < /dev/null; }

echo "Alimentation"
echo Online > line; echo 0x00000000 > veille
run scripts/pc-power.sh; ok $? "sur secteur : accepté"
hasnt "la veille n'est pas" "veille désactivée : pas d'avertissement"
echo 0x00000e10 > veille
run scripts/pc-power.sh; ok $? "veille active : prévient sans refuser"
has "veille : 60 min" "la durée affichée est celle du secteur"
echo Offline > line
run scripts/pc-power.sh; [ $? = 1 ]; ok $? "sur batterie : refusé"
rm bin/powershell.exe
mkdir supply/AC supply/BAT supply/souris
echo Mains > supply/AC/type; echo 0 > supply/AC/online; echo Battery > supply/BAT/type; echo Discharging > supply/BAT/status
[ "$(scripts/pc-power.sh source)" = batterie ]; ok $? "Linux débranché : batterie"
echo 1 > supply/AC/online
[ "$(scripts/pc-power.sh source)" = secteur ]; ok $? "Linux branché : secteur"
rm -r supply/AC supply/BAT; echo Battery > supply/souris/type; echo Device > supply/souris/scope; echo Discharging > supply/souris/status
[ "$(scripts/pc-power.sh source)" = inconnu ]; ok $? "la batterie d'une souris n'est pas celle de l'ordinateur"
run scripts/pc-power.sh; has "alimentation illisible" "alimentation inconnue : dite"

echo "Relais"
run scripts/test-relays.sh; ok $? "premier démarrage"
has "$A1.onion:5223" "adresse du relais 1 affichée"
has "$A2.onion:5223" "adresse du relais 2 affichée"
ups=$(grep -c " up -d" docker.log)
run scripts/test-relays.sh; [ "$(grep -c " up -d" docker.log)" = "$ups" ]; ok $? "relancer n'arrête ni ne remplace un relais en marche"
has "sans redémarrage" "aucun redémarrage : dit"
date +%N > start
run scripts/test-relays.sh etat; has "a redémarré" "redémarrage entre deux : signalé"
echo non | scripts/test-relays.sh arreter > out 2>&1; [ -f up ]; ok $? "arrêt sans confirmation : rien n'est effacé"
echo effacer | scripts/test-relays.sh arreter > out 2>&1; [ ! -f up ]; ok $? "arrêt confirmé"
touch dead
run scripts/test-relays.sh; [ $? = 1 ] && grep -q "Docker ne répond pas" out; ok $? "Docker éteint : message clair"
rm dead
if command -v zbarimg > /dev/null && [ ! -f bin/qrencode ]; then # le QR se relit à l'identique
  qrencode -o qr.png "$A1.onion:5223"; [ "$(zbarimg -q --raw qr.png)" = "$A1.onion:5223" ]; ok $? "QR relu à l'identique"
fi
echo "échecs : $fails"
[ "$fails" = 0 ]
