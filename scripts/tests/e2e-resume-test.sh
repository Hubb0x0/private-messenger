#!/usr/bin/env bash
# Tests de la reprise des scénarios (scripts/emulator-e2e.sh) avec de faux adb, relais et alimentation :
# aucun émulateur n'est lancé. scripts/tests/e2e-resume-test.sh ; code 0 si tout passe.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit
REPO=$PWD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/scripts"
cp scripts/emulator-e2e.sh "$W/scripts/"
cd "$W" || exit
export FAKE="$W" PATH="$W/bin:$PATH" PM_E2E_OUT="$W/out" PM_E2E_APK="$W/app.apk" PM_E2E_TEST_APK="$W/test.apk"
unset ANDROID_HOME
PM_RELAY_1="$(printf 'a%.0s' $(seq 56)).onion:5223"; PM_RELAY_2="$(printf 'b%.0s' $(seq 56)).onion:5223"
export PM_RELAY_1 PM_RELAY_2
echo app > app.apk; echo test > test.apk; echo relais-1 > session; echo secteur > line

# Faux relais et fausse alimentation : fichiers $FAKE/session et $FAKE/line.
printf '#!/bin/sh\n[ "$1" = sessions ] && cat "$FAKE/session"\n' > scripts/emulator-relays.sh
printf '#!/bin/sh\ncat "$FAKE/line"\n' > scripts/pc-power.sh
printf '#!/bin/sh\nexit 0\n' > scripts/emulator-diagnose.sh
printf '#!/bin/sh\nexit 0\n' > bin/sleep
# Faux adb : chaque étape réussit, sauf celle nommée dans $FAKE/broken ; $FAKE/cutat coupe le courant
# (tue le script) à l'étape nommée. Les étapes lancées sont notées dans $FAKE/steps.
cat > bin/adb <<'D'
#!/usr/bin/env bash
case "$*" in
  *"locksettings verify"*) echo "Lock credential verified successfully" ;;
  *"am instrument"*)
    line=$*; step=${line#*Steps#}; step=${step%% *}
    echo "$step" >> "$FAKE/steps"
    echo "$*" >> "$FAKE/args"
    if [ -f "$FAKE/cutat" ] && [ "$(cat "$FAKE/cutat")" = "$step" ]; then kill -9 "$(cat "$FAKE/pid")"; exit 1; fi
    echo "INSTRUMENTATION_STATUS: pm_invite=pm://secret-$step"
    echo "INSTRUMENTATION_STATUS: pm_t_tor_pret=41000"
    echo "INSTRUMENTATION_STATUS: pm_relais1=repli à 101000 ms ; $PM_RELAY_1"
    echo "INSTRUMENTATION_STATUS: pm_step=linger"
    echo "INSTRUMENTATION_STATUS: pm_step=locked"
    if [ -f "$FAKE/broken" ] && [ "$(cat "$FAKE/broken")" = "$step" ]; then
      echo "java.lang.AssertionError: délai dépassé : essai ; écran=Contacts, repli=true $PM_RELAY_1"; exit 0
    fi
    echo "OK (1 test)" ;;
  *"dumpsys package"*) [ -f "$FAKE/installed" ] && echo "    firstInstallTime=$(cat "$FAKE/installed")" ;;
  *"date +%s"*) date +%s ;;
  *" install "*) date +%N > "$FAKE/installed" ;;
esac
exit 0
D
chmod +x bin/* scripts/*

fails=0
ok() { if [ "$1" = 0 ]; then echo "  ok : $2"; else echo "  ÉCHEC : $2"; fails=$((fails + 1)); fi; }
run() { : > steps; : > args; bash -c 'echo $$ > "$FAKE/pid"; exec scripts/emulator-e2e.sh "$@"' _ "$@" > log 2>&1 < /dev/null; }
count() { grep -cx "$1" steps; }
row() { grep -q "^| $1 | $2 " out/resultats.md; }

echo "Tableau"
run coffres contact rapide; ok $? "trois scénarios passent"
row coffres réussi && row contact réussi && row rapide réussi; ok $? "le tableau les donne réussis"
row verrouille "pas lancé"; ok $? "le tableau montre ce qui reste à lancer"
! grep -rq "pm://secret\|$PM_RELAY_1" out; ok $? "ni lien d'invitation ni adresse de relais dans les journaux"

echo "Reprise sans rien de changé"
run --reprendre verrouille; ok $? "la suite passe"
[ "$(count createVault)" = 0 ] && [ "$(count lockedReceive)" = 1 ]; ok $? "coffres et contact gardés, seule la suite est lancée"

echo "Relais redémarrés"
echo relais-2 > session
run --reprendre files; ok $? "la suite passe"
[ "$(count createVault)" = 2 ] && [ "$(count waitConnected)" = 2 ] && [ "$(count renewQueues)" = 1 ]
ok $? "coffres et contact refaits avant la suite"
grep -q "relais" log; ok $? "la raison est affichée"

echo "Application changée"
echo app-2 > app.apk
run --reprendre files; [ "$(count createVault)" = 2 ] && [ "$(count renewQueues)" = 1 ]
ok $? "autre version de l'application : tout est refait, y compris ce qui avait réussi"

echo "Coupure de courant pendant un scénario"
rm -rf out; echo setEphemeral > cutat
run coffres contact rapide ephemere; [ $? != 0 ]; ok $? "le script est tué"
row ephemere interrompu; ok $? "le tableau dit « interrompu »"
row rapide réussi; ok $? "les résultats d'avant la coupure sont gardés"
rm cutat
run --reprendre coffres contact rapide ephemere vocal; ok $? "la reprise passe"
[ "$(count createVault)" = 2 ]; ok $? "scénario interrompu : on repart de coffres et contact"
! grep -q "rapide-1" args; ok $? "« rapide », déjà réussi, n'est pas relancé"
row ephemere réussi && row vocal réussi; ok $? "le tableau est à jour"
! grep -rq "pm://secret\|$PM_RELAY_1" out; ok $? "journaux laissés par la coupure expurgés"
[ "$(find out/etapes -name '001-*' | wc -l)" = 1 ]; ok $? "les journaux d'avant la coupure ne sont pas écrasés"

echo "Échec d'un scénario"
rm -rf out; echo sendVoice > broken
run coffres contact vocal files; [ $? = 1 ]; ok $? "le script s'arrête sur l'échec"
row vocal échec && row files "pas lancé"; ok $? "échec noté, la suite reste à lancer"
grep -q "repli=true" out/resultats.md; ok $? "la raison est dans le tableau"
run --suivant coffres contact vocal files; ok $? "--suivant passe à la suite"
[ "$(count sendVoice)" = 0 ] && [ "$(count renewQueues)" = 1 ] && [ "$(count createVault)" = 2 ]
ok $? "le scénario en échec est sauté, l'état de départ refait"
row vocal échec; ok $? "l'échec reste dans le tableau"
rm broken
run --reprendre coffres contact vocal files; ok $? "--reprendre relance l'échec"
row vocal réussi && [ "$(count renewQueues)" = 0 ]; ok $? "et lui seul"
run --reprendre coffres contact vocal files; [ ! -s steps ]; ok $? "tout est réussi : rien n'est relancé"

echo "Un ancien message ne peut pas faire réussir un essai"
rm -rf out
run coffres contact rapide; a=$(grep -o "rapide-1[^ ']*" args | head -1)
rm -rf out
run coffres contact rapide; b=$(grep -o "rapide-1[^ ']*" args | head -1)
[ -n "$a" ] && [ "$a" != "$b" ]; ok $? "le texte envoyé change à chaque lancement"

echo "Mesure de l'invitation"
run --mesure-invitation 2; [ $? = 0 ] && [ "$(count measureInvite)" = 4 ] && [ "$(count createVault)" = 4 ]
ok $? "deux tours : application neuve, puis gardée"
[ "$(grep -c "41000.repli à 101000 ms" out/mesures-invitation.tsv)" = 4 ]; ok $? "durées et issue notées"
! grep -rq "$PM_RELAY_1" out; ok $? "aucune adresse dans les mesures"
run --reprendre files; [ "$(count waitConnected)" = 2 ]; ok $? "les coffres effacés par la mesure sont refaits"

echo "Alimentation"
rm -rf out; echo batterie > line
run coffres contact; [ $? = 3 ] && [ ! -s steps ]; ok $? "sur batterie : rien n'est lancé"
echo "Commande unique"
cp "$REPO/scripts/emulator-run.sh" scripts/
printf '#!/bin/sh\ntrue\n' > scripts/emulator-setup.sh; cp scripts/emulator-setup.sh scripts/emulator-start.sh; cp scripts/emulator-setup.sh bin/tor
echo 'print("joignable")' > scripts/wait-onion.py
cat > scripts/emulator-relays.sh <<'D'
#!/usr/bin/env bash
case "$1" in
  running) [ -f "$FAKE/relays" ] ;;
  up) touch "$FAKE/relays"; printf 'PM_RELAY_1=%s\nPM_RELAY_2=%s\n' "$PM_RELAY_1" "$PM_RELAY_2" ;;
  sessions) cat "$FAKE/session" ;;
  down) rm -f "$FAKE/relays" ;;
esac
D
printf '#!/bin/sh\ns=$(cat "$FAKE/line"); [ "$1" = source ] && echo "$s"; [ "$s" != batterie ]\n' > scripts/pc-power.sh
chmod +x scripts/* bin/tor
export PM_E2E_SKIP_BUILD=1
all() { : > steps; : > args; scripts/emulator-run.sh "$@" > log 2>&1 < /dev/null; }
all coffres contact; [ $? = 1 ] && [ ! -s steps ] && [ ! -f relays ]; ok $? "sur batterie : ni relais ni émulateur"
echo secteur > line
all coffres contact; [ $? = 0 ] && [ ! -f relays ]; ok $? "tout réussi : ses relais sont effacés"
touch relays; all coffres contact; [ $? = 0 ] && [ -f relays ]; ok $? "relais déjà là : jamais effacés"
rm relays; rm -rf out; echo sendVoice > broken
all --continuer coffres contact vocal files; [ $? = 1 ]; ok $? "--continuer : le code dit l'échec"
row vocal échec && row files réussi; ok $? "--continuer : la suite est allée au bout"
[ -f relays ]; ok $? "après un échec, les relais restent pour la reprise"
rm -rf out; echo invite > broken
all --continuer coffres contact vocal; [ $? = 1 ] && [ "$(count invite)" = 1 ]; ok $? "sans contact, --continuer s'arrête"
echo "échecs : $fails"
[ "$fails" = 0 ]
