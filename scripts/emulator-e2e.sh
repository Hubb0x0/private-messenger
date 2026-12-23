#!/usr/bin/env bash
# Scénarios de bout en bout sur deux émulateurs Android et deux relais onion (docs/LOCAL_EMULATOR.md).
# L'application, le facteur, Tor et les relais sont réels ; les étapes sont celles de
# android/app/src/androidTest/…/e2e/Steps.kt, lancées une à une sur l'un ou l'autre appareil.
#
# Usage : PM_RELAY_1=<a>.onion:5223 PM_RELAY_2=<b>.onion:5223 scripts/emulator-e2e.sh [--reprendre|--suivant] [scénario…]
#   Sans scénario : tous, dans l'ordre. L'état (coffres et contact) est gardé d'un scénario à l'autre.
#   --reprendre : ne lance que ce qui n'a pas encore réussi avec cette version de l'application.
#   --suivant   : pareil, en sautant aussi les scénarios en échec (pour ne pas buter sur un vrai défaut).
#   Scénarios : coffres contact rapide isolement verrouille discret ephemere photos vocal files groupe
#               redemarrage reinstallation
# Variables : PM_EMU_A, PM_EMU_B (séries adb ; défaut emulator-5554 et emulator-5556),
#   PM_E2E_OUT (dossier des journaux ; défaut e2e-out), PM_E2E_APK, PM_E2E_TEST_APK.
#   --mesure-invitation [n] : aucun scénario ; chronomètre n fois (5) une invitation sur une application
#                 neuve, puis juste après. Efface les coffres des émulateurs. docs/studies/ECHEC_CONTACT_22_12.md
# Résultats : PM_E2E_OUT/resultats.md, mis à jour au début et à la fin de chaque scénario (il survit donc à une
#   coupure). Détail des lancements : resultats.tsv.
# État de départ : « coffres » et « contact » sont refaits d'eux-mêmes dès que rien ne garantit plus qu'ils
#   tiennent : relais redémarré (il a perdu ses files), application changée ou réinstallée, scénario précédent
#   en échec ou interrompu.
# Codes : 0 réussi ; 1 échec ; 2 arguments ; 3 arrêté parce que l'ordinateur est sur batterie.
# En cas d'échec : journaux et diagnostic dans PM_E2E_OUT, sans contenu de message ni clé (les liens
# d'invitation et les adresses onion sont retirés).
set -uo pipefail
cd "$(dirname "$0")/.." || exit

: "${PM_RELAY_1:?adresse du premier relais (voir scripts/emulator-relays.sh)}"
: "${PM_RELAY_2:?adresse du second relais}"
A="${PM_EMU_A:-emulator-5554}"
B="${PM_EMU_B:-emulator-5556}"
OUT="${PM_E2E_OUT:-e2e-out}"
APK="${PM_E2E_APK:-android/app/build/outputs/apk/debug/app-debug.apk}"
TEST_APK="${PM_E2E_TEST_APK:-android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk}"
PKG=app.privatemessenger.debug
RUNNER="$PKG.test/androidx.test.runner.AndroidJUnitRunner"
ADB="${ANDROID_HOME:+$ANDROID_HOME/platform-tools/}adb"
ALL=(coffres contact rapide isolement verrouille discret ephemere photos vocal files groupe redemarrage reinstallation)

MODE=""
case "${1:-}" in
  --reprendre | --suivant) MODE=${1#--}; shift ;;
  --mesure-invitation) MODE=mesure; ROUNDS=${2:-5}; shift "$#"
    [[ "$ROUNDS" =~ ^[1-9][0-9]?$ ]] || { echo "nombre de mesures invalide" >&2; exit 2; } ;;
  --*) echo "option inconnue : $1" >&2; exit 2 ;;
esac

mkdir -p "$OUT/etapes"
CURRENT=""
# Texte propre à ce lancement : un message resté d'un essai précédent ne peut pas être pris pour le nouveau.
TAG="-$(date +%s)-$$"

say() { echo "[$(date -u +%H:%M:%S)] $*"; }
redact() {
  sed -E 's#pm://[^[:space:]"'"'"']+#pm://[retiré]#g; s#[a-z2-7]{56}\.onion#[adresse-onion-retirée]#g'
}
name_of() { if [ "$1" = "$A" ]; then echo A; else echo B; fi; }

# Les journaux bruts des étapes contiennent le lien d'invitation : seule leur version expurgée reste.
clean_logs() {
  local f
  for f in "$OUT"/etapes/*.brut; do
    [ -e "$f" ] || continue
    redact < "$f" > "${f%.brut}.txt"
    rm -f "$f"
  done
}

# --- Résultats et état de départ ---

RESULTS="$OUT/resultats.tsv" # instant, application, scénario, résultat, durée (s), détail
BASE="$OUT/etat-de-depart"   # ce qui doit rester vrai pour garder coffres et contact ; absent : à refaire
STARTED="" # instant de début du scénario en cours
FAIL_LOG=""

record() { # scénario résultat [détail]
  local detail
  detail=$(printf '%s' "${3:-}" | redact | tr '\t\r\n|' '    ' | cut -c 1-300)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$APP" "$1" "$2" "$(($(date +%s) - STARTED))" "$detail" >> "$RESULTS"
  table
}
last() { # scénario : dernière ligne avec cette version de l'application
  [ -f "$RESULTS" ] && awk -F '\t' -v app="$APP" -v s="$1" '$2 == app && $3 == s { l = $0 } END { if (l) print l }' "$RESULTS"
}
table() {
  local s line at app result seconds detail
  {
    echo "# Essais sur émulateurs"
    echo
    echo "Application : ${APP:0:16}, code $(git rev-parse --short HEAD 2> /dev/null || echo inconnu). Mis à jour : $(date '+%Y-%m-%d %H:%M')."
    echo
    echo "| Scénario | Résultat | Heure | Durée | Détail |"
    echo "|---|---|---|---|---|"
    for s in "${ALL[@]}"; do
      line=$(last "$s")
      if [ -z "$line" ]; then echo "| $s | pas lancé | | | |"; continue; fi
      IFS=$'\t' read -r at result seconds detail <<< "$(cut -f 1,4- <<< "$line")"
      # Une ligne « début » sans suite : le scénario tourne encore, ou l'ordinateur s'est arrêté.
      if [ "$result" = début ]; then result="interrompu (ou en cours)"; seconds=""; else seconds="$((seconds / 60)) min $((seconds % 60)) s"; fi
      echo "| $s | $result | $(date -d "@$at" '+%d/%m %H:%M' 2> /dev/null || date -r "$at" '+%d/%m %H:%M') | $seconds | $detail |"
    done
  } > "$OUT/resultats.md.tmp" && mv "$OUT/resultats.md.tmp" "$OUT/resultats.md"
}

sessions() { scripts/emulator-relays.sh sessions 2> /dev/null | tr '\n' ' '; }
installed() { "$ADB" -s "$1" shell dumpsys package "$PKG" 2> /dev/null | tr -d '\r' | sed -n 's/.*firstInstallTime=//p' | head -n 1; }
base_key() { printf 'application=%s\nrelais=%s\nappareils=%s ; %s\n' "$APP" "$(sessions)" "$(installed "$A")" "$(installed "$B")"; }

fresh_base() { # raison
  say "Coffres et contact refaits : $1"
  run_one coffres
  run_one contact
}
# Avant tout scénario qui en dépend : coffres et contact sont-ils encore bons ?
ensure_base() {
  local now saved
  [ -f "$BASE" ] || { fresh_base "pas d'état de départ sûr (premier lancement, échec ou interruption)"; return; }
  saved=$(cat "$BASE")
  now=$(base_key)
  if [ "$(sed -n 's/^relais=//p' <<< "$now")" = "" ]; then
    say "ATTENTION : relais inconnus de scripts/emulator-relays.sh ; impossible de vérifier leurs files."
  fi
  [ "$now" = "$saved" ] && return
  case "$(diff <(echo "$saved") <(echo "$now"))" in
    *"> application="*) fresh_base "l'application a changé" ;;
    *"> relais="*) fresh_base "un relais a redémarré et perdu ses files" ;;
    *) fresh_base "l'application a été réinstallée ou retirée d'un émulateur" ;;
  esac
}

on_battery() { [ "$(scripts/pc-power.sh source 2> /dev/null)" = batterie ]; }
check_power() {
  on_battery || return 0
  say "Ordinateur sur batterie : essais arrêtés. Branchez-le, puis relancez avec --reprendre."
  clean_logs
  exit 3
}

run_one() { # scénario
  local s=$1 key=""
  check_power
  CURRENT=$s
  FAIL_LOG=""
  say "Scénario « $s »"
  STARTED=$(date +%s)
  record "$s" début
  # Tant que le scénario n'a pas réussi, l'état des appareils n'est pas sûr.
  [ -f "$BASE" ] && key=$(cat "$BASE")
  rm -f "$BASE"
  "sc_$s"
  case "$s" in
    coffres) VAULTS=1 ;;
    contact) base_key > "$BASE" ;;
    reinstallation) ;; # B a changé d'identité : l'état de départ n'existe plus
    # La clé d'avant, pas celle de maintenant : un relais redémarré pendant le scénario sera vu au suivant.
    *) echo "$key" > "$BASE" ;;
  esac
  record "$s" réussi
  STARTED=""
  say "Scénario « $s » : réussi"
}

fail() {
  say "ÉCHEC du scénario « $CURRENT » : $*"
  local detail=""
  [ -n "$FAIL_LOG" ] && detail=$(grep -m 1 'Error: ' "$FAIL_LOG" 2> /dev/null | sed 's/.*Error: //')
  for serial in "$A" "$B"; do
    scripts/emulator-diagnose.sh "$serial" "$OUT/diagnostic-$(name_of "$serial")" > /dev/null 2>&1 || true
  done
  clean_logs
  if [ -n "$STARTED" ]; then record "$CURRENT" échec "$* $detail"; fi
  say "journaux et diagnostic : $OUT"
  # Les étapes encore en cours en arrière-plan sont arrêtées.
  local pids
  pids=$(jobs -p)
  [ -n "$pids" ] && kill $pids 2> /dev/null
  exit 1
}

# Lance une étape : step <série> <étape> [clé valeur]… ; le journal brut est dans $LAST_LOG.
# Les valeurs ne contiennent ni espace ni apostrophe (jetons de test, adresses, liens).
step_command() {
  local name=$1
  shift
  local cmd="am instrument -w -r -e class app.privatemessenger.e2e.Steps#$name"
  while [ "$#" -gt 0 ]; do
    case "$2" in *[!A-Za-z0-9._:/=+@%_-]*) echo "valeur refusée pour $1" >&2; return 2 ;; esac
    cmd+=" -e $1 '$2'"
    shift 2
  done
  echo "$cmd $RUNNER"
}
# Numéros à la suite de ceux du dossier : une reprise n'écrase pas les journaux d'avant la coupure.
N=$(find "$OUT/etapes" -name '[0-9]*' | sed -E 's#.*/0*([0-9]+)-.*#\1#' | sort -n | tail -n 1)
N=${N:-0}
step_log() { printf '%s/etapes/%03d-%s-%s.brut' "$OUT" "$N" "$(name_of "$1")" "$2"; }
step_ok() { grep -q '^OK (1 test)' "$1"; }

step() { # bloquant
  local serial=$1 name=$2
  shift 2
  N=$((N + 1))
  LAST_LOG=$(step_log "$serial" "$name")
  local cmd
  cmd=$(step_command "$name" "$@") || fail "arguments de l'étape $name"
  say "  $(name_of "$serial") : $name"
  "$ADB" -s "$serial" shell "$cmd" > "$LAST_LOG" 2>&1
  FAIL_LOG=$LAST_LOG
  step_ok "$LAST_LOG" || fail "étape $name sur $(name_of "$serial")"
}

# Étape en arrière-plan : start <variable> <série> <étape> [clé valeur]… ; puis finish <variable>.
declare -A BG_PID BG_LOG BG_WHAT
start() {
  local key=$1 serial=$2 name=$3
  shift 3
  local log cmd
  N=$((N + 1))
  log=$(step_log "$serial" "$name")
  cmd=$(step_command "$name" "$@") || fail "arguments de l'étape $name"
  say "  $(name_of "$serial") : $name (en parallèle)"
  "$ADB" -s "$serial" shell run-as "$PKG" rm -f cache/e2e-release > /dev/null 2>&1
  "$ADB" -s "$serial" shell "$cmd" > "$log" 2>&1 &
  BG_PID[$key]=$!
  BG_LOG[$key]=$log
  BG_WHAT[$key]="étape $name sur $(name_of "$serial")"
}
finish() {
  wait "${BG_PID[$1]}"
  FAIL_LOG=${BG_LOG[$1]}
  step_ok "${BG_LOG[$1]}" || fail "${BG_WHAT[$1]}"
}
# Attend qu'une étape en arrière-plan annonce un état (« linger », « locked ») ou rende une valeur.
await() { # variable motif minutes
  local key=$1 pattern=$2 limit=$(( $3 * 60 ))
  FAIL_LOG=${BG_LOG[$key]}
  for _ in $(seq 1 "$limit"); do
    grep -q -- "$pattern" "${BG_LOG[$key]}" 2> /dev/null && return 0
    kill -0 "${BG_PID[$key]}" 2> /dev/null || break
    sleep 1
  done
  grep -q -- "$pattern" "${BG_LOG[$key]}" 2> /dev/null || fail "${BG_WHAT[$key]} (état « $pattern » jamais atteint)"
}
# Signale à l'étape en attente sur cet appareil qu'elle peut finir.
release() { "$ADB" -s "$1" shell run-as "$PKG" touch cache/e2e-release > /dev/null 2>&1; }

# Envoi par <de> pendant que <vers> attend : l'expéditeur reste ouvert jusqu'à la réception.
exchange() { # de vers contact_de contact_vers étape_envoi étape_attente minutes [clé valeur]…
  local from=$1 to=$2 cfrom=$3 cto=$4 send=$5 expect=$6 minutes=$7
  shift 7
  start tx "$from" "$send" contact "$cfrom" linger "$minutes" "$@"
  step "$to" "$expect" contact "$cto" timeout "$minutes" "$@"
  release "$from"
  finish tx
}

prepare() { # série
  local serial=$1
  "$ADB" -s "$serial" wait-for-device
  # Images AOSP : adb root, pour lire les sockets de chaque processus (scénario « isolement »).
  "$ADB" -s "$serial" root > /dev/null 2>&1
  sleep 3
  "$ADB" -s "$serial" wait-for-device
  "$ADB" -s "$serial" shell "svc power stayon true; input keyevent 82; settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0; settings put global hide_error_dialogs 1; dumpsys deviceidle whitelist +$PKG" > /dev/null 2>&1
}
# Verrouillage d'écran des émulateurs. Jusqu'à Android 14, le keystore refuse la clé du coffre (« utilisable
# seulement téléphone déverrouillé ») sans verrouillage d'écran : l'application demande alors d'en définir un.
# Ce code ne protège rien : il n'existe que sur des émulateurs jetables.
PIN=1234
has_pin() { "$ADB" -s "$1" shell locksettings verify --old "$PIN" 2>&1 | grep -q "verified successfully"; }
secure() { # série : définit le code s'il ne l'est pas déjà
  has_pin "$1" && return 0
  "$ADB" -s "$1" shell locksettings set-pin "$PIN" > /dev/null 2>&1
  has_pin "$1" || fail "verrouillage d'écran impossible à définir sur $(name_of "$1")"
}
unlock() { # série : saisit le code après un redémarrage, jusqu'à l'ouverture du stockage chiffré
  local serial=$1
  for _ in $(seq 1 10); do
    [ "$("$ADB" -s "$serial" shell getprop sys.user.0.ce_available 2> /dev/null | tr -d '\r')" = "true" ] && return 0
    "$ADB" -s "$serial" shell "input keyevent 224; sleep 1; wm dismiss-keyguard; sleep 2; input text $PIN; input keyevent 66" > /dev/null 2>&1
    sleep 5
  done
  fail "déverrouillage de l'écran impossible sur $(name_of "$serial")"
}
grant() { # permissions d'exécution : accordées ici, pour que les étapes n'aient pas à piloter les boîtes du système
  "$ADB" -s "$1" shell "pm grant $PKG android.permission.RECORD_AUDIO; pm grant $PKG android.permission.POST_NOTIFICATIONS; pm grant $PKG android.permission.CAMERA" > /dev/null 2>&1
}
install() {
  local serial=$1
  "$ADB" -s "$serial" uninstall "$PKG.test" > /dev/null 2>&1
  "$ADB" -s "$serial" uninstall "$PKG" > /dev/null 2>&1
  "$ADB" -s "$serial" install -r -g "$APK" > /dev/null || fail "installation de l'application sur $(name_of "$serial")"
  "$ADB" -s "$serial" install -r -g "$TEST_APK" > /dev/null || fail "installation des étapes sur $(name_of "$serial")"
  "$ADB" -s "$serial" shell "dumpsys deviceidle whitelist +$PKG" > /dev/null 2>&1
  grant "$serial"
}

# --- Vérifications faites depuis l'ordinateur ---

# Vrai si la bande centrale de la capture d'écran est entièrement noire (hors barres du système).
capture_is_black() { # série
  local raw rc
  raw=$(mktemp)
  "$ADB" -s "$1" exec-out screencap > "$raw" 2> /dev/null
  python3 - "$raw" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
w, h = struct.unpack("<II", data[:8])
pixels = data[len(data) - w * h * 4:]
assert w > 0 and h > 0 and len(pixels) == w * h * 4, "capture illisible"
for y in range(h * 3 // 10, h * 7 // 10, 7):
    row = pixels[y * w * 4:(y + 1) * w * 4]
    for x in range(w // 10, w * 9 // 10, 5):
        r, g, b = row[x * 4], row[x * 4 + 1], row[x * 4 + 2]
        if r > 8 or g > 8 or b > 8:
            sys.exit(1)
PY
  rc=$?
  rm -f "$raw"
  return $rc
}
focused() { "$ADB" -s "$1" shell dumpsys window 2> /dev/null | grep -m1 mCurrentFocus | tr -d '\r'; }

# Témoin du contrôle de capture : sur un écran non protégé (Réglages d'Android), la capture n'est pas
# noire. Si elle l'était, le contrôle FLAG_SECURE ne prouverait rien.
check_capture_witness() { # série
  "$ADB" -s "$1" shell am start -W -a android.settings.SETTINGS > /dev/null 2>&1
  sleep 3
  local focus
  focus=$(focused "$1")
  if [ "${focus#*com.android.settings}" = "$focus" ]; then
    CHECK_MSG="témoin de capture impossible : Réglages pas au premier plan sur $(name_of "$1") (${focus##*u0 })"
  elif capture_is_black "$1"; then
    CHECK_MSG="témoin de capture : l'écran des Réglages paraît noir sur $(name_of "$1") ; le contrôle ne voit rien"
  else
    CHECK_MSG=""
  fi
  "$ADB" -s "$1" shell input keyevent KEYCODE_HOME > /dev/null 2>&1
  [ -z "$CHECK_MSG" ]
}

# FLAG_SECURE : la capture d'écran de l'application est noire (seules les barres du système restent).
# Le contrôle n'est jamais sauté : si une autre fenêtre est au premier plan (boîte du système sur un
# émulateur chargé, par exemple), il est refait jusqu'à trois fois, puis compté comme un échec.
check_flag_secure() { # série ; rend 1 avec CHECK_MSG en cas d'échec
  local serial=$1 focus attempt
  for attempt in 1 2 3; do
    focus=$(focused "$serial")
    case "$focus" in
      *"$PKG/"*)
        if capture_is_black "$serial"; then CHECK_MSG=""; return 0; fi
        CHECK_MSG="FLAG_SECURE : la capture d'écran montre l'application sur $(name_of "$serial")"
        return 1
        ;;
    esac
    sleep 10
  done
  CHECK_MSG="FLAG_SECURE non vérifié sur $(name_of "$serial") : la fenêtre au premier plan n'est pas l'application (${focus##*u0 })"
  return 1
}

# Aucune connexion réseau depuis le processus principal : ses descripteurs ne contiennent aucune
# socket Internet (TCP ou UDP, IPv4 ou IPv6), alors que le facteur, lui, en a (témoin).
check_isolation() {
  local serial=$1 report
  report=$("$ADB" -s "$serial" shell "
    inet=\$(cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null | awk '\$10 ~ /^[0-9]+\$/ && \$10 != 0 {print \$10}' | sort -u)
    count() { n=0; for i in \$(ls -l /proc/\$1/fd 2>/dev/null | sed -n 's/.*socket:\\[\\([0-9]*\\)\\].*/\\1/p'); do for j in \$inet; do [ \"\$i\" = \"\$j\" ] && n=\$((n+1)); done; done; echo \$n; }
    main=\$(pidof $PKG); facteur=\$(pidof $PKG:facteur)
    echo \"main=\${main:-absent} facteur=\${facteur:-absent}\"
    [ -n \"\$main\" ] && echo \"sockets_main=\$(count \$main)\"
    [ -n \"\$facteur\" ] && echo \"sockets_facteur=\$(count \$facteur)\"
  " 2>&1 | tr -d '\r')
  echo "$report" > "$OUT/isolement-$(name_of "$serial").txt"
  CHECK_MSG=""
  echo "$report" | grep -qx 'sockets_main=0' || { CHECK_MSG="le processus principal a une socket Internet (ou est absent) sur $(name_of "$serial")"; return 1; }
  echo "$report" | grep -Eq '^sockets_facteur=[1-9]' || { CHECK_MSG="témoin : le facteur n'a aucune socket Internet sur $(name_of "$serial")"; return 1; }
}

# --- Scénarios ---

sc_coffres() {
  install "$A"
  install "$B"
  # Sans verrouillage d'écran : création refusée avec un message clair, sur toutes les versions
  # d'Android (le keystore d'Android 14 refuse la clé ; au-delà, c'est l'application qui refuse).
  if ! has_pin "$A"; then
    step "$A" screenLockRequired relay "$PM_RELAY_1"
  fi
  if ! has_pin "$B"; then
    step "$B" screenLockRequired relay "$PM_RELAY_2"
  fi
  secure "$A"
  secure "$B"
  start a "$A" createVault relay "$PM_RELAY_1" relay2 "$PM_RELAY_2" mode FAST
  start b "$B" createVault relay "$PM_RELAY_2" relay2 "$PM_RELAY_1" mode FAST
  finish a
  finish b
  start a "$A" lockAndUnlock
  start b "$B" lockAndUnlock
  finish a
  finish b
}

sc_contact() {
  start inv "$A" invite linger 30
  await inv 'pm_invite=' 25
  local link
  link=$(sed -n 's/^INSTRUMENTATION_STATUS: pm_invite=//p' "${BG_LOG[inv]}" | tr -d '\r' | head -1)
  [ -n "$link" ] || fail "lien d'invitation absent"
  step "$B" accept invite "$link" name Alice linger 1
  release "$A"
  finish inv
  # Poignée de main : les deux applications sont ouvertes en même temps.
  start a "$A" waitConnected rename Bob timeout 25 linger 2
  start b "$B" waitConnected timeout 25 linger 2
  finish a
  finish b
}

sc_rapide() {
  exchange "$B" "$A" Alice Bob send expect 15 text "rapide-1$TAG"
  exchange "$A" "$B" Bob Alice send expect 15 text "rapide-2$TAG"
}

sc_isolement() {
  # Application ouverte et facteur actif sur B : captures et sockets relevées pendant ce temps.
  start tx "$B" send contact Alice text "isolement-1$TAG" linger 10
  await tx 'pm_step=linger' 8
  sleep 20
  local failed=() name
  for name in capture_witness:A flag_secure:B isolation:B; do
    if "check_${name%%:*}" "$([ "${name##*:}" = A ] && echo "$A" || echo "$B")"; then
      say "  contrôle ${name%%:*} : réussi"
    else
      say "  contrôle ${name%%:*} : ÉCHEC ($CHECK_MSG)"
      failed+=("$CHECK_MSG")
    fi
  done
  step "$A" expect contact Bob text "isolement-1$TAG" timeout 10
  release "$B"
  finish tx
  [ "${#failed[@]}" -eq 0 ] || fail "${failed[*]}"
}

sc_verrouille() {
  start rx "$A" lockedReceive contact Bob text "verrou-1$TAG" timeout 20 grace 20
  await rx 'pm_step=locked' 8
  # A est verrouillée ; B envoie et reste ouverte trois minutes (en Rapide, A relève toutes les 30 s).
  step "$B" send contact Alice text "verrou-1$TAG" linger 3
  release "$A"
  finish rx
}

sc_discret() {
  start a "$A" setMode mode DISCREET
  start b "$B" setMode mode DISCREET
  finish a
  finish b
  # Discret : dépôt toutes les 5 minutes en moyenne, relève toutes les 2 min 30 : attente longue.
  exchange "$B" "$A" Alice Bob send expect 45 text "discret-1$TAG"
  exchange "$A" "$B" Bob Alice send expect 45 text "discret-2$TAG"
  start a "$A" setMode mode FAST
  start b "$B" setMode mode FAST
  finish a
  finish b
}

sc_ephemere() {
  step "$A" setEphemeral contact Bob seconds 300 linger 2
  exchange "$A" "$B" Bob Alice send expect 15 text "ephemere-1$TAG"
  start a "$A" expectGone contact Bob text "ephemere-1$TAG" timeout 12
  start b "$B" expectGone contact Alice text "ephemere-1$TAG" timeout 12
  finish a
  finish b
  step "$A" setEphemeral contact Bob seconds 0 linger 2
  # Le réglage « désactivé » doit être arrivé chez B avant la suite.
  exchange "$A" "$B" Bob Alice send expect 15 text "ephemere-fin$TAG"
}

sc_photos() {
  exchange "$A" "$B" Bob Alice sendPhoto expectPhoto 15 once 0
  exchange "$A" "$B" Bob Alice sendPhoto expectPhotoOnce 15 once 1
}

sc_vocal() {
  exchange "$B" "$A" Alice Bob sendVoice expectVoice 15
}

sc_files() {
  # A renouvelle toutes ses files et reste ouverte le temps de l'annoncer.
  step "$A" renewQueues linger 3
  exchange "$B" "$A" Alice Bob send expect 20 text "files-1$TAG"
  exchange "$A" "$B" Bob Alice send expect 20 text "files-2$TAG"
}

sc_groupe() {
  step "$B" groupConsent contact Alice alias Bob linger 3
  start g "$A" groupCreate contact Bob name Essai alias Alice text "groupe-1$TAG" timeout 20 linger 30
  step "$B" groupExpect text "groupe-1$TAG" reply "groupe-2$TAG" timeout 30 linger 3
  release "$A"
  finish g
  step "$A" groupExpectReply text "groupe-2$TAG" timeout 20
}

sc_redemarrage() {
  # Lancement ordinaire (une étape de test laisse l'application « arrêtée de force », état dans lequel
  # Android ne livre pas BOOT_COMPLETED), puis redémarrage : le facteur doit repartir seul.
  "$ADB" -s "$A" shell "am start -n $PKG/app.privatemessenger.MainActivity" > /dev/null 2>&1
  sleep 10
  "$ADB" -s "$A" reboot
  sleep 20
  "$ADB" -s "$A" wait-for-device
  local up=""
  for _ in $(seq 1 300); do
    [ "$("$ADB" -s "$A" shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = "1" ] && { up=1; break; }
    sleep 2
  done
  [ -n "$up" ] || fail "l'émulateur A n'a pas redémarré"
  # Téléphone verrouillé par un code : BOOT_COMPLETED n'est livré qu'après le premier déverrouillage.
  unlock "$A"
  local facteur=""
  for _ in $(seq 1 180); do
    facteur=$("$ADB" -s "$A" shell pidof "$PKG:facteur" 2> /dev/null | tr -d '\r')
    [ -n "$facteur" ] && break
    sleep 2
  done
  [ -n "$facteur" ] || fail "le facteur n'est pas reparti après le redémarrage"
  # Le coffre est resté fermé : aucun processus principal n'a été lancé par le redémarrage.
  [ -z "$("$ADB" -s "$A" shell pidof "$PKG" 2> /dev/null | tr -d '\r')" ] \
    || fail "le processus principal a été lancé par le redémarrage"
  prepare "$A"
  # Après le redémarrage, la conversation fonctionne encore.
  exchange "$B" "$A" Alice Bob send expect 20 text "redemarrage-1$TAG"
}

sc_reinstallation() {
  # B efface l'application (équivalent d'une réinstallation) et recrée un coffre : nouvelle identité.
  "$ADB" -s "$B" shell pm clear "$PKG" > /dev/null || fail "effacement de l'application sur B"
  grant "$B"
  step "$B" createVault relay "$PM_RELAY_2" relay2 "$PM_RELAY_1" mode FAST
  # A écrit encore à l'ancien B : rien n'arrive chez le nouveau B, qui n'a aucun contact.
  start tx "$A" send contact Bob text "reinstallation-1$TAG" linger 3
  step "$B" expectNoContact wait 2
  release "$A"
  finish tx
  # B revient par une nouvelle invitation : chez A, c'est un autre contact, non vérifié.
  start inv "$B" invite linger 30
  await inv 'pm_invite=' 25
  local link
  link=$(sed -n 's/^INSTRUMENTATION_STATUS: pm_invite=//p' "${BG_LOG[inv]}" | tr -d '\r' | head -1)
  [ -n "$link" ] || fail "lien d'invitation absent"
  step "$A" accept invite "$link" name BobNeuf linger 1
  release "$B"
  finish inv
  start a "$A" waitConnected count 2 timeout 25 linger 2
  start b "$B" waitConnected rename Alice timeout 25 linger 2
  finish a
  finish b
  step "$A" reinstalledContactIsANewUnverifiedContact old Bob new BobNeuf
}

# --- Mesure de la première invitation ---

measure_one() { # tour départ(neuf|gardé)
  local file="$OUT/mesures-invitation.tsv" skew
  # Écart d'horloge : après une veille, un émulateur peut retarder, et Tor refuse alors ses documents.
  skew=$(( $("$ADB" -s "$A" shell date +%s | tr -d '\r') - $(date +%s) ))
  step "$A" measureInvite
  field() { sed -n "s/^INSTRUMENTATION_STATUS: $1=//p" "$LAST_LOG" | tr -d '\r' | tail -n 1 | redact | tr '\t' ' '; }
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date '+%d/%m %H:%M')" "$1" "$2" "$skew" "$(field pm_t_tor_pret)" "$(field pm_relais1)" "$(field pm_relais2)" >> "$file"
  tail -n 1 "$file"
}
measure_invites() {
  local round
  rm -f "$BASE" # les coffres vont être effacés
  printf 'heure\ttour\tdépart\técart horloge (s)\tTor prêt (ms)\trelais 1\trelais 2\n' >> "$OUT/mesures-invitation.tsv"
  for round in $(seq 1 "$ROUNDS"); do
    check_power
    say "Mesure $round sur $ROUNDS"
    sc_coffres # exactement ce qui précédait l'échec du 22/12
    measure_one "$round" neuf
    measure_one "$round" gardé
  done
  clean_logs
  say "Mesures : $OUT/mesures-invitation.tsv"
}

# --- Déroulement ---

scenarios=("$@")
[ "${#scenarios[@]}" -gt 0 ] || scenarios=("${ALL[@]}")
for s in "${scenarios[@]}"; do
  declare -F "sc_$s" > /dev/null || { echo "scénario inconnu : $s (connus : ${ALL[*]})" >&2; exit 2; }
done

CURRENT=préparation
check_power
[ -f "$APK" ] && [ -f "$TEST_APK" ] || fail "APK absents : lancer d'abord PM_EMULATOR_ABI=x86_64 scripts/android-build.sh assembleDebug assembleDebugAndroidTest"
APP=$(cat "$APK" "$TEST_APK" | { sha256sum 2> /dev/null || shasum -a 256; } | cut -d ' ' -f 1)
# Journaux bruts laissés par une coupure.
clean_logs
if [ "$MODE" = mesure ]; then
  prepare "$A"
  prepare "$B"
  measure_invites
  exit 0
fi
if [ -z "$MODE" ] && [ "${scenarios[0]}" = coffres ] && [ -f "$RESULTS" ]; then
  # Nouvelle série : les résultats précédents sont gardés à part.
  mv "$RESULTS" "$OUT/resultats-$(date +%Y%m%d-%H%M%S).tsv"
  rm -f "$BASE"
fi
table

if [ -n "$MODE" ]; then
  todo=()
  for s in "${scenarios[@]}"; do
    case "$MODE/$(last "$s" | cut -f 4)" in
      */réussi) ;;
      suivant/échec) say "« $s » sauté : en échec la dernière fois" ;;
      *) todo+=("$s") ;;
    esac
  done
  scenarios=("${todo[@]}")
fi
if [ "${#scenarios[@]}" -eq 0 ]; then
  say "Rien à lancer. Résultats : $OUT/resultats.md"
  exit 0
fi

prepare "$A"
prepare "$B"
VAULTS=""
for s in "${scenarios[@]}"; do
  case "$s" in
    coffres) run_one coffres ;;
    # Sans coffres neufs, un contact existant fausserait l'essai.
    contact) if [ -n "$VAULTS" ]; then run_one contact; else fresh_base "un contact s'essaie sur des coffres neufs"; fi ;;
    *) ensure_base; run_one "$s" ;;
  esac
done

clean_logs
for s in "${ALL[@]}"; do [ "$(last "$s" | cut -f 4)" = réussi ] && echo "$s"; done > "$OUT/reussis.txt"
say "Scénarios demandés réussis : ${scenarios[*]}. Tableau : $OUT/resultats.md"
