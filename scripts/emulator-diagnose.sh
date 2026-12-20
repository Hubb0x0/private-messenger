#!/usr/bin/env bash
# Diagnostic d'un émulateur ou d'un téléphone quand un scénario échoue (docs/LOCAL_EMULATOR.md).
# Ne lit aucun secret : ni le coffre, ni le dossier de l'application, ni les arguments des étapes.
# Les liens d'invitation et les adresses onion qui apparaîtraient dans un journal sont retirés.
# Usage : scripts/emulator-diagnose.sh <série adb> <dossier de sortie>
set -uo pipefail

serial=${1:?série adb (par exemple emulator-5554)}
out=${2:?dossier de sortie}
PKG="${PM_E2E_PACKAGE:-app.privatemessenger.debug}"
ADB="${ANDROID_HOME:+$ANDROID_HOME/platform-tools/}adb"
mkdir -p "$out"

redact() {
  sed -E 's#pm://[^[:space:]"'"'"']+#pm://[retiré]#g; s#[a-z2-7]{56}\.onion#[adresse-onion-retirée]#g'
}
sh() { "$ADB" -s "$serial" shell "$@" 2>&1 | tr -d '\r'; }

{
  echo "== Appareil"
  echo "API : $(sh getprop ro.build.version.sdk) ; ABI : $(sh getprop ro.product.cpu.abi) ; image : $(sh getprop ro.build.flavor)"
  echo "démarré : $(sh getprop sys.boot_completed) ; heure : $(sh date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "écran : $(sh dumpsys power | grep -m1 'mWakefulness=')"
  echo
  echo "== Application"
  sh dumpsys package "$PKG" | grep -E 'versionName|versionCode|firstInstallTime|stopped=' | head -6
  echo "exemption de batterie : $(sh dumpsys deviceidle whitelist | grep -c "$PKG") (1 attendu)"
  echo
  echo "== Processus (principal, :facteur, :medias)"
  sh ps -A -o PID,NAME | grep -F "$PKG" || echo "aucun processus"
  echo
  echo "== Service du facteur"
  sh dumpsys activity services "$PKG" | grep -E 'ServiceRecord|isForeground|startRequested|createTime|crashCount' | head -12
  echo
  echo "== Réseau de l'appareil"
  sh dumpsys connectivity | grep -m3 -E 'Active default network|NetworkAgentInfo.*VALIDATED' | cut -c1-160
  echo "sortie vers Internet (port 443) : $(sh 'toybox nc -w 5 1.1.1.1 443 < /dev/null > /dev/null 2>&1 && echo oui || echo non')"
  echo
  echo "== Stockage"
  sh df -h /data | tail -1
} | redact > "$out/etat.txt"

# Plantages et messages du système sur l'application. L'application elle-même n'écrit rien dans le
# journal (règle 5) ; les étapes de test n'y écrivent ni message ni clé.
"$ADB" -s "$serial" logcat -d -b crash 2>&1 | tail -n 400 | redact > "$out/plantages.txt"
"$ADB" -s "$serial" logcat -d -v time 'AndroidRuntime:E' 'ActivityManager:I' 'ActivityTaskManager:W' 'TestRunner:I' 'keystore2:W' 'libc:F' 'DEBUG:F' '*:S' 2>&1 \
  | grep -E "$PKG|TestRunner|FATAL|Fatal signal" | tail -n 600 | redact > "$out/journal.txt"

# Capture d'écran : l'application y apparaît en noir (FLAG_SECURE), ce qui est le comportement attendu.
"$ADB" -s "$serial" exec-out screencap -p > "$out/ecran.png" 2> /dev/null || rm -f "$out/ecran.png"

echo "diagnostic écrit dans $out"
