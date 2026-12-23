#!/usr/bin/env bash
# Alimentation et veille de l'ordinateur, avant ou pendant des essais longs. Linux et Windows (WSL 2).
#   scripts/pc-power.sh          code 1 si l'ordinateur est sur batterie ; prévient si la veille est active
#   scripts/pc-power.sh source   affiche secteur, batterie ou inconnu
# Ne change aucun réglage. Ce qui ne peut pas être lu est dit, jamais supposé bon.
set -uo pipefail

say() { echo "$*" >&2; }
SUPPLY="${PM_POWER_SUPPLY:-/sys/class/power_supply}" # remplacé dans les tests

powershell() {
  local exe
  exe=$(command -v powershell.exe || true)
  [ -n "$exe" ] || exe=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
  [ -x "$exe" ] || return 1
  # Depuis un dossier de Linux, Windows avertit sur le chemin : on se place sur son disque.
  (cd /mnt/c 2> /dev/null || true; timeout 30 "$exe" -NoProfile -NonInteractive -Command "$1" < /dev/null 2> /dev/null) | tr -d '\r'
}

source_of() {
  local answer d online="" seen=""
  answer=$(powershell 'Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus' || true)
  case "$answer" in
    *Online*) echo secteur; return ;;
    *Offline*) echo batterie; return ;;
  esac
  for d in "$SUPPLY"/*; do
    [ -r "$d/online" ] || continue
    # Les périphériques (souris, casque) ont aussi une entrée : seule l'alimentation compte.
    case "$(cat "$d/type" 2> /dev/null)" in Mains | USB*) ;; *) continue ;; esac
    seen=1
    [ "$(cat "$d/online" 2> /dev/null)" = 1 ] && online=1
  done
  if [ -n "$online" ]; then echo secteur; return; fi
  for d in "$SUPPLY"/*; do
    [ "$(cat "$d/type" 2> /dev/null)" = Battery ] || continue
    [ "$(cat "$d/scope" 2> /dev/null)" = Device ] && continue
    if [ -n "$seen" ] || [ "$(cat "$d/status" 2> /dev/null)" = Discharging ]; then echo batterie; return; fi
  done
  echo inconnu
}

# Délai réglé sur secteur, en secondes (0 : jamais) ; vide si illisible. `powercfg` traduit ses textes :
# on lit les deux dernières valeurs hexadécimales, toujours « secteur » puis « batterie ».
windows_delay() { # sous-groupe réglage
  local hex
  hex=$(powershell "powercfg /query SCHEME_CURRENT $1 $2" | grep -oE '0x[0-9a-fA-F]{8}' | tail -n 2 | head -n 1)
  [ -n "$hex" ] && echo $((hex))
}

check_sleep() {
  local delay hibernate
  if powershell 'exit 0' > /dev/null; then
    delay=$(windows_delay SUB_SLEEP STANDBYIDLE)
    hibernate=$(windows_delay SUB_SLEEP HIBERNATEIDLE)
    if [ -z "$delay" ]; then
      say "ATTENTION : réglage de veille de Windows illisible. Vérifiez : Paramètres, Système, Alimentation."
    elif [ "$delay" != 0 ] || [ "${hibernate:-0}" != 0 ]; then
      say "ATTENTION : la veille n'est pas désactivée (veille : $((delay / 60)) min, veille prolongée : $((${hibernate:-0} / 60)) min ; 0 = jamais)."
      say "  L'ordinateur va s'arrêter pendant les essais. Dans PowerShell :"
      say "    powercfg /change standby-timeout-ac 0 ; powercfg /change hibernate-timeout-ac 0"
    fi
    say "Rappel : fermer le capot ou une mise à jour de Windows peut aussi arrêter l'ordinateur."
  elif command -v systemctl > /dev/null && [ "$(systemctl is-enabled sleep.target 2> /dev/null)" = masked ]; then
    :
  else
    say "ATTENTION : impossible de vérifier que la veille est désactivée. Désactivez-la avant de partir."
  fi
}

now=$(source_of)
if [ "${1:-}" = source ]; then echo "$now"; exit 0; fi
[ -z "${1:-}" ] || { say "usage : $0 [source]"; exit 2; }
case "$now" in
  batterie) say "Ordinateur sur batterie : branchez-le sur le secteur, puis relancez."; exit 1 ;;
  inconnu) say "ATTENTION : alimentation illisible. Vérifiez que l'ordinateur est branché sur le secteur." ;;
esac
check_sleep
