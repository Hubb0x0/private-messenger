#!/usr/bin/env bash
# Relance une commande de CI **uniquement** quand son échec est une panne de réseau reconnue, et un
# nombre borné de fois. Tout autre échec (test rouge, erreur de compilation…) est rendu tel quel, à
# la première tentative : rien n'est masqué. Si la panne persiste, la dernière tentative échoue aussi.
#
# Usage : scripts/ci-retry.sh <tentatives> <motif> -- <commande…>
#   <motif> : expression régulière étendue (grep -E) cherchée dans la sortie de la commande ; ou l'un
#   des noms ci-dessous.
#     gradle-reseau : dépôt Maven ou greffon injoignable, connexion coupée, délai dépassé
#     tor-reseau    : « relais injoignable » (pm_core::Error::Network), y compris quand le test s'arrête
#                     sur cette erreur par un `unwrap()` (« `Err` value: Network »)
set -uo pipefail

[ "$#" -ge 4 ] && [ "$3" = "--" ] || { echo "usage : $0 <tentatives> <motif> -- <commande…>" >&2; exit 2; }
max=$1
pattern=$2
shift 3
case "$max" in ''|*[!0-9]*|0) echo "nombre de tentatives invalide : $max" >&2; exit 2 ;; esac
[ "$max" -le 5 ] || { echo "au plus 5 tentatives" >&2; exit 2; }

case "$pattern" in
  gradle-reseau)
    pattern='Could not (GET|HEAD|resolve|download|transfer) |was not found in any of the following sources|Connection (reset|refused|timed out)|Read timed out|Connect timed out|Remote host terminated the handshake|Unable to tunnel through proxy|Received status code 5[0-9][0-9] from server|UnknownHostException|SocketTimeoutException' ;;
  tor-reseau)
    pattern='relais injoignable|on an `Err` value: Network$' ;;
esac

log=$(mktemp)
trap 'rm -f "$log"' EXIT
attempt=1
while :; do
  "$@" 2>&1 | tee "$log"
  code=${PIPESTATUS[0]}
  [ "$code" -eq 0 ] && exit 0
  if [ "$attempt" -ge "$max" ]; then
    echo "ci-retry : échec (code $code) à la tentative $attempt/$max, aucune tentative restante." >&2
    exit "$code"
  fi
  if ! grep -Eq -- "$pattern" "$log"; then
    echo "ci-retry : échec (code $code) qui n'est PAS une panne de réseau reconnue : pas de nouvelle tentative." >&2
    exit "$code"
  fi
  echo "ci-retry : panne de réseau reconnue à la tentative $attempt/$max :" >&2
  grep -Em 3 -- "$pattern" "$log" | cut -c1-200 >&2
  attempt=$((attempt + 1))
  # Les commandes qui savent contourner un cache (Gradle garde 24 h le souvenir d'un module
  # « introuvable ») lisent ce numéro de tentative : scripts/android-build.sh.
  export CI_RETRY_ATTEMPT=$attempt
  # Attente croissante (30 s, puis 2 min, puis 4 min 30) : une panne de dépôt dure souvent plus d'une minute.
  sleep $(( ${CI_RETRY_DELAY:-30} * (attempt - 1) * (attempt - 1) ))
  echo "ci-retry : tentative $attempt/$max." >&2
done
