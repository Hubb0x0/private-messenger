#!/usr/bin/env bash
# Tâche 23 : vérifie une release. Reconstruit les artefacts du commit courant (à extraire d'abord :
# `git checkout <tag>`) et compare leurs empreintes au fichier SHA256SUMS publié.
#
#   scripts/verify-build.sh <SHA256SUMS publié>
set -euo pipefail
sums="$(cd "$(dirname "${1:?usage : $0 <SHA256SUMS>}")" && pwd)/$(basename "$1")"
parts=()
grep -q " pm-relay-x86_64-linux$" "$sums" && parts+=(relay)
grep -q " private-messenger-unsigned.apk$" "$sums" && parts+=(android)
[ ${#parts[@]} -gt 0 ] || { echo "aucun artefact connu dans $sums" >&2; exit 1; }
work="$(mktemp -d)"
"$(dirname "$0")/reproducible-build.sh" "$work" "${parts[@]}" > /dev/null
if diff <(sort "$sums") <(sort "$work/SHA256SUMS"); then
    echo "OK : les artefacts reconstruits sont identiques à ceux publiés."
else
    echo "ÉCHEC : empreintes différentes (lignes ci-dessus)." >&2
    exit 1
fi
