#!/usr/bin/env bash
# Test de scripts/ci-retry.sh : une panne de réseau est relancée (nombre borné), un vrai échec ne
# l'est jamais, et une panne qui persiste finit en échec.
set -euo pipefail
cd "$(dirname "$0")/.."
export CI_RETRY_DELAY=0
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
fail() { echo "ÉCHEC : $*" >&2; exit 1; }

# Commande factice : échoue N fois avec le message donné, puis réussit. Compte ses lancements.
cat > "$d/cmd" <<'SH'
#!/usr/bin/env bash
n=$(cat "$COUNT" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$COUNT"
if [ "$n" -le "$FAILS" ]; then echo "$MESSAGE"; exit 7; fi
echo "réussi"
SH
chmod +x "$d/cmd"
run() { # fails message max motif → code ; nombre de lancements dans $d/count
  rm -f "$d/count"
  COUNT="$d/count" FAILS=$1 MESSAGE=$2 scripts/ci-retry.sh "$3" "$4" -- "$d/cmd" > /dev/null 2>&1
}

# 1. Panne de réseau passagère : relancée, puis succès.
run 2 "Could not GET 'https://repo.example/x.pom'. Connection reset" 3 gradle-reseau || fail "panne passagère non relancée"
[ "$(cat "$d/count")" = 3 ] || fail "nombre de lancements inattendu (1)"

# 2. Vrai échec : jamais relancé, code d'origine rendu.
code=0; run 1 "AssertionError: expected 1 but was 2" 3 gradle-reseau || code=$?
[ "$code" = 7 ] || fail "code d'un vrai échec modifié ($code)"
[ "$(cat "$d/count")" = 1 ] || fail "un vrai échec a été relancé"

# 3. Panne qui persiste : échec après le nombre borné de tentatives.
code=0; run 9 "relais injoignable" 3 tor-reseau || code=$?
[ "$code" = 7 ] || fail "une panne persistante a été masquée"
[ "$(cat "$d/count")" = 3 ] || fail "nombre de tentatives non borné"

# 4. Un test rouge accompagné d'un message réseau dans une AUTRE exécution n'existe pas : chaque
#    tentative est jugée sur sa propre sortie.
code=0; run 1 "test result: FAILED. assertion left == right" 3 tor-reseau || code=$?
[ "$code" = 7 ] && [ "$(cat "$d/count")" = 1 ] || fail "échec de test relancé"

# 4 bis. Test Tor réel arrêté par une erreur de transport au milieu de la conversation : relancé. Une
#    autre erreur sortie par `unwrap()` (ici une erreur cryptographique) ne l'est pas.
run 1 'called `Result::unwrap()` on an `Err` value: Network' 3 tor-reseau || fail "erreur de transport non relancée"
[ "$(cat "$d/count")" = 2 ] || fail "nombre de lancements inattendu (4 bis)"
code=0; run 1 'called `Result::unwrap()` on an `Err` value: Crypto' 3 tor-reseau || code=$?
[ "$code" = 7 ] && [ "$(cat "$d/count")" = 1 ] || fail "erreur non réseau relancée"
code=0; run 1 'called `Result::unwrap()` on an `Err` value: NetworkPolicy(Refused)' 3 tor-reseau || code=$?
[ "$code" = 7 ] && [ "$(cat "$d/count")" = 1 ] || fail "erreur au nom voisin relancée"

# 5. Arguments refusés : zéro tentative, plus de cinq.
if scripts/ci-retry.sh 0 x -- true 2>/dev/null; then fail "0 tentative accepté"; fi
if scripts/ci-retry.sh 6 x -- true 2>/dev/null; then fail "6 tentatives acceptées"; fi

echo "ci-retry : conforme"
