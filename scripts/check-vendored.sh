#!/usr/bin/env bash
# Vérifie que third_party/sysinfo-0.38.4 est exactement le crate publié sur crates.io
# (empreinte SHA-256 du Cargo.lock avant le correctif) plus le seul correctif
# third_party/sysinfo-0.38.4-ios.patch. Voir DECISIONS.md (« sysinfo iOS »).
set -euo pipefail
cd "$(dirname "$0")/.."
SHA=92ab6a2f8bfe508deb3c6406578252e491d299cbbf3bc0529ecc3313aee4a52f
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
curl -sSfL -o "$WORK/sysinfo.crate" https://static.crates.io/crates/sysinfo/sysinfo-0.38.4.crate
echo "$SHA  $WORK/sysinfo.crate" | sha256sum -c --quiet -
mkdir "$WORK/up"
tar -xzf "$WORK/sysinfo.crate" -C "$WORK/up"
UP="$WORK/up/sysinfo-0.38.4"
rm -f "$UP/.cargo_vcs_info.json" "$UP/.cargo-ok"
patch --quiet -d "$UP" -p1 < third_party/sysinfo-0.38.4-ios.patch
diff -r "$UP" third_party/sysinfo-0.38.4
echo "third_party/sysinfo-0.38.4 = crates.io 0.38.4 + correctif iOS documenté"
