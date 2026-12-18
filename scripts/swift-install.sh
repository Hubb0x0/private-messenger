#!/usr/bin/env bash
# Installe la chaîne Swift officielle pour Linux (Ubuntu 24.04) dans $1, après vérification de la
# signature GPG contre l'empreinte figée de la clé de publication de swift.org (DECISIONS.md, tâche 22).
set -euo pipefail
dest="$1"
V=6.4.4
FPR=52BB7E3DE28A71BE22EC05FFEF80A866B47A981F
url="https://download.swift.org/swift-$V-release/ubuntu2404/swift-$V-RELEASE/swift-$V-RELEASE-ubuntu24.04.tar.gz"
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/swift.tgz" "$url"
curl -fsSL -o "$tmp/swift.tgz.sig" "$url.sig"
curl -fsSL -o "$tmp/keys.asc" https://swift.org/keys/all-keys.asc
export GNUPGHOME="$tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg -q --import "$tmp/keys.asc"
gpg --status-fd 1 --verify "$tmp/swift.tgz.sig" "$tmp/swift.tgz" 2>/dev/null \
    | grep -q "^\[GNUPG:\] VALIDSIG $FPR " || { echo "signature Swift invalide" >&2; exit 1; }
mkdir -p "$dest"
tar -xzf "$tmp/swift.tgz" -C "$dest" --strip-components=1
rm -rf "$tmp"
