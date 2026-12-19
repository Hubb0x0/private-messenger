#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Inventaire du code exécuté à la compilation (campagne red team, docs/REDTEAM.md, chaîne logicielle).

Liste, pour l'arbre de dépendances des composants livrés (application : pm-ffi ; serveurs : pm-relay,
pm-wake), chaque crate qui exécute du code pendant la compilation :
  - script de construction (`build.rs`) ;
  - macro procédurale (proc-macro).
Pour chaque script de construction, signale les motifs à risque trouvés dans sa source : accès réseau,
lancement de commandes externes, compilation de code C, variables d'environnement lues.

Usage : scripts/build-time-code.py [--markdown]   (`cargo metadata --locked` : télécharge au besoin les
sources des dépendances, n'exécute aucun script de construction).
Code de sortie 1 si un script de construction contient un motif d'accès réseau.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOTS = ["pm-ffi", "pm-relay", "pm-wake"]
# Plates-formes réellement compilées : serveurs (Linux x86_64) et application (Android arm64). Les
# dépendances propres à d'autres systèmes (Windows, wasm, Haiku…) ou à des `cfg` de test ne sont jamais
# compilées pour une livraison.
PLATFORMS = ["x86_64-unknown-linux-gnu", "aarch64-linux-android"]
NETWORK = re.compile(
    r"TcpStream|UdpSocket|reqwest|ureq|\bcurl\b|wget|hyper::|https?://[^\s\"']+\.(?:tar|tgz|zip|gz|xz)"
)
PATTERNS = {
    "commande externe": re.compile(r"Command::new"),
    "compilation C/C++": re.compile(r"\bcc::Build|cmake::|bindgen::"),
    "variables d'environnement": re.compile(r"env::var|env!\("),
}


def metadata(platform):
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", platform],
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def closure(meta, roots):
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    pkgs = {p["id"]: p for p in meta["packages"]}
    seen, todo = set(), [p["id"] for p in meta["packages"] if p["name"] in roots]
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            # Dépendances normales et de construction (pas de développement : jamais compilées
            # pour une livraison).
            if any(k["kind"] in (None, "build") for k in d["dep_kinds"]):
                todo.append(d["pkg"])
    return [pkgs[i] for i in sorted(seen, key=lambda i: pkgs[i]["name"])]


def main():
    markdown = "--markdown" in sys.argv
    pkgs = {}
    for platform in PLATFORMS:
        for p in closure(metadata(platform), ROOTS):
            pkgs[p["id"]] = p
    rows, network = [], []
    for p in sorted(pkgs.values(), key=lambda p: (p["name"], p["version"])):
        kinds = {k for t in p["targets"] for k in t["kind"]}
        build = [t for t in p["targets"] if "custom-build" in t["kind"]]
        if not build and "proc-macro" not in kinds:
            continue
        found = []
        for t in build:
            src = pathlib.Path(t["src_path"])
            text = ""
            # Le script et les modules voisins qu'il inclut (dossier build/ éventuel).
            for f in [src, *src.parent.glob("build/**/*.rs")]:
                try:
                    text += f.read_text(errors="replace")
                except OSError:
                    pass
            if NETWORK.search(text):
                found.append("**RÉSEAU**")
                network.append(p["name"])
            found += [name for name, rx in PATTERNS.items() if rx.search(text)]
        what = ", ".join(x for x in (["build.rs"] if build else []) + (["proc-macro"] if "proc-macro" in kinds else []))
        rows.append((p["name"], p["version"], what, ", ".join(found) or "—"))
    if markdown:
        print("| crate | version | code à la compilation | motifs dans build.rs |")
        print("|---|---|---|---|")
        for r in rows:
            print("| " + " | ".join(r) + " |")
    else:
        for r in rows:
            print("\t".join(r))
    print(f"\n{len(rows)} crates exécutent du code à la compilation ; accès réseau signalé : "
          f"{', '.join(network) or 'aucun'}", file=sys.stderr)
    return 1 if network else 0


if __name__ == "__main__":
    sys.exit(main())
