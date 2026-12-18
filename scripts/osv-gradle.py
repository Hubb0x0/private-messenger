#!/usr/bin/env python3
"""Tâche 25 : vérifie les dépendances Gradle de l'app Android contre la base de vulnérabilités OSV.

Lit android/gradle/verification-metadata.xml (toutes les dépendances du build, empreintes vérifiées)
et interroge https://api.osv.dev (seuls les noms et versions publics des bibliothèques sont envoyés).

    scripts/osv-gradle.py <arbre releaseRuntimeClasspath>

L'arbre est la sortie de `gradle :app:dependencies --configuration releaseRuntimeClasspath` : ce qui
est **embarqué dans l'APK**. Une vulnérabilité d'une dépendance embarquée fait échouer le script sauf
justification dans android/osv-exceptions.txt (`<identifiant OSV>  <groupe:nom>  <justification>`).
Les vulnérabilités des seuls outils de build (plugin Android, lint, Robolectric, compilateur) sont
listées sans faire échouer : elles concernent la machine de build, pas l'application (DECISIONS.md).
"""
import re
import json
import pathlib
import sys
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
META = ROOT / "android/gradle/verification-metadata.xml"
EXCEPTIONS = ROOT / "android/osv-exceptions.txt"
NS = {"g": "https://schema.gradle.org/dependency-verification"}
API = "https://api.osv.dev/v1/querybatch"


def components():
    tree = ET.parse(META)
    out = sorted({(c.get("group"), c.get("name"), c.get("version"))
                  for c in tree.getroot().iterfind("g:components/g:component", NS)})
    if not out:
        sys.exit("aucune dépendance lue dans verification-metadata.xml")
    return out


def exceptions():
    allowed = {}
    if EXCEPTIONS.exists():
        for line in EXCEPTIONS.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) < 3:
                sys.exit(f"exception sans justification : {line}")
            allowed[(parts[0], parts[1])] = parts[2]
    return allowed


def shipped(tree_file):
    """Coordonnées résolues (groupe, nom, version) de l'arbre de dépendances Gradle."""
    out = set()
    pat = re.compile(r"--- ([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?(?: -> ([\w.\-]+))?")
    for line in pathlib.Path(tree_file).read_text().splitlines():
        if line.rstrip().endswith(("(c)", "(n)")):
            continue
        m = pat.search(line)
        if m and (m.group(4) or m.group(3)):
            out.add((m.group(1), m.group(2), m.group(4) or m.group(3)))
    if not out:
        sys.exit(f"aucune dépendance lue dans {tree_file}")
    return out


def query(batch):
    body = json.dumps({"queries": [
        {"package": {"ecosystem": "Maven", "name": f"{g}:{n}"}, "version": v} for g, n, v in batch
    ]}).encode()
    req = urllib.request.Request(API, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["results"]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    apk = shipped(sys.argv[1])
    comps = components()
    missing = apk - set(comps)
    if missing:
        sys.exit(f"dépendances embarquées absentes de verification-metadata.xml : {sorted(missing)}")
    allowed = exceptions()
    found, build_only, used = [], [], set()
    for i in range(0, len(comps), 500):
        batch = comps[i:i + 500]
        for (g, n, v), res in zip(batch, query(batch)):
            for vuln in res.get("vulns", []):
                key = (vuln["id"], f"{g}:{n}")
                if key in allowed:
                    used.add(key)
                elif (g, n, v) in apk:
                    found.append(f"{vuln['id']}  {g}:{n}:{v}")
                else:
                    build_only.append(f"{vuln['id']}  {g}:{n}:{v}")
    print(f"{len(comps)} dépendances vérifiées contre OSV, dont {len(apk)} embarquées dans l'APK")
    if build_only:
        pkgs = sorted({b.split()[1].rsplit(":", 1)[0] for b in build_only})
        print(f"outils de build seulement (non embarqués) : {len(build_only)} alertes sur {', '.join(pkgs)}")
    for key in sorted(set(allowed) - used):
        print(f"exception devenue inutile (à retirer) : {key[0]} {key[1]}")
    if found:
        print("vulnérabilités NON JUSTIFIÉES dans l'APK :")
        print("\n".join(sorted(found)))
        return 1
    print("aucune vulnérabilité non justifiée dans les dépendances embarquées")
    return 0


if __name__ == "__main__":
    sys.exit(main())
