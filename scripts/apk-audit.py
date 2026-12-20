#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Analyse statique hors ligne de l'APK (équivalent local de MobSF, campagne red team, docs/REDTEAM.md).

Usage : scripts/apk-audit.py <app.apk>
Outils : `apkanalyzer` (Android SDK, cmdline-tools ; cherché dans $ANDROID_HOME puis le PATH) et `readelf`.
Aucun accès réseau. Code de sortie 1 au premier écart (tous les écarts sont listés).

Contrôles :
  1. Manifeste : ni débogable, ni sauvegarde, ni trafic en clair ; permissions dans une liste fermée ;
     composants exportés dans une liste fermée (aucun fournisseur de contenu exporté) ; aucun lien profond
     (`<data android:scheme>`) : une invitation n'entre que par collage ou QR code.
  2. Bibliothèques natives : ELF partagé, RELRO complet (BIND_NOW), pile non exécutable, pas de
     relocations de texte, segments alignés sur 16 Kio (appareils à pages de 16 Kio).
  3. Code DEX : aucun chargeur de code dynamique ni WebView (règle D12), aucune clé ou secret reconnaissable.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

A = "{http://schemas.android.com/apk/res/android}"
PACKAGE = "app.privatemessenger"
PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.CAMERA",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
    # Facteur (DECISIONS, « Facteur ») : verrou de réveil partiel, demande directe de l'exemption
    # d'optimisation de la batterie (obligatoire en Discret et Équilibré, décision C).
    "android.permission.WAKE_LOCK",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    # Relance du facteur au démarrage du téléphone (DECISIONS, « RT-17 ») : récepteur non exporté.
    "android.permission.RECEIVE_BOOT_COMPLETED",
    # Ajoutée par androidx.core pour les récepteurs dynamiques non exportés (signature).
    f"{PACKAGE}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
}
# Composants exportés admis : nom → permission exigée de l'appelant (None : aucune).
EXPORTED = {
    f"{PACKAGE}.MainActivity": None,  # lanceur uniquement
    f"{PACKAGE}.WakeReceiver": None,  # distributeur UnifiedPush (jeton vérifié par l'application)
    "androidx.profileinstaller.ProfileInstallReceiver": "android.permission.DUMP",
}
# Appels interdits dans le code désassemblé (`dexdump`) : chargeurs de code dynamique et vue web
# (création, chargement de contenu, pont JavaScript). Une simple référence statique (par exemple
# `WebView.findAddress`, utilisé par `androidx.core.text.util.LinkifyCompat` pour reconnaître une adresse
# postale) n'exécute aucun contenu web et n'est pas signalée.
DEX_FORBIDDEN = [
    "Ldalvik/system/DexClassLoader;.<init>",
    "Ldalvik/system/InMemoryDexClassLoader;.<init>",
    "Ldalvik/system/DelegateLastClassLoader;.<init>",
    "Ldalvik/system/PathClassLoader;.<init>",
    "Landroid/webkit/WebView;.<init>",
    "Landroid/webkit/WebView;.loadUrl",
    "Landroid/webkit/WebView;.loadData",
    "Landroid/webkit/WebView;.evaluateJavascript",
    "Landroid/webkit/WebView;.addJavascriptInterface",
]
SECRETS = [
    re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(rb"AKIA[0-9A-Z]{16}"),  # clé d'accès AWS
    re.compile(rb"AIza[0-9A-Za-z_\-]{35}"),  # clé d'API Google
    re.compile(rb"xox[baprs]-[0-9A-Za-z\-]{10,}"),  # jeton Slack
]

problems = []


def fail(msg):
    problems.append(msg)


def apkanalyzer():
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if home:
        for p in sorted(pathlib.Path(home).glob("cmdline-tools/*/bin/apkanalyzer")):
            return str(p)
    found = shutil.which("apkanalyzer")
    if not found:
        sys.exit("apkanalyzer introuvable (Android SDK cmdline-tools)")
    return found


def manifest(apk):
    xml = subprocess.run([apkanalyzer(), "manifest", "print", apk], check=True,
                         capture_output=True, text=True).stdout
    return ET.fromstring(xml)


def check_manifest(root):
    app = root.find("application")
    if app.get(A + "debuggable") == "true":
        fail("application débogable")
    if app.get(A + "allowBackup") != "false":
        fail("allowBackup n'est pas false")
    if app.get(A + "usesCleartextTraffic") != "false":
        fail("usesCleartextTraffic n'est pas false")
    for p in root.iter("uses-permission"):
        name = p.get(A + "name")
        if name not in PERMISSIONS:
            fail(f"permission non prévue : {name}")
    exported = []
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for c in app.iter(kind):
            name = c.get(A + "name")
            filters = c.findall("intent-filter")
            is_exported = c.get(A + "exported") == "true" or (c.get(A + "exported") is None and filters)
            for f in filters:
                for d in f.iter("data"):
                    if d.get(A + "scheme") or d.get(A + "host"):
                        fail(f"lien profond déclaré sur {name}")
            if not is_exported:
                continue
            exported.append(name)
            if kind == "provider":
                fail(f"fournisseur de contenu exporté : {name}")
            if name not in EXPORTED:
                fail(f"composant exporté non prévu : {kind} {name}")
            elif EXPORTED[name] and c.get(A + "permission") != EXPORTED[name]:
                fail(f"{name} exporté sans la permission {EXPORTED[name]}")
    return exported


def check_native(apk, tmp):
    libs = []
    with zipfile.ZipFile(apk) as z:
        for n in z.namelist():
            if n.startswith("lib/") and n.endswith(".so"):
                path = pathlib.Path(tmp) / n.replace("/", "_")
                path.write_bytes(z.read(n))
                libs.append((n, path))
    for name, path in libs:
        header = subprocess.run(["readelf", "-hW", path], capture_output=True, text=True).stdout
        progs = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True).stdout
        dyn = subprocess.run(["readelf", "-dW", path], capture_output=True, text=True).stdout
        if "DYN (Shared object file)" not in header:
            fail(f"{name} : pas un objet partagé")
        if "GNU_RELRO" not in progs:
            fail(f"{name} : pas de RELRO")
        if not re.search(r"\bBIND_NOW\b|\bNOW\b", dyn):
            fail(f"{name} : RELRO partiel (pas de BIND_NOW)")
        if "TEXTREL" in dyn:
            fail(f"{name} : relocations de texte")
        stack = re.search(r"GNU_STACK\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)", progs)
        if not stack or "E" in stack.group(1):
            fail(f"{name} : pile exécutable ou non déclarée")
        for align in re.findall(r"^\s+LOAD\s+.*\s(0x[0-9a-f]+)$", progs, re.M):
            if int(align, 16) < 0x4000:
                fail(f"{name} : segment LOAD aligné sur {align} (< 16 Kio)")
                break
    return [n for n, _ in libs]


def dexdump():
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if home:
        tools = sorted(pathlib.Path(home).glob("build-tools/*/dexdump"))
        if tools:
            return str(tools[-1])
    found = shutil.which("dexdump")
    if not found:
        sys.exit("dexdump introuvable (Android SDK build-tools)")
    return found


def check_dex(apk, tmp):
    with zipfile.ZipFile(apk) as z:
        for n in z.namelist():
            data = z.read(n)
            if n.endswith(".dex"):
                path = pathlib.Path(tmp) / n.replace("/", "_")
                path.write_bytes(data)
                code = subprocess.run([dexdump(), "-d", str(path)], capture_output=True,
                                      text=True, errors="replace").stdout
                if "invoke-" not in code:
                    fail(f"{n} : désassemblage impossible")
                for f in DEX_FORBIDDEN:
                    if f in code:
                        fail(f"{n} : appel interdit {f}")
            for rx in SECRETS:
                if rx.search(data):
                    fail(f"{n} : secret reconnaissable ({rx.pattern[:24]!r}…)")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    apk = sys.argv[1]
    exported = check_manifest(manifest(apk))
    with tempfile.TemporaryDirectory() as tmp:
        libs = check_native(apk, tmp)
        check_dex(apk, tmp)
    print(f"composants exportés : {', '.join(exported)}")
    print(f"bibliothèques natives : {', '.join(libs)}")
    for p in problems:
        print(f"ÉCART : {p}")
    print("APK conforme" if not problems else f"{len(problems)} écart(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
