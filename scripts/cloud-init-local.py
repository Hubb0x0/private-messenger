#!/usr/bin/env python3
"""Applique relay/cloud-init.yaml sur la machine courante, comme le ferait cloud-init au premier démarrage.

Outil de test (CI, tâche « Tor réel ») : il exécute les trois sections que le fichier utilise — `packages`,
`write_files`, `runcmd` — et refuse toute autre section, pour que le test échoue si le fichier se met à
dépendre d'un module que cet outil n'imite pas. À lancer en root, sur une machine jetable uniquement.

Usage : cloud-init-local.py FICHIER [NOM=valeur…]
Chaque NOM=valeur remplace la ligne `NOM="…"` du fichier deploy.env écrit par `write_files`.
"""

import os
import re
import subprocess
import sys

import yaml

KNOWN = {"write_files", "package_update", "packages", "runcmd"}


def main() -> int:
    path, overrides = sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:])
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if not text.startswith("#cloud-config\n"):
        sys.exit("la première ligne doit être « #cloud-config »")
    conf = yaml.safe_load(text)
    unknown = set(conf) - KNOWN
    if unknown:
        sys.exit(f"sections non imitées par cet outil : {sorted(unknown)}")
    if os.geteuid() != 0:
        sys.exit("à lancer en root")

    for entry in conf["write_files"]:
        content = entry["content"]
        for name, value in overrides.items():
            content, n = re.subn(rf'(?m)^(\s*){name}=".*"$', rf'\g<1>{name}="{value}"', content)
            if n != 1 and entry["path"].endswith("deploy.env"):
                sys.exit(f"paramètre absent du fichier : {name}")
        os.makedirs(os.path.dirname(entry["path"]), exist_ok=True)
        with open(entry["path"], "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(entry["path"], int(entry.get("permissions", "0644"), 8))

    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if conf.get("package_update"):
        subprocess.run(["apt-get", "update", "-q"], check=True, env=env)
    if conf.get("packages"):
        subprocess.run(["apt-get", "install", "-y", "-q", *conf["packages"]], check=True, env=env)
    for command in conf["runcmd"]:
        # Comme cloud-init : une chaîne est passée à sh, une liste est exécutée telle quelle.
        if isinstance(command, str):
            subprocess.run(["sh", "-c", command], check=True, env=env)
        else:
            subprocess.run(command, check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
