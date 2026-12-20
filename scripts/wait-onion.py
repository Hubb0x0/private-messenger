#!/usr/bin/env python3
"""Attend qu'un service onion soit joignable depuis un client Tor indépendant.

Un service onion qui vient de démarrer n'est joignable qu'une fois son descripteur publié et lisible
par les clients. Ce script ouvre une connexion TCP vers `<adresse>.onion:<port>` à travers le port
SOCKS d'un démon `tor` local, et recommence jusqu'au délai. Il ne parle pas le protocole du relais :
la connexion est fermée aussitôt ouverte.

Usage : wait-onion.py <adresse.onion:port> [délai_s=600] [socks=127.0.0.1:9050]
Code 0 : joignable. Code 1 : délai dépassé. Code 2 : arguments invalides.
"""
import re
import socket
import sys
import time


def reachable(socks: tuple[str, int], host: str, port: int) -> bool:
    try:
        with socket.create_connection(socks, timeout=10) as s:
            s.settimeout(120)
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                return False
            name = host.encode("ascii")
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
            reply = s.recv(10)
            return len(reply) >= 2 and reply[1] == 0
    except OSError:
        return False


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    m = re.fullmatch(r"([a-z2-7]{56}\.onion):(\d{1,5})", sys.argv[1])
    if not m:
        print("adresse onion v3 attendue (<56 caractères>.onion:port)", file=sys.stderr)
        return 2
    host, port = m.group(1), int(m.group(2))
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    socks_host, _, socks_port = (sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1:9050").rpartition(":")
    deadline = time.monotonic() + timeout
    start = time.monotonic()
    while True:
        if reachable((socks_host, int(socks_port)), host, port):
            # L'adresse n'est pas affichée : elle est déjà dans l'environnement du job.
            print(f"service onion joignable après {int(time.monotonic() - start)} s")
            return 0
        if time.monotonic() >= deadline:
            print(f"service onion injoignable après {timeout} s", file=sys.stderr)
            return 1
        time.sleep(10)


if __name__ == "__main__":
    sys.exit(main())
