# Démon Tor qui publie le relais pm-relay en service onion (tâche 12). Construit par relay/compose.yml.
# Tor « C » (paquet Debian) plutôt qu'Arti pour l'hébergement : voir DECISIONS.md, « Tâche 12 ».
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER debian-tor
ENTRYPOINT ["/usr/bin/tor", "-f", "/etc/tor/torrc"]
