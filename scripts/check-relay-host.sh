#!/usr/bin/env bash
# Vérifie un serveur installé par relay/cloud-init.yaml (scripts/relay-host-setup.sh). À lancer en root.
#   - pare-feu : tout le trafic entrant refusé (essai réel depuis un conteneur), SSH ouvert seulement si une
#     clé publique existe, et alors sans mot de passe ;
#   - journaux : journal système en mémoire, pas de rsyslog, aucun journal des conteneurs ;
#   - mises à jour de sécurité automatiques, redémarrage mensuel seulement, conteneur Tor rafraîchi ;
#   - relais déployé conformément (scripts/check-onion-relay.sh), adresse publiée sur la console ;
#   - aucun paramètre secret laissé dans /etc/pm-relay/deploy.env.
# Sortie : « PM_TEST_ONION=<adresse>.onion:5223 » ; code ≠ 0 au premier écart.
set -euo pipefail

fail() { echo "ÉCHEC : $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "à lancer en root"

has_ssh_key() {
  local f
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [ -r "$f" ] && grep -qE '^[[:space:]]*(ssh-|ecdsa-|sk-)' "$f" && return 0
  done
  return 1
}

# 1. Pare-feu.
rules=$(nft list table inet pm_filter) || fail "table pm_filter absente"
grep -q 'hook input priority filter; policy drop;' <<< "$rules" || fail "le trafic entrant n'est pas refusé par défaut"
systemctl is-enabled -q nftables || fail "pare-feu non rétabli au démarrage"
if has_ssh_key; then
  grep -q 'tcp dport 22 accept' <<< "$rules" || fail "SSH fermé malgré une clé"
  install -d -m 755 /run/sshd
  effective=$(sshd -T 2> /dev/null)
  grep -qx 'passwordauthentication no' <<< "$effective" || fail "SSH accepte les mots de passe"
  grep -qx 'loglevel SILENT' <<< "$effective" || fail "SSH journalise les connexions : $(grep -i '^loglevel' <<< "$effective")"
else
  ! grep -q 'dport' <<< "$(grep -v 'udp dport 546' <<< "$rules")" || fail "un port est ouvert"
  ! systemctl is-active -q ssh.service ssh.socket || fail "SSH actif sans clé"
fi
# Essai réel : un port ouvert sur le serveur ne doit pas être joignable depuis un autre réseau (ici un
# conteneur sur le pont Docker par défaut, dont les paquets arrivent par une interface non locale).
python3 -m http.server 5999 --bind 0.0.0.0 > /dev/null 2>&1 &
probe=$!
trap 'kill "$probe" 2> /dev/null || true' EXIT
sleep 1
gateway=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
tor_image=$(docker inspect -f '{{.Config.Image}}' "$(docker compose -f /opt/pm-relay/src/relay/compose.yml ps -q tor)")
python3 -c "import socket; socket.create_connection(('127.0.0.1', 5999), 2)" || fail "serveur d'essai absent"
if docker run --rm --entrypoint timeout "$tor_image" 5 bash -c "exec 3<>/dev/tcp/$gateway/5999" 2> /dev/null; then
  fail "un port du serveur est joignable de l'extérieur"
fi

# 2. Journaux.
journald=$(systemd-analyze cat-config systemd/journald.conf)
grep -qx 'Storage=volatile' <<< "$journald" || fail "journal écrit sur le disque"
[ ! -d /var/log/journal ] || fail "/var/log/journal existe"
! dpkg -s rsyslog > /dev/null 2>&1 || fail "rsyslog installé"
[ "$(readlink /var/log/wtmp)" = /dev/null ] || fail "registre des connexions conservé"
[ "$(docker info -f '{{.LoggingDriver}}')" = none ] || fail "les conteneurs sont journalisés"
[ "$(docker info -f '{{.LiveRestoreEnabled}}')" = true ] || fail "une mise à jour de Docker arrêterait le relais"

# 3. Mises à jour.
conf=$(apt-config dump)
grep -q '^APT::Periodic::Unattended-Upgrade "1";' <<< "$conf" || fail "mises à jour automatiques inactives"
grep -q '^Unattended-Upgrade::Automatic-Reboot "false";' <<< "$conf" || fail "redémarrage non maîtrisé"
for t in pm-relay-reboot.timer pm-relay-refresh.timer; do
  systemctl is-enabled -q "$t" && systemctl is-active -q "$t" || fail "minuteur $t inactif"
done
for c in pm-relay-address pm-relay-backup pm-relay-update pm-relay-refresh pm-relay-destroy; do
  [ -x "/usr/local/sbin/$c" ] || fail "commande $c absente"
done

# 4. Relais et adresse.
out=$(cd /opt/pm-relay/src && scripts/check-onion-relay.sh relay/compose.yml)
address=${out#PM_TEST_ONION=}
[ "$(cat /etc/pm-relay/address)" = "$address" ] || fail "adresse enregistrée différente de celle du service"
grep -qF "$address" /etc/issue || fail "adresse absente de la console"
[ "$(pm-relay-address)" = "$address" ] || fail "pm-relay-address"

# 5. Paramètres à usage unique effacés.
[ "$(stat -c %a /etc/pm-relay/deploy.env)" = 600 ] || fail "deploy.env lisible par d'autres"
grep -qx 'PM_TOKEN=""' /etc/pm-relay/deploy.env || fail "jeton laissé sur le disque"
grep -qx 'PM_ONION_KEY=""' /etc/pm-relay/deploy.env || fail "clé laissée dans deploy.env"

echo "PM_TEST_ONION=$address"
