#!/usr/bin/env bash
# Installe un relais pm-relay en service onion sur un serveur neuf (Debian 13 ou Ubuntu 24.04), sans
# aucune commande à taper : ce script est lancé par relay/cloud-init.yaml au premier démarrage, depuis une
# copie du dépôt à un commit précis. Guide : docs/RELAY_DEPLOY.md.
#
# Ce qu'il fait, dans l'ordre :
#   paquets   Docker et son greffon compose (paquets de la distribution), nftables, unattended-upgrades ;
#   mémoire   fichier d'échange de 2 Gio si le serveur a moins de 3,5 Gio (compilation du relais) ;
#   parefeu   tout le trafic entrant est refusé ; SSH (22) seulement si une clé publique a été fournie ;
#   ssh       sans clé : service arrêté ; avec clé : clé uniquement, aucun mot de passe, aucun journal ;
#   journaux  journal système en mémoire seulement (16 Mio), aucun journal des conteneurs, rsyslog retiré ;
#   majs      mises à jour de sécurité automatiques ; redémarrage au plus une fois par mois, au jour choisi ;
#   relais    relay/compose.yml : pm-relay sans port publié, sur un réseau interne, publié par Tor ;
#   adresse   adresse .onion écrite dans /etc/pm-relay/address et affichée sur la console du serveur.
#
# Usage : relay-host-setup.sh [étape…]   (sans argument : toutes les étapes, dans l'ordre).
# Paramètres lus dans /etc/pm-relay/deploy.env (écrit par cloud-init) :
#   PM_REBOOT_DAY  jour du mois (1 à 28) du redémarrage éventuel ; défaut 1 ;
#   PM_ONION_KEY   sauvegarde produite par pm-relay-backup, pour retrouver la même adresse (facultatif).
# Relançable sans dommage : chaque étape remet le même état. Le relais déjà démarré n'est pas redémarré.
set -euo pipefail
umask 077

CONF=/etc/pm-relay
ENV_FILE=$CONF/deploy.env
ADDRESS_FILE=$CONF/address
SRC=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE=(docker compose --project-directory "$SRC/relay" -f "$SRC/relay/compose.yml")

fail() { echo "pm-relay : ÉCHEC : $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "à lancer en root"

PM_REBOOT_DAY=1
PM_ONION_KEY=""
if [ -r "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi
[[ "$PM_REBOOT_DAY" =~ ^([1-9]|1[0-9]|2[0-8])$ ]] || fail "PM_REBOOT_DAY doit être entre 1 et 28"

# Vrai si une clé publique SSH a été déposée (par l'hébergeur ou par cloud-init).
has_ssh_key() {
  local f
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [ -r "$f" ] && grep -qE '^[[:space:]]*(ssh-|ecdsa-|sk-)' "$f" && return 0
  done
  return 1
}

# Écran de la console du serveur (avant l'invite de connexion) : état de l'installation, puis adresse.
banner() {
  [ -e /etc/issue.pm-orig ] || cp -p /etc/issue /etc/issue.pm-orig 2>/dev/null || : > /etc/issue.pm-orig
  { cat /etc/issue.pm-orig; printf '%s\n' "=== Relais pm-relay ===" "$@" ""; } > /etc/issue.pm-new
  chmod 644 /etc/issue.pm-new
  mv /etc/issue.pm-new /etc/issue
}

step_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q --no-install-recommends ca-certificates git nftables unattended-upgrades python3
  if ! docker compose version > /dev/null 2>&1; then
    apt-get install -y -q --no-install-recommends docker.io
    # Debian 13 : le client « docker » est un paquet à part.
    command -v docker > /dev/null || apt-get install -y -q --no-install-recommends docker-cli
    # Greffon compose : « docker-compose-v2 » sous Ubuntu, « docker-compose » sous Debian 13.
    apt-get install -y -q --no-install-recommends docker-compose-v2 \
      || apt-get install -y -q --no-install-recommends docker-compose
    apt-get install -y -q --no-install-recommends docker-buildx || true
  fi
  docker compose version > /dev/null || fail "greffon docker compose introuvable"
}

step_memory() {
  local kb
  kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
  if [ "$kb" -lt 3500000 ] && [ -z "$(swapon --noheadings)" ] && [ ! -e /swapfile ]; then
    fallocate -l 2G /swapfile
    chmod 600 /swapfile
    mkswap -q /swapfile
    swapon /swapfile
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
}

step_firewall() {
  local ssh_rule=""
  has_ssh_key && ssh_rule="tcp dport 22 accept"
  # Table à part : les règles de Docker (réseaux des conteneurs) ne sont pas touchées.
  cat > /etc/nftables.conf << EOF
#!/usr/sbin/nft -f
# Écrit par scripts/relay-host-setup.sh : tout le trafic entrant est refusé. Le relais n'écoute sur aucun
# port de ce serveur ; il n'est joint que par son service onion (connexions sortantes de Tor).
table inet pm_filter
delete table inet pm_filter
table inet pm_filter {
  chain input {
    type filter hook input priority filter; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto ipv6-icmp accept
    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
    ip6 saddr fe80::/10 udp dport 546 accept
    $ssh_rule
  }
}
EOF
  chmod 644 /etc/nftables.conf
  nft -f /etc/nftables.conf
  systemctl enable -q nftables
}

step_ssh() {
  if has_ssh_key; then
    install -d -m 755 /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/00-pm-relay.conf << 'EOF'
# Écrit par scripts/relay-host-setup.sh : connexion par clé uniquement, aucun journal de connexion.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
LogLevel QUIET
EOF
    chmod 644 /etc/ssh/sshd_config.d/00-pm-relay.conf
    # sshd retient la première valeur lue : nos réglages sont inclus en tête du fichier principal.
    grep -qxF 'Include /etc/ssh/sshd_config.d/00-pm-relay.conf' /etc/ssh/sshd_config \
      || sed -i '1i Include /etc/ssh/sshd_config.d/00-pm-relay.conf' /etc/ssh/sshd_config
    install -d -m 755 /run/sshd
    sshd -t
    local effective
    # sshd affiche « SILENT » pour le niveau QUIET.
    effective=$(sshd -T)
    grep -qx 'passwordauthentication no' <<< "$effective" || fail "SSH accepte encore les mots de passe"
    grep -qx 'loglevel SILENT' <<< "$effective" || fail "SSH journalise encore les connexions"
    systemctl try-reload-or-restart ssh.service 2> /dev/null || true
  else
    systemctl disable -q --now ssh.socket ssh.service 2> /dev/null || true
    systemctl mask -q ssh.socket ssh.service 2> /dev/null || true
  fi
}

step_logs() {
  install -d -m 755 /etc/systemd/journald.conf.d /etc/tmpfiles.d /etc/docker
  cat > /etc/systemd/journald.conf.d/10-pm-relay.conf << 'EOF'
# Écrit par scripts/relay-host-setup.sh : journal en mémoire seulement, petit, jamais sur le disque.
[Journal]
Storage=volatile
RuntimeMaxUse=16M
MaxRetentionSec=1day
ForwardToSyslog=no
EOF
  # Registres de connexion (ils retiennent l'adresse IP de qui se connecte) : jamais écrits.
  cat > /etc/tmpfiles.d/pm-relay.conf << 'EOF'
L+ /var/log/wtmp - - - - /dev/null
L+ /var/log/btmp - - - - /dev/null
L+ /var/log/lastlog - - - - /dev/null
EOF
  chmod 644 /etc/systemd/journald.conf.d/10-pm-relay.conf /etc/tmpfiles.d/pm-relay.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/pm-relay.conf
  systemctl restart systemd-journald
  rm -rf /var/log/journal
  if dpkg -s rsyslog > /dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y -q rsyslog
  fi
  rm -f /var/log/syslog* /var/log/auth.log* /var/log/kern.log*
  # Docker : aucun journal des conteneurs ; les conteneurs survivent à une mise à jour de Docker
  # (le relais garde ses files en mémoire : le redémarrer les efface).
  python3 - << 'EOF'
import json, os
path = "/etc/docker/daemon.json"
conf = {}
if os.path.exists(path):
    with open(path) as f:
        conf = json.load(f)
conf["log-driver"] = "none"
conf["live-restore"] = True
with open(path + ".new", "w") as f:
    json.dump(conf, f, indent=2)
os.chmod(path + ".new", 0o644)
os.replace(path + ".new", path)
EOF
  # Rechargé seulement si le relais ne tourne pas encore (un redémarrage de Docker l'arrêterait).
  if [ -z "$("${COMPOSE[@]}" ps -q pm-relay 2> /dev/null)" ]; then
    systemctl enable -q docker
    systemctl restart docker
  fi
}

step_updates() {
  cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  cat > /etc/apt/apt.conf.d/52pm-relay << 'EOF'
// Écrit par scripts/relay-host-setup.sh. Le redémarrage est décidé par pm-relay-reboot.timer (au plus
// une fois par mois) : redémarrer le relais efface ses files, voir docs/RELAY_DEPLOY.md.
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::SyslogEnable "false";
EOF
  chmod 644 /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/52pm-relay
  install -m 755 "$SRC"/relay/host/pm-relay-* /usr/local/sbin/
  cat > /etc/systemd/system/pm-relay-reboot.service << 'EOF'
[Unit]
Description=pm-relay : redémarrage mensuel si une mise à jour de sécurité le demande
ConditionPathExists=/run/reboot-required

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl reboot
EOF
  cat > /etc/systemd/system/pm-relay-reboot.timer << EOF
[Unit]
Description=pm-relay : redémarrage éventuel le $PM_REBOOT_DAY du mois

[Timer]
OnCalendar=*-*-$PM_REBOOT_DAY 04:30:00
RandomizedDelaySec=30min

[Install]
WantedBy=timers.target
EOF
  cat > /etc/systemd/system/pm-relay-refresh.service << 'EOF'
[Unit]
Description=pm-relay : reconstruction hebdomadaire du conteneur Tor (mises à jour de sécurité)
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/pm-relay-refresh
EOF
  cat > /etc/systemd/system/pm-relay-refresh.timer << 'EOF'
[Unit]
Description=pm-relay : reconstruction hebdomadaire du conteneur Tor

[Timer]
OnCalendar=weekly
RandomizedDelaySec=12h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  chmod 644 /etc/systemd/system/pm-relay-reboot.service /etc/systemd/system/pm-relay-reboot.timer \
    /etc/systemd/system/pm-relay-refresh.service /etc/systemd/system/pm-relay-refresh.timer
  systemctl daemon-reload
  systemctl enable -q --now pm-relay-reboot.timer pm-relay-refresh.timer
  systemctl enable -q unattended-upgrades 2> /dev/null || true
}

# Remet la clé du service onion sauvegardée (même adresse qu'avant), si le volume est encore vide.
restore_onion_key() {
  local tmp names
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  printf '%s' "$PM_ONION_KEY" | base64 -d > "$tmp/key.tar.gz" || fail "PM_ONION_KEY illisible"
  names=$(tar -tzf "$tmp/key.tar.gz" | sort | tr '\n' ' ')
  [ "$names" = "hostname hs_ed25519_public_key hs_ed25519_secret_key " ] \
    || fail "PM_ONION_KEY ne contient pas une clé de service onion"
  "${COMPOSE[@]}" run --rm --no-deps -T --entrypoint sh tor -c '
    set -eu
    umask 077
    [ ! -e /var/lib/tor/pm-relay/hs_ed25519_secret_key ] || exit 0
    mkdir -p /var/lib/tor/pm-relay
    tar -xzf - -C /var/lib/tor/pm-relay --no-same-owner
  ' < "$tmp/key.tar.gz"
}

step_relay() {
  "${COMPOSE[@]}" build
  [ -z "$PM_ONION_KEY" ] || restore_onion_key
  "${COMPOSE[@]}" up -d
  # Les paramètres à usage unique (jeton de lecture du dépôt, clé restaurée) ne restent pas sur le disque.
  if [ -e "$ENV_FILE" ]; then
    sed -i -e 's/^PM_TOKEN=.*/PM_TOKEN=""/' -e 's/^PM_ONION_KEY=.*/PM_ONION_KEY=""/' "$ENV_FILE"
    chmod 600 "$ENV_FILE"
  fi
}

step_address() {
  local out address groups
  out=$(cd "$SRC" && scripts/check-onion-relay.sh relay/compose.yml) || fail "déploiement non conforme"
  address=${out#PM_TEST_ONION=}
  install -d -m 755 "$CONF"
  printf '%s\n' "$address" > "$ADDRESS_FILE"
  chmod 644 "$ADDRESS_FILE"
  groups=$(printf '%s' "${address%%.onion*}" | sed 's/..../& /g')
  banner "Relais prêt. Adresse à saisir dans l'application (Réglages, Relais) :" "" "  $address" "" \
    "Les 56 caractères avant « .onion », par groupes de 4 :" "  $groups"
}

steps=("$@")
[ "${#steps[@]}" -gt 0 ] || steps=(packages memory firewall ssh logs updates relay address)
finished=0
if [ "$#" -eq 0 ]; then
  trap '[ "$finished" = 1 ] || banner "Installation du relais : ÉCHEC. Voir /var/log/cloud-init-output.log"' EXIT
  banner "Installation du relais en cours (10 à 20 minutes)…"
fi
for s in "${steps[@]}"; do
  case "$s" in
    packages | memory | firewall | ssh | logs | updates | relay | address) "step_$s" ;;
    *) fail "étape inconnue : $s" ;;
  esac
done
finished=1
