#!/usr/bin/env bash
# Prépare un ordinateur pour les essais sur émulateurs (docs/LOCAL_EMULATOR.md). Appelé par
# scripts/emulator-run.sh ; peut être lancé seul. Linux x86_64 (y compris Ubuntu dans WSL 2) et macOS.
#   scripts/emulator-setup.sh             vérifie l'ordinateur, puis installe ce qui manque
#   scripts/emulator-setup.sh --check     vérifie seulement, n'installe rien
#   scripts/emulator-setup.sh --install   installe seulement
# Rien n'est installé dans le système : le SDK Android et Gradle vont dans PM_DEV_HOME
# (défaut : ~/.private-messenger-dev), à effacer d'un bloc. Seule exception : si ANDROID_HOME désigne
# déjà un SDK, les composants manquants y sont ajoutés. Ce qui manque au système est listé, avec la
# commande à taper.
# Licences du SDK Android : affichées et à accepter au clavier ; PM_ACCEPT_ANDROID_LICENSES=1 les accepte.
# Sortie standard : les variables à évaluer (ANDROID_HOME, PATH) ; tout le reste va sur l'erreur standard.
# Écrit pour bash 3.2 (celui de macOS), afin de pouvoir dire qu'il en faut un plus récent.
set -eu
cd "$(dirname "$0")/.."

DEV="${PM_DEV_HOME:-$HOME/.private-messenger-dev}"
SDK="${ANDROID_HOME:-$DEV/android-sdk}"
GRADLE_VERSION=9.6.0
GRADLE_SHA=bbaeb2fef8710818cf0e261201dab964c572f92b942812df0c3620d62a529a01
TOOLS_BUILD=17093898
MIN_MEMORY_GB=11 # 12 Go affichés un peu en dessous par le système
MIN_CPUS=4
MIN_DISK_GB=40
MIN_DISK_READY_GB=15 # une fois les outils installés

say() { echo "$*" >&2; }
MISSING=0
missing() { MISSING=$((MISSING + 1)); say "  ✗ $1"; shift; for line in "$@"; do say "      $line"; done; }
ok() { say "  ✓ $*"; }

SYSTEM=""
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) SYSTEM=linux; ABI=x86_64; TOOLS=linux; TOOLS_SHA=c71a5ad028f8cd0ed744b0876beb0007f93d082a7ba3e215685bb2b6420da9d3 ;;
  Darwin/arm64) SYSTEM=mac; ABI=arm64-v8a; TOOLS=mac_arm64; TOOLS_SHA=ad8b5eb52d4c3138caa7cc23533d6ac2fb2768276c4c2ccf903965e89a39bb9a ;;
  Darwin/x86_64) SYSTEM=mac; ABI=x86_64; TOOLS=mac_x86_64; TOOLS_SHA=68fff08b9029a454da85def3ecba2063853e59ec68895734ab64bee222d83bda ;;
  MINGW* | MSYS* | CYGWIN*)
    say "Sous Windows, lancez cette commande dans Ubuntu (WSL 2) : docs/LOCAL_EMULATOR.md, « Windows »."
    exit 1 ;;
  *) say "Système non pris en charge : $(uname -s) $(uname -m) (docs/LOCAL_EMULATOR.md)."; exit 1 ;;
esac

hint() { # paquet Debian/Ubuntu, paquet Homebrew
  if [ "$SYSTEM" = mac ]; then echo "brew install $2"; else echo "sudo apt-get install -y $1"; fi
}
need() { # commande, paquet Debian/Ubuntu, paquet Homebrew
  if command -v "$1" > /dev/null 2>&1; then ok "$1"; else missing "$1 absent" "$(hint "$2" "$3")"; fi
}

check() {
  say "Vérification de l'ordinateur ($SYSTEM, émulateurs $ABI) :"
  local wsl="" memory cpus free wanted
  if [ "$SYSTEM" = linux ] && grep -qi microsoft /proc/version; then wsl=1; fi

  if [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" = 4 ] && [ "${BASH_VERSINFO[1]}" -ge 4 ]; }; then
    ok "bash $BASH_VERSION"
  else
    missing "bash $BASH_VERSION : il faut la version 4.4 ou plus récente" "$(hint bash bash), puis rouvrir le terminal"
  fi
  if [ -n "$wsl" ]; then
    case "$PWD" in /mnt/*) missing "dépôt placé sur le disque de Windows ($PWD)" \
      "le cloner dans le dossier personnel d'Ubuntu (~) : bien plus rapide" ;; esac
  fi

  if [ "$SYSTEM" = mac ]; then
    memory=$(($(sysctl -n hw.memsize) / 1073741824)); cpus=$(sysctl -n hw.ncpu)
  else
    memory=$(($(awk '/^MemTotal/ {print $2}' /proc/meminfo) / 1048576)); cpus=$(nproc)
  fi
  if [ "$memory" -ge "$MIN_MEMORY_GB" ]; then ok "mémoire : $memory Go"; elif [ -n "$wsl" ]; then
    missing "mémoire donnée à WSL : $memory Go, il en faut 12" \
      "dans %UserProfile%\\.wslconfig : [wsl2] puis memory=12GB ; ensuite wsl --shutdown"
  else missing "mémoire : $memory Go, il en faut 12 (ordinateur de 16 Go)"; fi
  if [ "$cpus" -ge "$MIN_CPUS" ]; then ok "processeurs : $cpus"; else missing "processeurs : $cpus, il en faut $MIN_CPUS"; fi

  wanted=$MIN_DISK_GB
  if [ -x "$SDK/emulator/emulator" ]; then wanted=$MIN_DISK_READY_GB; fi
  free=$(($(df -Pk "$HOME" | awk 'NR == 2 {print $4}') / 1048576))
  if [ "$free" -ge "$wanted" ]; then ok "disque libre : $free Go"; else missing "disque libre : $free Go, il en faut $wanted"; fi

  if [ "$SYSTEM" = mac ]; then
    if [ "$(sysctl -n kern.hv_support 2> /dev/null || echo 0)" = 1 ]; then ok "virtualisation"; else
      missing "virtualisation indisponible sur ce Mac"; fi
  elif [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ok "virtualisation (/dev/kvm)"
  elif [ -e /dev/kvm ]; then
    missing "/dev/kvm interdit à votre compte" "sudo usermod -aG kvm \$USER, puis fermer et rouvrir la session (WSL : wsl --shutdown)"
  elif [ -n "$wsl" ]; then
    missing "/dev/kvm absent : virtualisation imbriquée indisponible" \
      "Windows 11 nécessaire ; dans %UserProfile%\\.wslconfig : [wsl2] puis nestedVirtualization=true ; ensuite wsl --shutdown"
  else missing "/dev/kvm absent" "activer la virtualisation (Intel VT-x ou AMD-V) dans le BIOS"; fi

  if ! docker compose version > /dev/null 2>&1; then
    missing "Docker avec « docker compose » absent" "installation : docs/LOCAL_EMULATOR.md, § 2"
  elif ! docker info > /dev/null 2>&1; then
    missing "Docker est installé mais ne répond pas" \
      "démarrer Docker ; sous Linux, votre compte doit être dans le groupe docker (sudo usermod -aG docker \$USER)"
  else ok "Docker"; fi

  need git git git
  need curl curl curl
  need unzip unzip unzip
  need python3 python3 python
  need tor tor tor
  need protoc protobuf-compiler protobuf
  if [ "$SYSTEM" = mac ]; then
    if xcode-select -p > /dev/null 2>&1; then ok "outils de compilation"; else missing "outils de compilation absents" "xcode-select --install"; fi
  else
    need cc build-essential ""
    need make build-essential ""
    need perl perl ""
  fi
  if java -version 2>&1 | grep -q 'version "21'; then ok "Java 21"; else
    if [ "$SYSTEM" = mac ]; then
      missing "Java 21 absent" "brew install openjdk@21" "puis : export PATH=\"\$(brew --prefix openjdk@21)/bin:\$PATH\""
    else missing "Java 21 absent" "sudo apt-get install -y openjdk-21-jdk-headless"; fi
  fi
  if command -v rustup > /dev/null 2>&1; then ok "rustup"; else missing "rustup absent" "installation : https://rustup.rs"; fi

  if [ "$MISSING" -gt 0 ]; then
    say "Il manque $MISSING élément(s) ci-dessus. Rien n'a été installé."
    exit 1
  fi
}

fetch() { # url sha256 destination
  local got
  curl -fsSL --retry 3 -o "$3" "$1"
  if command -v sha256sum > /dev/null 2>&1; then got=$(sha256sum "$3"); else got=$(shasum -a 256 "$3"); fi
  if [ "${got%% *}" != "$2" ]; then rm -f "$3"; say "Empreinte inattendue, fichier refusé : $1"; exit 1; fi
}

install() {
  local tmp manager component libs
  mkdir -p "$DEV" "$SDK"
  tmp=$(mktemp -d "$DEV/telechargement.XXXXXX")
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT

  manager="$SDK/cmdline-tools/latest/bin/sdkmanager"
  if [ ! -x "$manager" ]; then
    say "Téléchargement des outils Android…"
    fetch "https://dl.google.com/android/repository/commandlinetools-$TOOLS-${TOOLS_BUILD}_latest.zip" "$TOOLS_SHA" "$tmp/outils.zip"
    unzip -q "$tmp/outils.zip" -d "$tmp"
    mkdir -p "$SDK/cmdline-tools"
    mv "$tmp/cmdline-tools" "$SDK/cmdline-tools/latest"
  fi
  if [ ! -x "$DEV/gradle-$GRADLE_VERSION/bin/gradle" ]; then
    say "Téléchargement de Gradle $GRADLE_VERSION…"
    fetch "https://services.gradle.org/distributions/gradle-$GRADLE_VERSION-bin.zip" "$GRADLE_SHA" "$tmp/gradle.zip"
    unzip -q "$tmp/gradle.zip" -d "$tmp"
    mv "$tmp/gradle-$GRADLE_VERSION" "$DEV/"
  fi

  # Mêmes versions que la CI (.github/workflows/emulators.yml).
  set --
  for component in "platforms;android-37.0" "build-tools;37.0.0" "ndk;29.0.14206865" "platform-tools" "emulator" \
    "system-images;android-34;default;$ABI" "system-images;android-36;default;$ABI"; do
    [ -f "$SDK/$(echo "$component" | tr ';' '/')/package.xml" ] || set -- "$@" "$component"
  done
  if [ "$#" -gt 0 ]; then
    say "Installation des composants Android (plusieurs Go) : $*"
    if [ "${PM_ACCEPT_ANDROID_LICENSES:-}" = 1 ]; then
      # « yes » est interrompu quand sdkmanager a fini : seul le code de sdkmanager compte.
      yes 2> /dev/null | "$manager" --licenses > /dev/null
    else
      "$manager" --licenses >&2
    fi
    "$manager" --install "$@" >&2
  fi

  if [ "$SYSTEM" = linux ]; then
    libs=$(LD_LIBRARY_PATH="$SDK/emulator/lib64:$SDK/emulator/lib64/qt/lib" \
      ldd "$SDK/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless" | awk '/not found/ {print $1}' | sort -u | tr '\n' ' ')
    if [ -n "$libs" ]; then
      say "Bibliothèques système absentes pour l'émulateur : $libs"
      say "  sudo apt-get install -y libx11-6 libxcb1 libbsd0"
      exit 1
    fi
  fi
  rustup toolchain install >&2 # version figée par rust-toolchain.toml
  if [ "$ABI" = x86_64 ]; then rustup target add aarch64-linux-android x86_64-linux-android >&2
  else rustup target add aarch64-linux-android >&2; fi

  printf 'export ANDROID_HOME=%q\n' "$SDK"
  printf 'export PATH=%q:"$PATH"\n' "$DEV/gradle-$GRADLE_VERSION/bin"
}

case "${1:-}" in
  --check) check ;;
  --install) install ;;
  "") check; install ;;
  *) say "usage : $0 [--check|--install]"; exit 2 ;;
esac
