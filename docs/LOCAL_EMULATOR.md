# Essais sur émulateurs, sur votre ordinateur

Ce document explique comment faire tourner l'application sur deux téléphones Android simulés
(« émulateurs »), avec deux relais lancés sur votre ordinateur, et comment lancer tous les scénarios
d'essai d'une seule commande. Les mêmes scénarios tournent chaque nuit et avant chaque fusion dans
`main` sur GitHub (flux « Émulateurs », `.github/workflows/emulators.yml`).

Rien ici ne touche à un vrai téléphone ni à un vrai relais : tout reste sur votre machine, sauf le
trafic Tor (les relais locaux sont des services onion ; les émulateurs les joignent par le vrai réseau Tor).

## 1. Ce qu'il faut

| Besoin | Détail |
|---|---|
| Ordinateur | Linux x86_64 (recommandé) avec la virtualisation activée (KVM) ; 16 Go de mémoire, 30 Go de disque libres. macOS Intel et Windows (WSL 2 avec virtualisation imbriquée) fonctionnent en principe, sans avoir été essayés. Les Mac à puce Apple ne lancent pas d'image `x86_64` : voir § 7. |
| Docker | Docker Engine et `docker compose` (pour les deux relais). |
| Java | JDK 21. |
| Rust | Installé par `rustup` ; la version est figée par `rust-toolchain.toml`. |
| Outils | `git`, `python3`, `tor`, `protoc` (paquets `tor` et `protobuf-compiler` sous Debian/Ubuntu). |

Vérifier la virtualisation sous Linux : `ls -l /dev/kvm` doit afficher un fichier, et votre utilisateur
doit pouvoir l'ouvrir (`sudo usermod -aG kvm $USER`, puis fermer et rouvrir la session).

## 2. Installer les outils Android (une fois)

```bash
# 1. Outils en ligne de commande de Google (page « Command line tools only » d'Android Studio).
export ANDROID_HOME="$HOME/android-sdk"
mkdir -p "$ANDROID_HOME/cmdline-tools"
#    Décompresser l'archive téléchargée de sorte que ce fichier existe :
#    $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager

# 2. Composants (mêmes versions que la CI).
yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --install \
    "platforms;android-37.0" "build-tools;37.0.0" "ndk;29.0.14206865" "platform-tools" "emulator" \
    "system-images;android-34;default;x86_64" "system-images;android-36;default;x86_64"

# 3. Cibles Rust pour Android (téléphone arm64 et émulateur x86_64).
rustup target add aarch64-linux-android x86_64-linux-android
```

Ajoutez `export ANDROID_HOME="$HOME/android-sdk"` à votre fichier `~/.bashrc` pour ne pas le retaper.
Gradle 9.6.0 doit être dans le `PATH` (voir `docs/BUILD.md`).

Les images « default » sont celles d'AOSP : **aucun service Google**, comme sur GrapheneOS.

## 3. La commande unique

```bash
scripts/emulator-run.sh
```

Elle fait tout, dans l'ordre : construit l'application et les étapes d'essai ; démarre deux relais
`pm-relay` en service onion dans Docker ; crée (la première fois) et démarre les deux émulateurs
(A : Android 14, B : Android 17) ; attend que les deux relais soient joignables par Tor ; lance tous
les scénarios ; arrête émulateurs et relais.

Comptez **une à deux heures** pour l'ensemble : chaque message passe réellement par Tor, et le mode
Discret est lent par conception. Le premier lancement est plus long (compilation, images Docker).

Pour ne lancer que certains scénarios, donnez leurs noms :

```bash
scripts/emulator-run.sh coffres contact rapide
```

| Scénario | Ce qu'il vérifie |
|---|---|
| `coffres` | Création des deux coffres, phrase de passe, verrouillage, mauvaise phrase refusée, déverrouillage, captures d'écran bloquées (FLAG_SECURE : la capture doit être noire). |
| `contact` | A crée un lien d'invitation, B l'accepte, les deux se voient connectés. |
| `rapide` | Messages dans les deux sens par Tor, en mode Rapide. |
| `isolement` | Le processus principal n'a aucune connexion réseau ; seul le facteur en a. |
| `verrouille` | App verrouillée chez B, facteur actif : le message de A apparaît au déverrouillage. |
| `discret` | Passage en mode Discret, messages dans les deux sens. |
| `ephemere` | Messages éphémères : le message disparaît des deux côtés à l'échéance. |
| `photos` | Photo passant par le processus isolé ; photo en vue unique, illisible une seconde fois. |
| `vocal` | Message vocal enregistré, envoyé, décodé dans le processus isolé. |
| `files` | Renouvellement des files, puis messages toujours reçus. |
| `groupe` | Création d'un groupe, messages de groupe dans les deux sens. |
| `redemarrage` | Redémarrage de l'émulateur B : le facteur repart, le message envoyé pendant l'arrêt arrive. |
| `reinstallation` | B est désinstallé puis réinstallé : voir la limite n° 3 ci-dessous. |

Les scénarios s'appuient les uns sur les autres (un contact doit exister avant d'échanger) : en
choisir un seul n'a de sens qu'après `coffres contact`, avec `PM_E2E_KEEP=1` pour garder l'état.

Variables utiles :

| Variable | Effet |
|---|---|
| `PM_E2E_KEEP=1` | Laisse relais et émulateurs en marche à la fin, pour relancer un scénario. |
| `PM_E2E_SKIP_BUILD=1` | Ne reconstruit pas l'application (elle l'a déjà été). |
| `PM_E2E_OUT=dossier` | Où écrire les journaux (par défaut `e2e-out/`, ignoré par git). |

## 4. Faire les étapes à la main

```bash
PM_EMULATOR_ABI=x86_64 ANDROID_CHECKS="" scripts/android-build.sh assembleDebug assembleDebugAndroidTest
eval "$(scripts/emulator-relays.sh up)"     # affiche et exporte PM_RELAY_1 et PM_RELAY_2
scripts/emulator-start.sh                   # démarre emulator-5554 (A) et emulator-5556 (B)
scripts/emulator-e2e.sh coffres contact     # scénarios choisis
scripts/emulator-start.sh stop
scripts/emulator-relays.sh down
```

Pour **voir** l'application et la manipuler vous-même : lancez un émulateur avec une fenêtre
(`$ANDROID_HOME/emulator/emulator -avd pm-a`), installez l'APK
(`adb -s emulator-5554 install -r android/app/build/outputs/apk/debug/app-debug.apk`) et saisissez
comme relais les deux adresses affichées par `scripts/emulator-relays.sh up`.

## 5. Quand un scénario échoue

Le script s'arrête au premier échec et écrit dans `e2e-out/` :

- `etapes/NNN-a-<étape>.txt` (ou `-b-`) : la sortie de chaque étape, dans l'ordre (liens d'invitation
  et adresses onion retirés) ; la dernière est celle qui a échoué, et la dernière ligne affichée par le
  script nomme le scénario ;
- `diagnostic-a/` et `diagnostic-b/` : état de chaque émulateur ;
- `reussis.txt` (si tout a réussi) : la liste des scénarios passés.

Pour refaire ce diagnostic à tout moment :

```bash
scripts/emulator-diagnose.sh emulator-5554 e2e-out/diagnostic-a
```

Le diagnostic contient : version d'Android, processus de l'application, état du service du facteur,
état du réseau, journal des plantages de l'application, une capture d'écran. **Il ne contient aucun
secret** : il ne lit ni le coffre ni le dossier de l'application ; l'application n'écrit ni message,
ni clé, ni adresse de file dans le journal du système (règle 5) ; les liens d'invitation et les
adresses onion qui apparaîtraient sont retirés ; la capture d'écran est noire dès que l'application
est au premier plan (FLAG_SECURE). Vous pouvez donc joindre ce dossier à un rapport de bogue.

Pannes courantes :

| Symptôme | Cause probable |
|---|---|
| `/dev/kvm` absent ou refusé | Virtualisation désactivée dans le BIOS, ou utilisateur hors du groupe `kvm`. |
| L'attente des relais dépasse 15 minutes | Tor est bloqué ou filtré sur votre réseau ; essayez un autre réseau. |
| Une étape réseau expire | Circuit Tor lent : relancez le scénario (`PM_E2E_KEEP=1`). Un échec répété au même endroit est un vrai défaut. |
| L'émulateur ne démarre pas | Mémoire insuffisante (chaque émulateur prend 3 Go). |

## 6. Limites de ces essais (à connaître)

1. **Pas de vrai QR code.** Un émulateur n'a pas de caméra utilisable : le texte du lien d'invitation
   est saisi à la place du scan. Le décodage du QR est couvert par des tests à part ; le scan réel est à
   faire sur téléphone (`docs/DEVICE_TESTING.md`).
2. **Le sélecteur de photos du système n'est pas piloté.** La photo d'essai est remise directement à
   l'application, puis suit le chemin réel (processus isolé, nettoyage, chiffrement, envoi).
3. **« Réinstallation chez B : envoi bloqué chez A » ne peut pas se produire tel quel.** Un B réinstallé
   est un inconnu : il n'a plus les adresses des files de A et ne peut pas lui écrire, donc A ne voit
   jamais de « changement de clé ». Le scénario vérifie ce qui arrive vraiment : les messages de A ne
   sont lus par personne, aucune alerte trompeuse n'apparaît, et B revenu par une nouvelle invitation
   est un **nouveau contact non vérifié**, distinct de l'ancien. Le blocage de l'envoi quand une clé
   change est vérifié ailleurs (tests du cœur et du relais hostile, règle C9).
4. **Micro simulé.** L'émulateur tourne sans son : le message vocal enregistre du silence. La chaîne
   (enregistrement, envoi, décodage isolé) est essayée, pas la qualité du son.
5. **Un émulateur n'est pas un téléphone.** Économie de batterie des constructeurs, StrongBox, réseau
   mobile : à essayer sur tablette puis sur Pixel (`docs/OWNER_CHECKLIST.md`).
6. **Images « default » rootables.** Les scripts utilisent `adb root` pour inspecter les connexions
   réseau de chaque processus ; cela n'existe pas sur un téléphone de série.

7. **Code d'écran jetable.** Les scripts définissent le code `1234` sur les deux émulateurs : jusqu'à
   Android 14, le coffre ne peut pas être créé sans verrouillage d'écran (l'application le dit, et la
   première étape le vérifie sur l'émulateur API 34 avant de définir le code). Après le redémarrage, le
   script saisit ce code : le facteur ne repart qu'après le premier déverrouillage, comme sur un téléphone.

8. **Android 17 (API 37) remplacé par Android 16 (API 36) sur le second émulateur.** Avec l'image
   `android-37.0` et l'émulateur 37.3.10, le système Android lui-même plante pendant les essais
   (`system_server`, fil `TaskSnapshotPer`, assertion `hasReadColorBufferDma` du pilote graphique de
   l'émulateur ; exécution 50672793301). C'est un défaut de l'image d'émulateur, sans rapport avec
   l'application, et sans réglage qui l'évite. Pour réessayer quand Google aura corrigé l'image :
   `PM_EMU_IMAGE_B="system-images;android-37.0;default;x86_64" scripts/emulator-run.sh`. L'application
   reste compilée pour l'API 37 ; l'image `android-37.2` n'a pas encore été essayée. L'essai sur Android 17 réel se fera sur le Pixel.

## 7. Mac à puce Apple

Les images `x86_64` n'y démarrent pas. Remplacez les images par leurs versions `arm64-v8a`
(`PM_EMU_IMAGE_A="system-images;android-34;default;arm64-v8a"`, de même pour B) et construisez sans
`PM_EMULATOR_ABI` (la bibliothèque arm64 du téléphone convient). Cette configuration n'a pas été essayée.
