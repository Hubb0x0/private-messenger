# Essais sur émulateurs, sur votre ordinateur

Ce document explique comment faire tourner l'application sur deux téléphones Android simulés
(« émulateurs »), avec deux relais lancés sur votre ordinateur, et comment lancer tous les scénarios
d'essai d'une seule commande. Les mêmes scénarios sont prévus sur GitHub (flux « Émulateurs »,
`.github/workflows/emulators.yml`), arrêté depuis que GitHub Actions est désactivé sur le compte.

Rien ici ne touche à un vrai téléphone ni à un vrai relais : tout reste sur votre machine, sauf le
trafic Tor (les relais locaux sont des services onion ; les émulateurs les joignent par le vrai réseau Tor).

## 1. Ce qu'il faut

| Besoin | Linux | Windows | macOS |
|---|---|---|---|
| Système | Ubuntu 24.04 ou Debian 13, processeur Intel ou AMD | **Windows 11** avec WSL 2 et Ubuntu 24.04 (Windows 10 n'offre pas la virtualisation imbriquée) | macOS récent, puce Apple ou Intel |
| Mémoire | 16 Go | 16 Go au moins, 32 Go conseillés ; 12 Go donnés à WSL | 16 Go |
| Processeur | 4 cœurs | 4 cœurs | 4 cœurs |
| Disque libre | 40 Go | 40 Go | 40 Go |
| Virtualisation | KVM (`/dev/kvm`) | activée dans le BIOS, `nestedVirtualization` dans WSL | intégrée |
| Docker | Docker Engine et `docker compose` | Docker Desktop, relié à Ubuntu | Docker Desktop |
| Réseau | Tor non bloqué ; plusieurs Go à télécharger la première fois | idem | idem |

D'où viennent ces chiffres : chaque émulateur prend 3 Go de mémoire ; les outils Android occupent 8 Go
(mesuré), le reste du disque sert à la compilation, aux images Docker et aux émulateurs (estimé).

**Ce qui a été essayé** : sur GitHub Actions (Linux), l'application se construit, les relais et les
émulateurs démarrent et `coffres` passe ; `contact` n'y a jamais abouti de façon fiable, et **aucun des
scénarios suivants n'a encore tourné**. Windows et macOS sont préparés mais n'ont jamais été essayés. Le
premier lancement révélera donc sans doute des défauts, du script ou de l'application.

## 2. Préparer l'ordinateur (une fois)

Les outils Android et Gradle ne sont **pas** à installer : la commande du § 3 s'en charge, avec
empreintes vérifiées, dans `~/.private-messenger-dev` (à effacer d'un bloc quand vous n'en voulez plus).
Il reste à installer ceci.

### Linux (Ubuntu, Debian)

```bash
sudo apt-get install -y git curl unzip python3 tor protobuf-compiler build-essential perl \
    openjdk-21-jdk-headless libx11-6 libxcb1 libbsd0
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
sudo usermod -aG kvm $USER
```

Puis Docker Engine (<https://docs.docker.com/engine/install/>), `sudo usermod -aG docker $USER`, et fermer
puis rouvrir la session. Appartenir au groupe `docker` revient à être
administrateur de la machine : à ne faire que sur votre propre ordinateur.

### Windows 11

1. Dans PowerShell : `wsl --install -d Ubuntu-24.04`, puis redémarrer.
2. Créer le fichier `%UserProfile%\.wslconfig` :

   ```ini
   [wsl2]
   memory=12GB
   nestedVirtualization=true
   ```

   puis, dans PowerShell : `wsl --shutdown`.
3. Installer Docker Desktop ; dans ses réglages, « Resources », « WSL integration », activer Ubuntu-24.04.
4. Ouvrir Ubuntu et suivre la partie « Linux » ci-dessus, sans Docker Engine (Docker Desktop le remplace).
5. Cloner le dépôt **dans Ubuntu** (`~`), jamais sous `/mnt/c` : ce serait bien plus lent.

### macOS

```bash
xcode-select --install
brew install bash git tor protobuf python openjdk@21 rustup
echo 'export PATH="$(brew --prefix rustup)/bin:$(brew --prefix openjdk@21)/bin:$PATH"' >> ~/.zprofile
```

Puis installer et démarrer Docker Desktop, et rouvrir le terminal. Sur une puce Apple, les émulateurs
sont `arm64`, comme un vrai téléphone ; le script choisit seul.

## 3. La commande unique

Dans le dossier du dépôt, la même partout (sous Windows : dans Ubuntu) :

```bash
scripts/emulator-run.sh
```

Depuis PowerShell, sans ouvrir Ubuntu (dépôt cloné dans le dossier personnel) :

```powershell
wsl -d Ubuntu-24.04 -- bash -lc "cd ~/private-messenger && scripts/emulator-run.sh"
```

Elle fait tout, dans l'ordre : vérifie l'ordinateur et liste **tout** ce qui manque avant de rien
installer ; télécharge les outils Android (la première fois ; les licences de Google s'affichent et sont
à accepter) ; construit l'application et les étapes d'essai ; démarre deux relais `pm-relay` en service
onion dans Docker ; crée (la première fois) et démarre les deux émulateurs (A : Android 14, B :
Android 16) ; attend que les deux relais soient joignables par Tor ; lance tous les scénarios ; arrête
les émulateurs. Les relais ne sont effacés que si le script les a démarrés et que tout a réussi : sinon ils
restent pour la reprise (`scripts/emulator-relays.sh down` les efface).

Pour vérifier l'ordinateur sans rien installer : `scripts/emulator-setup.sh --check`.

Comptez **une à deux heures** pour les scénarios : chaque message passe réellement par Tor, et le mode
Discret est lent par conception. Le premier lancement est plus long (téléchargements, compilation, images
Docker). Empêchez la mise en veille pendant ce temps (sur Mac : `caffeinate -i scripts/emulator-run.sh`).

Les scripts ne touchent ni à vos autres émulateurs (un port déjà occupé arrête le script avec un message)
ni à un relais que vous hébergeriez sur le même ordinateur : les relais d'essai ont leur propre nom
(`pm-e2e-1`, `pm-e2e-2`).

**Le premier essai à faire** : un message qui passe par Tor d'un émulateur à l'autre.

```bash
PM_E2E_KEEP=1 scripts/emulator-run.sh coffres contact rapide
```

**Après une coupure ou un échec**, les résultats sont dans `e2e-out/resultats.md`, tenu à jour à chaque
scénario. Pour continuer :

```bash
scripts/emulator-run.sh --reprendre     # relance ce qui n'a pas encore réussi
scripts/emulator-run.sh --suivant       # pareil, en sautant les scénarios en échec
scripts/emulator-run.sh --continuer     # sans surveillance : passe à la suite après chaque échec
```

Les coffres et le contact ne sont refaits que si c'est nécessaire : un relais a redémarré (il a perdu ses files,
gardées en mémoire vive), l'application a changé, un émulateur a été effacé, ou le scénario précédent n'est pas allé au
bout. Si l'application a changé, tous les scénarios sont à refaire : un résultat ne vaut que pour la version essayée.

Le script **refuse de démarrer sur batterie**, s'arrête entre deux scénarios si le secteur est coupé, et prévient si
la veille est active. Sous Windows, une fois, dans PowerShell :

```powershell
powercfg /change standby-timeout-ac 0 ; powercfg /change hibernate-timeout-ac 0
```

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
| `files` | Demande de renouvellement de toutes les files, puis messages toujours reçus. L'entrée en service des nouvelles files (au déverrouillage suivant) n'est pas observée ici : DEVICE_TESTING § 16. |
| `groupe` | Création d'un groupe, messages de groupe dans les deux sens. |
| `redemarrage` | Redémarrage de l'émulateur B : le facteur repart, le message envoyé pendant l'arrêt arrive. |
| `reinstallation` | B est désinstallé puis réinstallé : voir la limite n° 3 ci-dessous. |

Les scénarios s'appuient les uns sur les autres (un contact doit exister avant d'échanger) : si vous en
choisissez un seul, `coffres` et `contact` sont lancés d'eux-mêmes quand il le faut.

Variables utiles :

| Variable | Effet |
|---|---|
| `PM_E2E_KEEP=1` | Laisse relais et émulateurs en marche à la fin, pour relancer un scénario. |
| `PM_E2E_SKIP_BUILD=1` | Ne reconstruit pas l'application (elle l'a déjà été). |
| `PM_ACCEPT_ANDROID_LICENSES=1` | Accepte les licences du SDK Android sans les afficher. |
| `PM_DEV_HOME=dossier` | Où installer les outils Android et Gradle (par défaut `~/.private-messenger-dev`). |
| `PM_EMU_WINDOW=1` | Affiche les deux émulateurs à l'écran. |
| `PM_E2E_OUT=dossier` | Où écrire les journaux (par défaut `e2e-out/`, ignoré par git). |

## 4. Faire les étapes à la main

Sur un Mac à puce Apple, retirer `PM_EMULATOR_ABI=x86_64` de la deuxième ligne.

```bash
eval "$(scripts/emulator-setup.sh)"         # ANDROID_HOME et Gradle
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
- `resultats.md` : le tableau, avec la raison de chaque échec ; `resultats.tsv` : chaque lancement ;
- `reussis.txt` : la liste des scénarios réussis avec cette version de l'application.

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
| `/dev/kvm` absent ou refusé | Virtualisation désactivée dans le BIOS, utilisateur hors du groupe `kvm`, ou, sous Windows, `.wslconfig` non pris en compte (`wsl --shutdown`). |
| « No space left on device » | Moins de 40 Go libres au départ ; sous Windows et macOS, voir aussi la limite de disque de Docker Desktop. |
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
