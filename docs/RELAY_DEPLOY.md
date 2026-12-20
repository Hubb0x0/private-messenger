# Installer un relais depuis un téléphone

Ce guide permet de mettre en ligne un relais `pm-relay` **sans ordinateur et sans taper de commande** :
on loue un petit serveur, on colle un texte dans le formulaire de création, et le serveur s'installe seul.
Le relais n'est joignable que par son adresse `.onion` (Tor) : il n'a aucun port ouvert sur Internet.

Ce que fait l'installation (fichier `relay/cloud-init.yaml`, script `scripts/relay-host-setup.sh`, testés
en CI sur une machine neuve à chaque modification) :

- installe Docker, puis construit et démarre le relais et son démon Tor (`relay/compose.yml`) ;
- pare-feu : **tout** le trafic entrant est refusé ; SSH n'est ouvert que si vous avez fourni une clé ;
- mises à jour de sécurité automatiques du système ; conteneur Tor reconstruit chaque semaine ;
- aucun journal sur le disque (journal système en mémoire, 16 Mio ; aucun journal des conteneurs) ; le
  relais lui-même n'écrit rien et ne voit jamais d'adresse IP (il ne reçoit que des connexions Tor) ;
- affiche l'adresse `.onion` du relais sur la console du serveur.

## 1. Avant de commencer

- **Deux relais chez deux hébergeurs différents** sont recommandés (par exemple un chez Hetzner, un chez
  OVH) : l'application place alors les deux sens d'une conversation sur des relais différents, et aucun
  hébergeur ne peut relier seul les deux correspondants (`docs/REDTEAM.md`, RT-17). Faites ce guide une
  fois par relais.
- Serveur conseillé : le plus petit modèle avec **4 Gio de mémoire** (2 Gio suffisent, l'installation
  ajoute alors un fichier d'échange et dure plus longtemps), système **Debian 13** ou **Ubuntu 24.04**.
- L'hébergeur connaît votre identité de client et l'adresse IP du serveur. Il ne voit ni les messages
  (chiffrés de bout en bout), ni qui s'y connecte (tout passe par Tor). Il peut en revanche lire le disque
  et la mémoire du serveur : voir « Limites » à la fin.

## 2. Préparer le texte à coller

Ouvrez `relay/cloud-init.yaml` dans le dépôt (sur GitHub, bouton « Raw »), copiez **tout** le texte, et
changez seulement ces lignes :

| Ligne | Quoi mettre |
|---|---|
| `PM_REF` | Le commit à installer : les 40 caractères affichés par GitHub pour la version choisie (page « Commits », bouton « copier l'identifiant complet »). Le serveur vérifie qu'il a bien reçu ce commit. |
| `PM_TOKEN` | Seulement tant que le dépôt est privé : un jeton GitHub « fine-grained », accès **lecture seule** au contenu de ce seul dépôt, expiration 7 jours (GitHub, Settings, Developer settings, Personal access tokens). Révoquez-le dès que le relais est prêt. Dépôt public : laisser vide. |
| `PM_REBOOT_DAY` | Jour du mois où le serveur a le droit de redémarrer. Premier relais : `1`. Second relais : `15`. |
| `PM_ONION_KEY` | Laisser vide (sert à recréer un relais à la même adresse, voir § 6). |

## 3. Créer le serveur

Dans l'espace client de l'hébergeur (navigateur du téléphone) :

1. Créez un serveur (Hetzner : « Add Server » ; OVH : « VPS »), image **Debian 13** ou **Ubuntu 24.04**.
2. Cherchez le champ **« Cloud config »**, **« cloud-init »**, **« User data »** ou **« Script de
   post-installation »** et collez-y le texte préparé.
3. Clé SSH : **facultative**.
   - Sans clé : SSH est coupé, le serveur n'a aucun port ouvert. Vous lirez l'adresse du relais sur la
     console de l'hébergeur (§ 4) et la recopierez à la main. C'est le plus sûr.
   - Avec clé : créez une clé dans une application SSH (par exemple ConnectBot, libre, sur F-Droid),
     collez sa partie **publique** dans le champ « SSH key » de l'hébergeur. SSH reste ouvert, par clé
     uniquement, sans mot de passe. Vous pourrez copier-coller l'adresse, sauvegarder la clé du relais
     et le mettre à jour (§ 6).
4. Validez. L'installation dure **10 à 20 minutes** (le relais est compilé sur le serveur).

## 4. Récupérer l'adresse du relais

- **Sans SSH** : ouvrez la **console** du serveur dans l'espace client (Hetzner : icône « Console » ;
  OVH : « KVM »). L'écran affiche « Installation du relais en cours », puis :

  ```
  === Relais pm-relay ===
  Relais prêt. Adresse à saisir dans l'application (Réglages, Relais) :
    abcd…xyz.onion:5223
  Les 56 caractères avant « .onion », par groupes de 4 :
    abcd efgh …
  ```

  Recopiez l'adresse (56 caractères, lettres minuscules et chiffres 2 à 7, puis `.onion:5223`). Il n'y a
  rien à saisir dans cette console. Si l'écran reste noir, appuyez sur Entrée pour le rafraîchir.
- **Avec SSH** : connectez-vous (utilisateur `root`, ou `ubuntu`/`debian` chez OVH) ; l'adresse s'affiche
  avec la commande `sudo pm-relay-address`, et vous pouvez la copier.

Si l'écran affiche « ÉCHEC », supprimez le serveur et recommencez en vérifiant `PM_REF` et `PM_TOKEN`
(cause la plus fréquente : jeton expiré ou commit mal recopié).

## 5. Ajouter le relais dans l'application

Réglages, Relais : saisissez l'adresse `….onion:5223` du premier relais, puis celle du second dans
« Autre relais ». Vos correspondants font de même avec leurs propres relais ou les vôtres : une adresse
de relais n'est pas un secret, mais ne la publiez pas inutilement. Les conversations existantes passent
sur les nouveaux relais avec « Renouveler toutes mes files ».

## 6. Vie du relais

**Mises à jour automatiques.** Le système installe seul ses correctifs de sécurité chaque jour ; le
conteneur Tor est reconstruit chaque semaine. Rien à faire.

**Redémarrages.** Le relais garde les files et les messages en attente **en mémoire seulement** : c'est
voulu (rien d'exploitable sur le disque d'un serveur saisi éteint), mais un redémarrage les efface.
Les applications recréent leurs files à leur prochaine ouverture, à condition que l'autre sens de la
conversation — sur l'autre relais — soit resté en place. C'est pourquoi :

- le serveur ne redémarre de lui-même qu'**une fois par mois au plus**, le jour `PM_REBOOT_DAY`, et
  seulement si une mise à jour le demande ;
- les deux relais doivent avoir des jours éloignés (1 et 15) ;
- ne redémarrez jamais les deux relais dans la même semaine ;
- une personne qui n'ouvre pas l'application pendant plus de deux semaines peut perdre des
  conversations si les deux relais ont redémarré entre-temps (il faut alors une nouvelle invitation).
  Avec un seul relais, chaque redémarrage coupe toutes les conversations : deux relais sont nécessaires
  en pratique.

**Mettre à jour le relais lui-même** (nouvelle version du projet) :

- avec SSH : `sudo pm-relay-update <commit de 40 caractères> --oui` (le relais redémarre : mêmes
  précautions que ci-dessus, un relais à la fois, à deux semaines d'écart) ;
- sans SSH : créez un nouveau serveur avec le nouveau `PM_REF`, ajoutez sa nouvelle adresse dans
  l'application, « Renouveler toutes mes files », attendez deux semaines, puis supprimez l'ancien serveur.

**Sauvegarder la clé du relais (facultatif, SSH nécessaire).** `sudo pm-relay-backup` affiche une ligne
de texte : c'est la clé de l'adresse `.onion`. Collée dans `PM_ONION_KEY` à la création d'un nouveau
serveur, elle redonne la **même adresse**. C'est un secret : qui la détient peut se faire passer pour
votre relais (il ne pourra toujours pas lire les messages). Gardez-la dans un gestionnaire de mots de
passe, ou ne la sauvegardez pas : perdre un relais oblige seulement à en déclarer un nouveau dans
l'application.

**Détruire un relais proprement.**

1. Dans l'application : retirez son adresse des Réglages, puis « Renouveler toutes mes files » ;
   prévenez vos correspondants s'ils l'utilisent.
2. Attendez deux semaines (durée de vie maximale d'un message en attente).
3. Avec SSH : `sudo pm-relay-destroy --oui` (efface conteneurs et clé). Puis, dans tous les cas,
   **supprimez le serveur** dans l'espace client de l'hébergeur, ainsi que ses sauvegardes et instantanés
   s'il y en a.

## 7. Coût et trafic

Serveur : le plus petit modèle convient jusqu'à plusieurs centaines d'utilisateurs, soit **environ 4 à
8 € par mois et par relais** selon l'hébergeur (prix à vérifier sur leur site), donc 8 à 16 € pour deux.
Mémoire : au plus environ 800 Mio de messages en attente (50 000 blobs de 16 Kio, `relay.example.toml`).

Trafic mensuel **par relais**, avec deux relais, 5 conversations par personne, mesuré par
`courier/tests/cost.rs` (protocole v2) et majoré de 10 % pour Tor :

| Utilisateurs | Tous en « Discret » | Tous en « Équilibré » |
|---|---|---|
| 10 | ≈ 20 Gio | ≈ 95 Gio |
| 100 | ≈ 190 Gio | ≈ 950 Gio |
| 1 000 | ≈ 1,9 Tio | ≈ 9,4 Tio |

Règle : utilisateurs × conversations × (23 Mio en Discret, 117 en Équilibré, 94 en Rapide) × 30 jours,
divisé par le nombre de relais. Ce trafic existe même sans message : c'est le rythme régulier qui cache
les vrais envois. Vérifiez le volume inclus dans l'offre (souvent 20 To chez Hetzner, illimité à débit
réduit chez d'autres) : au-delà de quelques centaines d'utilisateurs en « Équilibré », ajoutez des relais.

## 8. Limites à connaître

- L'hébergeur (ou qui le contraint) peut lire la mémoire du serveur : il y trouve des messages chiffrés
  de bout en bout, des identifiants de file aléatoires et la clé de l'adresse `.onion`. Il ne peut pas
  lire les messages ; il peut observer le rythme des files et couper ou imiter le relais. D'où deux
  relais chez deux hébergeurs.
- Le texte cloud-init reste lisible par l'hébergeur : le jeton GitHub qu'il contient doit être en lecture
  seule, limité à ce dépôt, de courte durée, et révoqué après l'installation.
- Avec SSH activé, vos propres connexions d'administration se font depuis votre adresse IP : passez par
  un VPN ou Tor (Orbot) si vous ne voulez pas que l'hébergeur du relais la voie. Aucun registre de
  connexion n'est conservé sur le serveur.
- Recopier 56 caractères à la main est fastidieux ; une erreur donne une adresse qui ne répond pas
  (l'application affiche le relais comme injoignable), jamais un autre relais.
