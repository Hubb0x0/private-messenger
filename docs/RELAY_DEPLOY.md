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

### Estimation chiffrée pour 10, 100 et 1 000 utilisateurs en « Discret »

Hypothèses : 5 conversations par personne, tout le monde en Discret, relais loués chez les hébergeurs du
§ 9 (≈ 12 € par mois et par relais de 2 Go en moyenne), trafic mesuré ci-dessus. Deux limites comptent :
le **trafic** et le **nombre de connexions simultanées** qu'un relais accepte (16 384 par défaut depuis la correction de RT-21 ; les chiffres
de ce tableau ont été calculés avec l'ancienne valeur de 1 024,
`max_connections` ; l'application garde une connexion par file, soit au plus 10 par personne, réparties
sur les relais). La seconde limite est atteinte bien avant la première.

| Utilisateurs | Trafic total par mois | Connexions simultanées (au plus) | Relais conseillés | Coût mensuel |
|---|---|---|---|---|
| 10 | ≈ 40 Gio | ≈ 100 | 2 (le minimum du mode Discret) | **≈ 24 €** |
| 100 | ≈ 380 Gio | ≈ 1 000 | 3 (≈ 330 connexions chacun) | **≈ 36 €** |
| 1 000 | ≈ 3,8 Tio | ≈ 10 000 | 12 avec le réglage par défaut (≈ 830 connexions chacun) | **≈ 145 €** |

- Le nombre de connexions est un **majorant** (toutes les files ouvertes en même temps) ; l'usage réel
  n'a pas été mesuré à cette échelle, et aucun essai de charge n'a été fait au-delà de quelques dizaines
  de clients. Avant 100 utilisateurs réels, un essai de charge est nécessaire.
- Pour 1 000 utilisateurs, relever `max_connections` (par exemple 4 096 : environ 64 Mio de tampons)
  ramènerait le besoin à 4 relais (≈ 50 € par mois, ≈ 0,95 Tio chacun). Ce réglage n'a pas été essayé, et
  la capacité d'un seul service onion à tenir plusieurs milliers de circuits ouverts est inconnue.
- RT-21 est **rouvert** : des connexions muettes n'occupent plus les places (la plus ancienne cède), mais
  un attaquant qui possède une seule file peut toutes les occuper. Ne pas ouvrir un relais au public avant
  la correction. Le
  relais ne dépasse jamais la limite de descripteurs du système : avec systemd, mettre
  `LimitNOFILE=32768` ; avec Docker, `--ulimit nofile=32768:32768`. Sans cela il se limite de lui-même
  (par exemple 960 places pour une limite de 1 024).
- Le trafic reste loin des volumes inclus (1,5 à 8 To par mois selon l'hébergeur), sauf chez ceux qui
  n'offrent que quelques centaines de Gio.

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

## 9. Où louer les serveurs : comparatif d'hébergeurs et répartition

Date de consultation des sites : **20 décembre 2026**. Les prix et conditions changent souvent : revérifiez la page citée avant de payer.
« non trouvé » = l'information n'apparaît pas sur les pages officielles consultées (ce n'est ni un oui ni un non).

**À retenir en trois lignes**

- Aucun hébergeur n'est « anonyme » par nature : la protection vient surtout du **paiement en Monero**, d'un **e-mail dédié** et de la **répartition** entre sociétés et pays différents.
- Pour 2 relais, compter **environ 24 à 35 € par mois** au total ; pour 4 relais, **environ 55 à 65 € par mois**.
- Ce guide demande **2 Go de mémoire au minimum** (4 Go conseillés). Les offres à 1 Go sont indiquées pour information mais risquent d'être trop justes pour l'installation.

### 9.1 Tableau comparatif

| Hébergeur (société) | Pays des serveurs | Paiement | Données à l'inscription | Journaux et demandes légales | Prix mensuel (plus petit VPS adapté) | Trafic inclus | Tor | IPv4 / IPv6 |
|---|---|---|---|---|---|---|---|---|
| **Njalla** (njalla.srl, Costa Rica) | Suède (« lieux secrets ») | Monero, Bitcoin, Litecoin, Ethereum, PayPal | E-mail **ou** adresse XMPP + mot de passe, rien d'autre | Dit ne pas livrer les données « facilement » mais aider si la demande officielle est fondée en droit ; rapport de transparence / canary : non trouvé | **15 €** (1 cœur, 1,5 Go) ; 30 € (3 Go) | 1,5 To | non trouvé (« tout ce qui ne viole pas la loi locale ») ; analyse de réseaux interdite | 1 IPv4 + 1 IPv6 |
| **1984 Hosting** (1984 ehf., Islande) | Islande | Carte, PayPal, Bitcoin, Monero (crypto refusée si vous semblez être en Islande) | Formulaire : e-mail + mot de passe (téléphone facultatif) ; les conditions prévoient aussi nom et données de paiement | Ne divulgue rien sauf loi ou décision de justice ; droit islandais ; rapport / canary : non trouvé | **17,44 €** (1 CPU, 2 Go) ; 8,72 € (1 Go) | 2 To (1 To pour 1 Go) | non trouvé | non trouvé |
| **FlokiNET** (FlokiNET ehf., Islande) | Roumanie, Islande, Finlande, Pays-Bas | Monero, Bitcoin et autres cryptos, **espèces par courrier**, carte (Stripe), PayPal, virement, Paysafecard | « Aucune information personnelle exigée » ; le nom n'est enregistré que si vous le donnez | Les données d'un serveur ne sont remises que sur décision de justice **du pays où il se trouve** ; le site web journalise les IP des visiteurs ; canary : non trouvé | **14,99 €** en Roumanie (2 Go) ; 16,90 € Pays-Bas ; 17,49 € Finlande ; 19,99 € Islande. 1 Go : 7,99 à 10,99 €. Frais d'installation de 5 € affichés en boutique | 6 To en Roumanie (2 Go) ; 2 To en Islande | **Autorisé**, y compris nœuds de sortie ; l'hébergeur fait lui-même tourner des relais Tor | 1 IPv4 + /64 IPv6 |
| **OrangeWebsite** (IceNetworks Ltd.) | Islande | PayPal, Bitcoin, Monero, Litecoin, Ethereum (via BitPay / CoinPayments), **espèces par courrier** | E-mail valide seulement (selon la FAQ) | « Aucune information aux autorités étrangères » ; remise uniquement sur décision de justice islandaise valide ; canary : non trouvé | **45,90 €** (2 Go) ; 29,90 € (1 Go). Remises pour engagement long | 300 Go (200 Go pour 1 Go) — faible | non trouvé | 1 IPv4 ; IPv6 non trouvé |
| **Privex** (Privex Inc., Belize) | Suède, Pays-Bas, États-Unis (VPS) ; Allemagne, Finlande (dédiés) | **Cryptomonnaies uniquement** (Monero, Bitcoin, Litecoin, etc.) ; aucun paiement classique | E-mail et un nom (pseudonyme accepté) | Journaux d'accès du site supprimés après 14 jours ; n'obéit qu'à la justice du Belize ou du pays du serveur ; canary : non trouvé | **10 $** en Suède (2 Go, SSD) ; 7,49 $ (1 Go) | 100 Mbit/s « usage raisonnable » ; volume en To non trouvé | Relais non-sortie **autorisés partout** (prévenir pour un VPS) ; sortie seulement en Suède, sur autorisation | IPv4 + IPv6 |
| **IncogNET** (Incog NET LLC, États-Unis) | Suède, Pays-Bas, Bulgarie, États-Unis | Monero, Bitcoin, Litecoin (préférés), PayPal, carte / SEPA (Stripe) | **E-mail seul** (redirection d'e-mail acceptée) ; ni nom ni téléphone | Warrant canary signé, mais **dernière mise à jour le 3 août 2025** (plus d'un an) : « rien à signaler » | **12 $** (1 vCPU, 2 Go) ; 7,60 $ (1 Go, facturé au trimestre). Stock limité selon le lieu | 8 To (6 To pour 1 Go) | **Soutien affiché** à Tor, I2P ; outil de configuration de relais sur le site | 1 IPv4 + /64 IPv6 |
| **BuyVM** (Frantech Solutions, Canada) | États-Unis ; en Europe : Luxembourg selon le site, **Suisse selon la boutique** | PayPal (compte vérifié), carte, cryptomonnaies via CoinPayments, Alipay | Les coordonnées du compte « doivent correspondre au moyen de paiement » : identité de fait | Données remises aux forces de l'ordre uniquement sur décision de justice | Site : 7 $ (2 Go), 3,50 $ (1 Go). **Boutique : 10 $ et 5 $, stock à 0** le jour de la consultation | Illimité (1 Gbit/s) | **Autorisé par écrit** : relais, ponts et sortie | 1 IPv4 + /48 IPv6 |
| **Cockbox** | Roumanie (Moldavie : épuisé) | Bitcoin, Monero | E-mail | Ne regarde pas le contenu du serveur « sauf contrainte, par exemple une décision légale » ; canary : non trouvé | **15 $** (1 vCPU, 2 Go, 60 Go) | « Usage raisonnable » | **Autorisé**, y compris relais de sortie | non trouvé |
| **Servers.guru** (Moula World LLC, droit du Nouveau-Mexique, États-Unis) | Pays-Bas, Finlande (en rupture), Canada, Singapour | Carte, PayPal, Bitcoin, Monero, Litecoin, autres | E-mail seul si paiement en crypto | Signale aux autorités les infractions pénales constatées ; canary : non trouvé | **4,99 €** (1 vCPU, 2 Go, 20 Go) | 20 To sortants | non trouvé | 1 IPv4 ; IPv6 non trouvé |
| **Bahnhof** (Suède) | Suède | non trouvé | non trouvé | non trouvé | **Pas d'offre VPS grand public trouvée** (colocation et offres entreprises seulement) | — | — | — |

#### Sources (pages officielles, consultées le 2026-12-20)

- Njalla : https://njal.la/servers/ · https://njal.la/pricing/ · https://njal.la/faq/ · https://njal.la/about/ · https://njal.la/tos/ · https://njal.la/signup/
- 1984 Hosting : https://1984.hosting/product/pricelist/ · https://1984.hosting/faq/ · https://1984.hosting/tos/ · https://1984.hosting/signup/
- FlokiNET : https://flokinet.is/vps · https://flokinet.is/about · https://flokinet.is/payment-methods · https://flokinet.is/privacy-policy · boutique https://billing.flokinet.is/ (pages VPS par pays et « AUP »)
- OrangeWebsite : https://orangewebsite.com/hosting/vps · https://orangewebsite.com/pages/faq · https://orangewebsite.com/docs/privacy-policy.php · https://orangewebsite.com/company/bitcoin-crypto-currency
- Privex : https://pay.privex.io/order/ · https://pay.privex.io/order/choose-server-nojs · https://www.privex.io/faq/ · https://www.privex.io/tor-exit-policy/ · https://www.privex.io/privacy/
- IncogNET : https://incognet.io/kvm-vps · https://incognet.io/ · https://incognet.io/warrant-canary · https://incognet.io/legalstuff
- BuyVM : https://buyvm.net/kvm-dedicated-server-slices/ · https://buyvm.net/acceptable-use-policy/ · https://buyvm.net/terms-of-service/ · https://buyvm.net/privacy-policy/ · boutique https://my.frantech.ca/cart.php
- Cockbox : https://cockbox.org/ · https://cockbox.org/tos · https://cockbox.org/privacy
- Servers.guru : https://servers.guru/anonymous-vps/ · https://servers.guru/terms-conditions/ · https://help.servers.guru/ (articles « reseller », « locations », « crypto »)
- Bahnhof : https://www.bahnhof.se/foretag/

#### Remarques de lecture

- **Écart BuyVM** : le site vitrine et la boutique ne donnent ni le même prix ni le même pays européen. Seule la boutique fait foi au moment de commander.
- **FlokiNET et 1984** sont deux sociétés islandaises : deux hébergeurs différents, mais un même droit pour la société.
- **Servers.guru** dit avoir commencé comme revendeur de Hetzner et héberger aujourd'hui ses VPS néerlandais chez des tiers (airnode.nl / Royale Hosting). Le vrai « propriétaire du bâtiment » n'est donc pas la société qui facture.
- **Cockbox** : conditions très courtes, service « au mieux », sans garantie de disponibilité.
- **Conversion** : les totaux ci-dessous supposent 1 $ ≈ 0,90 € (taux non vérifié, à recalculer).

### 9.2 Limites honnêtes

**Un hébergeur « confidentialité » reste un tiers qui a la machine entre les mains.**

- Il peut copier le disque, prendre une image de la mémoire vive, ou observer la machine pendant qu'elle tourne, de lui-même ou sur ordre d'un juge. Chiffrer le disque d'un VPS ne protège pas contre lui : FlokiNET écrit lui-même que la clé peut en théorie être extraite d'une machine virtuelle en marche.
- Ce qui limite les dégâts ici, c'est la conception du relais : il ne garde que des blobs chiffrés, en mémoire, sans journal. Un hébergeur curieux obtient des données illisibles et, au pire, la clé privée de l'adresse `.onion` (il pourrait alors se faire passer pour le relais, pas lire les messages).
- Les promesses (« pas de journaux », « pas de coopération ») sont des déclarations commerciales, invérifiables de l'extérieur. Toutes les politiques lues prévoient d'obéir à une décision de justice locale.

**Ce que le service onion cache.**

- L'adresse IP du relais aux utilisateurs et aux curieux : personne ne peut, à partir de l'adresse `.onion`, savoir chez quel hébergeur ni dans quel pays il se trouve.
- L'adresse IP des utilisateurs au relais et à l'hébergeur.
- Aucun port n'est ouvert : le serveur n'apparaît pas dans les balayages d'Internet.

**Ce qu'il ne cache pas.**

- L'hébergeur voit que la machine **parle au réseau Tor**, en permanence, avec des volumes et des horaires. Il peut en déduire qu'elle héberge un service onion.
- L'hébergeur connaît **le payeur** : e-mail, adresse IP de connexion au compte, trace du paiement. Carte, PayPal et virement mènent à l'identité ; Bitcoin est traçable ; Monero et les espèces par courrier sont les seuls moyens peu reliables.
- Un adversaire qui observe à la fois le réseau de l'hébergeur et celui d'un utilisateur peut tenter des corrélations de trafic. Tor ne protège pas contre un observateur global.
- Si l'adresse `.onion` est publiée avec le projet, le lien « ce relais appartient à ce projet » est public ; seul l'emplacement reste caché.

**Cas publics documentés.**

- **cock.li** (service d'e-mail du même exploitant que Cockbox, d'après la presse) : un disque dur a été saisi en décembre 2015 par le parquet allemand chez son hébergeur en Allemagne, après un courriel de menace ; le service a ensuite déménagé. Source : Ars Technica, https://arstechnica.com/civis/threads/cock-li-server-seized-again-by-german-prosecutor-service-moves-to-iceland.1305141/
- **Njalla** : écrit lui-même qu'il « aidera » si une demande officielle est fondée en droit (https://njal.la/about/). TorrentFreak a rapporté la mise hors ligne de noms de domaine après une procédure (article « Njalla Takes 'Pirate' Site Domains Offline Following Legal… » ; adresse exacte non récupérée).
- **Exemple général** : en juillet 2020, la justice allemande a saisi, à la demande des États-Unis, le serveur qui hébergeait les fichiers « BlueLeaks ». Source : https://www.zdnet.com/article/german-authorities-seize-blueleaks-server-that-hosted-data-on-us-cops/
- **FlokiNET, 1984, OrangeWebsite, Privex, IncogNET, BuyVM, Servers.guru** : aucun cas de saisie ou de coopération trouvé dans une source fiable lors de cette recherche. Cela ne prouve pas qu'il n'y en a pas eu.

### 9.3 Comment répartir les relais

**Règles pratiques (2 à 4 relais).**

1. **Un hébergeur par relais**, jamais deux relais chez le même.
2. **Sociétés mères distinctes** : vérifier qui facture et où la société est enregistrée (exemple : FlokiNET et 1984 sont toutes deux islandaises).
3. **Pays des serveurs distincts**, et si possible hors d'une même alliance de renseignement. Repères (listes informelles) : États-Unis et Canada = « Five Eyes » ; Pays-Bas = « Nine Eyes » ; Suède et Allemagne = « Fourteen Eyes » ; Islande, Roumanie, Finlande, Bulgarie, Suisse, Moldavie = hors de ces listes.
4. **Réseaux distincts** (« systèmes autonomes ») : deux marques peuvent louer la même salle. À vérifier après l'achat en cherchant l'adresse IP du serveur sur https://bgp.tools : le nom du réseau doit différer d'un relais à l'autre.
5. **Paiements non reliés** : Monero, depuis un portefeuille différent par hébergeur, à des dates différentes ; ou espèces par courrier (FlokiNET, OrangeWebsite), sans adresse de retour personnelle.
6. **Un compte et un e-mail par hébergeur**, créés uniquement pour cela, sans nom ni pseudonyme réutilisé, avec des mots de passe différents.
7. **Administration par Tor uniquement** : inscription, paiement, console web et SSH toujours via le Navigateur Tor ou Tor, jamais depuis la connexion du domicile. Njalla, Privex et Servers.guru publient une adresse `.onion` pour leur site.
8. **Aucun relais à domicile**, et ne pas réutiliser un hébergeur où le propriétaire a déjà un compte à son nom.
9. Prendre **2 Go de mémoire au minimum**, Debian 13 ou Ubuntu 24.04, et payer au mois au début (pas d'engagement d'un an avant d'avoir testé).

**Exemple A — 2 relais (environ 24 € par mois).**

| Relais | Hébergeur | Pays du serveur | Société | Offre | Prix |
|---|---|---|---|---|---|
| 1 | FlokiNET | Roumanie | Islande | VPS II, 2 Go | 14,99 € |
| 2 | Privex | Suède | Belize | V2-SE-SSD, 2 Go | 10 $ (≈ 9 €) |

Total : **≈ 24 € par mois**, plus 5 € de frais d'installation FlokiNET la première fois. Les deux acceptent Monero et autorisent explicitement Tor. Variante plus « nordique » : remplacer FlokiNET par 1984 en Islande (17,44 €), soit ≈ 26,50 € ; variante prudente si la Suède est exclue : IncogNET en Bulgarie (12 $) à la place de Privex, soit ≈ 26 €.

**Exemple B — 4 relais (environ 58 € par mois).**

| Relais | Hébergeur | Pays du serveur | Société | Offre | Prix |
|---|---|---|---|---|---|
| 1 | FlokiNET | Roumanie | Islande | VPS II, 2 Go | 14,99 € |
| 2 | Privex | Suède | Belize | V2-SE-SSD, 2 Go | 10 $ (≈ 9 €) |
| 3 | 1984 Hosting | Islande | Islande | VPS #2, 2 Go | 17,44 € |
| 4 | Njalla | Suède | Costa Rica | VPS 15, 1,5 Go | 15 € |

Total : **≈ 56,50 € par mois**. Défauts assumés : deux serveurs en Suède (Privex et Njalla) et deux sociétés islandaises. Pour quatre pays distincts, remplacer Njalla par **IncogNET en Bulgarie** (12 $ ≈ 11 €, total ≈ 52,50 €) ou par **Servers.guru aux Pays-Bas** (4,99 €, total ≈ 46,50 €, moins de garanties et société américaine). Njalla n'offre que 1,5 Go : à réserver à un relais déjà testé ailleurs.

**Vérifications à faire juste avant de payer (5 minutes par hébergeur).**

- Rouvrir la page de prix : le tarif, le stock et le pays sont-ils ceux du tableau ?
- Écrire au support, depuis l'e-mail dédié, une seule question : « un service onion Tor sans port entrant est-il autorisé ? » pour les lignes marquées « non trouvé » (Njalla, 1984, OrangeWebsite, Servers.guru).
- Vérifier que l'offre propose bien Debian 13 ou Ubuntu 24.04 et un champ « cloud-init » ou « user data » ; sinon, l'installation sans commande décrite dans le guide ne fonctionnera pas telle quelle (non vérifié pour chaque hébergeur).
- Vérifier que la mémoire est d'au moins 2 Go et que l'offre comprend une adresse IPv4 (Privex vend aussi des VPS « IPv6 seulement », à éviter pour Tor).
- Noter la date de renouvellement : un serveur impayé est supprimé en quelques jours (5 à 15 jours selon les hébergeurs lus).
- Après la mise en route, contrôler le nom du réseau de chaque serveur (règle 4) et garder une copie hors ligne de l'adresse `.onion`.

### 9.4 Trois questions pour le propriétaire

1. **Budget** : quel plafond mensuel pour l'ensemble des relais — autour de 25 € (2 relais), autour de 55 € (4 relais), ou davantage — et accepte-t-il de payer plusieurs mois d'avance ?
2. **Moyen de paiement** : peut-il obtenir et utiliser du **Monero** sans lien avec son identité (ce qui ouvre tous les hébergeurs du tableau), ou faut-il se limiter aux espèces par courrier (FlokiNET, OrangeWebsite), voire accepter une carte en renonçant à l'anonymat du payeur ?
3. **Pays exclus** : quels pays ou alliances refuse-t-il pour les serveurs **et** pour les sociétés (par exemple : États-Unis et Canada, Suède, toute l'Union européenne, son propre pays de résidence) ?
