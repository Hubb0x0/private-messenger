# Étude — Mode hors réseau par Bluetooth ou Wi-Fi Direct (avant tout code)

Statut : codé le 2026-12-22 comme option par contact, en Bluetooth seulement, sur la branche `claude/mod-bluetooth`
(PROTOCOL §4.2 ter, RT-31, DECISIONS). Le texte qui suit est celui de l'étude, écrite avant.

Demande : une option d'urgence, désactivée par défaut, pour échanger des messages quand Internet est
coupé (inspiration : Briar et bitchat). Rien n'est codé. Cette étude dit ce que la radio expose, ce
qu'il faudrait construire, et ce que je recommande.

Ce que je n'ai pas pu vérifier ici est marqué « à vérifier » : je n'ai ni téléphone ni radio dans cet
environnement, et le comportement exact dépend de la version d'Android et de la puce.

## Ce que font les deux modèles

- **Briar** : entre contacts déjà ajoutés, synchronisation directe par Bluetooth classique ou par le
  même réseau Wi-Fi, sans serveur. Pas de relais par des inconnus : deux téléphones doivent être à
  portée l'un de l'autre (une dizaine de mètres en Bluetooth). Audité, conçu pour des militants.
- **bitchat** : réseau maillé Bluetooth Low Energy, les messages sautent de téléphone en téléphone, y
  compris par des inconnus. Portée bien plus grande dans une foule, mais chaque téléphone émet en
  continu et parle à des appareils inconnus. À sa sortie (été 2025), des chercheurs y ont trouvé des
  défauts d'authentification des contacts ; l'auteur lui-même le présentait comme non audité.

Notre besoin est plus proche de Briar : nos contacts sont déjà vérifiés, nos sessions existent déjà.

## Ce que la radio révèle (c'est le vrai sujet)

Aujourd'hui, l'application n'émet rien de reconnaissable : tout passe par Tor. Un mode radio change la
nature du risque : **il révèle une présence physique**, à quelques dizaines de mètres.

| Fuite | Bluetooth Low Energy | Bluetooth classique | Wi-Fi Direct |
|---|---|---|---|
| Adresse radio | Aléatoire et tournante (environ toutes les 15 min) si on utilise les annonces prévues pour | **Fixe** dès qu'on se rend visible | Adresse d'appareil dédiée, aléatoire sur les Android récents (à vérifier par modèle) |
| Nom visible | Aucun si on n'en met pas | Nom du téléphone | **Nom du téléphone diffusé** pendant la recherche |
| « Cette personne utilise l'application » | Oui, si l'annonce porte un identifiant de service fixe | Oui (identifiant de service) | Oui (type de service annoncé) |
| Suivi d'une personne dans une foule | Possible par la puissance du signal, même avec adresse tournante, tant qu'on émet | Facile | Facile |
| Portée | 10 à 30 m | 10 m | 30 à 60 m |

Conséquences à écrire sans détour :

1. **Quiconque porte un récepteur bon marché sait qu'un téléphone proche fait tourner l'application**,
   sauf si l'annonce est indiscernable d'une annonce ordinaire. On peut s'en approcher (identifiant de
   service tournant, dérivé d'un secret partagé avec chaque contact, comme les identifiants des
   applications de notification d'exposition), mais alors deux inconnus ne peuvent plus se découvrir :
   seuls des contacts existants se reconnaissent. C'est ce que je propose.
2. **Deux contacts qui se synchronisent sont au même endroit au même moment.** Un observateur radio le
   voit, quel que soit le chiffrement. Tor cachait « qui parle à qui » ; la radio le montre à qui est
   sur place.
3. Dans une manifestation, émettre en continu aide à compter et à suivre les téléphones. D'où
   l'activation à la demande, pour quelques minutes, jamais en tâche de fond.

## Surface d'attaque ajoutée

- **La pile Bluetooth du téléphone** est du code C ancien, exposé à tout appareil à portée. Elle a déjà
  eu des failles exploitables sans aucune action de l'utilisateur (BlueBorne en 2017, BlueFrag en 2020
  sur Android 8 et 9). Aujourd'hui, un utilisateur prudent de GrapheneOS peut couper le Bluetooth ;
  notre mode lui demanderait de l'allumer. GrapheneOS propose d'ailleurs d'éteindre seul le Bluetooth
  et le Wi-Fi inutilisés après un délai : notre fonction irait à contre-courant de ce réglage.
- **Nos propres analyseurs** : tout ce qui arrive par radio vient d'un appareil hostile possible. Il
  faudrait le traiter comme les médias : dans un processus séparé, sans coffre.
- **Permissions nouvelles** : recherche, annonce et connexion Bluetooth, ou « appareils Wi-Fi à
  proximité ». Sur d'anciens Android, la recherche Bluetooth exige la permission de **position**, que
  l'application refuse par principe. Il faudrait limiter le mode à Android 12 et plus, où la recherche
  peut être déclarée « sans déduction de position ».
- **Épuisement** : un attaquant proche peut ouvrir des connexions en boucle. Sans gravité pour les
  secrets, mais vide la batterie pendant que le mode est actif.

## Ce qu'il faudrait construire

Un **module séparé** (crate et processus à part, comme le facteur), qui ne connaît ni le coffre ni les
sessions :

1. Le cœur produit déjà des blobs chiffrés de taille fixe pour chaque file d'envoi. Le module radio les
   transporterait tels quels : **même chiffrement, mêmes sessions, aucun format nouveau côté
   cryptographie**. Le relais est remplacé par « le téléphone du contact, en face ».
2. Découverte entre contacts seulement : annonce BLE portant un identifiant tournant, dérivé par une
   fonction standard (HKDF) d'un secret propre à chaque paire, changé toutes les quelques minutes. Un
   tiers ne peut ni reconnaître l'application à coup sûr, ni suivre l'identifiant d'une fenêtre à
   l'autre. Aucune primitive maison, mais **un protocole de découverte maison** : c'est le point le plus
   délicat, à faire relire par l'audit.
3. Échange : connexion BLE (lent : quelques kilo-octets par seconde, donc texte seulement, pas de
   photos ni de vocaux) ; Wi-Fi Direct seulement si le propriétaire veut les pièces jointes, au prix du
   nom diffusé.
4. Activation **à la demande** : un bouton, une durée (5 min par défaut), un bandeau rouge permanent
   « votre téléphone émet par radio », arrêt automatique. Jamais au démarrage, jamais en arrière-plan.
5. **Pas de maillage** (pas de relais par des inconnus) dans une première version : c'est ce qui a
   coûté cher à bitchat, et cela demande de parler à des appareils inconnus.

Tests prévus si l'étude est retenue : aucune émission tant que le mode est éteint (audit de l'APK et
test sur appareil) ; identifiant différent à chaque fenêtre et non reliable sans le secret ; blob
reçu par radio traité exactement comme un blob reçu du relais (règle A4) ; module sans accès au coffre.
**Rien de tout cela ne peut être validé sur émulateur** : il faut deux vrais téléphones.

## Coût

| | |
|---|---|
| Données | Aucune (pas d'Internet) |
| Batterie | Nulle quand le mode est éteint ; sensible pendant les minutes d'activité (recherche BLE continue) |
| Vitesse | Texte : quelques secondes à portée ; rien hors de portée |
| Dépendances | Aucune bibliothèque tierce nécessaire (API Android) ; trois permissions de plus dans le manifeste |
| Code | Un module et un processus de plus, un protocole de découverte à auditer, une interface de plus |
| Règles du projet | La règle « aucune connexion hors de Tor » devient « aucune connexion **Internet** hors de Tor » : à amender explicitement |

## Ce que ça change pour un attaquant

- Relais et observateur Internet : rien (ils ne voient pas ce trafic).
- **Attaquant sur place avec un récepteur radio** : il gagne la présence de téléphones qui émettent, la
  proximité de deux contacts qui se synchronisent, et un accès à la pile Bluetooth du téléphone. C'est
  un adversaire que le modèle de menace actuel ne couvre pas du tout.
- Coupure d'Internet (le cas visé) : les utilisateurs à portée les uns des autres peuvent encore
  s'écrire, ce qui est impossible aujourd'hui.

## Recommandation

**Ne pas le construire avant l'audit externe, et seulement sous la forme réduite ci-dessus** (contacts
existants, BLE, texte seul, activation à la demande, sans maillage). Le gain est réel mais rare (coupure
d'Internet et contacts à quelques mètres) ; le risque est nouveau et physique. Si le scénario « coupure
d'Internet pendant un rassemblement » n'est pas central pour vous, je recommande de renvoyer les
utilisateurs vers Briar pour cet usage et de l'écrire dans le README.

## Questions pour le propriétaire

1. Le scénario « Internet coupé, contacts à portée » est-il assez important pour ajouter une émission
   radio à une application qui n'en a aucune ? (Ma recommandation : non pour l'instant ; à revoir après
   l'audit.)
2. Si oui : version réduite (contacts existants, texte, BLE, à la demande) ou maillage par des inconnus
   comme bitchat ? (Recommandation : version réduite.)
3. Acceptez-vous d'amender la règle « aucune connexion hors de Tor » en « aucune connexion Internet hors
   de Tor » ?
