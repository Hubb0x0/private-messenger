# [ÉTUDE] C5 — Mode sans relais : de téléphone à téléphone par services onion

Statut : codé le 2026-12-22 comme option par contact, désactivée par défaut, sur la branche `claude/mod-direct`
(PROTOCOL §4.2 bis, RT-30, DECISIONS). Le texte qui suit est celui de l'étude, écrite avant. Une simulation
(`redteam/tests/direct_mode_study.rs`, graines fixes) accompagne l'étude ; ses chiffres sont repris
ci-dessous. La batterie n'est pas chiffrée : elle demande une mesure sur téléphone.

## L'idée

Aujourd'hui, A dépose un blob chiffré dans une file tenue par un serveur relais, où B vient le chercher.
Sans relais, chaque téléphone devient lui-même joignable : il publie un **service onion** (une adresse
`.onion` servie par le téléphone, à travers Tor), et ses contacts s'y connectent pour lui remettre leurs
messages. Plus aucun serveur à louer, à administrer ou à qui faire confiance pour la disponibilité.

C'est le modèle de Briar et de Cwtch. Il change profondément quatre choses : qui doit être en ligne en
même temps, ce que voit un observateur du réseau, ce que vos contacts apprennent de votre présence, et
la batterie.

## Ce qu'Arti sait faire (version du dépôt : 0.49)

Vérifié dans les sources d'`arti-client` 0.49 du dépôt (fichier `Cargo.toml` de la bibliothèque) :

| Besoin | Option d'Arti | État |
|---|---|---|
| Publier un service onion | `onion-service-service` | dans l'ensemble « full », donc considérée stable par Arti |
| Protections « vanguards » contre la découverte du garde | `vanguards` | dans « full » |
| Réserver le service à des clients autorisés (seuls vos contacts peuvent même découvrir qu'il existe) | `restricted-discovery` | **expérimentale** |
| Preuve de travail contre l'inondation du service | `hs-pow-full` | **expérimentale** |

À vérifier avant tout code : la documentation à jour d'Arti sur les limites connues des services onion
(Arti a longtemps indiqué qu'ils n'avaient pas encore toutes les protections du Tor en C contre les
attaques par déni de service et de découverte du garde). Je n'ai pas relu cette page dans cette session.

## Ce qu'il faudrait réécrire

| Partie | Aujourd'hui | En mode direct | Ampleur |
|---|---|---|---|
| Transport (`transport/`, processus du facteur) | client d'un relais onion | **serveur** onion dans le facteur + client vers chaque contact | grosse : nouveau rôle, nouvelles clés longue durée (celles du service) à garder dans le facteur |
| Invitation | adresse du relais + file + clés | adresse onion du téléphone + clé d'autorisation client | format nouveau, version nouvelle, fuzzing |
| Files (`core/src/queue.rs`, `relay_ops.rs`, rotation RT-12/RT-13/RT-17, renouvellement) | création, dépôt, relève, rotation | **supprimées** en direct pur ; remplacées par une rotation des adresses onion | grosse (suppression + remplacement) |
| Facteur (`courier/`) : rythme, leurres, table | relèves et dépôts cadencés vers le relais | file d'attente d'envois « jusqu'à ce que l'autre soit joignable », reprises, trafic de couverture sur des connexions directes | grosse : le cœur du facteur est à refaire |
| Réveil (`wake/`) | signal par le relais | **sans objet** : personne ne peut réveiller un téléphone injoignable | supprimé |
| Preuve de travail RT-06 | exigée par le relais | celle de Tor pour les services onion (expérimentale dans Arti) | à refaire |
| Groupes | une boîte par membre sur le relais | chaque membre remet à chaque autre membre, un par un, quand il est joignable | délais multipliés (voir plus bas) |
| Relais (`relay/`), déploiement, cloud-init | serveur | inutile en direct pur ; **conservé** en mode mixte | — |
| Format des messages, sessions (libsignal), MLS, coffre | — | **inchangés** | aucune |

Règle 2 (« aucun identifiant global ») : une seule adresse onion par téléphone serait un identifiant
global partagé par tous les contacts (deux contacts qui se parlent reconnaîtraient la même adresse). Il
faut **une adresse onion par contact**. C'est possible, mais chaque adresse coûte des circuits Tor
permanents (voir « Batterie »).

Règle A4 (« un message réseau ne déclenche rien d'autre que stocker un blob ») : respectée si le service
n'accepte qu'un seul verbe, « déposer un blob de taille fixe ». Mais le téléphone **accepte désormais des
connexions entrantes** : toute la surface d'analyse du relais (cadrage, limites, connexions muettes
RT-21, inondation RT-06) se retrouve **dans le téléphone**, dans le processus du facteur.

## Délais quand un téléphone est hors ligne (simulation)

Modèle : 20 conversations, 14 jours, 10 messages par jour et par personne ; chaque téléphone alterne des
périodes joignable / injoignable de durées aléatoires ; écrire rend l'expéditeur joignable 2 minutes. En
direct, un message n'arrive que si les deux sont joignables **en même temps**. En relais, dès que le
destinataire l'est (le rythme du facteur s'ajoute : il n'est pas rejoué ici). Mixte : direct si le
destinataire est joignable à l'écriture, relais sinon.

| Profil des deux téléphones | Mode | Délai médian | 90 % arrivés en | Plus d'1 h | Plus de 24 h |
|---|---|---|---|---|---|
| Service permanent (joignable ~95 %) | direct | 2 s | 3 s | 0,3 % | 0 % |
| | relais | 2 s | 3 s | 0,2 % | 0 % |
| | mixte (95 % en direct) | 2 s | 3 s | 0,2 % | 0 % |
| Android ordinaire, Doze (~25 %) | direct | **63 min** | **5,2 h** | 50,8 % | 0 % |
| | relais | 25 min | 2,0 h | 27,5 % | 0 % |
| | mixte (26 % en direct) | 25 min | 2,0 h | 27,5 % | 0 % |
| Application ouverte de temps en temps (~8 %) | direct | **3,5 h** | **14,7 h** | 75,1 % | 3,1 % |
| | relais | 33 min | 2,0 h | 30,8 % | 0 % |
| | mixte (8 % en direct) | 33 min | 2,0 h | 30,8 % | 0 % |

Lecture :

- Le direct pur ne vaut le relais que si **les deux** téléphones gardent en permanence un service au
  premier plan, Tor ouvert, exempté de l'économie de batterie. Sinon les délais doublent à sextuplent, et
  un message peut attendre plus d'un jour.
- En direct pur, **l'expéditeur garde le message** tant que l'autre n'est pas joignable : s'il perd ou
  efface son téléphone entre-temps, le message est perdu. Le relais, lui, le garde pour lui.
- Le mode mixte n'améliore **pas** les délais par rapport au relais seul (le relais est déjà limité par
  la seule disponibilité du destinataire) ; son seul gain est de moins dépendre du relais quand les deux
  sont en ligne.
- Groupes : un message à un groupe de n membres demande n − 1 remises directes indépendantes ; avec des
  téléphones « ordinaires », le dernier membre servi attend plusieurs heures de plus que le premier.

## Effet sur le facteur et le faux trafic (RT-15, RT-17)

RT-15 (le relais relie deux files par l'instant des dépôts) : **disparaît** en direct pur, puisqu'il
n'y a plus de relais pour observer. Mais la même corrélation devient possible pour **un observateur du
réseau** (opérateur, point d'accès, État) qui voit le trafic chiffré des téléphones : en direct, un
message produit une salve chez A et, deux secondes plus tard, une salve chez B.

Simulation (même fichier) : l'observateur voit les salves de 40 téléphones et désigne, pour chacun,
celui dont les salves coïncident le plus souvent à 3 secondes près.

| Mode | Téléphones dont l'interlocuteur est retrouvé |
|---|---|
| Direct, sans trafic de couverture | **100 %** (les trois profils) |
| Mixte, sans trafic de couverture | **100 %** (les trois profils, même quand 8 % seulement des messages partent en direct) |
| Relais, mode Discret actuel (RT-15, pour mémoire) | 0,5 % (le hasard : 2 %) |

Le mode Discret d'aujourd'hui fonctionne parce que le facteur **découple** l'instant où l'on écrit de
l'instant du dépôt, et celui du dépôt de celui de la relève : le relais sert de tampon. En direct, il n'y
a plus de tampon : l'envoi **est** la réception. Les parades connues sont :

1. un débit constant de cellules de couverture sur chaque connexion directe, en permanence, entre tous
   les contacts joignables (coûteux en batterie et en données, non mesuré) ;
2. retarder les envois directs selon le rythme du facteur — ce qui exige que les deux téléphones soient
   encore joignables à l'instant retardé, donc aggrave les délais du tableau précédent.

Conclusion pour RT-15 : le direct **déplace** le problème du relais (que l'on peut choisir, héberger
soi-même, multiplier) vers le réseau d'accès (que l'on ne choisit pas). Le mode mixte hérite du pire des
deux : les messages directs relient les interlocuteurs en quelques jours.

RT-17 (une coupure de réseau du téléphone se voit dans le rythme de ses files) : **aggravé**. Un service
onion injoignable se constate directement : voir la section suivante.

## Présence visible par les contacts

Qui connaît l'adresse onion d'un téléphone peut tenter de s'y connecter à tout moment : la connexion
aboutit si et seulement si le téléphone est joignable. Chaque contact (et quiconque a volé une
invitation) dispose donc d'un **indicateur de présence** à la minute près, sans que rien ne s'affiche :
heures de sommeil, coupures de réseau, changements de fuseau, téléphone éteint.

- Avec le relais, un contact n'apprend rien de tel (il dépose dans une file, toujours disponible).
- L'autorisation de clients (`restricted-discovery`, expérimentale) empêche les inconnus, pas les
  contacts.
- Une adresse par contact permet au moins de **retirer** cette capacité à un contact supprimé.
- Parade partielle : publier le service à des heures décorrélées de l'usage (donc en permanence) —
  retour au « service permanent ».

C'est contraire à l'objectif du projet (protéger « qui parle à qui, **quand** » ; l'indicateur de
saisie est déjà exclu pour cette raison, section 5.2 de CLAUDE.md) et doit être accepté explicitement par
le propriétaire.

## Batterie et données (non mesurées)

Ce qui est sûr (protocole Tor, services onion v3) : un service publié maintient **3 circuits
d'introduction ouverts en permanence**, republie son descripteur régulièrement auprès de plusieurs
annuaires, et tient ses circuits en vie par du trafic périodique. Le téléphone ne peut donc jamais
laisser dormir sa radio longtemps.

| Configuration | Circuits permanents | Conséquence attendue |
|---|---|---|
| Aujourd'hui, mode Discret | aucun entre deux relèves | la radio dort entre les relèves ; coût mesuré dans `docs/studies/A2_COUT_DONNEES.md` |
| Direct, une adresse pour tous (contraire à la règle 2) | 3 | réveil radio toutes les quelques secondes à dizaines de secondes |
| Direct, une adresse par contact, 20 contacts | 60 | idem, plus 20 publications de descripteur par période ; volume d'entretien non chiffré ici |

Je ne donne **aucun chiffre de batterie** : je n'en ai pas de mesuré, et ceux que l'on trouve pour
d'autres applications (la consommation est le reproche le plus courant fait aux messageries à service
onion permanent, comme Briar) ne valent ni pour Arti ni pour ce facteur. Le sens de l'effet est certain
(radio jamais longtemps au repos) ; son ampleur est à mesurer sur téléphone avant toute décision
(`docs/DEVICE_TESTING.md`).

De plus, Android restreint de plus en plus les services au premier plan de longue durée ; le type de
service du facteur devrait être réexaminé (un service permanent « connexion de données » doit se
justifier).

## Variante mixte (direct si les deux sont en ligne, relais sinon)

| | Relais seul (actuel) | Direct pur | Mixte |
|---|---|---|---|
| Serveur à tenir | oui | **non** | oui (moins sollicité) |
| Délais (Android ordinaire) | 25 min médiane | 63 min | 25 min |
| Message gardé si l'expéditeur disparaît | oui | non | oui (s'il est parti par le relais) |
| Ce que voit le relais | instants cadencés par le facteur | rien | une partie du trafic |
| Ce que voit un observateur du réseau | relèves cadencées, non reliables (0,5 %) | relie 100 % | relie 100 % |
| Présence visible par les contacts | non | **oui** | **oui** |
| Batterie | relèves espacées | service permanent | service permanent **et** relèves |
| Surface d'attaque du téléphone | client seulement | serveur exposé | serveur exposé + client |
| Code | existant | réécriture du transport et du facteur | les deux à maintenir |

Le mixte cumule donc les coûts (batterie, surface, code, présence, corrélation réseau) sans gain de
délai. Son seul apport : continuer à fonctionner, en dégradé, si le relais tombe.

## Avis

1. **Je ne recommande pas le direct pur ni le mixte comme mode par défaut.** Ils échangent une
   dépendance que l'on maîtrise (un relais que l'on peut héberger soi-même, déjà sans clair, sans
   identifiant, cadencé) contre trois fuites que l'on ne maîtrise pas (corrélation par le réseau
   d'accès, présence visible par les contacts, surface entrante dans le téléphone) et une batterie
   nettement pire.
2. Si le souci est **de ne pas tenir de serveurs**, deux pistes plus sobres, à étudier si vous le
   souhaitez :
   - **le relais chez l'utilisateur** : le relais actuel sait déjà être un service onion ; un groupe
     d'amis peut le faire tourner sur une machine quelconque (un vieux téléphone branché, un
     mini-ordinateur) sans rien louer. Les invitations portent déjà l'adresse du relais : aucun
     changement de protocole. C'est la « partie 2 » existante, à simplifier encore ;
   - **le direct comme mode de secours, explicite, par conversation** (comme « Rapide ») : désactivé par
     défaut, avec un avertissement clair sur la présence et la corrélation, pour deux personnes qui
     acceptent ce compromis ou n'ont aucun relais. Coût de code : celui du direct pur.
3. Dans tous les cas, **ne rien décider sans mesure de batterie sur téléphone** d'un service onion
   permanent avec Arti.

## Questions pour le propriétaire

1. Qu'est-ce qui vous fait hésiter à garder des relais : le coût, l'administration, la responsabilité
   d'héberger, ou la confiance demandée aux utilisateurs ? La réponse oriente vers « relais chez
   l'utilisateur », « direct de secours » ou « direct pur ».
2. Acceptez-vous que les contacts puissent savoir quand un téléphone est joignable (inévitable en
   direct) ?
3. Acceptez-vous un service au premier plan permanent et son coût en batterie, à mesurer d'abord ?
4. Faut-il que je mesure, dès qu'un téléphone est disponible, le coût réel d'un service onion Arti
   (prototype jetable, hors de l'application) ?
