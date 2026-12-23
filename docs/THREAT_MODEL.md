# Modèle de menace

Version : v0 (Phase 0). Ce document est mis à jour à chaque tâche qui expose une nouvelle donnée ou
métadonnée (checklist de revue, section 7 de `CLAUDE.md`).

> Le projet est un **prototype**, non audité. Ce modèle décrit les objectifs ; l'état réel de chaque
> protection est suivi dans `docs/AUDIT.md`.

## 1. Biens à protéger

| Bien | Description | Objectif |
|---|---|---|
| Contenu | Textes, pièces jointes, notes vocales, métadonnées EXIF | Confidentialité, intégrité, authenticité |
| Graphe social | Qui parle à qui, appartenance aux groupes, taille des groupes | Aucun tiers (relais, réseau) ne peut le reconstituer |
| Métadonnées d'usage | Moment, fréquence et volume des échanges, adresse IP | Minimisées, uniformisées (padding, bruit, Tor) |
| Clés | Identité, sessions libsignal, états MLS, clés de file, clé de la base locale | Ne quittent jamais l'appareil ; effacées dès que possible |
| Données locales | Base SQLCipher, pièces jointes déchiffrées | Illisibles sans phrase de passe + keystore matériel |
| Intégrité du logiciel | Binaires distribués | Vérifiables (builds reproductibles, journal de transparence) |

## 2. Hypothèses

- Les bibliothèques cryptographiques retenues (libsignal, OpenMLS, RustCrypto/ring, SQLCipher) sont
  correctes lorsqu'elles sont utilisées conformément à leur documentation.
- Le système d'exploitation de l'appareil n'est pas compromis au moment de l'usage.
- Le réseau Tor fournit l'anonymat attendu contre un adversaire non global.
- Les utilisateurs vérifient le numéro de sécurité de leurs contacts lorsque l'enjeu le justifie.
- Aucun service tiers (push Google compris ; l'application n'utilise aucun service Google) n'est digne de confiance : il ne reçoit aucun contenu
  ni identifiant de conversation.

## 3. Adversaires couverts

### A1 — Opérateur de relais malveillant ou relais compromis
- **Capacités** : lit, modifie, supprime, rejoue, retarde tout ce qui transite par son relais ; journalise
  tout ; collabore avec d'autres relais ; tente d'insérer de faux messages.
- **Protections** :
  - Chiffrement de bout en bout (libsignal 1-à-1, MLS en groupe) : le relais ne voit que des blobs opaques.
  - Blobs de taille fixe : la taille ne révèle rien du contenu.
  - Files unidirectionnelles par contact (modèle SimpleX) : aucune identité d'utilisateur côté relais ;
    deux files d'un même utilisateur ne sont pas reliables par le relais (identifiants aléatoires,
    clés d'authentification distinctes, connexions Tor distinctes).
  - Accès client via Tor : le relais ne voit pas l'IP des clients.
  - Relais publié en service onion (tâche 12) : il ne voit que des connexions venant du démon Tor local ;
    son adresse IP n'est pas publiée, il n'a aucun port ouvert sur Internet ni route vers Internet.
  - Intégrité : AEAD + ratchet ; un blob modifié ou rejoué est rejeté par le destinataire.
  - Horodatages arrondis et TTL maximal (14 jours) : historique limité même en cas de saisie.
- **Risques résiduels** : déni de service (suppression ou rétention des blobs) ; corrélation temporelle
  entre un dépôt et un retrait si l'expéditeur et le destinataire utilisent le même relais : écartée
  pour les conversations à deux en Discret et Équilibré par le rythme du facteur (dépôts à instants
  aléatoires par file, vrai message à la place d'un factice ; red team RT-15 corrigé, simulation au
  niveau du hasard après une semaine), **pas** en mode Rapide, ni pour une conversation réglée en
  Rapide (B3 : elle seule est alors reliée, les autres conversations du même appareil restent au niveau
  du hasard, simulation avec le vrai mélange ; le relais sait quelle file est Rapide ; un observateur du
  réseau près du téléphone apprend les moments d'activité de cette conversation, analyse non mesurée,
  `docs/studies/C3_RYTHME_PAR_CONVERSATION.md`), ni pour les groupes (envoi immédiat :
  reliés en une semaine) ; des relais d'opérateurs différents pour chaque sens restent conseillés ; coupures réseau (tunnel, mode avion, batterie, redémarrage) : elles arrêtent toutes les files d'un appareil au même instant, ce qui permet à un relais qui en héberge plusieurs de les regrouper et, s'il héberge les deux sens, de relier la conversation en une semaine, quel que soit le mode (RT-17, atténué : les deux sens sont placés sur des relais différents dès que l'utilisateur en a deux, et chaque file est renouvelée chaque jour à une heure qui lui est propre ; avec deux relais qui ne coopèrent pas, aucune conversation n'est reliée par un relais seul et le regroupement par appareil tombe à environ la moitié des files, par tranche d'un jour ; avec un seul relais, environ un tiers des conversations restent reliées, d'où l'avertissement de l'application ; pauses leurres en option pour descendre vers 5 %) ; forme des relèves : toute relève du facteur fait exactement deux échanges de même taille, file vide ou non (RT-18, corrigé par le protocole v2 ; restent hors de cette forme le retrait d'une ancienne file et les relèves directes du processus principal : invitations, boîtes de groupe) ; comptage du nombre de files actives sur le relais. Vol de la clé du
  service onion (volume `tor-data`) : permet d'usurper l'adresse du relais, donc au plus de se comporter
  en relais malveillant (ce cas même) ; aucun secret des utilisateurs n'en dépend.

### A2 — Observateur réseau (FAI, Wi-Fi public, opérateur mobile)
- **Capacités** : voit tout le trafic de l'appareil (volumes, horaires, destinations).
- **Protections** : tout le trafic passe par Tor (Arti embarqué), sans exception ; paquets de taille
  uniforme ; bruit de trafic optionnel.
- **Risques résiduels** : l'observateur sait que l'appareil utilise Tor (et peut-être cette application,
  par empreinte de trafic) ; les volumes globaux et les plages d'activité restent partiellement visibles
  sans bruit de trafic (désactivé par défaut pour la batterie ; trois niveaux au choix, PROTOCOL §5.1).
  Le bruit ne part que vers les contacts existants : un appareil sans contact n'en émet pas.

### A3 — Vol ou perte du téléphone verrouillé
- **Capacités** : accès physique à l'appareil verrouillé ; extraction du stockage.
- **Protections** : base SQLCipher dont la clé dépend d'une phrase de passe (Argon2id) **et** du keystore
  matériel (StrongBox / TEE Android) ; verrouillage de l'app, verrouillage automatique ; aucune sauvegarde
  cloud ; messages éphémères (effacés du coffre à l'échéance, pièces jointes comprises, avec
  `secure_delete`) ; expiration de l'identité côté relais.
- **État persisté (tâche 19)** : sessions, pré-clés, clés de file et état MLS ne sont écrits que dans le
  coffre chiffré (instantané remplacé à chaque opération, anciennes pages écrasées) ; rien en clair sur
  le disque (test `the_saved_state_is_never_written_in_clear`).
- **Risques résiduels** : appareil déverrouillé saisi pendant l'usage ; la phrase de passe et le secret
  d'appareil passent par la liaison sous forme de tableaux d'octets : l'application doit effacer ses
  copies (la JVM ne garantit pas l'effacement de la mémoire) ; phrase de passe faible (le keystore
  matériel limite les attaques hors ligne mais pas les attaques sur l'appareil lui-même si le keystore est
  contourné).

### Présentation de contacts par un tiers (B1)

- **Scénario** : A présente B à C. A est honnête, ou non.
- **Garanti** : rien ne se passe sans le geste de chacun ; aucun message reçu ne crée de file ni
  n'envoie quoi que ce soit ; un contact présenté n'est jamais « vérifié » sans QR ; A ne lit pas une
  conversation née d'une présentation honnête ; un relais ne voit qu'une invitation ordinaire.
- **Non garanti, par principe** : A peut se placer entre B et C au moment de la présentation (il est
  leur seul canal) et relayer leurs messages. Parade : la comparaison des numéros de sécurité par QR,
  en personne, échoue alors. L'application l'affiche avant l'acceptation et par un bandeau permanent.
- **Métadonnées** : A apprend qui a accepté ; B et C apprennent le nom que A donne à chacun.
- Détails : `docs/PROTOCOL.md` §6.1, `docs/studies/C1_PRESENTATIONS.md`, tests
  `core/tests/introductions.rs`.

### A4 — Contact qui devient inactif (clés laissées à l'abandon)
- **Capacités** : l'appareil d'un contact inactif est perdu/compromis plus tard ; ses clés anciennes
  permettraient de lire ou d'injecter des messages.
- **Protections** : expiration des contacts inactifs (implémentée, tâche 17 : destruction de la
  conversation, de la session, de la clé d'identité mémorisée et de la file après avertissement local ;
  désactivée par défaut, 14 à 365 jours) ; expiration de l'identité sur les relais (files non relevées
  effacées après 7, 30 ou 90 jours) ; confidentialité persistante du ratchet ; TTL des blobs sur les relais.
- **Risques résiduels** : messages déjà reçus et conservés par le contact avant compromission.

### A5 — Mise à jour piégée envoyée à quelques utilisateurs ciblés
- **Capacités** : l'éditeur (ou un attaquant contrôlant la distribution) livre un binaire différent à une cible.
- **Protections** : builds reproductibles ; mises à jour signées ; empreintes publiées dans un journal de
  transparence public en ajout seul (toute version ciblée y serait visible ou refusée par le client).
- **Risques résiduels** : magasins d'applications qui re-signent les binaires ; utilisateurs qui n'activent
  pas la vérification.
- **État (tâche 23)** : relais, bibliothèque Android et APK non signé reproductibles bit à bit (vérifié
  en CI à chaque commit depuis deux dossiers différents ; `scripts/verify-build.sh`). Non couverts :
  image Docker du relais. Une reproduction par la même chaîne d'outils (rustc, NDK,
  Gradle téléchargés) ne protège pas contre une chaîne d'outils compromise en amont.
- **État (tâche 24)** : journal de transparence `transparency/releases.log` signé hors ligne et chaîné
  (`pm-release`, `docs/RELEASE.md`). Une version ciblée absente du journal, ou dont les empreintes
  diffèrent, est refusée par `pm-release verify` ; une réécriture du journal est détectée par les
  témoins. Les applications ne le consultent pas elles-mêmes (règle D13) : la protection repose sur
  les distributeurs et utilisateurs qui vérifient. Clé de release pas encore générée.

### A6 — Homme du milieu lors de l'ajout d'un contact
- **Capacités** : intercepte ou remplace une invitation (lien relayé par un canal non sûr).
- **Protections** : invitation par QR en personne recommandée ; lien à usage unique avec expiration ;
  numéro de sécurité / QR de vérification ; alerte visible à tout changement de clé d'identité d'un contact
  (nouvelle clé refusée tant que l'utilisateur ne l'a pas explicitement acceptée — implémenté, tâche 6 —,
  et aucun envoi vers ce contact pendant ce temps — règle C9) ; empreinte de la clé d'identité dans
  l'invitation, vérifiée à l'ouverture de session (règle C11). Scan d'une invitation : écran de confirmation
  obligatoire avec l'empreinte de la clé du contact et son relais (à comparer avec l'empreinte affichée
  sur son téléphone) ; un QR piégé (autre type, contenu géant, lien quelconque) est ignoré sans détail et
  ne déclenche rien ; aucune image de la caméra n'est conservée (partie A, point 4).
- **Risques résiduels** : un lien d'invitation intercepté et utilisé en premier par l'attaquant n'est détecté
  que par la vérification du numéro de sécurité (l'invitation étant à usage unique, le vrai contact verra
  toutefois un échec).

### A7 — Relais qui forge des messages pour extraire des clés
- **Capacités** : dépose des blobs forgés, rejoue d'anciens blobs, imite des messages de contrôle
  (« envoie ta clé », « efface », « exporte »), remplace la clé d'identité d'un contact.
- **Protections** (règles A1–A4, C9, C11) : aucun message réseau ne déclenche autre chose que le stockage
  et les étapes prévues de la poignée de main ; liste fermée de types, version stricte, rejet silencieux ;
  types secrets sans `Debug`/`Serialize`, jamais exposés hors du module `secrets` ; seules des clés
  publiques quittent l'appareil (`PublicKeyBundle`) ; changement de clé = envoi bloqué jusqu'à validation ;
  empreinte de la clé d'identité dans l'invitation. Vérifié par le test « relais hostile » (tâche 10 bis).
- **Risques résiduels** : déni de service (le relais peut toujours jeter les blobs).

### A8 — Adversaire qui enregistre tout le trafic et vole une clé plus tard
- **Capacités** : archive tous les blobs chiffrés (« récolter maintenant, déchiffrer plus tard »), puis
  obtient l'état courant de l'appareil (saisie, vol) ou dispose plus tard d'un ordinateur quantique.
- **Protections** (règles B5–B8) : Double Ratchet (confidentialité persistante), effacement immédiat des
  clés de message, prekeys consommées et anciennes pré-clés signées ; PQXDH (ML-KEM) contre le déchiffrement
  quantique de l'échange initial ; chiffrement de file par une clé jetée avec le contact.
- **Risques résiduels** : messages conservés en clair dans l'historique local de l'appareil saisi ; les
  circuits Tor ne sont pas post-quantiques (seul le contenu l'est).

### A9 — Canal de distribution qui pousse du code
- **Capacités** : le relais, un serveur de mise à jour ou une page distante tente de faire exécuter du code
  par l'application.
- **Protections** (règles D12–D14) : aucun chargement de code dynamique (règle semgrep en CI) ; pas de
  canal de mise à jour propre à l'app ; distribution uniquement par F-Droid, Accrescent, stores ou releases
  GitHub, builds reproductibles, clés de signature hors ligne, journal de transparence.
- **Risques résiduels** : compromission du magasin lui-même (voir A5).

### A10 — Éditeur malveillant ou contraint
- **Capacités** : l'éditeur ajoute une clé maîtresse, un destinataire caché, un relais obligatoire, ou
  publie une version piégée.
- **Protections** (règles E15–E16, D13–D14) : code ouvert ; aucune clé maîtresse (testé : chaque message
  n'est envoyé qu'à la file du vrai destinataire, chiffré pour sa seule session) ; relais interchangeables
  et auto-hébergeables, aucun serveur officiel ; builds reproductibles et journal de transparence.
- **Risques résiduels** : utilisateurs qui ne vérifient pas les builds ; audit externe encore à faire.

## 4. Hors périmètre (documenté honnêtement)

- **Appareil déjà infecté** par un logiciel espion (lecture de l'écran, du clavier ou de la mémoire).
  Seule aide apportée : l'application signale les deux moyens ordinaires de lire la frappe ou l'écran,
  un clavier installé par une application et un service d'accessibilité actif (FEATURES, « Clavier
  tiers et services d'accessibilité »). Ce signalement ne voit pas un logiciel qui a les droits du
  système, ni un clavier fourni par le constructeur.
- **Contact qui divulgue** : captures d'écran, photos de l'écran, transfert des messages. Le blocage des
  captures est une gêne, pas une garantie.
- **Adversaire global** capable d'observer tout Internet : la corrélation de trafic de bout en bout reste
  possible. Tor et le bruit de trafic l'atténuent partiellement, sans l'éliminer.
- **Déni de service** ciblé contre les relais ou contre Tor (y compris l'épuisement des quotas d'un
  relais malgré la preuve de travail, tâche 9 ; la difficulté adaptative et le partage équitable de
  RT-06 en multiplient le coût par 14, sans l'empêcher pour un attaquant équipé d'une carte graphique) :
  l'application peut être rendue temporairement inutilisable, sans perte de confidentialité ni de
  message déjà déposé (aucune éviction).
- **Coercition** de l'utilisateur (obligation de déverrouiller).

## 5. Fuites de métadonnées connues et justifiées

Tableau mis à jour à chaque tâche (règle : aucune nouvelle métadonnée sans justification ici).

| Métadonnée | Qui la voit | Justification / atténuation | Introduite par |
|---|---|---|---|
| Usage de Tor | Observateur réseau | Inévitable ; ponts (bridges) envisagés | Phase 3 |
| Nombre de files actives sur un relais | Opérateur du relais | Ne révèle pas à qui elles appartiennent | Phase 2 |
| Lien entre `recv_id` et `send_id` d'une même file | Opérateur du relais | Inhérent (même file) ; ne relie pas deux files entre elles | Tâche 7 |
| Moment où une file est relevée (connexion du destinataire) | Opérateur du relais | Circuits Tor distincts par file, décalages aléatoires (tâches 11-13) | Tâche 7 |
| Message refusé « mal formé » puis connexion fermée | Opérateur du relais | Ne concerne que les clients défectueux ou hostiles | Tâche 7 |
| Horaire approximatif des dépôts/retraits | Opérateur du relais | Horodatages arrondis à l'heure ; bruit de trafic optionnel | Phase 2 |
| Volume de blobs par file | Opérateur du relais | Taille fixe ; bruit de trafic optionnel | Phase 2 |
| Dépôt non signé suivi d'un `KEY` (poignée de main) sur une file neuve | Opérateur du relais | Révèle qu'une file vient d'être utilisée pour une mise en relation, pas par qui ; les deux files d'un même contact sont sur des relais potentiellement différents, sans identifiant commun | Tâche 8 |
| Date d'expiration d'une invitation | Quiconque voit l'invitation (QR, lien) | À transmettre uniquement par un canal de confiance ; elle ne révèle que l'heure de création | Tâche 8 |
| Difficulté de preuve de travail réussie (temps de calcul) | Opérateur du relais | Aucune : seule la validité est vérifiée, pas la durée | Tâche 9 |
| Palier de remplissage du relais (difficulté annoncée dans `HELLO` : base, +1, +2 bits) | Tout client du relais | Trois paliers seulement (sous 50 %, 50–80 %, au-delà) ; ne concerne aucun utilisateur en particulier ; un relais saturé est de toute façon visible par les réponses « quota » | RT-06 |
| Ordre de grandeur de la taille d'une pièce jointe (rafale de dépôts dans une file) | Opérateur du relais | Nombre de dépôts arrondi à la puissance de deux supérieure par des messages factices ; bruit de trafic optionnel ; contenu, type et nom chiffrés | Tâche 15 |
| Classe d'inactivité d'une file (limite du relais, 7 ou 30 jours) | Opérateur du relais | Trois valeurs seulement, la plupart des files ayant la valeur par défaut : partitionne grossièrement les utilisateurs d'un relais, ne relie pas deux files entre elles de façon fiable | Tâche 17 |
| Disparition d'une file (`DEL` ou expiration) | Opérateur du relais | Ne dit ni à qui elle appartenait ni pourquoi (suppression, contact expiré, application abandonnée) | Tâche 17 |
| Nombre de dépôts identiques au même moment dans plusieurs files (diffusion de groupe) | Opérateur d'un relais hébergeant plusieurs boîtes d'un même groupe | Révèle qu'elles appartiennent probablement à un même groupe et un ordre de grandeur de sa taille sur ce relais ; atténué par des boîtes sur des relais différents, Tor et le bruit de trafic ; le relais ne voit ni la liste complète ni la taille globale | Tâche 18 |
| `KEY` signés sur plusieurs files peu après un même instant (ré-inscription des boîtes de groupe à chaque époque MLS) | Opérateur d'un relais hébergeant plusieurs boîtes d'un même groupe | Même information que la ligne précédente (boîtes d'un même groupe, changement de composition) ; les ré-inscriptions suivent la relève de chaque membre, pas le commit lui-même ; atténué par Tor et des boîtes sur des relais différents | RT-12 |
| Après un redémarrage, `RECV` refusé puis `NEW` et `KEY` dans la même session (rétablissement automatique d'une file) | Opérateur du relais redémarré (qui garderait ses anciens journaux) | Relie l'ancienne file à la nouvelle (même destinataire, ce qu'il savait déjà pour l'ancienne) ; ne révèle pas le contact, dont la file est sur un autre relais ; un opérateur qui redémarre exprès n'apprend rien de plus qu'en gardant les files | RT-13 |
| Un relais qui répond « refusé » à une relève provoque un dépôt (annonce de file déplacée) dans la file du contact, sur un autre relais, à l'instant de son choix | Opérateur du relais, de connivence avec celui du contact | Relie la file de l'utilisateur à celle du contact (une fois par contact et par lancement, test `forged_and_replayed_traffic_triggers_nothing`) ; sans connivence, rien ; avec le facteur (RT-15), le dépôt provoqué part au prochain créneau de la file, comme un factice : l'instant choisi par le relais n'est plus visible (risque accepté par le propriétaire) | RT-13 |
| Rafale de blocs arrondie (taille d'un commit ou d'un Welcome) | Opérateur du relais | Puissance de deux de blocs : distingue grossièrement un changement de membres d'un message | Tâche 18 |
| Instants de réveil d'un appareil (si réveils activés) | Le distributeur et le serveur UnifiedPush ; opérateur du relais de réveil | Aucun contenu, aucune conversation, aucun compteur ; délai aléatoire, regroupement, plafond horaire, réveils factices optionnels ; désactivé par défaut (voir « Réveils ») | Tâches 21/22 bis |
| Nombre de contacts qui réveillent une inscription (en volume) | Opérateur du relais de réveil | Les `WAKE` passent par Tor, sans signature ni identité ; le relais voit un volume, pas qui | Tâches 21/22 bis |

## 6. Suivi

Chaque protection ci-dessus est associée à une tâche de `CLAUDE.md` (section 8). L'état réel (implémentée,
testée, auditée) et les risques restants sont tenus dans `docs/AUDIT.md`.

## Messages éphémères (tâche 16) — limites

- Le réglage d'une conversation peut être changé par l'un ou l'autre contact (comme dans les messageries
  courantes) : le changement est toujours affiché dans l'historique, ne vaut que pour les messages
  suivants et n'est pas une commande à distance (il ne lit, n'envoie ni n'efface rien d'autre).
- L'échéance d'un message est celle choisie par son expéditeur (portée par le message) : un client
  modifié peut ignorer l'effacement ou garder une copie, comme un contact qui fait une capture d'écran
  (hors périmètre). L'éphémère protège contre la saisie **ultérieure** d'un appareil honnête.
- Effacement logique et `secure_delete` de SQLite : les pages libérées sont réécrites par des zéros, mais
  la mémoire flash (nivellement d'usure) peut conserver d'anciennes copies **chiffrées** de pages ; elles
  restent protégées par la clé du coffre.
- L'instant de référence est l'horloge locale ; une horloge reculée retarde l'effacement (l'application
  purge aussi à l'ouverture).

## Groupes (tâche 18) — limites

- **Les membres se connaissent** : chaque carte (boîte, clé de file, nom affiché) est visible de tous les
  membres. Un membre peut déposer dans la boîte d'un autre. Un **ancien membre** garde ces cartes : il ne
  peut plus lire ni produire de message accepté (nouvelle époque MLS, test
  `a_removed_member_colluding_with_the_relay_reads_nothing_new`). Il ne peut plus non plus déposer dans
  les boîtes : leur clé d'envoi est dérivée de chaque époque MLS et ré-enregistrée par chaque membre
  (red team RT-12, test `rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes`), sauf pendant la
  courte fenêtre qui précède la ré-inscription de chaque boîte (relève suivante de son propriétaire).
- **Administrateur unique** : il choisit qui entre (avec le consentement de la personne ajoutée) et voit
  la liste des membres ; un commit d'un autre membre est ignoré (test
  `a_commit_from_a_non_administrator_is_ignored`). Pas de transfert du rôle ni de co-administrateurs.
- **Pas de mise à jour périodique des feuilles** : la sécurité après compromission d'un membre n'est
  rétablie que par un commit de l'administrateur (ajout/retrait) ; mises à jour périodiques à ajouter.
- **Départ non notifié** : `leave_group` efface l'état et la boîte localement ; l'administrateur doit
  retirer le membre pour faire tourner les clés (les dépôts vers la boîte supprimée sont refusés).
- **État MLS en mémoire** : magasin `SafeStorage` (tâche 25) ; chaque valeur est effacée quand elle est
  remplacée, supprimée ou à la destruction. Limite : les copies intermédiaires faites par OpenMLS et par
  `serde_json` pendant le traitement ne sont pas toutes effacées.

## Persistance et liaisons (tâche 19) — limites

- **Magasin MLS** : depuis la tâche 25, `SafeStorage` renvoie une erreur sur toute valeur illisible au
  lieu de paniquer (testé sur chaque valeur d'un état réel altérée ou tronquée, cible de fuzzing
  `mls_storage`) ; un instantané abîmé est refusé sans arrêter l'application.
- **Historique de groupe** : enregistré dans le coffre (schéma v5) avec le nom que l'expéditeur
  affichait à la réception ; effacé quand on quitte le groupe ou qu'on en est retiré. Ce nom est choisi
  par le membre et **n'est pas vérifié** : dans un groupe, seul l'administrateur sait à quel contact
  correspond un membre qu'il a ajouté ; l'application le dit sur l'écran du groupe. Messages éphémères
  (schéma v7) : la durée est choisie par chaque expéditeur pour ses propres messages, donc un membre qui
  n'en règle pas envoie des messages durables ; comme à deux, un membre malveillant peut tout garder.
- **Photos et vocaux de groupe** (RT-24) : ce qu'un attaquant y gagne.
  - *Relais qui héberge la boîte d'un membre* : il voit 32 dépôts de plus en une heure environ. Il devine
    qu'un média a circulé ce jour-là dans 75 % des cas (hasard : 50 % ; en une fois : 100 %). Il ne voit
    ni la taille, ni la nature (photo ou vocal), ni l'expéditeur. **Ce n'est donc pas caché, seulement
    moins visible.**
  - *Processus du facteur compromis* : après l'envoi d'un média, il détient pendant trois jours les
    adresses et clés d'envoi des boîtes des autres membres (il ne les avait jamais auparavant). Il peut y
    déposer du bruit et relier ces boîtes à un même groupe ; il ne peut rien lire.
  - *Membre malveillant* : une image ou un vocal piégé n'est décodé qu'à la demande, dans le processus
    isolé. Un envoi à la fois par membre : il ne gêne pas ceux des autres.
- **Quitter un groupe** n'envoie rien : les autres membres continuent à chiffrer pour le membre parti
  jusqu'à ce que l'administrateur le retire (dit à l'écran).
- **Enregistrement complet à chaque opération** : coûteux pour un très grand nombre de contacts ou de
  pièces jointes en cours (au plus 2 par contact, 1 Mio chacune) ; à découper en tables si nécessaire.

## Application Android (tâche 20) — limites

- **Chaînes Java** : le texte des messages, les noms et les liens transitent par des `String` (immuables,
  effacées seulement par le ramasse-miettes). Seules la phrase de passe et le secret d'appareil sont
  manipulés en octets effacés. Le verrouillage ferme le coffre et vide l'état affiché, sans garantie sur
  le tas Java. Un attaquant capable de lire la mémoire d'un téléphone déverrouillé est hors périmètre.
- **Tampons natifs** : les copies faites par la liaison (UniFFI/JNA) de la phrase de passe sont effacées
  côté Rust (`Zeroizing`) ; le tampon intermédiaire de JNA ne l'est pas.
- **Clavier** : `IME_FLAG_NO_PERSONALIZED_LEARNING` est une demande ; un clavier malveillant ou non
  respectueux peut l'ignorer (recommander un clavier sans réseau, comme celui de GrapheneOS).
- **Décodeur d'images du système** : une image n'est décodée qu'après un appui de l'utilisateur, dans
  un processus isolé jetable (`android:isolatedProcess` : aucune permission, aucun réseau, aucun accès
  au coffre), JPEG et PNG seulement ; le processus principal ne reçoit que des pixels bruts qu'il
  revérifie et redessine. Une faille du décodeur d'Android ne donne donc plus accès aux messages ni aux
  clés : il faudrait en plus une évasion du bac à sable d'Android (faille du noyau ou du Binder), ou une
  faille dans la copie de pixels du processus principal. Limites : l'image compromise peut afficher
  n'importe quels pixels (rien de plus) ; l'isolement est une garantie d'Android, vérifiée sur appareil
  (`docs/DEVICE_TESTING.md`, §3) et non par les tests automatiques ; seuls les contacts acceptés peuvent
  envoyer des images. Les autres analyseurs restent dans le processus principal : QR (zxing, Java, à
  mémoire sûre) et, à l'envoi, rien d'autre que du Rust.
- **Messages vocaux** : la voix identifie une personne, et les bruits de fond un lieu ; le chiffrement
  n'y change rien pour le destinataire ni pour quiconque écoute par-dessus son épaule (l'application le
  rappelle à chaque enregistrement ; la voix anonymisée est à l'étude, `docs/studies/P3_3_VOIX_ANONYMISEE.md`).
  Le décodeur Opus (`ruopus`, Rust, jeune, un seul auteur ; aucun `unsafe` compilé pour arm64, des
  noyaux SIMD `unsafe` sur x86-64) n'est pas tenu pour fiable : son prédécesseur paniquait sur un paquet
  piégé (RT-20), et dix minutes de fuzzing sans défaut ne prouvent rien de plus. Il ne tourne donc que dans le processus isolé jetable ; un
  message piégé ne peut que tuer ce processus (« Message vocal illisible »). Le processus principal ne
  lit que le conteneur (analyseur strict, fuzzé). L'encodeur du téléphone ne reçoit que notre propre
  enregistrement. Taille visible du relais : le nombre de dépôts d'une pièce jointe est une puissance de
  deux et la durée est arrondie par paliers — un observateur distingue « court » de « long », pas la
  durée exacte. Limite : sur Android 9 à 12, la permission du microphone reste accordée après le premier
  enregistrement (seul l'utilisateur peut la retirer) ; l'application n'ouvre le microphone que pendant
  un enregistrement visible à l'écran.
- **Presse-papiers** : copier un lien d'invitation l'expose aux applications qui lisent le
  presse-papiers (marqué sensible sur Android 13+) ; le QR en personne reste la voie recommandée.
- **Secret d'appareil** : sans StrongBox, la clé vit dans le TEE. Clé du keystore effacée (réinitialisation
  des données, certains changements de verrouillage d'écran) = coffre illisible : il n'y a pas de
  récupération, par conception. Un verrouillage d'écran est exigé sur toutes les
  versions d'Android pour créer et pour ouvrir le coffre (décision du propriétaire) ; l'écran de création
  avertit de ne pas le retirer. Non vérifié sur appareil : ce que devient la clé du keystore quand le
  verrouillage est retiré puis redéfini (Android peut la détruire ; le coffre est alors perdu).
- **Tests** : l'interface est testée sur la JVM (Robolectric) avec un faux cœur ; le cœur réel est testé
  par la liaison Kotlin (tâche 19). L'APK n'a pas été exécuté sur un appareil ou un émulateur dans cet
  environnement (pas de virtualisation) : essai sur appareil réel requis avant toute diffusion.
- **Envoi de vocaux désactivé** : évite d'envoyer sa voix par erreur et retire à l'application l'accès au
  microphone. Limites : avant Android 13, le système ne permet pas de rendre une permission accordée
  (elle reste, inutilisée ; à retirer dans les réglages d'Android) ; le réglage est propre à
  l'application, pas aux autres.
- **Réponses et citations** : la référence d'une réponse est choisie par l'expéditeur, donc non fiable.
  Un contact peut répondre à n'importe quel message de la conversation, mais ne peut pas faire afficher
  un texte qui n'y est pas : l'extrait vient toujours de l'historique local. Un identifiant porté par deux
  messages n'est jamais cité. Une réponse apprend à son destinataire à quel message elle se rapporte,
  rien au relais (même taille, même rythme). Reste possible : recopier soi-même un message éphémère dans
  le texte d'une réponse, ou le photographier.
- **Fonctions absentes** : dans les groupes, pièces jointes, messages vocaux et
  messages éphémères.
- **Composants ajoutés par les bibliothèques** : `ProfileInstallReceiver` (androidx, protégé par la
  permission système `DUMP`) et fournisseur d'initialisation androidx ; aucun ne reçoit de données du
  réseau.

## Notifications Android (tâche 21) — limites

- **Ancien mode « connecté en arrière-plan » supprimé** : le coffre n'est plus jamais ouvert application
  verrouillée (condition du propriétaire) ; voir « Facteur » ci-dessous.
- **Fréquence de relève** : le facteur relève chaque file à intervalles aléatoires (150 s en moyenne en
  Discret, 30 s en Équilibré et Rapide) : un observateur local voit qu'une application de ce type tourne
  (trafic Tor régulier), pas avec qui elle parle.
- **Notification** (Rapide seulement, application verrouillée ; ou application déverrouillée en
  arrière-plan) : son apparition révèle qu'un message est peut-être arrivé (pas de qui ni quoi) à
  quelqu'un qui voit l'écran. L'option « Notifier les conversations en Rapide » (désactivée par défaut)
  l'étend aux rythmes Discret et Équilibré : qui voit l'écran, ou lit l'état des notifications,
  apprend alors aussi qu'au moins une conversation est en Rapide. Un observateur du réseau n'apprend
  rien de plus : le facteur relève de la même façon, option active ou non.
- **« Renouveler toutes mes files »** (M7) : les files sont recréées une par une par le facteur, à dix
  minutes de moyenne, puis annoncées au déverrouillage suivant. Pendant ce temps, qui a copié l'état du
  facteur garde l'accès aux anciennes files (relève de blobs chiffrés, dépôts parasites) : l'urgence est
  échangée contre l'impossibilité, pour le relais, de regrouper les files par l'heure.
- **Android peut retarder** les créneaux (mode Doze) si l'application n'est pas exemptée de
  l'optimisation de batterie : exemption obligatoire en Discret et Équilibré, demandée au premier
  lancement, jamais de contournement par un service tiers.
- **UnifiedPush** : implémenté comme option des réveils groupés (voir « Réveils », ci-dessous),
  désactivé par défaut.

## Facteur : service d'arrière-plan sans coffre (décisions du propriétaire)

Application verrouillée, le **coffre est fermé** : identité, sessions libsignal, état MLS, clés de file et
clé SQLCipher ne sont plus en mémoire. Seul le facteur (processus `:facteur`, unique client Tor) tourne ;
il ne détient que la table des files (relais, identifiants, graines d'authentification), les blobs en
attente (déjà chiffrés de bout en bout et scellés pour leur file) et les blobs relevés (encore chiffrés).
Le processus principal n'a aucun accès réseau. Vérifié par `tests/tests/courier_process.rs` (fouille de
la mémoire du facteur avec témoins positifs, aucune socket dans le principal), `tests/tests/courier_deps.rs`
(le facteur ne lie ni le cœur, ni libsignal, ni OpenMLS, ni Argon2, ni SQLite), les règles semgrep
`transport-only-in-courier`, `facteur-never-touches-the-vault`, `courier-engine-only-in-facteur`, et
`FacteurTest` (service non exporté, UID appelant vérifié).

### Ce qu'obtient un attaquant

| Scénario | Ce qu'il obtient | Ce qu'il n'obtient pas |
|---|---|---|
| Téléphone **verrouillé** saisi, extraction du stockage et de la mémoire du facteur (outil médico-légal, téléphone déjà déverrouillé une fois depuis le démarrage) | La table : relais utilisés, identifiants des files, graines d'authentification ; donc le **nombre de conversations** (≈ files), la possibilité de **relever** nos files (les blobs pris ne nous arrivent plus : perte de messages, à détecter) et de **déposer** des blobs dans les files de nos contacts (jetés : clé de file inconnue) ; les blobs en attente et relevés (chiffrés) ; le jeton UnifiedPush s'il est actif ; le rythme choisi. Avec la complicité d'un relais : relier entre elles les files de cet utilisateur sur ce relais. | Aucun message en clair, aucun nom ou identité de contact, ni clé d'identité, ni session, ni clé de file (impossible de lire ou de forger un message), ni l'historique (coffre chiffré par la phrase de passe et le keystore, Argon2id). L'adresse IP des contacts (Tor). |
| Même saisie, puis attaque sur le coffre | Rien de plus sans la phrase de passe : la clé du coffre exige la phrase de passe **et** le secret du keystore matériel (lié à cet appareil, utilisable téléphone déverrouillé seulement). | — |
| Téléphone et application **déverrouillés** saisis | Tout ce que voit l'utilisateur (hors périmètre : A3, risques résiduels). | Les messages éphémères déjà effacés ; les clés de messages déjà déchiffrés (confidentialité persistante). |
| **Après « renouveler toutes mes files »** (ou une rotation) faite depuis un appareil sûr | La table saisie devient inutile : nos anciennes files de réception sont abandonnées et **détruites après 3 jours** ; les contacts remplacent les files où nous écrivons dès qu'ils traitent la demande (à leur prochain déverrouillage), puis détruisent les anciennes 3 jours plus tard. Pendant ces délais, il peut encore relever les anciennes files (blobs chiffrés : perte de messages en vol) ou y déposer (jetés). Il **garde** : la connaissance passée (relais, identifiants, nombre de conversations au moment de la saisie), les blobs chiffrés copiés (illisibles : confidentialité persistante) ; un relais qui voit l'ancienne et la nouvelle file peut les relier par le moment de la bascule (même relais). | Les nouvelles files (annoncées chiffrées par les sessions libsignal, qu'il n'a pas) ; tout message futur. Les **boîtes de groupe** sont remplacées par le même bouton (annonce chiffrée dans le groupe, ancienne boîte détruite après 3 jours). Limites : une clé de groupe partagée mais pas encore utilisée garde sa boîte ; un relais qui voit l'ancienne et la nouvelle boîte peut les relier par le moment de la bascule. |
| **Rotation automatique** sans savoir qu'il y a eu saisie | Fenêtre d'exposition bornée : une table copiée à l'insu de l'utilisateur ne sert plus après la rotation de chaque contact (intervalle aléatoire, 30 jours en moyenne par défaut, 7 à 365 réglables) plus 3 jours. | — |
| Application tierce sur le téléphone (sans privilège) | Rien : le service du facteur n'est pas exporté et vérifie l'UID appelant ; ses fichiers sont privés à l'application. | — |

### Limites
- **Données et batterie** : environ 23 Mio par jour et par conversation en Discret, 117 Mio en
  Équilibré, 94 Mio en Rapide (mesuré : `courier/tests/cost.rs`, protocole v2 depuis A2 — commandes de
  contrôle de 498 octets, dépôts et réponses de relève de 16 Kio, deux échanges par relève), plus le
  surcoût de Tor, à mesurer sur téléphone.
- **Observateur du réseau** (opérateur, Wi-Fi, FAI) : il voit du trafic Tor et peut y distinguer un dépôt
  d'une relève par le sens des gros blocs. Toute relève a la même forme, pleine ou vide (RT-18, corrigé).
  En Discret et Équilibré les instants sont aléatoires et indépendants de l'activité ; **en Rapide il voit
  le moment de chaque envoi** (pas le destinataire, pas le contenu) : l'application le dit. Batterie : verrou de réveil partiel permanent, coût **estimé** jusqu'aux mesures sur
  téléphone (docs/DEVICE_TESTING.md).
- **Groupes** : envoi immédiat (décision provisoire du propriétaire) : le relais voit à quels moments un
  membre écrit dans le groupe ; l'application et la documentation l'indiquent.
- **Re-scellement au mieux** : un blob en attente pour une file remplacée est repris et rescellé ; s'il a
  déjà été déposé dans l'ancienne file détruite avant relève, il est perdu.
- **Redémarrage du téléphone** : le facteur ne redémarre qu'à la prochaine ouverture de l'application.
- **Mémoire du facteur** : la table est en clair dans la mémoire du processus `:facteur` (elle doit
  servir écran éteint) ; son fichier est chiffré par une clé du keystore utilisable téléphone verrouillé.

## Plate-forme : Android uniquement

L'application iOS (tâche 22) est abandonnée (décision du propriétaire, `DECISIONS.md`, « Abandon
d'iOS ») : notifications forcément via Apple (APNs), captures d'écran impossibles à bloquer, binaire
re-signé par l'App Store donc non vérifiable contre un build reproductible. Système recommandé :
**GrapheneOS** (correctifs rapides, Play Services absents ou isolés, durcissement mémoire). L'application
ne dépend d'aucun service Google et fonctionne sans Play Services ; elle avertit si le correctif de
sécurité du système est trop ancien (F17), si le clavier vient d'une application installée et si un
service d'accessibilité est actif.

## Réveils (tâches 21/22 bis, option c) — ce que cela révèle et ce que cela ne révèle pas

**Désactivés par défaut.** Activés, ils remplacent la relève périodique par un réveil UnifiedPush envoyé par le
distributeur choisi par l'utilisateur.

Ce que **le service de push** (le distributeur UnifiedPush et son serveur, par exemple ntfy) apprend :
- qu'**un appareil précis** (le sien : compte ou point de terminaison UnifiedPush) a installé
  l'application et activé les réveils ;
- **à quels instants** il est réveillé, à un délai aléatoire près (5 à 60 s par défaut), avec des
  réveils regroupés et, si activés, des réveils factices indiscernables ;
- l'adresse IP du relais de réveil (serveur public).

Ce qu'il **n'apprend pas** : ni contenu (le corps UnifiedPush est un octet constant chiffré pour une clé
dont la partie privée a été détruite), ni conversation, ni
expéditeur, ni nombre de messages, ni adresse de file ou de relais de messages, ni identité de
l'utilisateur dans l'application.

Ce que **l'opérateur du relais de réveil** apprend : le point de terminaison UnifiedPush de chaque
inscription (donc, avec la coopération du serveur de push, l'appareil), les instants de
`WAKE` reçus, lesquels sont factices (il les crée), et un volume de demandes. Il n'apprend ni qui
demande un réveil (Tor, aucune signature, aucune identité), ni les files, ni le contenu. Il ne reçoit
aucune donnée des relais de messages, qui refusent les commandes de réveil.

Risques et atténuations :
- **Corrélation par l'heure** : un adversaire qui voit **à la fois** les dépôts d'un relais de messages et
  les réveils (relais de réveil et relais de messages chez le même opérateur, ou service de push et
  relais de messages coopérants) peut relier un dépôt au réveil qui suit et donc une file à un appareil.
  Atténuations : relais de réveil distinct imposé par le client (refus d'un relais de file), délai
  aléatoire, regroupement, réveils factices, bruit de trafic des dépôts. Non éliminé : c'est la raison
  du réglage désactivé par défaut et de l'écran d'explication.
- **Ancien contact ou contact hostile** : il connaît l'adresse de réveil et peut envoyer des `WAKE` sans
  fin (épuisement de batterie, « sonde » de présence). Atténuations : preuve de travail par `WAKE`,
  plafond par heure (12 par défaut, regroupés), réponse toujours « OK » (il n'apprend pas si
  l'inscription existe), rotation (réactiver les réveils change l'adresse, que les contacts supprimés ne
  reçoivent pas). Un contact peut aussi diffuser l'adresse : tout le monde peut alors réveiller
  l'appareil dans la limite du plafond, sans rien apprendre.
- **Adresse de réveil choisie par un contact** : un contact peut annoncer n'importe quel relais de
  réveil ; l'appareil qui envoie `WAKE` s'y connecte alors via Tor, sur un circuit isolé, sans aucun
  identifiant : il ne révèle que « un contact de cet utilisateur vient de déposer quelque chose ».
- **Le réveil ne déclenche qu'une relève** (règle A4, testé) : un réveil forgé ne peut ni exporter, ni
  effacer, ni modifier quoi que ce soit ; il coûte une relève via Tor.
- **Groupes** : les messages de groupe ne réveillent pas (limite) ; ils sont relevés au réveil suivant,
  à l'ouverture ou par la connexion persistante.
- **Coffre ouvert en arrière-plan** : un réveil ne peut relever que si le coffre est resté ouvert.
  Android l'exige explicitement (mode « Rester connecté en arrière-plan »). Application tuée ou
  verrouillée : les réveils sont ignorés.

## Médias à vue unique et durée par défaut (partie 3, point 6) — limites

- **La vue unique est une politesse entre clients honnêtes, pas une protection contre le
  destinataire.** Elle garantit que l'application officielle n'affiche le contenu qu'une fois, ne permet
  pas de l'enregistrer et l'efface du coffre avant de le montrer. Elle n'empêche pas le destinataire de
  photographier son écran avec un autre appareil, ni d'utiliser une application modifiée qui garde le
  contenu. `FLAG_SECURE` bloque seulement les captures d'écran du téléphone lui-même.
- Le contenu est effacé du coffre **avant** d'être montré : si l'application est tuée à cet instant, ou si
  le fichier est illisible, il est perdu. C'est le choix voulu (jamais deux ouvertures).
- Pendant l'affichage, l'image décodée est en mémoire vive ; elle est oubliée à la fermeture, au
  changement d'écran et au verrouillage. Un téléphone déjà infecté reste hors périmètre.
- L'expéditeur ne sait pas si le contenu a été ouvert : aucun accusé « vu » n'est envoyé.
- Le relais ne distingue pas une vue unique d'une autre pièce jointe (l'indicateur est dans le message
  chiffré).
- **Durée par défaut.** La proposition envoyée à l'établissement de la conversation est un message
  chiffré ordinaire de taille fixe : le relais voit un dépôt de plus, rien d'autre. Si elle se perd, les
  deux côtés peuvent afficher des durées différentes ; chaque message s'efface tout de même des deux
  appareils à la durée choisie par son expéditeur. Un contact peut toujours changer la durée de la
  conversation (réglage visible dans l'historique) : la durée éphémère ne protège pas d'un contact qui
  garde les messages.

## Sauvegarde chiffrée manuelle (B4)

Ce que la sauvegarde protège et ne protège pas :

- **Qui a le fichier sans les six mots ne lit rien** : clé dérivée par Argon2id (128 Mio, 3 passes) d'une
  phrase tirée au hasard parmi 7 776⁶ ≈ 2⁷⁷ ; chiffrement authentifié XChaCha20-Poly1305 ; tout octet
  modifié est refusé. La taille est arrondie par paliers : elle ne donne qu'un ordre de grandeur du
  volume.
- **Qui a le fichier et les six mots lit tout l'historique sauvegardé**, sans le téléphone, sans la
  phrase du coffre, sans le keystore. C'est le prix d'une sauvegarde : elle sort du périmètre protégé par
  le matériel. D'où : désactivée par défaut, phrase générée (pas choisie), affichée une seule fois.
- **Le fichier est reconnaissable** (en-tête « PMBK ») : il prouve l'usage de l'application.
- **Aucune clé n'y figure** : un fichier volé ne permet ni de lire les messages futurs, ni de se faire
  passer pour l'utilisateur, ni de relire le trafic enregistré (règles A1, A2, B5 intactes).
- **Les messages éphémères et les contenus à vue unique n'y entrent jamais** : un fichier exporté ne doit
  pas leur survivre. Un fichier forgé qui en contiendrait est filtré à la restauration.
- **Une sauvegarde fige ce que l'utilisateur ou ses contacts effaceront plus tard** : un message
  « supprimé pour tous » après l'export reste dans le fichier. Limite inhérente, affichée nulle part
  ailleurs qu'ici : à ajouter à l'écran si le propriétaire le souhaite.
- **La restauration ne crée ni contact ni clé** : une archive ne peut rien envoyer ; un fichier forgé par
  quelqu'un qui connaît la phrase ne peut qu'ajouter des conversations en lecture seule, marquées comme
  archives.
- Limites de cette première version : la phrase du coffre n'est **pas redemandée** avant un export
  (quelqu'un qui tient le téléphone déverrouillé et l'application ouverte peut exporter ; il peut aussi
  tout lire à l'écran) ; la phrase de six mots traverse la mémoire de l'interface (chaîne Kotlin non
  effaçable) le temps de l'affichage ; le fichier complet est en mémoire pendant l'export (32 Mio au
  plus). Non vérifié sur appareil : le sélecteur de fichiers du système et ce que le fournisseur de
  documents choisi fait du fichier (un nuage, par exemple — le texte de l'écran ne le déconseille pas
  encore explicitement).

## Ponts Tor simples (B5, étape 1)

- **Ce que cela apporte** : le téléphone ne se connecte plus à une entrée de Tor de la liste publique.
  Un observateur qui se contente de comparer les adresses jointes à cette liste ne voit plus « Tor » ;
  un blocage par liste d'adresses est contourné.
- **Ce que cela n'apporte pas** : le trafic vers un pont simple **n'est pas déguisé** ; une inspection
  du trafic (forme de la poignée de main TLS de Tor, taille des cellules) le reconnaît. Seuls les
  transports enfichables (obfs4…) y répondent ; ils ne sont pas pris en charge (décision du
  propriétaire : étape 1 seulement).
- **Le pont connaît l'adresse IP de l'utilisateur**, comme toute entrée de Tor ; il ne voit ni les
  relais de messagerie joints ni le contenu. Un pont tenu par l'adversaire sait donc que cette adresse
  utilise Tor, et quand.
- **Pas de repli** : si aucun pont ne répond, Tor ne démarre pas (l'application affiche « connexion à
  Tor… ») ; elle ne retombe jamais sur une connexion directe sans que l'utilisateur retire les ponts.
  Des ponts enregistrés devenus illisibles bloquent aussi le réseau (RT-26).
- **Provenance des ponts** : à la charge de l'utilisateur. Une ligne de pont donnée par l'adversaire
  le fait passer par un pont de l'adversaire (qui voit son IP et l'heure, rien d'autre) ; l'écran le dit
  (« un pont connaît votre adresse IP »).
- **Sur l'appareil** : les lignes sont dans un fichier du facteur scellé par le keystore (même clé que
  son état) ; elles ne sont ni journalisées ni réaffichées. Qui lit ce fichier avec les droits de
  l'application apprend quels ponts sont utilisés.
- Ne change rien à ce que voient les relais de messagerie (règle F18, RT-15, RT-17 inchangés).
- **Non vérifié** : aucune connexion réelle par un pont n'a été faite (ni ici, ni sur émulateur, ni sur
  téléphone) ; seuls l'analyse des lignes, la construction du client Arti hors ligne et le parcours du
  réglage sont testés.

## Retour à une ancienne copie du coffre (B6, RT-14)

Adversaire : quelqu'un qui a pu copier le fichier du coffre et peut le remettre plus tard (accès au
téléphone déverrouillé ou accès système), sans pouvoir réécrire le keystore matériel.

- **Ce qui est fait** : l'ouverture **annonce** qu'un coffre est plus ancien que le dernier état que le
  téléphone a vu, ou que la trace de cet état a disparu. Détails et tableau des cas : `docs/REDTEAM.md`,
  RT-14.
- **Ce qui n'est pas fait** : rien n'empêche d'ouvrir l'ancienne copie (avertir, pas refuser) ; on ne
  sait pas dire **ce qui** a changé ; une copie faite depuis la dernière avance d'époque (au plus un
  jour, et aucun effacement depuis) est acceptée sans rien dire ; un adversaire capable de remettre
  aussi l'ancien contenu du keystore n'est pas détecté.
- **Nouvelle métadonnée locale** : un fichier `vault_epochs` hors du coffre et une clé du keystore, changée
  à chaque avance et à chaque ouverture, avec une date neutralisée (RT-36). Depuis le module « coffre leurre », l'époque part d'un nombre tiré au sort et chaque
  entrée est scellée par son coffre : sans le coffre ouvert, le fichier ne dit plus rien. Rien ne sort de
  l'appareil.
- **Non vérifié sur appareil** : destruction réelle d'une clé du keystore (StrongBox, TEE), comportement
  après une mise à jour du système, durée de création d'une clé à chaque avance.

## Demande d'invitation détournée (RT-22) et modèle formel (B7)

Un attaquant qui tient le relais et a lu deux invitations du même invitant ne peut plus faire aboutir
la demande de l'une dans le contact de l'autre (corrigé, `docs/REDTEAM.md` RT-22 ; prouvé dans le
modèle, lemmes `e4` et `e5`). La limite documentée
de l'invitation reste : qui lit le lien avant l'invité peut prendre sa place, et seul le numéro de
sécurité le révèle. Le modèle formel (`formal/`) établit, pour le 1-à-1 et dans ses abstractions, le
secret des clés de file, des graines d'envoi et des messages, et l'accord des deux côtés en fin de
poignée de main, face à un relais malveillant. Il ne dit rien du temps, des volumes, de la
disponibilité, des groupes, ni de la conformité du code au modèle.

## Second coffre, dit « coffre leurre » (module 1)

Adversaire : quelqu'un qui fouille le téléphone, exige une phrase de passe et l'obtient. Il ouvre un coffre,
et veut savoir s'il en existe un autre. On suppose qu'il a **tous les fichiers** de l'application, la phrase
du coffre montré, et l'usage des clés du keystore.

**Ce qui est fait.** Toutes les installations ont la même forme, avec ou sans second coffre :
- `vault.slots` (deux sels), `a.db` et `b.db` (64 Mio chacun, taille fixe), `a.box` et `b.box` (76 Mio
  chacun, état du facteur mis de côté), `vault_epochs` (toujours deux entrées), une seule clé du keystore
  pour cette mémoire, sous un nom tiré au sort. Environ 280 Mio **pour tout le monde** ;
- sans second coffre, l'emplacement libre est un vrai coffre, créé de la même façon, dont la phrase, tirée au
  hasard, est aussitôt oubliée ;
- l'ouverture dérive toujours les deux clés et essaie toujours les deux emplacements ;
- aucun coffre ne contient d'indication sur l'autre, et l'application elle-même ne peut pas savoir. Le texte
  des réglages est identique partout ;
- le facteur sert un seul coffre. Au changement, il met l'état du précédent de côté, chiffré par une marque
  que seul ce coffre connaît, et oublie ses compteurs, sa notification, son jeton de réveil et ses options ;
- aucune phrase n'efface quoi que ce soit.

**Mesure** : un programme qui apprend sur des téléphones dont il connaît la réponse, puis juge des téléphones
neufs, ne fait pas mieux que le hasard (`redteam/tests/decoy_vault.rs`, `docs/REDTEAM.md` RT-25).

**Ce que cela ne protège pas.** Ne jamais dire « indétectable » :
- **Traces du système de fichiers.** Android (F2FS) écrit chaque modification à un nouvel endroit. Avec un accès
  système (root) ou une copie brute du stockage, la répartition des blocs de `a.db` et `b.db` peut montrer
  que les deux ont été réécrits au fil du temps. **Non mesuré**, et sans parade dans l'application : contre un laboratoire
  équipé, considérez que le second coffre peut être découvert.
- **Un arrêt brutal pendant une écriture** laisse un journal au nom de l'emplacement qui écrivait, jusqu'à
  l'ouverture suivante (RT-36).
- **Deux copies à deux dates.** Comparer les fichiers montre quel emplacement a changé.
- **Les minutes qui suivent un changement de coffre.** Jusqu'au créneau suivant du facteur (2 min 30 en
  moyenne en Discret), les dates des boîtes portent encore la trace du changement.
- **Téléphone saisi pendant que l'autre coffre est ouvert, ou le dernier ouvert** : le facteur sert le dernier
  coffre ouvert. Son état, lisible avec le keystore, montre des files que le coffre exigé n'explique pas. Il
  faut ouvrir en dernier celui qu'on accepte de montrer.
- **Le relais** voit toutes les files d'un coffre se taire ensemble au changement, et peut voir celles de l'autre
  reprendre. Le second coffre commence sans relais : en choisir un autre.
- **Le reste du téléphone** : consommation de données et de batterie, notifications passées, clavier, historique d'installation,
  inscription auprès du distributeur UnifiedPush (tenue par une autre application).
- **Les sauvegardes exportées** : chaque coffre a la sienne. Deux fichiers « PMBK » de phrases différentes font
  poser la question. Ne garder avec le téléphone que celle du coffre à montrer.
- **Les correspondants** peuvent savoir qu'un compte existe et qu'il ne répond plus.
- **Un coffre vide n'est pas crédible.**

**Ce que cela coûte aux autres utilisateurs.** On peut exiger « l'autre phrase » de quelqu'un qui n'en a pas ;
cette personne **ne peut pas prouver** qu'il n'y en a pas. C'est vrai dès que l'application publique propose
la fonction, même à qui ne l'utilise pas. S'y ajoutent une ouverture deux fois plus longue, 280 Mio de
stockage et une capacité limitée à 64 Mio par coffre.

**Nouvelle surface** : un coffre de taille fixe peut se remplir. Un contact pourrait l'essayer exprès : les
pièces jointes reçues ne sont plus gardées quand il reste moins de 8 Mio, et les envois inachevés
sont limités à 2 Mio en tout (RT-25). Sous 4 Mio, une conversation qui occupe déjà 512 Kio de textes reçus n'en
ajoute plus : ces messages-là sont **perdus**, ce que l'écran annonce, pour que ceux des autres arrivent encore (RT-36).
Plusieurs contacts complices, huit au moins, peuvent encore remplir le coffre.
