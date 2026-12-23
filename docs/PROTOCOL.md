# Protocole

Ce document décrit le protocole pour les auditeurs. Il a commencé comme un brouillon de conception ;
**toutes les sections sont aujourd'hui implémentées**, sauf mention contraire dans la section elle-même.
Toute divergence entre le code et ce document est un défaut (checklist de revue, section 7). Les valeurs
numériques sont consignées dans `DECISIONS.md`. Un premier modèle formel du 1-à-1 (§3, §4) est dans
`formal/` ; il a servi à corriger plusieurs phrases de ce document.

Conventions : « DOIT / NE DOIT PAS » au sens de la RFC 2119. Entiers en big-endian.

## 1. Vue d'ensemble

```
 Alice (appareil)                    Relais R1 (Bob reçoit)            Bob (appareil)
 ┌─────────────┐   Tor   ┌──────────────────────────┐   Tor   ┌─────────────┐
 │ pm-core     │ ──────► │ file Q_AB (Alice → Bob)  │ ──────► │ pm-core     │
 │ pm-transport│         └──────────────────────────┘         │ pm-transport│
 │             │   Tor   ┌──────────────────────────┐   Tor   │             │
 │             │ ◄────── │ file Q_BA (Bob → Alice)  │ ◄────── │             │
 └─────────────┘         └──────────────────────────┘         └─────────────┘
                          Relais R2 (Alice reçoit)
```

- Aucun compte, aucun identifiant global. Un utilisateur n'existe pour un relais que sous forme de files
  anonymes et sans lien entre elles.
- Chaque conversation 1-à-1 utilise **deux files unidirectionnelles** (une par sens), chacune créée par
  son **destinataire** sur le relais de son choix.
- Le chiffrement de bout en bout est assuré par **libsignal** (1-à-1) et **OpenMLS** (groupes). Le relais
  ne transporte que des blobs opaques de taille fixe.
- Tout le trafic client passe par **Tor** (Arti) ; les relais sont joignables en service onion.

## 2. Identités et clés (tâches 3, 4, 6)

Chaque installation génère localement, au premier lancement :

| Clé | Rôle | Bibliothèque |
|---|---|---|
| Paire d'identité libsignal (`IdentityKeyPair`) | Authentifie l'utilisateur auprès de ses contacts ; base du numéro de sécurité | libsignal |
| Pré-clés signées, pré-clés à usage unique, pré-clés Kyber (PQXDH) | Établissement de session asynchrone | libsignal |
| Clé de stockage | Chiffre la base SQLCipher | dérivée (Argon2id) de la phrase de passe, combinée à une clé du keystore matériel |

- **Stockage** (implémenté, tâche 3) : coffre = `vault.params` (32 octets non secrets : magie `PMVP`,
  version 1, parallélisme, 2 octets réservés nuls, mémoire Kio u32, itérations u32, sel 16 octets) et
  `vault.db` (SQLCipher 4, clé brute = HKDF-SHA256(sel = secret d'appareil, ikm = Argon2id(phrase de passe,
  sel), info = `pm-core/storage-key/v1`)). La paire d'identité est stockée sérialisée par libsignal.
- **Sessions** (implémenté en mémoire, tâche 4) : chaque bundle contient une pré-clé unique, une pré-clé
  signée et une pré-clé Kyber1024 signées par l'identité (PQXDH). Les messages libsignal circulent sous la
  forme `[type u8] || message sérialisé` (`1` = PreKey, `2` = Signal), ≤ 16 Kio ; texte clair ≤ 12 Kio.
  Les adresses libsignal sont des identifiants de contact locaux aléatoires. Une clé d'identité différente
  de celle connue pour un contact est refusée.
- **État persisté** (implémenté, tâche 19 : `Messenger::save` / `load`) : table `state` du coffre
  (schéma v3, migration automatique depuis v2 ; v4 ajoute la table `prefs` des réglages de
  l'application, sans effet sur le protocole), une ligne remplacée à chaque enregistrement
  (`secure_delete`). Instantané `PMST ‖ version 4 ‖ SHA-256(corps) ‖ corps` (aucune migration : une autre version est refusée) ; corps : état libsignal
  (identifiant d'enregistrement, sessions et clés d'identité des contacts, pré-clés restantes, états de
  confiance), contacts (nom, bundle publié, étape, files avec graines d'authentification et clés de
  file, pièces jointes en cours, réglage éphémère, dernier signe de vie), réglages, état MLS (magasin
  OpenMLS, groupes, boîtes, époque ré-enregistrée et graines de l'époque précédente, réassemblages, files
  d'attente avec graine et nombre d'essais, clés en attente et reçues). Entiers
  big-endian, octets préfixés par une longueur `u32`, lecture stricte (empreinte vérifiée d'abord, aucun
  octet en trop, nombres d'éléments bornés). L'instantané ne quitte jamais le coffre chiffré ; la paire
  d'identité reste dans sa table.
- La clé d'identité **n'est jamais envoyée à un relais**. Elle n'est transmise qu'aux contacts, dans le
  canal chiffré ou dans l'invitation.
- Le **numéro de sécurité** (implémenté, tâche 6) est calculé avec le `Fingerprint` de libsignal (version 2,
  5 200 itérations, comme Signal) à partir des deux clés d'identité ; l'identifiant passé à libsignal est la
  constante `pm-v1` (aucun identifiant global). Le QR de vérification encode l'empreinte combinée ; la
  comparaison est en temps constant (libsignal). Entrée scannée bornée à 1 024 octets.
- **Changement de clé** (implémenté, tâche 6) : une clé d'identité différente reçue pour un contact connu
  (bundle ou message PreKey) est **refusée** et mise en attente ; la conversation passe « non vérifiée »
  avec une alerte visible. **Tant que le changement est en attente, aucun message ne part vers ce contact**
  (`IdentityChanged`, règle C9). Seule une acceptation explicite de l'utilisateur remplace la clé ; l'envoi
  reprend une fois la session ouverte avec la nouvelle clé ; l'alerte reste affichée jusqu'à une nouvelle
  vérification. Un message PreKey n'est pris en compte comme changement de clé que s'il vise une pré-clé
  signée et une pré-clé Kyber **encore détenues** : libsignal contrôle la confiance de l'identité avant
  tout calcul, et un message forgé à partir d'un bundle déjà consommé ne prouve rien (red team RT-09).
- **Effacement des clés usagées** (règles B6, B7) : chaque bundle sert à une seule invitation. Dès que le
  premier message PreKey est accepté (après vérification AEAD par libsignal), la pré-clé unique, la pré-clé
  Kyber puis la pré-clé signée du bundle sont effacées (enregistrements conservés sérialisés dans des
  tampons `Zeroizing`). Un bundle dont l'invitation expire ou est supprimée est effacé en entier. Une
  pré-clé signée ne vit donc jamais plus longtemps que son invitation (7 jours). Il n'existe aucune
  pré-clé signée durable à « renouveler » : le renouvellement de la règle B7 est la naissance d'un lot
  neuf avec chaque invitation. Un balayage (`Client::retain_bundles`), à chaque relève et au chargement
  de l'état, efface toute pré-clé qui n'appartient pas à une invitation en attente, relais joignable
  ou non. Les clés de message
  déjà utilisées sont supprimées par le Double Ratchet de libsignal.
- **Types secrets** (règle A1) : phrase de passe, secret d'appareil, clé de stockage, clés de file, identité
  et clés d'authentification de file vivent dans les modules `pm_core::secrets` / `pm_proto::secrets` ;
  ils ne sont ni affichables ni sérialisables et n'exposent jamais leurs octets hors du crate.
- **Bundle de clés publiques** (règle A2) : seul `PublicKeyBundle` fait sortir des clés de l'appareil
  (clés publiques et signatures). L'empreinte d'une clé d'identité est
  `SHA-256("pm-identity-fp-v1" ‖ clé d'identité sérialisée (33 octets))`.

## 3. Files (tâches 7, 8)

### 3.1 Modèle
Une file est créée par son destinataire, qui génère `recipient_auth` : paire de clés de signature
(Ed25519, RustCrypto) pour lire/supprimer la file.

L'expéditeur génère **lui-même** `sender_auth` (Ed25519) et n'en transmet que la clé publique, dans son
premier message chiffré ; le destinataire l'enregistre auprès du relais par `KEY`. **Aucune clé d'identité,
de session ou de lecture de file ne circule jamais** (ni dans une invitation, ni dans un message).

Deux exceptions, limitées à une *graine d'authentification d'expéditeur* (elle ne permet que de signer des
dépôts dans une file donnée, ni de la lire ni de déchiffrer quoi que ce soit), et toujours à l'intérieur
d'un message chiffré de bout en bout : `Handshake::Move`, où celui qui remplace sa file de réception
fournit à son contact la graine avec laquelle déposer dans la nouvelle ; et la carte de membre
d'un groupe, qui porte la graine de dépôt initiale de la boîte du membre, remplacée par une graine
dérivée de l'époque MLS dès que le membre a rejoint le groupe (RT-12). Relecture indépendante, L7.

Le relais attribue deux identifiants **aléatoires indépendants** de 32 octets : `recv_id` (lecture) et
`send_id` (dépôt). L'expéditeur ne connaît que `send_id` ; le relais ne connaît que les clés publiques.
Tant qu'aucune clé d'envoi n'est enregistrée, la file n'accepte qu'**un seul** dépôt, accompagné d'une
preuve de travail (§9) ; ensuite, seuls les dépôts signés par `sender_auth` sont acceptés.

### 3.2 Opérations du relais (implémenté, tâche 7)

Connexion : à l'ouverture, le relais envoie un bloc `HELLO` contenant un **nonce de session** aléatoire de
32 octets suivi de la **difficulté** de la preuve de travail (1 octet, 0 à 28, §9). Toute commande
authentifiée est signée (Ed25519) sur :
`"pm-relay-v2" || nonce_de_session || cmd || corps_sans_signature` — une signature n'est donc valable que
pour une connexion (pas de rejeu d'une connexion à l'autre). Toute commande se termine par
`sig(64) ‖ preuve_de_travail(u64)` ; la preuve est nulle et ignorée quand elle n'est pas exigée.

| Cmd | Corps (client → relais) | Signée par | Réponse | Effet |
|---|---|---|---|---|
| `NEW` 0x01 | `recipient_pub`(32) ‖ classe d'inactivité(1) ‖ sig(64) ‖ pow(8) | clé du destinataire (preuve de possession) + preuve de travail | `IDS` | crée la file, renvoie `recv_id`(32) ‖ `send_id`(32) |
| `KEY` 0x02 | `recv_id` ‖ `sender_pub`(32) ‖ sig | destinataire | `OK` | enregistre ou remplace la clé d'envoi (seul le destinataire le peut ; l'ancienne clé est aussitôt refusée) |
| `SEND` 0x03 | `send_id` ‖ blob(`BLOB_LEN`) ‖ sig ‖ pow | expéditeur (sig nulle tolérée pour l'unique premier dépôt sans clé, avec preuve de travail) | `OK` | dépose un blob |
| `RECV` 0x04 | `recv_id` ‖ `ack_blob_id`(16) ‖ sig | destinataire | `MSG` ou `EMPTY` | supprime le blob `ack_blob_id` s'il est dans la file (identifiant nul : aucun ; identifiant inconnu : ignoré), puis renvoie le plus ancien blob restant : `blob_id`(16, jamais nul) ‖ blob |
| `DEL` 0x06 | `recv_id` ‖ sig | destinataire | `OK` | détruit la file et ses blobs |

Il n'y a **pas de commande d'acquittement** (protocole v2, A2) : un blob reçu est acquitté par la relève
suivante de la même file. Une relève a ainsi toujours la même forme, que la file soit vide ou non (red team
RT-18). Sans acquittement, le relais rend le même blob à chaque relève.

Réponses : `HELLO` 0x80, `OK` 0x81, `IDS` 0x82, `MSG` 0x83, `EMPTY` 0x84, `ERR` 0x85 (corps : 1 octet,
`1` = refusé, `2` = mal formé, `3` = quota). « Refusé » couvre indistinctement file inexistante, signature
invalide, preuve de travail absente ou insuffisante et opération non permise (pas d'oracle sur l'existence d'une file).

- **TTL** : tout blob non récupéré est effacé après 14 jours *(configurable, plafond dur 14 jours)* ; une
  file que son destinataire ne relève plus (`RECV`/`KEY`/`DEL` signés ; un dépôt ne compte pas) est
  détruite après la plus courte de deux durées : la limite du relais (`queue_inactivity_days`, défaut
  90 jours) et la **classe d'inactivité** demandée dans `NEW` (0 = limite du relais, 1 = 7 jours,
  2 = 30 jours ; toute autre valeur est mal formée). C'est l'**expiration de l'identité** : un utilisateur
  dont le téléphone ne relève plus (éteint, perdu, sans réseau, application supprimée — le facteur relève
  même application verrouillée, et redémarre avec le téléphone) voit ses files disparaître. Trois classes seulement, pour qu'une durée
  choisie ne devienne pas un marqueur reliant les files d'un même utilisateur.
- **Horodatages** : le relais ne conserve que l'heure arrondie (heures depuis l'époque Unix).
- **Quotas** : nombre de files, de blobs par file et de blobs au total bornés par configuration.
- **Journalisation** : le relais n'a **aucune** journalisation ; il ne connaît pas l'adresse IP des clients
  (accès via Tor) et n'en stocke aucune.
- Recherche des files par table de hachage sur des identifiants aléatoires de 32 octets.

### 3.3 Chiffrement de file (implémenté, tâche 8 : `pm_core::queue`)

Problème : un message libsignal contient des en-têtes en clair (clé de ratchet, compteurs) et, pour un
message PreKey, la **clé d'identité de l'expéditeur**. Transmis tels quels, ils permettraient à un relais
de relier toutes les files d'un même utilisateur.

Solution (comme SimpleX) : chaque file a une **clé de file** symétrique aléatoire de 32 octets, connue
seulement de l'expéditeur et du destinataire (transmise dans l'invitation ou dans le canal chiffré). Le
blob déposé est :

```
blob = nonce(24) ‖ XChaCha20-Poly1305(clé_de_file, nonce, données_associées = send_id, clair_paddé)
clair_paddé = longueur(u16) ‖ message_filaire_libsignal ‖ zéros   (PADDED_LEN = 12 288 octets)
BLOB_LEN = 24 + 12 288 + 16 = 12 328 octets
```

Le relais ne voit que des blobs aléatoires de taille fixe. AEAD de RustCrypto (`chacha20poly1305`),
nonce aléatoire de 192 bits (pas de risque de collision).

### 3.4 Liaison de files
Pour qu'un relais ne puisse pas relier deux files au même utilisateur :
- chaque file a ses propres clés et identifiants (aucune clé partagée entre files) ;
- chaque file est servie par un **circuit Tor distinct** (isolation de flux Arti par file) ;
- les relevés (`RECV`) de différentes files sont décalés aléatoirement dans le temps.

## 4. Ajout de contact (implémenté, tâche 8)

Code : `pm_core::invitation`, `pm_core::handshake`, `pm_core::messenger`. Le cœur ne fait aucune
entrée/sortie : il passe par l'interface `RelayLink` (implémentée par le transport Tor, tâche 11), qui
récupère le nonce de session du relais et signe chaque commande avec la clé indiquée.

### 4.1 Invitation
Alice crée une file `Q_BA` (Bob → Alice) avec une clé de destinataire neuve, tire une clé de file neuve,
génère un bundle libsignal neuf (pré-clé unique, pré-clé signée, pré-clé Kyber1024) et encode l'invitation
(entiers big-endian) :

```
Invitation v2 = version u8 (= 2)
              | expires_at u64 (secondes Unix ; création + 7 jours)
              | relay_len u8 | relay (1 à 255 octets, [a-z0-9._:-])
              | send_id (32) | clé de file (32)
              | empreinte de la clé d'identité d'Alice (32)
              | PublicKeyBundle :
              | registration_id u32 | device_id u8
              | pré-clé unique : id u32 | clé publique (33)
              | pré-clé signée : id u32 | clé publique (33) | signature (64)
              | pré-clé Kyber  : id u32 | longueur u16 | clé publique (n ≤ 2048) | signature (64)
              | clé d'identité (33)
```

- Taille réelle ≈ 1 900 octets (≤ 3 072 acceptés) ; lien `pm://invite/<base64url sans bourrage>`
  (≤ 4 096 caractères acceptés). Transmise par **QR code** (en personne, recommandé) ou par **lien**.
- Décodage strict : taille exacte, clés validées par libsignal et sous forme canonique (ré-encodage
  identique), aucun octet superflu. Les signatures des pré-clés sont vérifiées par libsignal à
  l'ouverture de session.
- **Empreinte d'identité** (règle C11) : une invitation dont l'empreinte ne correspond pas à la clé
  d'identité du bundle est refusée (`IdentityMismatch`) ; après l'ouverture de session, Bob vérifie encore
  que l'identité retenue pour Alice a bien cette empreinte, sinon il oublie la session et n'envoie rien.
  L'empreinte peut être comparée hors bande (affichage, QR).
- **Clé de file** : c'est un secret **partagé avec le seul contact** ; elle voyage dans l'invitation (canal
  choisi par l'utilisateur) ou chiffrée de bout en bout dans la demande, jamais vers le relais. Quiconque
  intercepte le lien avant Bob peut s'y substituer : le numéro de sécurité le révèle (§2, menace A6).
- **Usage unique** : assuré par le **client** de l'invitant, même face à un relais malveillant — une
  invitation ne fait traiter qu'une demande (son état « invité » et ses pré-clés sont consommés et
  effacés ; lemmes `f1`, `f2` du modèle formel). Le relais honnête ajoute seulement que le second
  déposant est refusé tout de suite (une file n'accepte qu'un dépôt non signé), et l'accepteur détruit
  alors sa file de réponse. Il n'y a donc pas de champ `nonce`.
- **Une demande ne vaut que pour son invitation.** Les pré-clés d'un appareil sont communes à toutes ses
  invitations en attente ; l'invitant DOIT donc ignorer, sans rien consommer ni alerter, un message
  PreKey qui vise des pré-clés encore détenues autres que celles du bundle de l'invitation (ou du
  contact) dont il relève la file. Sans cela, quelqu'un qui a lu deux invitations du même invitant
  pouvait faire aboutir la demande faite pour l'une dans le contact de l'autre (red team RT-22).
- **Expiration** : vérifiée par l'accepteur (`Expired`) ; l'invitant détruit la file (`DEL`) au premier
  relevé après expiration. Le relais l'aurait de toute façon supprimée après inactivité.

### 4.2 Poignée de main
Trois messages de contrôle, chiffrés par libsignal **puis** par la clé de file (§3.3), de même taille
fixe que les messages applicatifs (8 192 octets avant chiffrement) : le relais ne peut pas les distinguer
d'un message ordinaire.

```
en-tête : version u8 (= 1) | type u8 | 2 octets (nuls, sauf types 15, 24 et 25 : numéro d'annonce u16, jamais nul) | charge utile | zéros
type 8  demande      : relay_len u8 | relay | send_id (32) | clé de file (32) | clé publique d'envoi (32)
type 9  acceptation  : clé publique d'envoi (32)
type 10 prêt         : (vide)
type 15 file déplacée: relay_len u8 | relay | send_id (32) | clé de file (32) | graine d'envoi (32)
type 16 renouvellement: (vide)
type 24 Bluetooth    : moitié de secret (32) | jour u64 (secondes Unix / 86 400)
type 25 fin Bluetooth: (vide)
```

1. Bob lit l'invitation, vérifie version, bornes et expiration, ouvre la session libsignal (PQXDH) avec le
   bundle d'Alice, crée sa file de réception `Q_AB` sur le relais de son choix (clé de destinataire et clé
   de file neuves) et génère sa clé d'envoi `s_B` pour `Q_BA`.
2. Bob dépose dans `Q_BA` la **demande** (dépôt non signé, le seul autorisé) : adresse de `Q_AB`, son
   `send_id`, sa clé de file et la partie publique de `s_B`. C'est un message libsignal PreKey ; la clé
   d'identité de Bob qu'il contient n'est visible qu'après déchiffrement de file.
3. Alice relève `Q_BA`, déchiffre, enregistre `s_B` sur `Q_BA` (`KEY`) — la file est désormais fermée à
   tout autre expéditeur —, génère `s_A` pour `Q_AB` et dépose dans `Q_AB` l'**acceptation** (dépôt non
   signé unique) contenant la partie publique de `s_A`. Événement local `ContactRequested`.
4. Bob relève `Q_AB`, enregistre `s_A` (`KEY`) et dépose dans `Q_BA`, **signé** par `s_B`, le message
   **prêt**. Événement local `ContactConnected`.
5. Alice reçoit **prêt** : `ContactConnected`. Les messages applicatifs ne sont acceptés et envoyés qu'à
   partir de cet état (`NotReady` sinon). Un message applicatif du contact reçu alors que « prêt »
   manque encore (perdu, ou arrivé après) vaut « prêt » : il prouve la même chose, la session du
   contact (relecture indépendante, M5).

Une demande ou une « file déplacée » dont le `send_id` est déjà celui d'une autre file d'envoi de
l'appareil est ignorée (relecture indépendante, M2) : deux contacts ne partagent jamais une file.

**Reprise après coupure** (plan de travail, partie 4). Une étape de la poignée de main comporte des
commandes vers un ou deux relais ; le réseau peut tomber entre deux d'entre elles, ou après qu'un relais a
appliqué une commande mais avant que sa réponse n'arrive. Pour qu'aucune coupure ne laisse la mise en
relation sans issue, chaque étape est **décidée une fois, gardée dans l'état, puis rejouée** :

- À la réception de la demande (resp. de l'acceptation), le client déchiffre, chiffre **une seule fois**
  sa réponse (acceptation, resp. « prêt ») et garde dans son état : la clé publique d'expéditeur du
  contact à enregistrer (`KEY`) et ce chiffré. L'état est enregistré dans le coffre **avant** que le
  message reçu soit acquitté auprès du relais. États : `Accepting` (invitant), `Finishing` (invité).
- Côté invité, si le dépôt de la demande n'est pas confirmé (erreur réseau), le chiffré de la demande est
  gardé de la même façon (`Requesting`) au lieu d'abandonner l'acceptation.
- À chaque relève, avant de lire la file du contact, le client rejoue l'étape en attente : `KEY` sur sa
  propre file (sans effet s'il est déjà passé), puis dépôt du **même chiffré** dans la file du contact
  (aucune clé de message n'est consommée par tentative). Relais injoignable : rien ne change, la relève
  suivante réessaie.
- Demande et acceptation sont l'unique dépôt non signé de leur file : une nouvelle tentative **refusée**
  par le relais signifie que la première était arrivée ; l'étape est alors tenue pour confirmée. (Si
  l'invitation a en réalité servi à quelqu'un d'autre, l'invité attend sans suite : rien d'autre n'est
  envoyé, aucune clé n'est exposée ; le contact en attente peut être supprimé.) « Prêt » est un dépôt
  signé ordinaire : un doublon éventuel est rejeté par libsignal chez le destinataire.
- Recevoir l'acceptation en `Requesting`, ou « prêt » en `Accepting`, prouve que le dépôt non confirmé
  était arrivé : l'étape suivante s'enchaîne.
- La reprise n'émet que les commandes déjà prévues par la poignée de main, vers la file annoncée par la
  session authentifiée ; aucun message reçu ne déclenche autre chose (règle A4).

Une relève interrompue par le réseau rend les événements déjà produits (messages déchiffrés, étapes de
mise en relation) au lieu de les perdre ; l'erreur n'est renvoyée que si rien n'a été produit.

Non repris automatiquement : la création de l'invitation ou de la file de réponse (l'utilisateur relance
l'action ; une file créée mais inconnue du client expire d'elle-même sur le relais).

**File déplacée** (type 15, red team RT-13). Le relais est sans état durable : un redémarrage efface
toutes ses files. Quand la relève signée de notre file de réception d'un contact **établi** reçoit
`refusé`, le client crée une nouvelle file sur le même relais, tire une graine d'envoi neuve, en enregistre
la clé publique (`KEY`) et dépose l'annonce `file déplacée`, chiffrée par la session libsignal, dans la
file **du contact** (dépôt signé ordinaire). À réception (conversation établie uniquement), le contact
remplace sa file d'envoi ; rien d'autre. Si l'annonce ne peut pas être déposée (la file du contact a
disparu elle aussi : même relais redémarré), la nouvelle file est détruite et la perte est signalée
(`QueueLost`) : une nouvelle invitation est nécessaire. Après une annonce déposée, l'ancienne file est
détruite (`DEL`, au mieux : utile si le relais avait menti). Une tentative par contact et par lancement,
réussie ou non (un relais qui répondrait « refusé » à volonté n'obtient qu'un rétablissement) ; erreur
réseau → nouvelle tentative à la relève suivante. D'où la recommandation de relais d'opérateurs
différents pour chaque sens. Les boîtes de groupe ne sont pas rétablies (la perte n'y est pas signalée).

**Renouvellement** (type 16, « renouveler toutes mes files » et rotation périodique, décision du
propriétaire). `Messenger::renew_all_queues` : pour chaque contact établi, nouvelle file de réception
annoncée par `file déplacée` (comme ci-dessus), puis demande `renouvellement` : « remplace la file où je
t'écris ». À réception (conversation établie uniquement, **au plus une fois par 24 h et par contact**,
`RENEW_MIN_INTERVAL_SECS`), le contact remplace sa propre file de réception pour nous et répond par une
`file déplacée` ; au-delà, la demande est ignorée. Les anciennes files sont encore relevées pendant 3 jours
(`RETIRE_GRACE_SECS`, messages en vol), puis détruites (`DEL`). Les blobs encore en attente dans le facteur
de l'expéditeur, scellés pour l'ancienne file, sont repris (`TakePending`), ouverts avec l'ancienne clé de
file ; les messages chiffrés (libsignal) obtenus sont **gardés dans le coffre** (`unsent`, 512 au plus par
contact), l'état est enregistré, puis ils sont rescellés pour la nouvelle file et déposés dans l'ordre ;
un échec (réseau coupé, sortie pleine) les laisse dans le coffre, et chaque relève, entretien ou envoi
réessaie, avant tout nouveau message du même contact. Limite : ces dépôts partent à l'instant du
déverrouillage (dépôt direct par le facteur, la nouvelle file n'étant pas encore dans sa table), hors
du rythme des créneaux ; événement rare (changement de file avec messages en attente).

**Annonce sans retour en arrière** (relecture indépendante, M6). L'annonce `file déplacée` est chiffrée,
ajoutée aux messages à déposer (`unsent`) et l'état est enregistré (nouvelle file en place, ancienne en
retrait) **avant** le dépôt. Si le dépôt échoue sans réponse (réponse perdue, relais injoignable), on ne
revient pas à l'ancienne file : le relais a peut-être gardé l'annonce. Elle est redéposée à chaque
relève, entretien ou envoi ; un doublon est écarté par libsignal. L'ancienne file n'est pas détruite tant
qu'un message repris reste à déposer. Retour à l'ancienne file seulement si l'annonce n'a jamais pu
partir (échec avant l'enregistrement), ou, pour une file disparue (RT-13), si le relais du contact refuse
le dépôt (sa file a disparu aussi : perte signalée).

**Numéro d'annonce** (relecture indépendante, G6). Chaque « file déplacée » porte un numéro u16
croissant, propre à la conversation et au sens, jamais réutilisé même si l'annonce échoue. Le contact ne
suit que l'annonce dont le numéro dépasse le dernier suivi : une annonce plus ancienne, livrée en retard
par un relais, ne ramène plus l'envoi vers une file abandonnée. À 65 535 annonces, la file de cette
conversation n'est plus remplacée (environ 179 ans au rythme d'un renouvellement par jour).

**Réserves urgentes** (relecture indépendante, M7). « Renouveler toutes mes files », la demande
`renouvellement` d'un contact et la file disparue (RT-13) ne créent plus rien sur-le-champ : le principal
demande au facteur une réserve marquée *urgente*, créée à un instant exponentiel propre de moyenne
10 min (au lieu de la période de rotation). Relais : un autre que celui de la file actuelle et que celui où nous
écrivons au contact, si la liste en offre un ; sinon un autre que celui où nous écrivons ; sinon
l'actuel. L'entretien suivant l'adopte comme les autres, puis envoie, pour « renouveler toutes mes
files », la demande `renouvellement` au contact. Une file disparue est remplacée sans délai de grâce ;
d'ici l'adoption (créneau du facteur **puis** déverrouillage), le contact ne peut pas nous écrire. Perdue
une seconde fois dans la même session, elle est signalée perdue, sans nouvel essai.

**Renouvellement automatique décalé** (red team RT-17 ; période moyenne 1 jour par défaut, 7, 30, 90,
365 jours ou désactivé). Par conversation établie : (1) à l'entretien, le principal ajoute à la table du
facteur une *demande de réserve* (relais autre que celui où nous écrivons au contact si la liste de
relais en offre un, graine du destinataire, clé publique d'expéditeur, durée de vie) : aucune commande ne
part vers le relais ; (2) le facteur crée la file (`NEW` puis `KEY`, signés par cette graine) à un
instant exponentiel propre à cette réserve, puis la relève comme les autres ; (3) à l'entretien suivant,
le principal l'adopte : il tire la clé de file, remplace sa file de réception et met l'annonce `file
déplacée` dans la sortie du facteur (créneau ordinaire) ; (4) l'ancienne file reste relevée jusqu'au
premier blob lu dans la nouvelle (factice compris) ou jusqu'à la fin de la grâce de 3 jours, puis le
facteur la vide et la détruit (`DEL`) à un instant exponentiel de moyenne 3 h. Une nouvelle réserve n'est
adoptée qu'une fois l'ancienne file précédente disparue. Sans facteur (lien direct des tests), la rotation
crée la file sur-le-champ à intervalle exponentiel, comme avant.
L'entretien (réserves, adoption, retrait, signe de vie quotidien `Noise` par contact établi)
n'est fait que par `Messenger::maintain`, appelé par l'application au déverrouillage : **jamais** par une
relève ni un réveil (règle A4) ; le facteur, lui, n'exécute que les demandes de la table (règle A4 : un
message du réseau n'y déclenche rien). Les boîtes de groupe sont remplacées par le même bouton, selon
§8 (« Boîte déplacée »).

La conversation reste « non vérifiée » tant que le numéro de sécurité n'a pas été comparé (§2). Le nom
local du contact n'est jamais transmis. Tout message illisible (blob altéré, mauvaise file, rejeu, message
inattendu à cette étape, type inconnu, mauvaise version, champ en trop) est acquitté et ignoré, sans
réponse (règle A3).

**Aucune commande à distance** (règle A4) : hors des trois étapes ci-dessus, dans l'ordre et une seule
fois, de l'annonce de file déplacée (qui ne change que l'adresse de nos envois à ce contact) et de la
demande de renouvellement (une file déplacée en réponse, au plus une fois par jour et par contact), un
message reçu ne produit qu'un événement local (message, modification, suppression, accusé,
réglage éphémère). Il ne déclenche ni envoi, ni export, ni effacement, ni changement de réglage de
sécurité (le réglage éphémère est une préférence partagée de la conversation, §6, affichée dans
l'historique ; il ne rend jamais lisible ni ne fait sortir quoi que ce soit) : la seule commande émise lors d'une relève est `RECV`. Un message dont la clé
d'identité diffère de celle du contact produit l'événement local `IdentityChanged` (alerte) et bloque
l'envoi vers ce contact (§2).

### 4.2 ter Bluetooth sans Internet (partie 2, module 5 : `pm_radio`, `pm_core::messenger::radio`)

**Accord.** Chacun envoie par la session chiffrée une moitié de secret (type 24). Les types 24 et 25 partagent une
numérotation croissante par sens. Une moitié reçue est seulement retenue. Quand chacun a les deux, avec les moitiés rangées
par ordre croissant :

```
clé du premier jour = HKDF-SHA256(sel = "pm-radio v1", moitié basse || moitié haute, "jour", 32)
clé du lendemain    = HKDF-Expand(clé du jour, "lendemain", 32)          (l'ancienne est effacée)
fenêtre             = secondes Unix / 120
identifiant (15) || masque (1) = HKDF-Expand(clé du jour, "annonce" || fenêtre u64, 16)
secret de liaison   = HKDF-Expand(clé du jour, "liaison" || fenêtre u64, 32)
```

**Annonce.** Un seul des deux téléphones émet : un UUID de service de 128 bits, égal à `identifiant || (port ^ masque)`,
et rien d'autre. L'autre cherche les identifiants de la durée prévue et se connecte au port (canal L2CAP, sans appairage).

**Liaison.** `Noise_NNpsk0_25519_ChaChaPoly_SHA256` avec le secret de liaison ; celui qui cherche commence (48 octets dans
chaque sens). Puis des séries de huit trames chacun son tour, trois séries au plus. Trame, avant chiffrement :
`drapeaux u8 (1 : blob présent ; 2 : d'autres suivent) | blob`, remplie de zéros sans blob. Toute erreur ferme la liaison.
Un blob reçu suit le chemin d'un blob relevé sur un relais (A4) ; celui venu ensuite du relais est ignoré comme doublon.

**Plan** remis au processus `:radio` : `version u8 (= 1) | émetteur u8 | n_fenêtres u8 (1 à 16) | n × (fenêtre u64 |
identifiant 15 | masque 1 | secret 32) | n_blobs u8 (≤ 24) | n × blob`. Liste rendue : `n_blobs u8 | n × blob`. Tout autre
format est refusé. Fuzzé (`radio/fuzz`).

### 4.3 Suppression d'un contact
`DEL` sur la file de réception, puis oubli local de la session libsignal et des clés de file (même si le
relais est injoignable). Les messages du contact sont ensuite refusés par le relais. Limite actuelle : les
magasins libsignal en mémoire n'effacent pas les anciens octets (voir `docs/AUDIT.md`).

## 5. Format des blocs sur le réseau (implémenté, tâches 7 et 13)

Toute requête et toute réponse client ↔ relais est un bloc de taille fixe, parmi **deux tailles
seulement** (protocole v2, A2) :

- **petit bloc**, `SMALL_BLOCK_LEN = 498` octets — exactement la charge utile d'une cellule Tor
  `RELAY_DATA` (en dessous, Tor complète de toute façon) : `HELLO`, `NEW`, `KEY`, `RECV`, `DEL`, les
  commandes de réveil sauf l'inscription, et les réponses `OK`, `IDS`, `WAKE_ID`, `ERR` ;
- **grand bloc**, `BLOCK_LEN = 16 384` octets : `SEND`, l'inscription de réveil (adresse jusqu'à 1 000
  octets), et **toute réponse à `RECV`** — `MSG`, `EMPTY` **et `ERR`**, complétés à 16 Kio.

La taille n'est jamais choisie d'après le contenu : celle d'une commande est fixée par son code (le relais
lit un petit bloc, y lit version et code, puis le reste si le code est celui d'un grand bloc), celle d'une
réponse par la commande à laquelle elle répond (le client sait donc quoi lire avant de lire). Une réponse
`EMPTY` de petite taille ferait de toute grosse réponse la preuve qu'il y avait un blob : c'est exclu.

```
Bloc = version(u8 = 2) ‖ cmd(u8) ‖ body_len(u16) ‖ corps ‖ zéros jusqu'à la taille du bloc
```

Décodage strict : taille exacte pour ce code, version connue, commande connue, padding nul, longueur du
corps exacte pour la commande. Toute violation ⇒ `ERR` « mal formé » (petit bloc), puis fermeture.

Ce qu'un observateur du réseau distingue : un dépôt (gros vers le relais) d'une relève (gros vers le
client). Les instants des deux sont tirés au hasard par le facteur, indépendamment de l'activité (§12),
sauf en mode Rapide où chaque vrai envoi est visible individuellement (dit dans l'application).

Uniformité vérifiée de bout en bout (tâche 13, `tests/tests/link.rs`) : sur chaque connexion, le client
n'écrit et ne lit que des blocs entiers de ces deux tailles (le relais envoie `HELLO`, puis exactement une réponse par requête), quels que soient la
commande, la longueur du message ou le bruit ; chaque bloc est vidé (`flush`) aussitôt écrit. Les messages
applicatifs ont tous la même taille avant chiffrement (§6), donc tous les blobs aussi (`BLOB_LEN`).

### 5.1 Bruit de trafic (implémenté, tâche 13 : `pm_core::noise`)

- Message factice = message applicatif `Noise` (§6), chiffré par la session libsignal du contact et déposé
  par `SEND` dans sa file, avec la clé d'authentification de cette file : même commande, même taille, même
  file qu'un vrai message. Le destinataire le déchiffre (le ratchet avance) puis le jette sans événement.
- Destinataire tiré uniformément parmi les contacts prêts ; jamais un contact dont l'envoi est bloqué par un
  changement de clé non validé (règle C9).
- Délais : loi exponentielle (processus de Poisson) de moyenne 30 min (`Low`), 5 min (`Normal`) ou 1 min
  (`High`), bornée à [1 s, 10 × moyenne]. **Désactivé par défaut** (`Off`) : coût en batterie et en données ;
  l'application propose le réglage. L'application planifie les envois ; le cœur tire les délais.
- Limites : le relais voit toujours le nombre total de dépôts par file (bruit compris) et l'activité de
  relève. Le bruit s'**ajoute** aux vrais dépôts : il dilue la corrélation entre deux files d'une même
  conversation sans la supprimer. Mesure (red team RT-15) : un relais qui héberge les deux files d'une
  conversation et observe une semaine la retrouve dans 100 % des cas, quel que soit le niveau ; en un
  jour, avec un seul contact et le niveau `High`, il échoue. **Remplacé pour les conversations à deux par
  le rythme du facteur (§12, red team RT-15 corrigé)** : chaque file dépose à ses propres instants
  aléatoires, un vrai message prenant la place d'un factice ; simulation avec le facteur réel
  (`metadata_correlation::rt15_the_courier_rhythm_defeats_deposit_timing_correlation`) : Discret, 7 jours : 0,01 (hasard : 0,01), latence médiane 3 min 45 ; Équilibré, 1 jour : 0,01,
  latence médiane 43 s ; Rapide, 7 jours : 1,00 (reliées). Le réglage « bruit de trafic » ne
  sert plus qu'en complément (groupes, mode Rapide).

## 6. Message applicatif (implémenté, tâches 5 et 15)

Sérialisation stricte, versionnée, de **taille fixe** `APP_MESSAGE_LEN = 8 192` octets (le chiffré d'un
message Signal a donc toujours la même taille). Format binaire défini ici (pas de format auto-descriptif
tolérant). Entiers big-endian.

| octets | champ |
|---|---|
| 0 | version (= 1) |
| 1 | type : 1 texte, 2 en-tête de pièce jointe, 3 modification, 4 suppression pour tous, 5 accusé de réception, 6 réglage éphémère, 7 factice, 11 bloc de pièce jointe, 12 clé de groupe (§8), 13 adresse de réveil, 14 oubli de l'adresse de réveil (§11), 17 proposition de durée éphémère, 18 boîte de groupe déplacée (§8), 19 à 21 présentation de contacts (§6.1) (8 à 10, 15 et 16 : poignée de main, §4.2 ; les deux familles de codes ne se recouvrent jamais, vérifié par fuzzing) |
| 2 | drapeaux : bit 0 = `reply_to` présent ; autres bits nuls |
| 3 | réservé (zéro) |
| 4..20 | identifiant aléatoire du message |
| 20..36 | `reply_to` (zéros si absent) |
| 36..40 | expiration `expire_s` : 0 ou 300 à 2 419 200 s |
| 40..42 | longueur de la charge utile (≤ 8 150) |
| 42.. | charge utile puis **zéros** jusqu'à 8 192 octets |

Charges utiles : texte = UTF-8 non vide ≤ 8 134 octets ; modification = cible (16 o) + texte ;
suppression / accusé = cible (16 o) ; éphémère = durée u32 (0 = désactivé, sinon 300 s à 4 semaines) ;
proposition de durée (type 17) = durée u32, mêmes bornes, `expire_s = 0`, sans `reply_to` ;
boîte de groupe déplacée (type 18, valable uniquement dans un groupe, §8) = feuille u32 ‖ carte de membre
(lecture stricte), `expire_s = 0`, sans `reply_to` ;
factice = vide ; adresse de réveil = `wake_id`(32) ‖ longueur(1) ‖ adresse du relais de réveil ; oubli de
l'adresse = vide (types 13 et 14 : `expire_s = 0`, sans `reply_to`) ; en-tête de pièce jointe et bloc : §7.

Règles de décodage : longueur exacte, version et type connus, bits de drapeau inconnus nuls, octet réservé
nul, `reply_to` nul si le drapeau est absent, bornes d'expiration, longueur de charge bornée, UTF-8 valide,
padding entièrement nul. Tout message accepté se ré-encode à l'identique (vérifié par fuzzing).

- **Messages factices** (`kind = 7`) : indistinguables des vrais une fois chiffrés ; jetés à la réception.
- **Indicateur de saisie** : n'existe pas.
- **Accusés de réception** : désactivés par défaut.
- **Éphémère** (implémenté, tâche 16) : chaque conversation a une durée (0 = désactivé, sinon 300 s à
  4 semaines), désactivée par défaut. `Messenger::set_ephemeral` envoie un message de type 6
  (`expire_s = 0`) puis applique la durée localement ; à la réception, le contact l'applique à son tour
  et l'événement apparaît dans l'historique. Tout message de contenu (texte, modification, en-tête et blocs
  de pièce jointe) porte la durée de la conversation (`Messenger::compose`) ; `Messenger::send` refuse,
  avant tout envoi, un contenu dont `expire_s` diffère du réglage (`InvalidParams`). Les messages de
  contrôle (suppression, accusé, réglage, factice) ne sont pas concernés.
  L'échéance d'un message est fixée par le message lui-même (`AppMessage::expires_at`) : `expire_s`
  secondes après l'envoi chez l'expéditeur, après la réception chez le destinataire. Le coffre
  (`Store::messages`) ne rend jamais un message échu, et `Store::purge_expired` l'efface avec sa pièce
  jointe (`PRAGMA secure_delete = ON` : pages réécrites par des zéros).
- **Durée par défaut des nouvelles conversations** (`Messenger::set_default_ephemeral`, 0 par défaut) :
  quand une conversation devient établie, chaque côté applique sa durée par défaut à la conversation et,
  si elle n'est pas nulle, l'envoie **une fois** au contact dans un message de type 17 (« proposition »).
  À la réception d'une proposition, le client retient la plus courte durée non nulle entre la sienne et
  celle proposée ; les deux côtés arrivent ainsi à la même valeur quel que soit l'ordre d'arrivée. Une
  proposition n'est prise en compte qu'une fois par conversation, et jamais après un réglage explicite
  (type 6) envoyé ou reçu : un réglage fait à la main l'emporte toujours. Une proposition n'entraîne
  **aucun envoi** (règle A4) ; si elle se perd, les durées peuvent différer entre les deux côtés, mais
  chaque message porte sa propre durée et s'efface donc bien des deux appareils. Un changement dû à une
  proposition apparaît dans l'historique comme un réglage ordinaire.

### 6.1 Présentations de contacts (B1 : `pm_core::messenger::introductions`)

A connaît B et C et propose de les mettre en contact. Aucun échange de clés nouveau : la présentation
transporte une **invitation ordinaire à usage unique** (§4.1), et la poignée de main habituelle (§4.2)
se fait ensuite directement entre B et C.

| type | nom | charge utile | sens |
|---|---|---|---|
| 19 | proposition | identifiant de présentation 16 \| rôle u8 (1 : le destinataire créera l'invitation ; 0 : il la recevra) \| nom donné à l'autre personne (UTF-8, 1 à 256 octets) | A → B (rôle 1), A → C (rôle 0) |
| 20 | réponse | identifiant 16 \| invitation encodée (0 à 3 072 octets ; vide = accord sans invitation) | B → A (avec invitation), C → A (vide) |
| 21 | transmission | identifiant 16 \| invitation encodée (1 à 3 072 octets) | A → C |

Les trois sont des étapes de protocole : jamais éphémères, jamais en réponse à un message. Un rôle autre
que 0 ou 1, un nom vide, trop long ou mal encodé, une invitation trop longue (ou vide dans une
transmission) : message rejeté sans réponse.

Déroulé, **chaque étape réseau étant un geste de l'utilisateur** (règle A4 : recevoir un message de
présentation ne modifie que la liste locale des présentations, ne crée ni file ni contact et n'envoie
rien ; test `a_received_introduction_message_never_triggers_a_network_write`) :

1. A choisit deux contacts connectés et nommés : deux propositions partent (`introduce`).
2. B et C voient la proposition et acceptent ou refusent. Refuser n'envoie rien.
3. B accepte (`accept_introduction`) : son application crée une invitation sur son relais et l'envoie
   à A (type 20). Le contact en attente porte déjà le nom donné par A et la mention « présenté par A ».
   Si l'envoi échoue, l'invitation est retirée.
4. C accepte : un accord vide part chez A (type 20).
5. Quand A a les deux réponses, il transmet l'invitation à C (`forward_introduction`, type 21).
6. C l'utilise (`finish_introduction`) comme un lien collé à la main : file de réponse, demande de
   contact, puis poignée de main directe avec B.

Règles de réception : une proposition n'est retenue que si son identifiant est inconnu, s'il reste de la
place (16 présentations reçues au plus, 4 par contact) ; une réponse ne compte que venant du contact
attendu dans le rôle attendu (invitation du premier, accord vide du second), une seule fois ; une
transmission ne compte que venant du contact qui a fait la proposition, pour une présentation déjà
acceptée dans le rôle 0. Tout le reste est ignoré sans bruit. Une présentation expire avec la durée de
vie d'une invitation ; supprimer un contact efface les présentations qui le concernent.

**Limite, non corrigeable** : A est le seul canal entre B et C. Il peut donc s'interposer (transmettre
une invitation à lui, ou faire aboutir chaque côté chez une identité qu'il tient) et relayer. Aucune
cryptographie ne l'empêche sans second canal. Ce qui est garanti : un contact présenté n'est **jamais**
marqué vérifié par la présentation ; l'application affiche « présenté par A, non vérifié en personne »
jusqu'à la comparaison des numéros de sécurité par QR ; et cette comparaison échoue si A s'est
interposé (test `an_introducer_who_interposes_is_revealed_by_qr_and_never_looks_verified`). A ne peut
ni lire une conversation née d'une présentation honnête, ni forcer la mise en relation sans l'accord
des deux.

Ce que voit un relais : rien de plus qu'une invitation ordinaire. Ce qu'apprend A : qui a accepté.

## 7. Pièces jointes (implémenté, tâche 15 : `Messenger::send_attachment`, `pm_core::media`)

**Message vocal** (genre 3, type `audio/x-pm-voice`, sans nom ; `pm_core::voice`) : le contenu est le
conteneur `PMV1` — `"PMV1"` (4 o) ‖ durée audible en ms (u32 BE) ‖ nombre de paquets n (u16 BE, 1 à
15 000) ‖ n × [longueur (u16 BE, 1 à 1 500) ‖ paquet Opus (RFC 6716)]. Aucun octet après le dernier
paquet. La durée totale (somme des durées des paquets, lues dans leur premier octet) vaut au plus
300 000 ms et au moins la durée audible (≥ 1 ms). L'expéditeur complète le son par du silence jusqu'à un
palier (5 s jusqu'à 60 s, 15 s ensuite) : la durée audible dit au destinataire où arrêter la lecture.
Tout conteneur qui s'écarte de ce format est refusé à l'envoi et affiché « illisible » à la réception.

1. **Métadonnées retirées avant tout chiffrement** (`pm_core::media::sanitize`), pour toute image JPEG ou
   PNG reconnue par son contenu, quel que soit le genre annoncé : liste blanche des segments nécessaires
   au décodage, recopiés octet pour octet (pixels jamais réencodés) ; tout le reste disparaît (EXIF dont
   GPS, XMP, IPTC, ICC, commentaires, vignettes, segments entre balayages progressifs, données après la
   fin d'image). Une image corrompue est refusée. Le genre « image » exige un JPEG ou un PNG ; le type MIME
   d'une image est déduit du contenu. Les autres formats ne sont pas nettoyés (l'application convertit les
   autres formats d'image en JPEG et applique l'orientation avant l'envoi).
2. **En-tête** (`kind = 2`) : genre (u8 : 1 image, 2 fichier, 3 note vocale ; bit de poids fort
   `0x80` = **vue unique**, admis pour une image ou une note vocale seulement, tout autre bit refusé) ‖
   taille u32 (1 octet à
   1 Mio) ‖ longueur u8 + type MIME (`type/sous-type`, ASCII restreint, ≤ 64) ‖ longueur u8 + nom (UTF-8
   ≤ 128 octets, sans caractère de contrôle ni séparateur de chemin ; longueur 0 = aucun nom). Son
   identifiant de message est l'identifiant de la pièce jointe.
3. **Blocs** (`kind = 11`) : identifiant de la pièce jointe (16 o) ‖ indice u16 ‖ données (1 à
   `CHUNK_LEN` = 8 132 octets ; tous pleins sauf le dernier). Au plus 129 blocs.
4. Chaque en-tête et chaque bloc est un **message applicatif ordinaire** de 8 192 octets, chiffré par la
   session libsignal et déposé dans la file du contact : rien ne les distingue d'un message texte pour le
   relais ou le réseau. Le **nombre de dépôts** est arrondi à la puissance de deux supérieure (au plus 130)
   par des messages factices : le relais n'apprend qu'un ordre de grandeur de la taille.
5. **Réception stricte et bornée** : en-tête d'abord, puis blocs dans l'ordre, chacun à la longueur exacte
   attendue ; toute incohérence (bloc sans en-tête, désordre, doublon, longueur fausse, indice hors bornes)
   abandonne la pièce jointe sans réponse. Au plus 2 pièces jointes inachevées par contact (la plus
   ancienne est abandonnée) ; supprimées avec le contact. L'événement `Attachment` n'est émis qu'une fois
   tout reçu.
6. Le téléchargement passe par Tor, comme tout le reste (ce sont des relèves de file ordinaires).
7. **Vue unique** : la pièce jointe voyage comme les autres (mêmes blocs, même taille masquée ; le relais
   ne voit aucune différence). L'expéditeur n'en garde aucune copie. Chez le destinataire, le contenu
   n'est jamais rendu par l'historique : `Store::take_attachment` le rend **une seule fois** et l'efface
   du coffre (`secure_delete`) dans la même transaction, avant de le rendre. Aucun message « vu » n'est
   envoyé à l'expéditeur (ce serait une métadonnée de plus). C'est une règle des clients honnêtes, pas
   une garantie cryptographique : un destinataire peut photographier son écran ou modifier son
   application.

## 8. Groupes (implémenté, tâche 18 : `pm_core::group`)

- **État de groupe : OpenMLS 0.9.2** (RFC 9420), ciphersuite hybride post-quantique
  `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (ML-KEM-768 + X25519, fournisseur RustCrypto).
  Format filaire `PURE_CIPHERTEXT` (même les commits sont chiffrés pour le groupe), 3 époques passées
  conservées, 32 membres au plus. Identité MLS : identifiant aléatoire de 16 octets et clé de signature
  Ed25519 **neuves par groupe** (aucun lien avec la clé d'identité libsignal ni entre deux groupes).
- **Consentement** : on ne peut être ajouté qu'avec un *key package* que l'on a soi-même envoyé à
  l'administrateur par la session 1-à-1 (`AppMessage` type 12, `Body::GroupKey`, 1 à 8150 octets).
  L'administrateur garde au plus le dernier key package de chaque contact ; un key package sert une fois.
- **Carte de membre** (extension de feuille `0xF0A1`, lecture stricte) :
  `version(1)=1 ‖ len(1) ‖ relais ‖ send_id(32) ‖ clé de file(32) ‖ graine d'envoi(32) ‖ len(1) ‖ nom ≤ 64`.
  Chaque membre a une **boîte de groupe** dédiée (file neuve, éventuellement sur un autre relais). La
  graine d'envoi de la carte ne sert qu'au **Welcome** (le nouveau venu n'a pas encore l'époque). La carte
  est connue des seuls membres (chiffrée dans l'arbre MLS).
- **Clé d'envoi des boîtes par époque** (red team RT-12) : à chaque époque MLS, la graine d'envoi de la
  boîte d'un membre est `MLS-Exporter("pm-inbox-sender-v1", send_id de la boîte, 32)` (exportateur MLS,
  RFC 9420 §8.5 ; aucune construction maison). Chaque membre ré-enregistre par `KEY` la clé publique
  correspondante dès qu'il change d'époque (création, arrivée, commit fusionné, et à chaque relève tant que
  ce n'est pas fait). Un membre retiré ne connaît pas les nouvelles époques : ses dépôts sont refusés par
  le relais dès que la boîte a été ré-enregistrée. Les commits sont déposés avec les graines de l'époque
  qui se ferme ; les messages applicatifs avec celles de l'époque courante, puis, en cas de refus (boîte
  pas encore ré-enregistrée par un membre hors ligne), avec celles de l'époque précédente (une seule
  conservée). Un dépôt refusé reste dans la file d'attente locale avec sa graine et est retenté au plus
  32 fois (graine mémorisée, puis courante, puis précédente).
- **Rôles** : l'administrateur est le créateur (feuille 0), seul autorisé à valider un commit
  (ajout, retrait). Tout commit d'un autre membre est ignoré sans réponse. L'administrateur ne peut pas se
  retirer lui-même ; un membre peut quitter (effacement local de l'état et de sa boîte).
- **Distribution** : l'émetteur dépose chaque message MLS dans la boîte de chaque autre membre (relevée
  comme une file 1-à-1). Un message MLS est découpé en blocs
  `type(1) ‖ id(16) ‖ index(1) ‖ nombre(1) ‖ données ≤ 12267`, complétés par des blocs factices
  (`type 0`) jusqu'à une puissance de deux (8 blocs au plus), chacun scellé dans un blob de taille fixe.
  Réassemblage borné (8 messages partiels par boîte). Ajout : le Welcome est déposé dans la boîte du
  nouveau membre (indiquée par son key package) **avant** le commit aux anciens membres ; retrait : le
  membre retiré reçoit aussi le commit, constate qu'il n'est plus actif, efface le groupe et sa boîte.
- **Contenu** : texte, modification, suppression, photo ou vocal (en-tête et morceaux, formats du §7) ;
  tout autre type, fichiers compris, est refusé à l'envoi et ignoré à la réception, sauf l'annonce de boîte
  déplacée ci-dessous, que seule l'application émet. Durée éphémère : celle de l'expéditeur, portée par
  chaque message.
- **Photo ou vocal** (RT-24) : un message MLS par morceau, chacun dans un seul bloc, complétés par des blocs
  factices jusqu'à `GROUP_MEDIA_DEPOSITS` = **32 dépôts par membre**, toujours. Rien n'est déposé tout de
  suite : le facteur reçoit les boîtes des membres (« files étalées », §12.1) et y dépose les blocs dans
  l'ordre, à des délais exponentiels de moyenne 2 minutes, propres à chaque boîte. Si la boîte refuse la
  clé (membre en retard d'une époque), il essaie les clés d'époques passées fournies (4 au plus), et
  abandonne la boîte après 48 refus. Place vérifiée avant l'envoi : tout ou rien. Les boîtes quittent la
  table du facteur trois jours après le dernier envoi. Réception : un média en cours par feuille MLS,
  oublié après trois jours. Les textes doublent les blocs en attente : le cliquet de chaque expéditeur
  tolère 1 024 messages en désordre et 2 048 d'avance (5 et 1 000 par défaut dans OpenMLS).
- **Boîte déplacée** (« renouveler toutes mes files », `Messenger::renew_all_queues`) : le membre demande
  au facteur une boîte de réserve urgente (§4.2, M7), sur un autre relais si sa liste en offre un ; à
  l'entretien suivant il l'adopte, y enregistre la clé d'envoi de l'époque courante, puis l'annonce
  aux autres par un message applicatif MLS de type 18 (`feuille u32 ‖ numéro u32 ‖ carte de membre`).
  Le numéro croît à chaque déplacement ; une annonce de numéro inférieur ou égal au dernier suivi pour ce
  membre est ignorée (G6). Tant que l'ancienne boîte est relevée, l'annonce est refaite une fois par jour
  à l'entretien : une annonce perdue est réparée avant la destruction de l'ancienne boîte. L'ancienne boîte
  reste relevée 3 jours (et suit les changements d'époque), puis est détruite. Aucun commit n'est émis :
  seul l'administrateur valide des commits, et le groupe ne peut donc pas bifurquer. À la réception, une
  annonce n'est acceptée que si la feuille annoncée est celle de l'expéditeur MLS (un membre ne déplace
  que sa propre boîte), si cette feuille est un membre actuel et si ce n'est pas la nôtre. La carte
  annoncée remplace alors celle de la feuille pour les dépôts (le nom affiché reste celui de la feuille) ;
  les blocs en attente pour l'ancienne boîte sont redirigés vers la nouvelle. Une annonce ne déclenche
  **aucun envoi** et aucun affichage (règle A4). Les remplacements sont oubliés quand le membre quitte le
  groupe ou en est retiré. Un membre ajouté après le déplacement lit l'ancienne carte dans l'arbre MLS :
  le membre déplacé ré-annonce donc sa boîte à l'entretien (`Messenger::maintain`, appelé par
  l'application) dès que l'époque a changé depuis sa dernière annonce. Limite : entre l'arrivée d'un
  nouveau membre et cette ré-annonce, les messages du nouveau venu vers le membre déplacé attendent dans
  sa file locale (32 essais au plus), et sont perdus pour ce membre s'il reste absent au-delà. Les clés
  de groupe partagées mais pas encore utilisées ne sont pas remplacées (elles se partagent de nouveau).
- **Robustesse** : dépôt refusé par le relais ignoré ; relais injoignable → file d’attente locale (256
  blocs) rejouée à la relève suivante ; message d'une époque future gardé (32 au plus) et rejoué après le
  commit suivant.

## 9. Anti-spam anonyme (implémenté, tâche 9 : `pm_proto::pow`)

- Les dépôts ordinaires sont authentifiés par la clé d'envoi de la file : seul le contact peut écrire. Les
  commandes du destinataire sont authentifiées par sa clé.
- Seules les deux commandes que **n'importe qui** peut émettre exigent une **preuve de travail** : `NEW` et
  le dépôt non signé (premier contact). Aucun compte, aucun jeton, aucune IP : rien n'identifie l'émetteur.
- Construction (hashcash sur SHA-256, `sha2` de RustCrypto) :

```
défi   = SHA-256("pm-pow-v1" ‖ nonce_de_session ‖ cmd ‖ corps_de_la_commande)
valide ⇔ SHA-256(défi ‖ solution u64 big-endian) commence par `pow_bits` bits nuls
```

- Liée à la session (le nonce change à chaque connexion : pas de précalcul ni de rejeu d'une connexion à
  l'autre) et à la commande exacte (une preuve = une commande). **À usage unique dans la connexion** : le
  serveur retient les défis déjà consommés (au plus 1 024 par connexion, au-delà « refusé » ; il faut
  rouvrir une connexion) — sans cela, renvoyer le même bloc créait une file par renvoi (red team RT-01).
  Relais de réveil : difficulté plafonnée à 22 bits côté client (`MAX_WAKE_POW_BITS`). Difficulté annoncée dans `HELLO` ; défaut 20 bits (≈ 50 ms sur un
  processeur de bureau, quelques centaines de ms sur téléphone ; vérification ≈ 1 µs), plafond 28.
- Le relais vérifie la preuve **avant** toute recherche de file ; un échec donne la réponse « refusé »
  commune (aucun oracle d'existence).
- **Difficulté adaptative (red team RT-06)** : la difficulté exigée suit le remplissage du relais (le plus
  élevé de « blobs / `max_total_blobs` » et « files / `max_queues` ») : `pow_bits` configuré sous 50 %,
  +1 bit de 50 à 80 %, +2 bits au-delà (plafond ; défaut 20/21/22). `HELLO` annonce la difficulté du
  moment ; si le relais se remplit pendant la connexion, une preuve valable pour la difficulté de base
  mais insuffisante pour l'actuelle reçoit `ERR quota` (réessayer sur une nouvelle connexion), une preuve
  absente ou invalide `ERR refusé`. Une difficulté configurée à 0 reste à 0.
- **Quotas de dépôt (RT-06)**, tous sans suppression (l'expéditeur réessaie ; un blob déposé n'est
  jamais évincé) : au plus 256 dépôts acceptés par file et par heure (arrondie) ; au-dessus de 80 % de
  remplissage, **partage équitable** : une file qui contient déjà 16 blobs ou plus reçoit `ERR quota`.
  Remplir un relais impose donc des centaines de petites files au plafond de difficulté (coût ×14 par
  rapport aux quotas seuls, test `relay_attacks::rt06_*`).
- **Limite** : une preuve de travail renchérit le spam sans l'empêcher ; un adversaire disposant de
  beaucoup de calcul (carte graphique) peut encore remplir un relais (déni de service temporaire, pas
  d'atteinte à la confidentialité). Parades : difficulté adaptative et quotas ci-dessus, plusieurs relais,
  jetons anonymes à étudier (question ouverte §13).

## 10. Expiration (tâches 16, 17)

| Mécanisme | Où | Défaut |
|---|---|---|
| Messages éphémères | appareils (§6, implémenté) | désactivé ; 5 min → 4 semaines |
| Contacts inactifs | appareil (implémenté, tâche 17) | désactivé ; 14 à 365 jours ; avertissement local 7 jours avant la destruction |
| Identité | relais (files sans relève, §3.2, implémenté) | limite du relais (90 jours par défaut) ; 7 ou 30 jours au choix |

- **Contacts inactifs** (`Messenger::set_inactivity_limit`) : le dernier signe de vie d'un contact est
  l'instant local de création du contact ou du dernier message déchiffré venant de lui (bruit de trafic
  compris : il prouve que son appareil vit). Sept jours avant l'échéance, `Event::InactivityWarning` est
  émis une fois ; l'utilisateur peut garder le contact (`postpone_expiry`). À l'échéance, le contact est
  détruit comme par `delete_contact` (session libsignal et clé d'identité effacées, état local supprimé,
  `DEL` de sa file tenté une fois) et `Event::ContactExpired` est émis ; l'application efface
  l'historique (`Store::delete_conversation`). Vérifié après chaque relève (un message en attente compte)
  et à l'ouverture (`expire_inactive`, sans réseau si besoin). Les invitations en attente gardent leur
  propre expiration (7 jours).
- **Identité** (`Messenger::set_queue_lifetime`) : classe appliquée aux files créées ensuite (invitation,
  acceptation). Les files existantes gardent leur classe (pas de commande de modification : une commande
  de plus pour un réglage rare) ; elles suivent de toute façon la limite du relais.
| Blobs non récupérés | relais | 14 jours max |

## 11. Notifications et réveils groupés (tâches 21, 21/22 bis : `pm-wake`, `pm_core::wake`)

Application Android uniquement. Par défaut, elle relève par une connexion persistante via Tor (tâche 21,
réglage). Les **réveils groupés** (UnifiedPush) sont une option, **désactivée par défaut**.

### 11.1 Relais de réveil

Binaire distinct (`pm-wake`), joint par Tor, même cadre de blocs (§5) et même session (`HELLO`, nonce,
signature sur `"pm-relay-v2" ‖ nonce ‖ cmd ‖ corps` comme au §3.2, preuve de travail §9) que le relais de messages. Le
relais de messages répond `ERR refusé` à toute commande de réveil ; le relais de réveil répond `ERR
refusé` à toute commande de file. Le client refuse un relais de réveil qui héberge l'une de ses files ou
qui est son relais par défaut.

| Cmd | Corps | Signée par | Réponse | Effet |
|---|---|---|---|---|
| `WAKE_REG` 0x10 | `owner_pub`(32) ‖ classe de réveils factices(1 : 0 aucun, 1 six par jour, 2 vingt-quatre par jour) ‖ cible ‖ sig ‖ pow | clé de propriétaire (jetable, propre à l'inscription) + preuve de travail | `WAKE_ID` 0x86 (`wake_id` 32 o) | crée l'inscription |
| `WAKE` 0x11 | `wake_id` ‖ sig nulle ‖ pow | personne (preuve de travail) | **toujours** `OK` | planifie un push (s'il n'y en a pas déjà un) |
| `WAKE_TOUCH` 0x12 | `wake_id` ‖ sig | propriétaire | `OK` / `ERR refusé` | prolonge l'inscription |
| `WAKE_DEL` 0x13 | `wake_id` ‖ sig | propriétaire | `OK` / `ERR refusé` | supprime l'inscription |

Cible : `type(1) ‖ longueur(u16) ‖ octets`, décodage strict :
- type 1, **UnifiedPush** : `p256dh`(65, point P-256 non compressé, `0x04 ‖ x ‖ y`, validé sur la courbe
  par le relais) ‖ `auth`(16) ‖ URL `https://` du point de terminaison (ASCII imprimable sans espace,
  ≤ 1000 octets ; hôte = nom de domaine complet d'au moins deux étiquettes, dernière étiquette non
  numérique et différente de `localhost`, sans `@` ni IP littérale, port facultatif numérique). Le relais
  de réveil ne se connecte qu'aux adresses publiques obtenues par sa propre résolution du nom ;
- tout autre type est refusé (les types 2 et 3, APNs, ont été retirés avec l'abandon d'iOS ; ils ne
  doivent pas être réutilisés).

Ordonnancement (`WakeState::due`) : à un `WAKE`, si aucun push n'est prévu, un push est prévu après un
délai uniforme dans [`min_delay_secs`, `max_delay_secs`] (défaut 5–60 s, plafond 900 s) ; sinon rien
(regroupement). Réveils factices : prochain à un intervalle uniforme sur [0, 2 × 86 400 / taux], puis
même délai que les vrais. Plafond de `max_pushes_per_hour` (défaut 12, factices compris) sur une fenêtre
glissante d'une heure ; au-delà, un seul push reporté à la sortie de la fenêtre. Inscription effacée
après `registration_ttl_days` (défaut 30) sans `WAKE_TOUCH`, ou dès que le service de push répond 404/410.

Push envoyé (HTTPS direct, rustls), **UnifiedPush** uniquement : `POST` vers le point de terminaison, en-têtes `Content-Encoding: aes128gcm`,
  `Content-Type: application/octet-stream`, `TTL: 86400`, aucun autre ; corps RFC 8291 (`aes128gcm`,
  bibliothèque `ece`) dont le clair est l'octet constant `0x00`, identique pour tous les réveils ; pas de
  VAPID. HTTP/1.1.

### 11.2 Appareil (`Messenger::enable_wake`, `disable_wake`, `handle_wake`)

1. **Activation** (choix explicite de l'utilisateur, après l'écran d'explication) : Android obtient un
   point de terminaison de son distributeur UnifiedPush ; le cœur génère `p256dh` et `auth`
   (`pm_core::wake::unified_push_target`) et **jette la clé privée**.
2. L'appareil tire une clé de propriétaire, envoie `WAKE_REG` (circuit Tor isolé jetable), garde
   l'inscription dans l'état chiffré, supprime l'éventuelle inscription précédente (`WAKE_DEL`), puis
   envoie à chaque contact dont la clé n'est pas en attente de validation un message de type 13 (adresse
   de réveil). Réactiver = nouvelle inscription, nouvelle adresse (rotation).
3. **Contact** : à la réception d'un type 13, il enregistre l'adresse (aucun événement) ; un type 14
   l'efface. Après chaque dépôt 1-à-1 réussi, il envoie `WAKE` (non signé, preuve de travail, circuit
   isolé par `wake_id`), au mieux : un échec n'affecte pas l'envoi du message.
4. **Réveil reçu** : l'application appelle `handle_wake`, qui fait **exactement** une relève ordinaire
   (`poll`) ; le contenu du push n'est jamais lu. Une relève se termine par l'entretien de l'inscription :
   `WAKE_TOUCH` au plus une fois par jour ; si le relais répond « refusé », l'inscription est oubliée,
   `WakeClear` est envoyé aux contacts et l'événement `WakeLost` est émis.
5. **Désactivation** : `WAKE_DEL`, puis type 14 à chaque contact.

Les messages de groupe ne déclenchent pas de réveil (limite, THREAT_MODEL « Réveils »).

## 12. Facteur : processus séparé sans coffre (`pm-courier`, `pm_core::courier`)

Le processus principal (coffre ouvert, application déverrouillée) n'a **aucun accès réseau**. Le facteur
(processus Android `:facteur`) tient l'unique client Tor et ne détient que la **table** des files : pour
chaque file de réception `(relais, recv_id, graine d'authentification)`, pour chaque file d'envoi
`(relais, send_id, graine d'authentification)`, et le rythme. Jamais d'identité, de session, d'état MLS,
de clé de file ni de clé de coffre (test `tests/tests/courier_process.rs` : fouille de la mémoire du
processus facteur).

- **Rythme** (par file) : délais exponentiels indépendants ; Discret : dépôt toutes les 300 s, relève
  toutes les 150 s en moyenne ; Équilibré : 60 s et 30 s ; Rapide : dépôt immédiat sans factice, relève
  30 s. À chaque créneau de dépôt : le plus ancien vrai blob de la file, sinon (Discret, Équilibré) un
  blob aléatoire de même taille (`BLOB_LEN`), indiscernable pour le relais et jeté sans bruit par le
  destinataire (déchiffrement de file impossible). Mettre un blob en attente ne déplace jamais un créneau.
- **Rythme par conversation** (B3) : chaque file de la table porte un octet `rapide`. Une file marquée
  suit le rythme Rapide (dépôt immédiat, aucun factice, relève 30 s) quel que soit le rythme général ;
  les autres files gardent leurs créneaux, qui ne bougent ni quand la file Rapide dépose ni quand on
  change sa marque (tests `a_fast_conversation_sends_at_once_without_dummies_among_discreet_ones`,
  `switching_one_conversation_never_moves_the_slots_of_the_others`). Le cœur marque les files 1-à-1 du
  contact (réception, file en retrait, envoi) ; les boîtes de groupe ne sont jamais marquées. Le relais
  reconnaît une file Rapide au nombre de dépôts et relie ses deux sens ; il ne relie pas les files
  Discrètes du même facteur ni ne les rapproche de la file Rapide par les heures de dépôt (simulation
  `b3_a_fast_conversation_does_not_expose_the_discreet_ones_of_the_same_courier` ; coupures réseau
  RT-17 hors mesure).
- **Forme d'une relève** (A2, RT-18) : chaque créneau de relève fait **exactement deux échanges**
  `RECV` → réponse de 16 Kio, que la file soit vide, contienne un blob ou en déborde (un blob au plus par
  échange, gardé tel quel, chiffré, jusqu'au déverrouillage). Le blob reçu à un échange est acquitté par
  l'échange suivant, **après** enregistrement de l'état qui le contient (`tick` exécute un échange par
  appel, l'appelant enregistre entre deux) : un arrêt brutal ne perd jamais un blob que le relais a déjà
  supprimé ; l'acquittement dû est dans l'état enregistré. Rattrapage : le premier créneau de chaque file
  après un redémarrage du facteur, ou un créneau exécuté avec plus d'une heure de retard, fait 8 échanges,
  nombre fixe lui aussi (l'arrêt du facteur est déjà visible du réseau). Coût mesuré
  (`courier/tests/cost.rs`, hors surcoût de Tor), par conversation et par jour : Discret ≈ 23 Mio,
  Équilibré ≈ 117 Mio, Rapide ≈ 94 Mio ; latence moyenne 472 s en Discret, 92 s en Équilibré (celle du
  rythme seul).
- **Bornes** : 512 blobs en attente et 512 relevés par file, 2 048 et 4 096 au total ; au-delà, plus rien
  n'est pris de la file — les échanges du créneau ont lieu quand même, pour garder sa forme, mais le blob
  rendu est écarté sans être acquitté (rien n'est perdu côté relais) — et la sortie répond `plein`.
- **Commandes signées hors du facteur** (création de file, `KEY`, `DEL`, réveil) : `Prepare` (le facteur
  ouvre la session, rend ticket, nonce et difficulté) puis `Submit` (commande signée et preuve de travail
  faites dans le principal, ticket à usage unique lié à la commande).
- **État enregistré** : table, sorties et entrées, **sans aucun horodatage**, entrées triées ; créneaux
  retirés au chargement ; enregistrement demandé à **chaque créneau** (réel ou factice) et à chaque requête,
  pour que les dates d'écriture du fichier ne trahissent pas les vrais dépôts. Chiffré par l'application
  (clé du keystore) ; aucun journal.
- **Réveil UnifiedPush** (option) : le facteur relève une fois chaque file (`collect_now` puis `tick`),
  avec la forme d'un créneau (deux échanges), sans déplacer les créneaux ni rien déposer ; le jeton est
  vérifié par le facteur.
- **Files de réserve et retraits** (RT-17) : créneau de création par réserve (moyenne `renew_mean_ms`, 10 min si elle est urgente,
  nouvel essai de moyenne 30 min après un échec ; un `KEY` perdu est refait) ; créneau de retrait par file
  retirée (moyenne 3 h) : relèves enchaînées (un échange par appel, 64 au plus, sinon nouvel essai) jusqu'à
  la réponse « vide », puis `DEL` — le nombre d'échanges de ce retrait dépend de ce qui restait dans
  l'ancienne file, limite connue (une fois par file et par renouvellement, à un instant aléatoire) ; ensuite la relève de
  cette file répond `Perdue` une fois son entrée vidée. Réserves créées et retraits sont dans l'état
  enregistré (toujours sans horodatage).
- **Pauses leurres** (option, 0 par défaut, 3 au plus par file et par jour) : début exponentiel propre à
  chaque file, durée uniforme de 1 h à 8 h ; le créneau suivant de la file est reporté à la fin de la
  pause. Rien n'en est enregistré.
- **Relance au démarrage** (Android) : `BOOT_COMPLETED` relance le service dans son processus, sans le
  coffre, s'il a déjà un état.

### 12.1 Messages IPC (`pm_courier::ipc`, version 6)

Trame ≤ 512 Kio : `version u8 (= 6) | type u8 | corps`. Un bloc du protocole relais y est écrit
`taille u8 (0 = petit, 1 = grand) | bloc`. Type inconnu, mauvaise version, champ hors bornes
ou octet en trop : réponse `Refusé`, sans effet. Fuzzés (`courier/fuzz`).

```
Demandes                              corps
1 SetTable     mode u8 (1 Discret, 2 Équilibré, 3 Rapide) | n_recv u16 (≤ 512) |
               n × (relay_len u8 | relay | recv_id 32 | graine 32 | rapide u8 (0 ou 1)) |
               n_send u16 (≤ 512) |
               n × (relay_len u8 | relay | send_id 32 | graine 32 |
                    rythme u8 (0 général, 1 rapide, 2 étalé) |
                    si étalé : n_passées u8 (≤ 4) | n_passées × graine 32) |
               n_réserves u16 (≤ 512) |
               n × (relay_len u8 | relay | graine 32 | clé publique d'expéditeur 32 | durée de vie u8 |
                    urgente u8 (0 ou 1)) |
               période moyenne u64 ms (1 min à 400 j) | pauses leurres u8 (≤ 3)
               (identifiants et clés publiques de réserve uniques)
2 Enqueue      send_id 32 | blob (BLOB_LEN)
3 Recv         recv_id 32
4 Ack          recv_id 32 | blob_id 32
5 Prepare      relay_len u8 | relay | commande non signée (bloc ; signée = refusée)
6 Submit       ticket u64 | commande signée (bloc)
7 TakePending  send_id 32
8 Spares       (vide)
9 Retire       recv_id 32 (file de la table)
10 Room        send_id 32 (file de la table)
Réponses
0x81 Ok | 0x82 Plein | 0x83 Msg (blob_id 32 | blob) | 0x84 Vide | 0x85 Perdue |
0x86 Préparée (ticket u64 | nonce 32 | difficulté u8) | 0x87 Réponse (bloc) |
0x88 Blobs (n u16 ≤ 32 | n × blob) | 0x89 Injoignable | 0x8a Refusé |
0x8b Réserves (n u16 ≤ 512 | n × (clé publique du destinataire 32 | recv_id 32 | send_id 32)) |
0x8c Place (blobs acceptés pour cette file u16 | en tout u16)
```

Sur Android, chaque trame est une transaction Binder vers le service lié **non exporté** du facteur, qui
vérifie en plus l'UID appelant ; d'autres transactions (hors format IPC) portent le jeton UnifiedPush
(≤ 100 caractères), le réveil, l'état, les ponts et l'option de notification des conversations Rapides
(un entier : −1 lire, 0 ou 1 régler ; toute autre valeur refusée).

## 12 bis. Fichier de sauvegarde (B4 : `pm_core::backup`)

Hors réseau : ce fichier n'est jamais transmis par l'application. Entiers big-endian.

```
fichier  = "PMBK" | version u8 (= 1) | mémoire Argon2id u32 (Kio) | passes u32 | voies u8
         | sel [16] | nonce [24] | XChaCha20-Poly1305(clé, nonce, clair, AAD = les 30 premiers octets)
clé      = Argon2id(phrase de six mots séparés par une espace, sel) -> 32 octets
clair    = longueur u32 | contenu | zéros          (taille totale : 64 Kio × 2^k, au plus 32 Mio)
contenu  = créé_le u64 | n u16 (≤ 1024) | n × conversation
conversation = longueur u16 (≤ 256) | nom UTF-8 | m u32 | m × message
message  = sortant u8 (0/1) | instant u64 | longueur u16 | message applicatif (§6) sans ses zéros de fin
         | pièce u8 (0/1) [ | longueur u32 (≤ 1 Mio) | octets ]
```

Lecture stricte : magie, version, paliers de taille, mémoire Argon2id ≤ 256 Mio (refus **avant** tout
calcul), drapeaux 0 ou 1, aucun octet en trop, bourrage nul, message applicatif valide et sans zéro de
fin (forme canonique : tout contenu accepté se ré-encode à l'identique, vérifié par fuzzing). À
l'export comme à la restauration, seuls les textes et pièces jointes durables sont gardés (durée
éphémère nulle, pas de vue unique). La phrase : six mots de la liste EFF « large » (7 776 mots), tirés
par rejet sur l'aléa du système ; à la saisie, casse et espaces superflus ignorés.

## 13. Questions ouvertes (à trancher avant implémentation)

1. **Arti et services onion** — *tranchée* : client Arti (tâche 11, vérifié sur le vrai réseau Tor en
   CI) ; hébergement du relais par `tor` C (tâche 12, DECISIONS), Arti à réexaminer pour l'hébergement.
2. **libsignal** : la crate `libsignal-protocol` n'est pas publiée sur crates.io ; dépendance git
   officielle figée sur un tag stable (autorisée par `deny.toml`). API interne susceptible de changer.
3. **OpenMLS post-quantique** : disponibilité d'une ciphersuite hybride (X-Wing) stable.
4. **Valeurs** : `BLOCK_SIZE`, taille du message applicatif, TTL, délais d'expiration par défaut.
5. **Corrélation dépôt/retrait** sur un même relais : réglée pour les conversations à deux en Discret
   et Équilibré par le rythme du facteur (RT-15 corrigé, §5.1, §12). Restent exposés : le mode Rapide,
   les groupes (envoi immédiat, à réexaminer avec l'étude d'un mixnet) et la corrélation par les
   relèves (instants aléatoires eux aussi, non simulés). Des relais d'opérateurs différents pour chaque
   sens restent conseillés.
6. **Anti-spam** : difficulté adaptative au remplissage du relais ou jetons anonymes (Privacy Pass) pour
   résister à un adversaire riche en calcul (§9).
