# Protocole — v0 (brouillon de conception)

Ce document décrit le protocole pour les auditeurs. **v0 = conception**, rien n'est encore implémenté :
chaque section indique la tâche qui l'implémentera. Toute divergence entre le code et ce document est un
défaut (checklist de revue, section 7). Les valeurs numériques marquées *(provisoire)* seront figées à
l'implémentation et consignées dans `DECISIONS.md`.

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
- La clé d'identité **n'est jamais envoyée à un relais**. Elle n'est transmise qu'aux contacts, dans le
  canal chiffré ou dans l'invitation.
- Le **numéro de sécurité** (implémenté, tâche 6) est calculé avec le `Fingerprint` de libsignal (version 2,
  5 200 itérations, comme Signal) à partir des deux clés d'identité ; l'identifiant passé à libsignal est la
  constante `pm-v1` (aucun identifiant global). Le QR de vérification encode l'empreinte combinée ; la
  comparaison est en temps constant (libsignal). Entrée scannée bornée à 1 024 octets.
- **Changement de clé** (implémenté, tâche 6) : une clé d'identité différente reçue pour un contact connu
  (bundle ou message PreKey) est **refusée** et mise en attente ; la conversation passe « non vérifiée »
  avec une alerte visible. Seule une acceptation explicite de l'utilisateur remplace la clé ; l'alerte reste
  affichée jusqu'à une nouvelle vérification.

## 3. Files (tâches 7, 8)

### 3.1 Modèle
Une file est créée par son destinataire, qui génère `recipient_auth` : paire de clés de signature
(Ed25519, RustCrypto) pour lire/supprimer la file.

L'expéditeur génère **lui-même** `sender_auth` (Ed25519) et n'en transmet que la clé publique, dans son
premier message chiffré ; le destinataire l'enregistre auprès du relais par `KEY`. **Aucune clé privée ne
circule jamais** (ni dans une invitation, ni dans un message).

Le relais attribue deux identifiants **aléatoires indépendants** de 32 octets : `recv_id` (lecture) et
`send_id` (dépôt). L'expéditeur ne connaît que `send_id` ; le relais ne connaît que les clés publiques.
Tant qu'aucune clé d'envoi n'est enregistrée, la file n'accepte qu'**un seul** dépôt, accompagné d'une
preuve de travail (§9) ; ensuite, seuls les dépôts signés par `sender_auth` sont acceptés.

### 3.2 Opérations du relais
Chaque requête est un bloc de taille fixe (§5) contenant une commande signée par la clé de la file.

| Commande | Auteur | Effet |
|---|---|---|
| `NEW(recipient_pub, pow)` | destinataire | crée la file, renvoie `(recv_id, send_id)` |
| `KEY(recv_id, sender_pub)` | destinataire | enregistre la clé d'envoi (après acceptation du contact) |
| `SEND(send_id, blob)` | expéditeur | dépose un blob (signature `sender_auth`, ou preuve de travail pour la 1re prise de contact) |
| `RECV(recv_id)` | destinataire | renvoie le plus ancien blob non acquitté, ou « vide » |
| `ACK(recv_id, blob_id)` | destinataire | supprime le blob |
| `DEL(recv_id)` | destinataire | détruit la file et tous ses blobs |

- Les signatures sont vérifiées avant tout traitement ; toute requête invalide reçoit la même réponse
  générique (pas d'oracle sur l'existence d'une file).
- Les comparaisons d'identifiants et de jetons se font en temps constant (`subtle`).
- **TTL** : tout blob non récupéré est effacé après 14 jours *(provisoire, configurable côté relais, plafond
  dur 14 jours)*. Une file sans aucune activité est détruite après le délai d'expiration d'identité.
- **Horodatages** : le relais n'enregistre que l'heure arrondie à l'heure inférieure, pour l'expiration.
- **Journalisation** : désactivée par défaut ; même activée, elle NE DOIT contenir ni identifiant de file,
  ni blob, ni adresse IP.

### 3.3 Liaison de files
Pour qu'un relais ne puisse pas relier deux files au même utilisateur :
- chaque file a ses propres clés et identifiants (aucune clé partagée entre files) ;
- chaque file est servie par un **circuit Tor distinct** (isolation de flux Arti par file) ;
- les relevés (`RECV`) de différentes files sont décalés aléatoirement dans le temps.

## 4. Ajout de contact (tâche 8)

### 4.1 Invitation
Alice crée une file `Q_BA` (Bob → Alice) puis une invitation :

```
Invitation v1 = {
  version        : u8 = 1
  relay          : adresse onion du relais de Q_BA
  send_id        : 32 octets
  prekey_bundle  : bundle libsignal d'Alice (identité, pré-clé signée, pré-clé Kyber, pré-clé unique)
  expires_at     : date d'expiration (défaut 24 h, provisoire)
  nonce          : 16 octets (usage unique)
}
```

- Transmise par **QR code** (en personne, recommandé) ou par **lien** `pm://invite/<base64url>`.
- Usage unique : la file `Q_BA` n'accepte qu'un seul premier contact ; Alice détruit l'invitation après
  utilisation ou expiration.

### 4.2 Poignée de main
1. Bob lit l'invitation, vérifie version, expiration et bornes de taille.
2. Bob crée sa file de réception `Q_AB` sur le relais de son choix.
3. Bob génère sa clé `sender_auth` pour `Q_BA`, établit une session libsignal (PQXDH) avec le
   `prekey_bundle` d'Alice et dépose dans `Q_BA` (avec preuve de travail) un premier message chiffré
   contenant : la clé publique `sender_auth` de Bob pour `Q_BA`, l'adresse de `Q_AB` et son `send_id`.
4. Alice déchiffre, enregistre la clé de Bob sur `Q_BA` (`KEY`) — la file est désormais fermée à tout autre
   expéditeur —, enregistre Bob comme contact (nom local choisi par Alice, jamais transmis), génère sa propre
   clé `sender_auth` pour `Q_AB` et répond dans `Q_AB` (avec preuve de travail) en y joignant cette clé
   publique. Bob l'enregistre par `KEY`.
5. La conversation est établie ; elle reste « non vérifiée » tant que le numéro de sécurité n'a pas été
   comparé.

### 4.3 Suppression d'un contact
`DEL` sur la file de réception, destruction de la session libsignal, des clés de file et de l'historique.

## 5. Format des blocs sur le réseau (tâches 5, 13)

### 5.1 Enveloppe de transport
Toute requête et toute réponse client ↔ relais a **exactement** la même taille : `BLOCK_SIZE = 16 384`
octets *(provisoire)*.

```
Bloc = {
  version   : u8
  cmd       : u8
  body_len  : u16           (longueur utile, ≤ BLOCK_SIZE − en-tête)
  body      : body_len octets
  padding   : zéros jusqu'à BLOCK_SIZE
}
```

Le padding est vérifié (zéros) et ignoré à la réception. Toute longueur incohérente ⇒ rejet.

### 5.2 Blob chiffré (contenu d'un `SEND`)
Le blob est le message libsignal (ou MLS) produit à partir du **message applicatif paddé** (§6). Tous
les blobs d'une version du protocole ont la même taille.

## 6. Message applicatif (implémenté, tâche 5 ; pièces jointes : tâche 15)

Sérialisation stricte, versionnée, de **taille fixe** `APP_MESSAGE_LEN = 8 192` octets (le chiffré d'un
message Signal a donc toujours la même taille). Format binaire défini ici (pas de format auto-descriptif
tolérant). Entiers big-endian.

| octets | champ |
|---|---|
| 0 | version (= 1) |
| 1 | type : 1 texte, 2 pièce jointe (réservé, refusé pour l'instant), 3 modification, 4 suppression pour tous, 5 accusé de réception, 6 réglage éphémère, 7 factice |
| 2 | drapeaux : bit 0 = `reply_to` présent ; autres bits nuls |
| 3 | réservé (zéro) |
| 4..20 | identifiant aléatoire du message |
| 20..36 | `reply_to` (zéros si absent) |
| 36..40 | expiration `expire_s` : 0 ou 300 à 2 419 200 s |
| 40..42 | longueur de la charge utile (≤ 8 150) |
| 42.. | charge utile puis **zéros** jusqu'à 8 192 octets |

Charges utiles : texte = UTF-8 non vide ≤ 8 134 octets ; modification = cible (16 o) + texte ;
suppression / accusé = cible (16 o) ; éphémère = durée u32 (0 = désactivé, sinon 300 s à 4 semaines) ;
factice = vide.

Règles de décodage : longueur exacte, version et type connus, bits de drapeau inconnus nuls, octet réservé
nul, `reply_to` nul si le drapeau est absent, bornes d'expiration, longueur de charge bornée, UTF-8 valide,
padding entièrement nul. Tout message accepté se ré-encode à l'identique (vérifié par fuzzing).

- **Messages factices** (`kind = 7`) : indistinguables des vrais une fois chiffrés ; jetés à la réception.
- **Indicateur de saisie** : n'existe pas.
- **Accusés de réception** : désactivés par défaut.
- **Éphémère** : `expire_s` est appliqué par chaque appareil participant à partir de la réception ;
  suppression de la base et des fichiers locaux.

## 7. Pièces jointes (tâche 15)

1. Suppression des métadonnées (EXIF, etc.) avant tout chiffrement.
2. Clé aléatoire de 32 octets par pièce jointe ; chiffrement AEAD (bibliothèque éprouvée, pas de mode
   maison) découpé en **blocs de taille fixe** ; le dernier bloc est paddé.
3. Les blocs sont déposés sur une file dédiée à usage unique ; le message `kind = 2` contient l'adresse
   de cette file, la clé, le hachage et le nombre de blocs.
4. Le téléchargement passe par Tor, comme tout le reste.

## 8. Groupes (tâche 18)

- État de groupe géré par **OpenMLS** (RFC 9420) ; ciphersuite à composante post-quantique si disponible
  dans OpenMLS à l'implémentation, sinon `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` et limite
  documentée.
- **Distribution** : les messages MLS (commits, propositions, messages applicatifs) sont envoyés à chaque
  membre via les **files 1-à-1 existantes** (diffusion par l'expéditeur). Le relais ne voit donc ni liste
  de membres ni taille de groupe — seulement des blobs dans des files indépendantes.
- Rotation des clés à chaque ajout/retrait (commit MLS). Rôles : administrateur / membre, portés dans
  l'extension de contexte de groupe MLS.

## 9. Anti-spam anonyme (tâche 9)

- Les dépôts ordinaires sont authentifiés par la clé `sender_auth` de la file : seul un contact peut écrire.
- `NEW` et le premier dépôt sur une file sans clé d'envoi enregistrée exigent une **preuve de travail légère** liée à la
  requête (hachage via RustCrypto, difficulté configurable par le relais). Aucun identifiant utilisateur.
- Alternative étudiée : jetons anonymes (Privacy Pass). Choix final consigné dans `DECISIONS.md`.

## 10. Expiration (tâches 16, 17)

| Mécanisme | Où | Défaut |
|---|---|---|
| Messages éphémères | appareils | désactivé ; 5 min → 4 semaines |
| Contacts inactifs | appareil | désactivé *(provisoire)* ; avertissement local avant suppression |
| Identité | relais (files sans activité) | désactivable ; délai à fixer |
| Blobs non récupérés | relais | 14 jours max |

## 11. Notifications (tâches 21, 22)

- Android : UnifiedPush (distributeur choisi par l'utilisateur) ou connexion persistante via Tor.
- iOS : notification « aveugle » sans contenu ni identifiant de conversation ; l'app relève ensuite ses files
  via Tor.

## 12. Questions ouvertes (à trancher avant implémentation)

1. **Arti et services onion** : vérifier, à la tâche 11/12, le niveau de maturité du client et de
   l'hébergement de services onion dans Arti ; sinon, fallback documenté (relais derrière `tor` C).
2. **libsignal** : la crate `libsignal-protocol` n'est pas publiée sur crates.io ; dépendance git
   officielle figée sur un tag stable (autorisée par `deny.toml`). API interne susceptible de changer.
3. **OpenMLS post-quantique** : disponibilité d'une ciphersuite hybride (X-Wing) stable.
4. **Valeurs** : `BLOCK_SIZE`, taille du message applicatif, TTL, délais d'expiration par défaut.
5. **Corrélation dépôt/retrait** sur un même relais : délai aléatoire côté client et bruit de trafic
   suffisent-ils ? À évaluer en Phase 3.
