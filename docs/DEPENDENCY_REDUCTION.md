# Réduction des dépendances : inventaire et propositions

Demande (suite du plan, B6) : lister ce qu'on peut retirer ou remplacer, en priorité le code `unsafe`
et le code C exposé au réseau, et retirer ce qui est sans risque.

**Résultat honnête : je n'ai rien trouvé qui soit retirable sans risque.** Chaque dépendance directe
est utilisée (vérifié crate par crate en cherchant ses appels dans les sources), et les fonctionnalités
optionnelles sont déjà réduites au minimum (`default-features = false` partout où c'est possible).
Tout ce qui suit demande un choix : chaque retrait a un prix, que je décris. Rien n'a été modifié.

## Où en est-on

Nombre de crates dans le graphe de chaque composant (dépendances normales, sans les outils de test) :

| Composant | Crates | Ce qui pèse |
|---|---|---|
| Relais (`pm-relay`) | 44 | tokio, lecture du fichier de configuration (toml, serde) |
| Facteur (`pm-courier`, logique seule) | 30 | presque rien : protocole du relais, aléa, effacement mémoire |
| Cœur (`pm-core`) | 207 | libsignal, OpenMLS, SQLCipher |
| Transport (`pm-transport`) | 391 | Arti (Tor) à lui seul |
| Bibliothèque de l'application (`pm-ffi`) | 501 | la somme des précédents, plus UniFFI |

Nos propres crates interdisent `unsafe` (réglage du workspace). Le code à risque est donc entièrement
chez les autres. Le relais, seule pièce exposée à tout Internet sans Tor devant elle côté serveur, est
déjà petit : 44 crates, aucun code C.

## Code C, par exposition

| | Code C | Tiré par | Reçoit quoi | Peut-on s'en passer ? |
|---|---|---|---|---|
| 1 | **zstd** et **lzma** (xz) | Arti, pour décompresser l'annuaire Tor | **Octets du réseau**, servis par des caches d'annuaire, avant vérification de signature | Oui, techniquement : une ligne (`compression` retiré des fonctionnalités d'`arti-client`). Voir « Proposition 1 » : ce n'est **pas** sans risque. |
| 2 | **ring** (C et assembleur) | rustls, pour le TLS vers le nœud d'entrée Tor | Octets du réseau (poignée de main TLS) | Non sans changer de fournisseur cryptographique. L'autre choix d'Arti est `aws-lc-rs`, plus gros et tout autant en C. Règle 1 : ring est dans la liste autorisée. À garder. |
| 3 | **SQLCipher** + **OpenSSL** (compilé depuis les sources) | rusqlite, pour le coffre | Fichier local seulement | OpenSSL ne sert ici qu'à fournir AES et HMAC à SQLCipher. Voir « Proposition 2 ». |
| 4 | OpenSSL, encore | `ece` (chiffrement des réveils UnifiedPush) dans `pm-wake` | Rien d'hostile : chiffre une charge utile fixe | `pm-wake` est un service côté serveur, optionnel, absent de l'APK. Voir « Proposition 3 ». |

## Code Rust avec beaucoup d'`unsafe`

Mesure de la red team (cargo-geiger) : 200 crates sur 523 contiennent de l'`unsafe`, surtout tokio,
memchr, hashbrown, bitvec, les primitives RustCrypto optimisées, rusqlite. Aucun n'est remplaçable
sans changer de bibliothèque Tor, de bibliothèque Signal ou de base de données : ce sont des choix de
socle (règle 1), pas des dépendances de confort.

Cas à part : le décodeur des messages vocaux. `opus-decoder` 0.1.1 (panique connue, RT-20, non
maintenu) a été remplacé par **`ruopus` 0.2.0** (aucune dépendance ; `thiserror` n'est plus tirée par
le décodeur). Toujours confiné dans le processus isolé. Voir `docs/studies/RT20_DECODEUR_OPUS.md` §9.

## Propositions (aucune n'est appliquée)

### 1. Retirer zstd et lzma d'Arti

- **Gain** : plus aucun code C de décompression face au réseau. C'est la zone P1 du dossier d'audit.
  Arti garde la décompression « deflate », écrite en Rust (`miniz_oxide`).
- **Prix n° 1, données** : l'annuaire Tor se télécharge moins compressé. Ordre de grandeur attendu :
  quelques centaines de kilo-octets de plus au premier démarrage, puis à chaque mise à jour de
  l'annuaire. **Non mesuré** : cet environnement n'a pas d'accès direct à Tor.
- **Prix n° 2, discrétion — c'est le vrai problème** : un client Tor annonce au cache d'annuaire les
  compressions qu'il accepte. Presque tous annoncent zstd et lzma. Le nôtre annoncerait seulement
  « deflate ». Le nœud d'entrée de l'utilisateur, qui voit son adresse IP, pourrait alors distinguer
  « un client Tor ordinaire » de « très probablement cette application ». Aujourd'hui, il ne le peut
  pas par ce moyen. C'est une métadonnée nouvelle, exactement ce que la checklist §7 interdit sans
  justification.
- **Avis** : **ne pas le faire.** Mieux vaut un code C très répandu et très surveillé (zstd, xz) qu'une
  signature qui désigne nos utilisateurs. À la place : garder la question dans le périmètre de l'audit
  externe (bornes de décompression d'Arti), et suivre les avis de sécurité (`cargo audit` en CI le
  fait déjà à chaque commit).

### 2. SQLCipher sans OpenSSL

- SQLCipher sait utiliser une autre bibliothèque que OpenSSL pour ses primitives (libtomcrypt, dont
  les sources sont déjà dans le paquet que nous compilons). OpenSSL est une très grosse base de code C
  pour n'en utiliser que AES, HMAC et une dérivation de clé.
- **Gain** : plusieurs centaines de milliers de lignes de C en moins dans l'APK, construction plus
  rapide. Aucun gain face au réseau (ce code ne lit que le fichier du coffre).
- **Prix** : la fonctionnalité de `rusqlite` que nous utilisons (`bundled-sqlcipher-vendored-openssl`)
  est la seule voie prête à l'emploi ; passer à libtomcrypt demande une construction sur mesure, à
  refaire à chaque mise à jour, et libtomcrypt est moins audité que OpenSSL. Règle 1 : libtomcrypt
  n'est pas dans la liste des bibliothèques autorisées.
- **Avis** : **ne pas le faire.** Coût d'entretien réel, bibliothèque moins éprouvée, gain nul contre
  les adversaires du modèle de menace.

### 3. `pm-wake` sans OpenSSL

- `pm-wake` chiffre les réveils UnifiedPush avec le crate `ece`, dont le seul moteur disponible est
  OpenSSL. Tout le reste de `pm-wake` utilise déjà ring et RustCrypto.
- Remplacer `ece` voudrait dire écrire nous-mêmes le chiffrement « aes128gcm » des notifications web
  (RFC 8291) à partir de primitives RustCrypto. C'est un assemblage de primitives, donc à la limite de
  la règle 1 (« aucun protocole maison »).
- **Avis** : **ne pas le faire** ; `pm-wake` n'est pas dans l'APK, il est optionnel et ne traite rien
  de secret.

### 4. Côté Android

| Bibliothèque | Rôle | Remarque |
|---|---|---|
| CameraX (3 modules) + Guava (tirée par CameraX) | Aperçu de la caméra pour le scan de QR | Remplaçable par l'API `camera2` du système, sans bibliothèque : environ 300 lignes de code délicat à écrire et à tester sur plusieurs appareils. Retirerait aussi Guava (une faille de désérialisation y a déjà été corrigée, version fixée). **À envisager après les tests sur téléphone**, pas avant : je ne peux pas valider une caméra ici. |
| zxing `core` | Dessin et lecture des QR | La lecture se fait maintenant dans le processus isolé. Le dessin pourrait être fait par le cœur Rust, mais il faudrait une dépendance Rust de plus : aucun gain. |
| JNA | Pont entre Kotlin et la bibliothèque Rust (UniFFI) | Imposé par UniFFI. |
| Compose, lifecycle, activity, coroutines | Interface | Socle. |

## Ce que je propose de faire à la place

1. Rien retirer maintenant.
2. Garder en CI les gardes existants : `cargo deny` (licences, doublons, sources), `cargo audit`, liste
   fermée des bibliothèques natives et des permissions dans l'audit de l'APK.
3. Après les tests sur téléphone : étudier le remplacement de CameraX par `camera2` (proposition 4).
4. Poser à l'auditeur externe la question des bornes de décompression d'Arti (déjà en zone P1).

## Questions pour le propriétaire

1. D'accord pour **ne pas** retirer zstd et lzma d'Arti, parce que cela rendrait l'application
   reconnaissable par le nœud d'entrée Tor ? (Recommandation : oui, on les garde.)
2. D'accord pour étudier le remplacement de CameraX par l'API du système, une fois les tests sur
   téléphone possibles ?
