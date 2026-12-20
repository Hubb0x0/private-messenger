# Préparation de l'audit externe (tâche 26)

Ce document s'adresse à l'équipe qui réalisera l'audit de sécurité externe, **obligatoire avant toute
diffusion publique** (README, CLAUDE.md §10). Il dit quoi regarder en priorité, ce qui est déjà connu, et
les questions sur lesquelles un avis indépendant est attendu. Il complète, sans les remplacer :
`docs/THREAT_MODEL.md` (adversaires, hors périmètre), `docs/PROTOCOL.md` (format exact de tout ce qui
circule), `docs/FEATURES.md` (tout ce que fait le code), `docs/AUDIT.md` (audit interne et risques
restants), `DECISIONS.md` (chaque choix et chaque dépendance), `docs/BUILD.md`, `docs/RELEASE.md`,
`docs/SECURITY.md`.

## 1. Périmètre et mise en route

- **Dans le périmètre** : cœur Rust (`core/`, `proto/`, `transport/`), relais (`relay/`), relais de
  réveil (`wake/`), liaison UniFFI (`ffi/`), application Android (`android/`, seule plate-forme ; GrapheneOS recommandé), outil
  de release et journal de transparence (`release/`, `transparency/`, `scripts/`), CI
  (`.github/workflows/ci.yml`), chaîne d'approvisionnement (`Cargo.lock`, `deny.toml`,
  `android/gradle/verification-metadata.xml`).
- **Hors périmètre** (THREAT_MODEL) : téléphone déjà compromis, contact qui divulgue, adversaire global
  passif (atténué seulement). Les bibliothèques cryptographiques elles-mêmes (libsignal, OpenMLS,
  RustCrypto, ring, SQLCipher) ne sont pas à réauditer : c'est **leur usage** qui l'est.
- **Construire et tester** : `docs/BUILD.md`. Rust : `cargo test --all` (257 tests, aucun ignoré) ;
  Tor réel : job CI `tor` ; Android : `scripts/android-build.sh` (Robolectric, lint) ; liaisons Kotlin :
  `scripts/kotlin-bindings-test.sh`. Fuzzing : `core/fuzz`, `relay/fuzz`,
  `wake/fuzz`, `release/fuzz` (`cargo +nightly fuzz run <cible>`), corpus et graines fournis.
- **Garde-fous automatiques** : lints `unsafe_code = forbid`, interdiction de `unwrap`/`expect`/`panic`/
  indexation/arithmétique non vérifiée ; `cargo audit`, `cargo deny` ; semgrep (règles du projet dans
  `.semgrep/`, dont l'absence de code dynamique et de réseau hors du cœur dans les applications) ;
  dépendances Gradle vérifiées par empreinte et contre OSV ; builds reproductibles comparés en CI.

## 2. Zones critiques, par priorité

Les zones **P1** et **P2** sont à traiter en premier (demande du propriétaire après la campagne red
team, `docs/REDTEAM.md`) ; viennent ensuite les zones numérotées.

| # | Zone | Fichiers | Pourquoi c'est critique | Points à vérifier |
|---|---|---|---|---|
| **P1** | **Code C de décompression exposé au réseau** (priorité désignée par le propriétaire après la red team) | `zstd-sys` 2.2.0 (zstd 1.6.0) et `liblzma-sys` 0.4.11, tirés par `tor-dirclient` 0.49 → `async-compression` → `compression-codecs` (voir `cargo tree -i zstd-sys`) ; `ring` 0.17.14 (C et assembleur, TLS vers le nœud d'entrée Tor, via `rustls`/`tor-rtcompat`) | Seul code C qui traite des **données venant du réseau** : documents de l'annuaire Tor (consensus, micro-descripteurs) compressés, servis par des caches d'annuaire **non fiables** avant toute vérification de signature ; TLS du garde. Hors du périmètre de `cargo-geiger` et de nos fuzzers (red team, « Outils ») | bornes de décompression (bombe de décompression : taille et rapport plafonnés par Arti ?) ; versions et avis de sécurité de zstd et xz/liblzma (après l'affaire xz-utils 2024 : provenance du code vendu dans `liblzma-sys`) ; possibilité de désactiver un des deux algorithmes côté client sans perdre l'accès à l'annuaire ; fuzzing de la chaîne `tor-dirclient` → décompression avec AddressSanitizer ; durcissement de la compilation C sur Android (bibliothèques natives : PIE, RELRO, pile non exécutable vérifiés par `scripts/apk-audit.py`) |
| **P2** | **Retour en arrière du coffre** (red team RT-14, ouvert) | `core/src/store.rs`, `keys.rs`, `snapshot.rs` ; test `rt14_open_finding_*` | Un attaquant qui a une ancienne copie du fichier du coffre, la phrase de passe et l'accès au keystore de l'appareil peut restaurer un état ancien (contact supprimé qui réapparaît avec son historique) ; aucune détection aujourd'hui | existe-t-il un compteur monotone matériel utilisable sans Play Services (Keystore : `setRollbackResistant`/StrongBox, clés liées à l'usage, Weaver sur GrapheneOS) ? lier la clé du coffre à un compteur ou à une clé régénérée à chaque écriture ; conséquences d'une restauration sur les sessions libsignal (désynchronisation, réutilisation de clés côté pair : nous pensons qu'il n'y en a pas, à confirmer) |
| 1 | Usage de libsignal (PQXDH, Double Ratchet) | `core/src/session.rs`, `bundle.rs`, `prekeys.rs`, `contact_keys.rs` | Toute la confidentialité 1-à-1 | magasins libsignal corrects ; effacement réel des pré-clés consommées et des clés de message (B6) ; renouvellement des pré-clés signées (B7) ; blocage de l'envoi au changement d'identité (C9) ; aucune clé privée hors du module `secrets` (A1, A2) |
| 2 | Machine d'état du `Messenger` | `core/src/messenger.rs`, `handshake.rs`, `invitation.rs` | Seul point où le réseau entre dans le cœur (A3, A4) | aucun message reçu ne déclenche autre chose que stockage, les 3 étapes prévues et l'annonce de file déplacée (RT-13 : seulement d'un contact établi, ne change que l'adresse de nos envois) ; empreinte d'identité de l'invitation vérifiée (C11) ; invitations à usage unique et expirées ; rejet silencieux sans oracle |
| 3 | Chiffrement de file et format filaire | `core/src/queue.rs`, `message.rs`, `proto/src/lib.rs` | Ce que voit le relais : taille fixe, aucun clair | XChaCha20-Poly1305 : nonces aléatoires, données associées (identifiant de dépôt) ; padding constant ; décodage strict et versionné ; authentification des commandes (clé jetable par file) |
| 4 | Groupes MLS | `core/src/group.rs`, `mls_storage.rs` | Confidentialité de groupe, suite hybride post-quantique (brouillon IETF) | aucune clé de groupe distribuée hors MLS (C10) ; consentement par key package ; validation des commits ; clé d'envoi des boîtes dérivée par l'exportateur MLS à chaque époque et ré-enregistrée (RT-12 : fenêtre résiduelle avant ré-inscription, repli sur l'époque précédente) ; `mls_storage.rs` est **adapté du magasin mémoire d'OpenMLS** (erreurs au lieu de paniques, effacement) : vérifier qu'il reste équivalent au code amont |
| 5 | Coffre local | `core/src/store.rs`, `keys.rs`, `snapshot.rs`, `secrets.rs` | Vol du téléphone verrouillé | Argon2id (bornes des paramètres lus dans l'en-tête), HKDF avec le secret d'appareil, clé SQLCipher ; instantané versionné authentifié ; effacement à la fermeture ; secret d'appareil en keystore matériel Android (StrongBox / TEE) |
| 6 | Relais | `relay/src/state.rs`, `server.rs`, `proto/src/pow.rs` | Adversaire n° 1 du modèle de menace | aucune IP ni identifiant persistant ; TTL et effacement ; preuve de travail (résistance à un adversaire riche en calcul) ; impossibilité de relier deux files au même utilisateur ; arrondi des horodatages |
| 7 | Transport Tor | `transport/src/tor.rs`, `session.rs` | Tout le trafic du client | adresses `.onion` uniquement ; isolation des circuits par connexion ; aucune connexion hors Tor ; TLS vers le garde par `ring` (dérogation documentée) |
| 8 | Réveils (notifications, option désactivée par défaut) | `wake/src/*`, `core/src/wake.rs`, `proto/src/wake.rs`, Android `UnifiedPush.kt` | Seul composant qui contacte Internet hors Tor (services de push) | réveil = relève ordinaire (A4) ; corrélation dépôt → réveil (délai, regroupement, factices) ; corps WebPush (octet constant) ; anciens types de cible APNs refusés ; récepteur Android exporté |
| 9 | Liaison et applications | `ffi/src/lib.rs`, `android/app/src/main/**` | Frontière avec l'OS | erreurs sans détail ; FLAG_SECURE, claviers incognito, pas de sauvegarde ; verrouillage ; aucune permission superflue ; aucun réseau ni journal côté Kotlin ; aucun service Google |
| 10 | Release et journal de transparence | `release/src/*`, `scripts/reproducible-build.sh`, `scripts/verify-build.sh` | Mise à jour piégée ciblée (D13, D14) | journal signé et chaîné, détection de réécriture ; reproductibilité réelle de l'APK et du relais ; procédure hors ligne de `docs/RELEASE.md` |
| 11 | Chaîne d'approvisionnement | `Cargo.lock`, `deny.toml`, `android/gradle/verification-metadata.xml` | ~680 crates, libsignal en dépendance git | exceptions d'advisories de `deny.toml` (justifiées dans DECISIONS) ; AGP 9 / Gradle 9.6 récents ; libsignal figé sur un tag ; suite MLS issue d'un brouillon |

## 3. Questions ouvertes pour l'audit

1. **Corrélation sur un relais commun** (PROTOCOL §13 q. 5) : avec le bruit désactivé (par défaut), un
   relais qui voit un dépôt puis une relève peut les relier par leurs instants. Les niveaux de bruit
   proposés suffisent-ils ? Faut-il l'activer par défaut ?
2. **Réveils** : la combinaison délai aléatoire / regroupement / réveils factices est-elle suffisante
   face à un adversaire qui observe à la fois un relais de messages et le service de push ? Le clair
   WebPush d'un octet constant (exigé par RFC 8291) est-il acceptable ?
3. **Android sans services Google** : les garde-fous (semgrep, arbre de l'APK, test) suffisent-ils à
   garantir l'absence de dépendance transitive à Play Services ? Comportement sous GrapheneOS
   (exploits mémoire durcis, réseau par application) à confirmer.
4. **Mode connecté en arrière-plan** (Android, désactivé par défaut) : coffre ouvert pendant le
   verrouillage de l'interface. Compromis acceptable ?
5. **TLS vers le garde Tor par `ring`** (non post-quantique) : les circuits Tor ne le sont pas non plus ;
   le contenu l'est (PQXDH, MLS hybride). Faut-il basculer vers `aws-lc-rs` dès maintenant ?
6. **Suite MLS hybride** issue d'un brouillon IETF : risque d'incompatibilité ou de faiblesse avant
   stabilisation ; faut-il une suite classique de repli ?
7. **Anti-spam** : preuve de travail fixe ; difficulté adaptative ou jetons anonymes (Privacy Pass)
   nécessaires (PROTOCOL §9, §13 q. 6) ? Déni de service par calcul sur le client.
8. **Poignée de main interrompue** : reprise ajoutée (PROTOCOL §4.2, « Reprise après coupure » ;
   `core/tests/handshake_resume.rs` coupe chaque requête d'une mise en relation, avant et après son
   application par le relais, avec et sans redémarrage). À revoir : un dépôt non signé refusé à la
   nouvelle tentative est tenu pour « déjà arrivé » ; le chiffré de l'étape en attente reste dans le
   coffre jusqu'à confirmation ; aucun délai propre aux étapes en attente (seule l'expiration des
   contacts inactifs les supprime).
8 bis. **Boîte de groupe déplacée** (PROTOCOL §8, message de type 18 ; `core/tests/groups.rs`, test
   interne `a_box_notice_for_someone_else_is_ignored`). À revoir : l'annonce vit à côté de l'état MLS
   (aucun commit) ; un membre ne peut déplacer que sa propre boîte ; la ré-annonce après un changement
   d'époque part à l'entretien, donc un membre ajouté entre-temps dépose d'abord dans l'ancienne boîte.
9. **Paramètres** : taille des blocs, TTL des relais, délais d'expiration, paramètres Argon2id par défaut
   sur des téléphones d'entrée de gamme (PROTOCOL §13 q. 4).
10. **Groupes** : pas de mise à jour périodique des feuilles, administrateur unique non transférable,
    lien entre boîtes d'un même groupe par simultanéité des dépôts, aucun réveil pour les messages de
    groupe.
11. **Magasin OpenMLS adapté** (`mls_storage.rs`) : équivalence avec l'amont à confirmer à chaque mise
    à jour d'openmls.
12. **Appareils réels** : rien n'a encore tourné sur un vrai téléphone (Robolectric sur l'API 36,
    Linux). Keystore matériel, caméra, Tor sur mobile, distributeurs UnifiedPush à valider.

## 4. Limites déjà connues (à ne pas rapporter comme découvertes)

Elles sont listées, avec leur justification, dans `docs/AUDIT.md` (« Risques restants » de chaque
phase et section « Audit final ») et dans `docs/THREAT_MODEL.md`. En particulier : métadonnées de
volume par file, empreinte d'usage de Tor (pas de ponts), interface des groupes et export de
sauvegarde absents des applications, image Docker non reproductible, ancienneté du correctif de l'OS seulement signalée.

## 5. Ce qui est attendu du rapport

- Chaque constat rattaché à une règle (CLAUDE.md §1, §1 bis A1–F19) ou à un adversaire du modèle de
  menace, avec un scénario concret.
- Un avis explicite sur chacune des questions de la section 3.
- Les constats sont traités selon `docs/SECURITY.md` ; chaque correction ajoute un test qui échoue
  avant la correction (règle de la boucle de vérification).
