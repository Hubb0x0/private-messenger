# Préparation de l'audit externe

> **Version à auditer** : pas encore gelée (voir « 0. Version candidate » ci-dessous).

Ce document s'adresse à l'équipe qui réalisera l'audit de sécurité externe, **obligatoire avant toute
diffusion publique** (README, CLAUDE.md §10). Il dit quoi regarder en priorité, ce qui est déjà connu, et
les questions sur lesquelles un avis indépendant est attendu. Il complète, sans les remplacer :
`docs/THREAT_MODEL.md` (adversaires, hors périmètre), `docs/PROTOCOL.md` (format exact de tout ce qui
circule), `docs/FEATURES.md` (tout ce que fait le code), `docs/AUDIT.md` (audit interne et risques
restants), `DECISIONS.md` (chaque choix et chaque dépendance), `docs/BUILD.md`, `docs/RELEASE.md`,
`docs/SECURITY.md`.

## 0. Version candidate

**Aucune version n'est gelée à ce jour** (décision du propriétaire, 2026-12-20). L'étiquette sera
posée plus tard, après ses décisions sur les études en attente (`docs/studies/DECISIONS_A_PRENDRE.md`)
et après des essais verts sur émulateurs Android. D'ici là, ce document décrit la branche `main`.

- **Version affichée** : 0.0.1 (`Cargo.toml`, `versionName` Android). Aucune release n'a été publiée,
  aucun APK n'a été signé : il n'existe pas encore de clé de signature (`docs/OWNER_CHECKLIST.md`, §3).
- **État des vérifications** : CI verte sur les sept jobs (tests Rust, liaisons Kotlin, Android, Tor
  réel, audit des dépendances, semgrep, builds reproductibles). Rien n'a tourné sur un vrai téléphone
  (§4 bis). Aucune des études en attente n'est codée.

## 1. Périmètre et mise en route

- **Dans le périmètre** : cœur Rust (`core/`, `proto/`, `transport/`), facteur (`courier/` : processus
  séparé sans coffre, seul à parler au réseau), relais (`relay/`), relais de réveil (`wake/`), liaison
  UniFFI (`ffi/`), application Android (`android/`, seule plate-forme ; GrapheneOS recommandé) avec ses
  trois processus (principal, `:facteur`, bac à sable isolé `:medias`), script d'installation d'un
  relais (`scripts/relay-host-setup.sh`, `docs/RELAY_DEPLOY.md`), outil de release et journal de
  transparence (`release/`, `transparency/`, `scripts/`), tests d'attaque (`redteam/`), CI
  (`.github/workflows/ci.yml`), chaîne d'approvisionnement (`Cargo.lock`, `deny.toml`,
  `android/gradle/verification-metadata.xml`).
- **Hors périmètre** (THREAT_MODEL) : téléphone déjà compromis, contact qui divulgue, adversaire global
  passif (atténué seulement). Les bibliothèques cryptographiques elles-mêmes (libsignal, OpenMLS,
  RustCrypto, ring, SQLCipher) ne sont pas à réauditer : c'est **leur usage** qui l'est.
- **Construire et tester** : `docs/BUILD.md`. Rust : `cargo test --all` (environ 430 tests, aucun ignoré) ;
  Tor réel : job CI `tor` ; Android : `scripts/android-build.sh` (Robolectric, 87 tests, lint) ; liaisons Kotlin :
  `scripts/kotlin-bindings-test.sh`. Fuzzing : `core/fuzz`, `courier/fuzz`, `relay/fuzz`,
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
| **P2** | **Retour en arrière du coffre** (red team RT-14, atténué : annoncé à l'ouverture) | `android/.../VaultEpoch.kt`, `ffi/src/lib.rs` (`vault_epoch`), `core/src/store.rs` ; tests `rt14_*`, `UnitTest` (`EpochGuard`) | Un attaquant qui a une ancienne copie du fichier du coffre peut la remettre ; l'application l'annonce (époque du coffre comparée à une copie scellée par une clé du keystore détruite à chaque avance) mais n'empêche pas l'ouverture ; destruction de clé jamais vérifiée sur matériel | existe-t-il un compteur monotone matériel utilisable sans Play Services (Keystore : `setRollbackResistant`/StrongBox, clés liées à l'usage, Weaver sur GrapheneOS) ? lier la clé du coffre à un compteur ou à une clé régénérée à chaque écriture ; conséquences d'une restauration sur les sessions libsignal (désynchronisation, réutilisation de clés côté pair : nous pensons qu'il n'y en a pas, à confirmer) |
| **P3** | **Partie maison du protocole** : files par contact, invitation, poignée de main et sa reprise, file déplacée (`Move`), renouvellement (`Renew`), rotation automatique, boîte de groupe déplacée | `core/src/messenger/`, `handshake.rs`, `invitation.rs`, `group/` ; PROTOCOL §3, §4, §8 ; `core/tests/handshake_resume.rs`, `contacts.rs`, `groups.rs` | Seule partie du protocole qui n'a jamais été examinée ailleurs ; aucune vérification formelle à ce jour (étude : `docs/studies/P5_2_VERIFICATION_FORMELLE.md`) | secret des clés de file et des graines d'envoi ; accord des deux côtés en fin de poignée de main ; un `Move` ou un `Renew` n'est accepté que du contact établi ; la reprise ne fait rien accepter deux fois ; un dépôt non signé refusé à la reprise est tenu pour « déjà arrivé » ; une annonce de boîte de groupe n'est acceptée que de son propriétaire |
| **P4** | **Facteur** (processus sans coffre) | `courier/src/*`, `core/src/courier.rs`, Android `facteur/*`, `Courier.kt` ; PROTOCOL §12 | Tout le trafic passe par lui ; il tourne en permanence, coffre fermé | la table ne contient ni identité, ni session, ni clé de file ; canal IPC (service lié non exporté, contrôle de l'UID, messages versionnés et bornés) ; forme constante des relèves (RT-18) ; rythme et factices (RT-15) ; état enregistré sans horodatage ; commandes signées préparées dans le principal (`Prepare`/`Submit`) |
| **P5** | **Bac à sable des médias** et décodeur Opus | Android `sandbox/*`, `Media.kt`, `Voice.kt` ; `core/src/media.rs`, `voice.rs` ; règles `.semgrep/sandbox.yml` | Seul endroit où une image ou un son venant d'un contact est décodé ; le premier décodeur Opus (`opus-decoder` 0.1.1) paniquait sur une entrée piégée (RT-20) ; son remplaçant (`ruopus` 0.2.0) est jeune et contient des noyaux SIMD `unsafe` sur x86-64 | processus `isolatedProcess` sans réseau ni fichiers, un par message ; rien de décodé dans le processus du coffre ; ce qui revient du bac à sable est borné et revalidé ; comportement quand le processus meurt |
| 1 | Usage de libsignal (PQXDH, Double Ratchet) | `core/src/session.rs`, `bundle.rs`, `prekeys.rs`, `contact_keys.rs` | Toute la confidentialité 1-à-1 | magasins libsignal corrects ; effacement réel des pré-clés consommées et des clés de message (B6) ; renouvellement des pré-clés signées (B7) ; blocage de l'envoi au changement d'identité (C9) ; aucune clé privée hors du module `secrets` (A1, A2) |
| 2 | Machine d'état du `Messenger` | `core/src/messenger/`, `handshake.rs`, `invitation.rs` | Seul point où le réseau entre dans le cœur (A3, A4) | aucun message reçu ne déclenche autre chose que stockage, les 3 étapes prévues et l'annonce de file déplacée (RT-13 : seulement d'un contact établi, ne change que l'adresse de nos envois) ; empreinte d'identité de l'invitation vérifiée (C11) ; invitations à usage unique et expirées ; rejet silencieux sans oracle |
| 3 | Chiffrement de file et format filaire | `core/src/queue.rs`, `message.rs`, `proto/src/lib.rs` | Ce que voit le relais : taille fixe, aucun clair | XChaCha20-Poly1305 : nonces aléatoires, données associées (identifiant de dépôt) ; padding constant ; décodage strict et versionné ; authentification des commandes (clé jetable par file) |
| 4 | Groupes MLS | `core/src/group/`, `mls_storage.rs` | Confidentialité de groupe, suite hybride post-quantique (brouillon IETF) | aucune clé de groupe distribuée hors MLS (C10) ; consentement par key package ; validation des commits ; clé d'envoi des boîtes dérivée par l'exportateur MLS à chaque époque et ré-enregistrée (RT-12 : fenêtre résiduelle avant ré-inscription, repli sur l'époque précédente) ; `mls_storage.rs` est **adapté du magasin mémoire d'OpenMLS** (erreurs au lieu de paniques, effacement) : vérifier qu'il reste équivalent au code amont |
| 5 | Coffre local | `core/src/store.rs`, `keys.rs`, `snapshot.rs`, `secrets.rs` | Vol du téléphone verrouillé | Argon2id (bornes des paramètres lus dans l'en-tête), HKDF avec le secret d'appareil, clé SQLCipher ; instantané versionné authentifié ; effacement à la fermeture ; secret d'appareil en keystore matériel Android (StrongBox / TEE) |
| 6 | Relais | `relay/src/state.rs`, `server.rs`, `proto/src/pow.rs` | Adversaire n° 1 du modèle de menace | aucune IP ni identifiant persistant ; TTL et effacement ; preuve de travail (résistance à un adversaire riche en calcul) ; impossibilité de relier deux files au même utilisateur ; arrondi des horodatages |
| 7 | Transport Tor | `transport/src/tor.rs`, `session.rs` | Tout le trafic du client | adresses `.onion` uniquement ; isolation des circuits par connexion ; aucune connexion hors Tor ; TLS vers le garde par `ring` (dérogation documentée) |
| 8 | Réveils (notifications, option désactivée par défaut) | `wake/src/*`, `core/src/wake.rs`, `proto/src/wake.rs`, Android `UnifiedPush.kt` | Seul composant qui contacte Internet hors Tor (services de push) | réveil = relève ordinaire (A4) ; corrélation dépôt → réveil (délai, regroupement, factices) ; corps WebPush (octet constant) ; anciens types de cible APNs refusés ; récepteur Android exporté |
| 9 | Liaison et applications | `ffi/src/lib.rs`, `android/app/src/main/**` | Frontière avec l'OS | erreurs sans détail ; FLAG_SECURE, claviers incognito, pas de sauvegarde ; verrouillage ; aucune permission superflue ; aucun réseau ni journal côté Kotlin ; aucun service Google |
| 10 | Release et journal de transparence | `release/src/*`, `scripts/reproducible-build.sh`, `scripts/verify-build.sh` | Mise à jour piégée ciblée (D13, D14) | journal signé et chaîné, détection de réécriture ; reproductibilité réelle de l'APK et du relais ; procédure hors ligne de `docs/RELEASE.md` |
| 11 | Chaîne d'approvisionnement | `Cargo.lock`, `deny.toml`, `android/gradle/verification-metadata.xml` | ~680 crates, libsignal en dépendance git | exceptions d'advisories de `deny.toml` (justifiées dans DECISIONS) ; AGP 9 / Gradle 9.6 récents ; libsignal figé sur un tag ; suite MLS issue d'un brouillon |

## 3. Questions ouvertes pour l'audit

1. **Corrélation par les horaires** (RT-15, RT-17, RT-18 ; `docs/REDTEAM.md`) : le facteur dépose et
   relève à un rythme indépendant des vrais messages (modes Discret et Équilibré). Les simulations
   (`redteam/`) concluent qu'un relais seul ne relie plus une conversation en une semaine, sauf en mode
   Rapide, pour les groupes (envoi immédiat) et pour un utilisateur à un seul relais. Ces simulations et
   leurs hypothèses sont-elles convaincantes ? Le mode par défaut est-il le bon ?
2. **Réveils** : la combinaison délai aléatoire / regroupement / réveils factices est-elle suffisante
   face à un adversaire qui observe à la fois un relais de messages et le service de push ? Le clair
   WebPush d'un octet constant (exigé par RFC 8291) est-il acceptable ?
3. **Android sans services Google** : les garde-fous (semgrep, arbre de l'APK, test) suffisent-ils à
   garantir l'absence de dépendance transitive à Play Services ? Comportement sous GrapheneOS
   (exploits mémoire durcis, réseau par application) à confirmer.
4. **Facteur permanent** : un processus sans coffre garde un client Tor ouvert en permanence et
   connaît la table des files (relais, identifiants, graines d'authentification). Un vol du téléphone
   déverrouillé ou une compromission de ce processus livre cette table ; « Renouveler toutes mes files »
   la rend inutile en 3 jours. Compromis acceptable ? La séparation des processus tient-elle sur un vrai
   appareil ?
5. **TLS vers le garde Tor par `ring`** (non post-quantique) : les circuits Tor ne le sont pas non plus ;
   le contenu l'est (PQXDH, MLS hybride). Faut-il basculer vers `aws-lc-rs` dès maintenant ?
6. **Suite MLS hybride** issue d'un brouillon IETF : risque d'incompatibilité ou de faiblesse avant
   stabilisation ; faut-il une suite classique de repli ?
7. **Anti-spam** : preuve de travail à difficulté adaptative, quota horaire et partage équitable
   (RT-06, PROTOCOL §9). Reste le remplissage par un attaquant équipé d'une carte graphique : des jetons
   anonymes (Privacy Pass) sont-ils nécessaires ? Plafond de 22 bits : temps de calcul jamais mesuré sur
   un téléphone.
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
    envoi immédiat sans le rythme du facteur (lien entre boîtes d'un même groupe par simultanéité des
    dépôts ; l'application l'affiche : « groupes moins discrets »), aucun réveil pour les messages de
    groupe, quitter un groupe ne prévient personne.
11. **Magasin OpenMLS adapté** (`mls_storage.rs`) : équivalence avec l'amont à confirmer à chaque mise
    à jour d'openmls.
12. **Appareils réels** : rien n'a encore tourné sur un vrai téléphone (Robolectric sur l'API 36,
    Linux). Keystore matériel, caméra, microphone, Tor sur mobile, facteur écran éteint, isolement réel
    du bac à sable, distributeurs UnifiedPush : à valider (protocoles dans `docs/DEVICE_TESTING.md`).
13. **Avertissements locaux** (clavier tiers, services d'accessibilité) : la définition retenue de
    « tiers » (absent de l'image du système) laisse passer le clavier d'un constructeur. Faut-il
    avertir pour tout clavier qui n'est pas celui d'AOSP ?
14. **Études en attente de décision du propriétaire** (`docs/studies/`) : sauvegarde chiffrée, ponts
    Tor, retour en arrière du coffre, plusieurs relais par invitation, coffre leurre, voix anonymisée,
    mixnet, cœur isolé, vérification formelle. Un avis sur les options retenues est bienvenu.
15. **Mode direct entre téléphones** (branche `claude/mod-direct`, RT-30) : service onion hébergé par le facteur
    (`transport/src/host.rs`) ; connexions entrantes traitées avant toute authentification ; limites actuelles des
    services onion d'Arti (pages du projet non consultables d'ici) ; absence de bascule automatique vers ou depuis un relais.

## 4. Failles connues non corrigées et limites (à ne pas rapporter comme découvertes)

Détail et tests dans `docs/REDTEAM.md` (21 constats numérotés, plus la relecture indépendante) et
`docs/AUDIT.md`.

| Référence | Fait | État |
|---|---|---|
| RT-21 | **Occupation des places des relais** par des connexions gratuites. Corrigé après une première correction fausse ; à relire : `admission/src/lib.rs` (règle d'éviction), `proof_of` dans les deux `server.rs`. Tests : `redteam/tests/relay_attacks.rs::rt21_*`, `redteam/tests/wake_attacks.rs::rt21_*` | **Corrigé.** Reste : un attaquant qui ouvre des milliers de connexions par seconde sans arrêt empêche les nouveaux venus de terminer leur preuve (chiffres : REDTEAM RT-21, hypothèses non mesurées sur Tor). |
| RT-14 | Retour du coffre à une ancienne copie non détecté (il faut le fichier, la phrase de passe et l'accès au keystore) | **Ouvert**. Étude : `docs/studies/P4_7_RETOUR_ARRIERE_COFFRE.md`. |
| RT-15 | Conversation reliable par les horaires en mode Rapide et dans les groupes | **Accepté** par le propriétaire, affiché à l'utilisateur. |
| RT-17 | Une coupure réseau arrête toutes les files d'un appareil ensemble | **Atténué** (sens séparés, renouvellement quotidien décalé, leurres en option) ; un utilisateur à un seul relais reste exposé et en est averti. |
| RT-13 | Relais redémarré : pas de rétablissement automatique si les deux sens sont sur le même relais | **Limite** documentée. |
| RT-06 | Remplissage d'un relais par un attaquant équipé d'une carte graphique | **Limite** (jetons anonymes : travail futur). |
| RT-20 | `opus-decoder` 0.1.1 panique sur un paquet piégé | **Corrigé par remplacement** : `ruopus` 0.2.0 décode ce paquet et a tenu notre fuzzing ; décodage toujours dans un processus isolé jetable. Essai des deux candidats et limites : `docs/studies/RT20_DECODEUR_OPUS.md` §9, DECISIONS « A4 ». Vérifié en local seulement (x86-64). |
| Relecture indépendante | Restes de la relecture de `core/src/messenger/` et `core/src/group/` : un message ordinaire acquitté avant d'être écrit dans l'historique peut être perdu si l'application est tuée dans la même relève (M1, partie restante) ; `send_group` répond « réseau » dès qu'un membre est injoignable (G3, partie restante) ; remarques mineures L1 à L6, L8 ; un `Move` accepté puis jeté par un relais n'est pas réparé (G6, partie restante) | **Ouverts**, sans gain pour un attaquant. Détail : `docs/REDTEAM.md`, « Relecture indépendante » ; rapport d'origine : `docs/INDEPENDENT_REVIEW.md`. |
| — | Code C exposé au réseau (zstd, lzma, ring) | Zone P1 : non couvert par nos outils. |
| — | Empreinte d'usage de Tor : pas de ponts | Étude : `docs/studies/P4_6_PONTS_TOR.md`. |
| — | Pas d'export de sauvegarde | Étude : `docs/studies/P4_4_SAUVEGARDE.md`. |
| — | Poignée de main : aucun délai propre aux étapes en attente ; une demande qui a perdu la course attend sans suite | Limite documentée (PROTOCOL §4.2). |
| — | Boîte de groupe déplacée : un membre ajouté après le déplacement dépose d'abord dans l'ancienne boîte | Limite documentée (PROTOCOL §8). |
| — | Image Docker du relais non reproductible ; recette F-Droid non testée ; jeu d'APK pour Accrescent absent | `docs/DISTRIBUTION.md`. |
| — | Accessibilité et anglais : jamais essayés avec TalkBack sur un appareil ; traduction non relue par une personne de langue maternelle anglaise | `docs/ACCESSIBILITY.md`. |
| — | Vérification formelle de la partie maison du protocole : **premier modèle seulement** (1-à-1, Tamarin, 37 lemmes vérifiés) ; groupes, absence de lien et conformité du code non couverts | `formal/README.md` (abstractions, limites, points relevés) ; étude : `docs/studies/P5_2_VERIFICATION_FORMELLE.md`. |
| — | Ancienneté du correctif de l'OS, clavier tiers, service d'accessibilité : seulement signalés | Hors périmètre du modèle de menace (appareil compromis). |

## 4 bis A. Relecture indépendante et découpage (suite du plan, partie B)

- **Relecture** de `messenger.rs` et `group.rs` par un relecteur qui n'avait pas écrit le code et ne
  disposait que du dépôt, de PROTOCOL.md et de THREAT_MODEL.md. Cibles : poignée de main et reprise,
  `Move`, `Renew`, rotation, boîtes de groupe. Rapport : `docs/INDEPENDENT_REVIEW.md` (numéros de ligne
  d'avant corrections et découpage). Suites : `docs/REDTEAM.md`, « Relecture indépendante ».
  Corrigés, chacun avec son test : G1 (un membre retiré pouvait encore écrire sous l'identité du
  nouveau venu qui a repris sa place, pour un message d'une époque passée), G2, G4, G7, M2, M3, M4, M5.
  Atténués : M1, G3, G5.
- **Découpage** : `core/src/messenger/` (11 fichiers) et `core/src/group/` (7 fichiers) remplacent les
  deux fichiers de 3 200 et 2 500 lignes. Déplacements seuls : la liste des 210 tests du cœur est
  identique avant et après, la visibilité n'a été élargie qu'à `pub(super)`.
- **QR codes** : le décodeur (zxing) tourne dans le processus isolé des médias ; zone P5 élargie
  d'autant (`sandbox/QrSandbox.kt`, transaction `DECODE_QR`).
- **Dépendances** : inventaire dans `docs/DEPENDENCY_REDUCTION.md`. Question pour l'audit : retirer
  zstd et lzma d'Arti supprimerait le code C de décompression exposé au réseau, mais rendrait le client
  reconnaissable par son nœud d'entrée (en-tête des demandes d'annuaire) ; nous les gardons. Votre avis ?

## 4 bis B. Résultats des essais sur émulateurs

Workflow `Émulateurs` (`.github/workflows/emulators.yml`) : deux émulateurs Android (API 34 et 36 ; l'image API 37
plante au démarrage, voir `docs/LOCAL_EMULATOR.md` §6,
images AOSP sans services Google), deux relais en service onion, scénarios de bout en bout par étapes
instrumentées (`docs/LOCAL_EMULATOR.md`).

**État au 2026-12-20 : pas encore vert.** Dernière exécution complète lue : commit `4b11f1b`.

| Scénario | Résultat |
|---|---|
| Coffres (création, phrase de passe, verrouillage, déverrouillage, FLAG_SECURE) | **Passe** sur les deux émulateurs. |
| Refus de créer un coffre sans verrouillage d'écran (API 34) | **Passe** sur le keystore réel de l'émulateur. |
| Contact par lien d'invitation, via Tor | **Instable** : a réussi une fois (invitation créée en 14 s), échoue sinon par « réseau Tor indisponible » après 60 s. |
| Messages Rapide et Discret, app verrouillée, éphémères, vue unique, photo, vocal, renouvellement des files, groupe, redémarrage, réinstallation | **Jamais atteints.** |

Ce que les émulateurs ont révélé :

1. **Défaut corrigé** — sans verrouillage d'écran, Android 14 refuse la clé du keystore
   (`setUnlockedDeviceRequired`) et l'app affichait « erreur interne ». Elle demande maintenant de
   définir un verrouillage d'écran, sans jamais se rabattre sur une clé plus faible (tests
   `a_keystore_refusal_without_screen_lock_…`, étape `screenLockRequired`).
2. **Défaut corrigé en local (à revérifier sur émulateur)** — la première action réseau lancée juste
   après l'ouverture de l'app échouait par « réseau Tor indisponible » : le délai de 60 s incluait le
   démarrage de Tor. Maintenant le facteur lance Tor dès son démarrage, chaque opération attend que
   Tor soit prêt avec un délai séparé (3 min), puis dispose de ses 60 s ; l'écran affiche « Connexion à
   Tor… » pendant l'attente. La relance ajoutée dans les tests d'émulateur a été retirée.
3. **Écart** — l'image d'émulateur Android 17 (API 37) plante dans `system_server` ; remplacée par
   Android 16 (API 36). Android 17 reste à essayer sur le Pixel.

Blocage en cours : depuis le 2026-12-20 à 21:17 UTC, GitHub Actions ne démarre plus aucune exécution
sur le dépôt (deux exécutions annulées de l'extérieur, la suivante en file d'attente sans tâche, une
poussée sans déclenchement). Le correctif de l'instabilité ci-dessus (`4763d5f`) n'a donc pas pu être
vérifié.

Ce que les émulateurs ne couvrent pas, même verts : lecture d'un vrai QR par la caméra, microphone
réel, keystore matériel, économiseurs de batterie des constructeurs, sélecteur de photos. Voir §4 bis.

## 4 bis. Résultats des tests sur téléphone

**Aucun à ce jour.** Rien n'a tourné sur un vrai appareil. Les protocoles de test sont écrits
(`docs/DEVICE_TESTING.md`, §1 à §8) et attendent le propriétaire (`docs/OWNER_CHECKLIST.md`, §4). Leurs
résultats seront ajoutés ici, avec la marque, le modèle et la version d'Android.

## 5. Ce qui est attendu du rapport

- Chaque constat rattaché à une règle (CLAUDE.md §1, §1 bis A1–F19) ou à un adversaire du modèle de
  menace, avec un scénario concret.
- Un avis explicite sur chacune des questions de la section 3.
- Les constats sont traités selon `docs/SECURITY.md` ; chaque correction ajoute un test qui échoue
  avant la correction (règle de la boucle de vérification).
