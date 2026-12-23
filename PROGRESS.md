# Suivi des tâches

Format de chaque entrée : voir `CLAUDE.md`, section 9.

## Phase 0 — Fondations

- [x] Tâche 1 — Initialiser le dépôt, workspace Cargo, licence, CI
- [x] Tâche 2 — Rédiger THREAT_MODEL, PROTOCOL (v0), DECISIONS, PROGRESS

---

## Tâche 1 — Initialiser le dépôt, workspace Cargo, licence AGPL, CI
Statut : terminée
Plan :
- Workspace Cargo (`core`, `transport`, `relay`), sans aucune dépendance externe.
- `rust-toolchain.toml` figé (reproductibilité).
- Lints stricts au niveau du workspace (`unsafe_code = forbid`, clippy
  `unwrap_used`/`expect_used`/`panic`/`todo`/`dbg_macro`/`print_stdout`/`print_stderr` interdits hors tests).
- `deny.toml` (licences compatibles AGPL, sources restreintes, advisories bloquants).
- Règles semgrep du projet (`.semgrep/`) avec fichiers de test.
- CI GitHub Actions : fmt, clippy, build, test, audit, deny, semgrep.
- `docs/FEATURES.md` (squelette).
Fichiers touchés : `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`, `core/`, `transport/`,
`relay/`, `.semgrep/`, `.github/workflows/ci.yml`, `docs/FEATURES.md`, `DECISIONS.md`, `PROGRESS.md`.
Risques sécurité : chaîne d'approvisionnement CI (actions figées par SHA, `permissions: contents: read`),
télémétrie des outils (`semgrep --metrics=off`). Aucun secret ni réseau à ce stade.
Tests prévus : `semgrep --test --config .semgrep/rules.yml .semgrep/rules.rs` (règles détectent les cas interdits) ; test de fumée du binaire
`relay` (démarre et sort avec le code 0) ; démonstration qu'un `unwrap()` / `println!` volontaire est refusé.
Résultat boucle : build ✅ tests ✅ (3 tests relais) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ (0 finding,
tests des règles 3/3) fuzz n.a. (aucun parseur) revue ✅ démo ✅
Revue (checklist section 7) : aucune crypto ; seule entrée externe = arguments CLI du relais, bornés
(comparaison exacte à `--version`), sans panique (test non UTF-8) ; aucun unwrap/expect/panic hors tests ;
aucun secret ni journalisation de l'entrée ; aucun réseau ; aucune métadonnée exposée.
Démo : un `unwrap()` + `println!` volontaires dans `pm-core` sont refusés par clippy (2 erreurs) et par
semgrep (2 findings bloquants, code de sortie 1), puis retirés.
Notes : semgrep `p/rust` a signalé `std::env::args` → remplacé par `args_os` (évite une panique) ; exemption
ciblée justifiée dans DECISIONS.md pour le faux positif `args-os` sur argv[0].

## Tâche 2 — Rédiger THREAT_MODEL, PROTOCOL (v0), DECISIONS, PROGRESS
Statut : terminée
Plan : rédiger `docs/THREAT_MODEL.md` (biens, hypothèses, 6 adversaires couverts avec protections et risques
résiduels, hors périmètre, tableau des fuites de métadonnées), `docs/PROTOCOL.md` v0 (files, invitations,
poignée de main, formats, groupes, anti-spam, expiration, questions ouvertes), `docs/SECURITY.md`,
`docs/BUILD.md`, `docs/AUDIT.md` (revue de phase 0) ; compléter `DECISIONS.md` et le README.
Risques sécurité : une conception erronée se propagerait au code → valeurs marquées provisoires, questions
ouvertes listées, relecture interne effectuée.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. revue ✅ démo n.a. (documentation)
Revue : correction en cours de rédaction — la v0 initiale transmettait une clé privée d'envoi dans
l'invitation ; remplacé par une clé générée par l'expéditeur dont seule la partie publique est transmise.
Notes : CI mise à jour (actions v7, Node 24).

## Revue de phase 0
Tous les contrôles au vert, localement et sur GitHub Actions. Risques restants : `docs/AUDIT.md`.

## Phase 1 — Cœur crypto (sans réseau)

- [x] Tâche 3 — Génération et stockage des identités (SQLCipher + Argon2id)
- [x] Tâche 4 — Session libsignal entre deux clients en mémoire
- [x] Tâche 5 — Format de message (sérialisation stricte, versionnée, padding) + fuzzing
- [x] Tâche 6 — Vérification des clés / numéro de sécurité + alerte de changement

## Tâche 3 — Génération et stockage des identités (SQLCipher + Argon2id)
Statut : terminée
Plan :
- `pm_core::keys` : dérivation de la clé de stockage = HKDF-SHA256(sel = secret d'appareil,
  ikm = Argon2id(phrase de passe, sel aléatoire 16 o)), info `pm-core/storage-key/v1`. Les deux facteurs
  sont nécessaires. Types `StorageKey` / `DeviceSecret` effacés à la destruction (`zeroize`), `Debug` masqué.
- `pm_core::store` : coffre = dossier contenant `vault.params` (en-tête non secret de 32 octets : magie,
  version, paramètres Argon2id bornés, sel) et `vault.db` (SQLCipher, clé brute). `create` génère
  l'identité libsignal (`IdentityKeyPair`) ; `open` vérifie la clé ; `identity()` la relit.
- Le secret d'appareil (keystore matériel) est fourni par l'appelant ; l'intégration StrongBox / Secure
  Enclave se fera avec les bindings (tâches 19-22).
Fichiers touchés : `core/Cargo.toml`, `core/src/{lib,error,keys,store}.rs`, `core/tests/store.rs`,
`core/fuzz/`, `Cargo.lock`, `deny.toml` (si besoin), `DECISIONS.md`, `docs/*`.
Risques sécurité : paramètres Argon2id trop faibles ; secrets laissés en mémoire ; message d'erreur
révélant si c'est la phrase de passe ou le secret d'appareil qui est faux (oracle) ; en-tête `vault.params`
malveillant (paramètres énormes → déni de service) ; base écrite en clair.
Tests prévus : aller-retour création/ouverture ; mauvaise phrase de passe et mauvais secret d'appareil →
même erreur générique ; fichier de base sans en-tête SQLite en clair et sans la clé publique ; en-tête
corrompu/tronqué/paramètres hors bornes → erreur sans panique ; KDF déterministe et sensible à chaque
entrée ; `Debug` ne révèle pas les octets ; cible de fuzzing sur l'analyse de `vault.params`.
Résultat boucle : build ✅ (0 warning) tests ✅ (16) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅
(`vault_params` : 138 713 618 exécutions en 331 s + 60 s avec graine valide, aucun crash) revue ✅ démo ✅
Revue (checklist section 7) : crypto uniquement via argon2/hkdf/sha2 (RustCrypto), libsignal, SQLCipher ;
en-tête de coffre validé et borné (taille exacte, lecture limitée à 33 octets, paramètres bornés avant
dérivation) ; aucun unwrap/expect/panic hors tests ; secrets en `Zeroizing`/`ZeroizeOnDrop`, `Debug`
masqué ; pas d'oracle (même erreur pour les deux facteurs) ; aucun log, aucun réseau.
Défaut trouvé en revue et corrigé : la chaîne `PRAGMA key` (82 o) dépassait sa capacité réservée (80 o)
→ réallocation laissant une copie non effacée de la clé ; capacité fixée à 96 o + test de non-régression.
Démo : tests d'intégration `core/tests/store.rs` — création/réouverture (même identité), mauvaise phrase de
passe ou mauvais secret d'appareil (même erreur), fichier de base sans en-tête SQLite ni clé publique en
clair, en-tête tronqué ou mémoire démesurée rejetés.
Notes : dépendances, exceptions (`RUSTSEC-2026-0173`, licences de `sqlcipher-src`) et `protoc` documentés
dans DECISIONS.md. Intégration du keystore matériel reportée aux tâches 19-22.

## Tâche 4 — Session libsignal entre deux clients en mémoire
Statut : terminée
Plan :
- `pm_core::session::Client` : enveloppe autour de `InMemSignalProtocolStore` (persistance chiffrée
  ultérieure, avec les files). Adresses libsignal = identifiants de contact **locaux** aléatoires
  (`ContactId`, jamais transmis) ; aucun identifiant global.
- `prekey_bundle()` : génère et stocke une pré-clé unique, une pré-clé signée et une pré-clé Kyber1024
  (PQXDH) ; `start_session(contact, bundle)` ; `encrypt` / `decrypt` vers un format filaire
  `[type u8] || message libsignal`, borné en taille et analysé strictement (`parse_wire`).
- Exécution des futures libsignal sans dépendance supplémentaire : un seul `poll` avec `Waker::noop()`
  (les magasins en mémoire ne suspendent jamais ; `Pending` ⇒ erreur, pas de blocage).
Fichiers touchés : `core/src/session.rs`, `core/src/lib.rs`, `core/src/error.rs`, `core/tests/session.rs`,
`core/fuzz/fuzz_targets/session_wire.rs`, docs.
Risques sécurité : réutilisation de pré-clés ; confiance aveugle dans une clé d'identité modifiée ;
entrée réseau non bornée ; panique sur message malformé ; fuite de contenu dans les erreurs.
Tests prévus : aller-retour Alice→Bob→Alice (message PreKey puis Signal) ; nombreux messages dans les deux
sens ; livraison dans le désordre ; rejeu refusé ; message altéré refusé ; tiers incapable de déchiffrer ;
ciphertexts distincts pour un même texte (ratchet) et sans le clair ; entrées vides/aléatoires/trop longues
rejetées sans panique ; changement de clé d'identité d'un contact refusé ; fuzzing de `parse_wire`.
Résultat boucle : build ✅ (0 warning) tests ✅ (30 au total, dont 14 de session) clippy ✅ fmt ✅ audit ✅
deny ✅ semgrep ✅ fuzz ✅ (`session_wire` : 1 322 198 exécutions en 331 s, couverture 2 196, graines = vrais
messages PreKey et Signal, aucun crash ni message forgé accepté) revue ✅ démo ✅
Revue (checklist section 7) : aucune crypto maison (orchestration libsignal) ; entrée réseau bornée
(16 Kio) et analysée strictement avant désérialisation ; aucun unwrap/expect/panic hors tests ; erreurs
libsignal réduites à des erreurs génériques (aucun contenu ni adresse) ; identifiants de contact locaux,
`Debug` masqué ; aucun réseau.
Échec rencontré (1/3) : test d'altération faux pour les messages PreKey — analysé, documenté dans
DECISIONS.md et remplacé par deux tests plus forts (aucun texte falsifié possible).
Démo : `core/tests/session.rs` — échanges ping-pong sur 50 tours, livraison dans le désordre, rejeu et
altération rejetés (toutes positions d'octet), tiers incapable de déchiffrer, identité modifiée refusée.

## Tâche 5 — Format de message (sérialisation stricte, versionnée, padding) + fuzzing
Statut : terminée
Plan :
- `pm_core::message` : `AppMessage` (identifiant aléatoire, réponse optionnelle, expiration, corps) encodé
  en un bloc de **taille fixe** `APP_MESSAGE_LEN = 8 192` octets (en-tête 42 o + charge utile + zéros).
- Corps : texte (UTF-8 non vide), modification (cible + texte), suppression pour tous (cible), accusé de
  réception (cible), réglage éphémère (durée), message factice (bruit). Le type « pièce jointe » (2) est
  réservé et refusé tant que la tâche 15 ne l'implémente pas (pas de code mort).
- Décodage strict : longueur exacte, version, type connu, drapeaux et octet réservé valides, `reply_to` nul
  si absent, durée d'expiration 0 ou 300 s–4 semaines, longueur de charge bornée, UTF-8 valide, **padding
  entièrement nul**. Encodage = inverse exact (aller-retour bit à bit).
- Le texte clair encodé est renvoyé dans un `Zeroizing<Vec<u8>>`.
Fichiers touchés : `core/src/message.rs`, `core/src/lib.rs`, `core/tests/message.rs`,
`core/fuzz/fuzz_targets/app_message.rs`, docs.
Risques sécurité : fuite de longueur (évitée : taille fixe) ; parseur permissif (ambiguïtés, malléabilité) ;
débordements arithmétiques ; panique sur entrée hostile.
Tests prévus : aller-retour de chaque type ; tous les messages encodés ont la même taille ; rejet de chaque
violation (longueur, version, type, drapeaux, réservé, reply_to, expiration, longueur de charge, UTF-8,
padding non nul, texte trop long, type pièce jointe) ; chiffrés de tailles identiques pour des textes de
longueurs différentes (via `session`) ; fuzzing du décodeur (aller-retour exact).
Résultat boucle : build ✅ (0 warning) tests ✅ (36) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅
(`app_message` : 3 858 177 exécutions en 331 s, couverture 208, graines de chaque type ; propriété vérifiée :
tout message accepté se ré-encode à l'identique) revue ✅ démo ✅
Revue (checklist section 7) : aucune crypto ; décodage sans indexation directe (lecteur borné), longueurs
vérifiées avant découpage, aucune arithmétique non contrôlée ; padding vérifié nul (pas de canal caché) ;
texte clair encodé effacé (`Zeroizing`) ; taille fixe = aucune fuite de longueur.
Démo : `core/tests/message.rs` — aller-retour de chaque type, rejet de 15 violations distinctes, et
chiffrés Signal de taille identique pour des contenus de 1 à 8 134 octets.

## Tâche 6 — Vérification des clés / numéro de sécurité + alerte de changement
Statut : terminée
Plan :
- `Client::safety_number(contact)` : `Fingerprint` de libsignal (version 2, 5 200 itérations, comme Signal),
  identifiant constant `pm-v1` (pas d'identifiant global : le numéro ne dépend que des deux clés
  d'identité). Renvoie le numéro affichable (60 chiffres) et le contenu du QR.
- `Client::verify_scanned(contact, qr)` : comparaison en temps constant (libsignal) ; si égal, le contact
  devient « vérifié ».
- Suivi de confiance par contact : `Unverified`, `Verified`. Toute clé d'identité différente reçue
  (bundle ou message PreKey) est **refusée** (`IdentityChanged`) et conservée comme changement en attente ;
  l'application affiche l'alerte (numéro de sécurité de la nouvelle clé disponible) ; seule une acceptation
  explicite (`accept_identity_change`) remplace la clé, remet le contact à « non vérifié » et lève le
  drapeau « clé changée » jusqu'à une nouvelle vérification.
Fichiers touchés : `core/src/session.rs`, `core/tests/verify.rs`, `core/fuzz/fuzz_targets/scanned_fingerprint.rs`, docs.
Risques sécurité : acceptation silencieuse d'une nouvelle clé (MITM) ; comparaison non constante ;
analyse du QR (entrée externe) ; statut « vérifié » conservé après un changement de clé.
Tests prévus : numéros identiques des deux côtés, 60 chiffres, différents entre paires ; QR correct →
vérifié, QR d'un autre contact ou illisible → non vérifié sans panique ; changement de clé via bundle et via
message PreKey → refus + alerte + numéro de la nouvelle clé ; acceptation → non vérifié + drapeau, session
de nouveau possible ; statut vérifié perdu après changement ; fuzzing du QR.
Résultat boucle : build ✅ (0 warning) tests ✅ (43) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅
(`scanned_fingerprint` : 1 706 780 exécutions en 331 s, couverture 624, aucun crash ni vérification forgée)
revue ✅ démo ✅
Revue (checklist section 7) : empreintes et comparaison en temps constant par libsignal ; QR borné
(1 024 o) et validé avant tout calcul coûteux ; nouvelle clé jamais acceptée implicitement ; statut
« vérifié » perdu à tout changement ; aucune donnée dans les erreurs.
Amélioration trouvée au fuzzing : le QR était analysé après le calcul de l'empreinte (138 exéc./s, coût
exploitable pour un déni de service local) → validation préalable du format (5 156 exéc./s).
Démo : `core/tests/verify.rs` — numéros identiques des deux côtés, vérification par QR, refus d'un QR
étranger ou illisible, changement de clé (réinstallation, imposteur) refusé avec alerte puis accepté
explicitement, nouvelle vérification.

## Revue de phase 1
Tous les contrôles au vert. Bilan et risques restants : `docs/AUDIT.md` (revue de phase 1).

## Phase 2 — Relais et files

- [x] Tâche 7 — Serveur relais : création de file, dépôt, récupération, suppression, TTL
- [x] Tâche 8 — Modèle de files par contact, invitations QR / lien à usage unique
- [x] Tâche 9 — Anti-spam anonyme (preuve de travail ou jetons)
- [x] Tâche 10 — Test e2e : 2 clients + 1 relais en local
- [x] Audit des phases 1–2 contre les règles anti-compromission A, B, C, E
- [x] Tâche 10 bis — Test relais hostile

## Tâche 7 — Serveur relais : création de file, dépôt, récupération, suppression, TTL
Statut : terminée
Plan :
- Nouvelle crate `pm-proto` (partagée client/relais, sans libsignal ni SQLCipher) : blocs de taille fixe
  (16 Kio), commandes et réponses (PROTOCOL §3.2, §5), décodage strict, signatures Ed25519 liées au nonce de
  session (`ed25519-dalek`).
- `pm-relay` : bibliothèque (`RelayState` : files en mémoire, quotas, TTL des blobs, expiration des files
  inactives, horodatages arrondis à l'heure) + serveur TCP tokio (un bloc par requête et par réponse,
  délai d'inactivité) + binaire configurable par fichier TOML + Dockerfile.
- Aucune journalisation, aucune IP conservée (l'adresse du pair n'est jamais lue).
Fichiers touchés : `proto/`, `relay/`, `Cargo.toml`, `deny.toml` (si besoin), `docs/`, `DECISIONS.md`.
Risques sécurité : oracle d'existence des files ; rejeu de commandes signées ; déni de service mémoire
(quotas) ou par connexions lentes (délais) ; panique sur bloc hostile ; journalisation de métadonnées.
Tests prévus : cycle complet NEW/KEY/SEND/RECV/ACK/DEL ; premier dépôt non signé unique ; signatures
fausses ou d'une autre session refusées avec la même erreur qu'une file inexistante ; quotas ; TTL et
expiration d'inactivité ; décodage strict des blocs ; serveur TCP (HELLO, tailles fixes, entrée invalide
sans panique) ; fuzzing du décodage et du traitement des commandes.
Résultat boucle : build ✅ (0 warning) tests ✅ (68 au total ; proto 7, état du relais 10, serveur 6,
configuration 2, binaire 3) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (`blocks` : 1 789 591 exécutions,
`relay_state` : 109 622 séquences de commandes, 331 s chacun, aucun crash ni dépassement de quota)
revue ✅ démo ✅
Revue (checklist section 7) : signatures Ed25519 (`verify_strict`) liées au nonce de session ; blocs
validés et bornés avant traitement ; aucun unwrap/expect/panic hors tests ; identifiants masqués en
`Debug` ; aucune journalisation ni lecture d'adresse IP ; mêmes réponses (et vérification factice) pour
une file inexistante ou une signature invalide ; quotas et délais contre l'épuisement des ressources ;
seuls des blobs de taille fixe sont acceptés.
Échec rencontré (1/3) : construction Docker — `rust-toolchain.toml` déclenchait l'installation de
composants pendant la construction ; corrigé (`ENV RUSTUP_TOOLCHAIN`). Le certificat du proxy de
l'environnement cloud a été ajouté uniquement à une variante locale, non versionnée, du Dockerfile.
Démo : binaire réel — HELLO de 16 384 octets à padding nul, bloc invalide → erreur « mal formé » puis
fermeture, configurations invalides refusées ; image Docker de 38,5 Mo, utilisateur non root, 0 octet de
journal.

## Tâche 8 — Modèle de files par contact, invitations QR / lien à usage unique
Statut : terminée
Plan :
- `pm_core::queue` : clé de file (32 o, effacée), `seal_blob` / `open_blob` (XChaCha20-Poly1305 de
  RustCrypto, nonce aléatoire 192 bits, données associées = `send_id`, clair paddé à 12 Kio) — PROTOCOL §3.3.
- `pm_core::invitation` : invitation v1 (version, expiration, adresse du relais, `send_id`, clé de file,
  bundle de pré-clés libsignal sérialisé champ par champ), encodage strict, lien `pm://invite/<base64url>`
  (même contenu que le QR).
- `pm_core::messenger` : orchestration réseau-agnostique via un trait `RelayLink` (implémenté par le
  transport en Phase 3, par un relais en mémoire dans les tests). Poignée de main en 3 messages :
  `ContactRequest` (Bob → Alice : file de réponse + clé d'envoi), `ContactAccept` (Alice → Bob : clé
  d'envoi), `ContactReady` (Bob → Alice) ; chaque côté enregistre la clé d'envoi de l'autre (`KEY`).
  Nom local du contact, envoi, relève, acquittement, suppression de contact (`DEL` + destruction des clés).
- Format de message : types 8, 9, 10 pour la poignée de main (acceptés seulement dans l'état adéquat).
Fichiers touchés : `core/src/{queue,invitation,messenger,message,error,lib}.rs`, `core/Cargo.toml`,
`core/tests/contacts.rs`, cibles de fuzzing, docs.
Risques sécurité : clé d'identité ou en-têtes libsignal visibles du relais (corrigé par la couche de file) ;
invitation réutilisable ou sans expiration ; messages de poignée de main acceptés hors contexte ; parseur
d'invitation (entrée externe : lien ou QR) ; suppression incomplète des clés.
Tests prévus : poignée de main complète entre deux relais ; messages dans les deux sens ; le relais ne voit
que des blobs de taille fixe sans clé d'identité ni texte clair ; invitation à usage unique et expirée ;
lien malformé refusé ; envoi impossible avant la fin de la poignée de main ; suppression de contact ; blob
altéré ignoré ; fuzzing de l'analyse des invitations et de `open_blob`.
Résultat boucle : build ✅ (0 warning) tests ✅ (pm-core : 15 unitaires + 44 d'intégration, dont 11 de
contacts) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ (0 constat, règles 3/3) fuzz ✅ revue ✅ démo ✅
Notes :
- Écart au plan : les messages de poignée de main forment un format distinct (`pm_core::handshake`, types
  8 à 10) plutôt que de nouvelles variantes de `Body` (voir DECISIONS).
- Découvert : SQLCipher écrivait ses propres erreurs sur stderr (règle 5). Désactivé
  (`cipher_log_level = NONE`) et testé.
- Fuzzing (331 s chacune, sans plantage) : `invitation` 43 648 498 exécutions (cov 599), `handshake`
  5 348 387 (cov 182), `queue_blob` 731 979 (cov 532 ; chaque exécution chiffre et déchiffre 12 Kio).
- Revue (checklist §7) : aucune primitive maison (AEAD RustCrypto) ; entrées réseau de taille fixe ou
  bornée et décodées strictement ; aucun `unwrap`/`expect` hors tests ; clés de file effacées
  (`ZeroizeOnDrop`), clairs en `Zeroizing` ; débogage masqué (clés, invitations, relais, poignée de main) ;
  le relais ne voit que des blobs de 12 328 octets (test dédié : ni clé d'identité, ni texte, ni adresse
  de relais, ni nom local) ; aucune E/S réseau dans le cœur ; nouvelles métadonnées ajoutées au modèle de
  menace.
- Limites connues (reportées dans AUDIT à la revue de phase 2) : une coupure réseau au milieu d'une étape
  de la poignée de main la laisse inachevée (l'invitation expire) — reprise à traiter avec le transport
  (tâche 11) ; suppression d'un contact sans effacement sûr dans les magasins en mémoire de libsignal ;
  sessions et contacts toujours en mémoire (persistance dans le coffre à venir).
- Démo : test `full_handshake_then_messages_both_ways` et `relay_only_sees_fixed_size_opaque_blobs` sur
  deux relais en mémoire (sortie ci-dessous).

## Tâche 9 — Anti-spam anonyme (preuve de travail)
Statut : terminée
Plan :
- Preuve de travail de type hashcash sur SHA-256 (crate `sha2` de RustCrypto, déjà utilisée) exigée
  uniquement pour les deux commandes **non authentifiées** : `NEW` (création de file) et le dépôt non
  signé (premier contact). Toutes les autres commandes sont déjà authentifiées par une clé que seul un
  pair légitime possède. Aucune identification : ni compte, ni IP, ni jeton.
- Défi = SHA-256(`"pm-pow-v1"` ‖ nonce de session ‖ cmd ‖ corps) ; solution u64 valide si
  SHA-256(défi ‖ solution) commence par `pow_bits` bits nuls. Liée à la session (pas de précalcul ni de
  rejeu) et à la commande (une preuve = une commande).
- `pm-proto` : module `pow` (`challenge`, `check`, `solve`) ; champ `pow` (8 octets) ajouté à toute
  commande (nul si non requis) ; `HELLO` annonce la difficulté (`pow_bits`).
- Relais : `Limits::pow_bits` (défaut 20, 0 à 28), option de configuration `pow_bits`, vérification
  **avant** toute recherche de file (pas d'oracle d'existence), échec = `Refused` comme les autres refus.
- Client : le `RelayLink` calcule la preuve (difficulté lue dans `HELLO`).
Fichiers touchés : `proto/src/{lib,pow}.rs`, `proto/Cargo.toml`, `relay/src/{state,config,server}.rs`,
tests proto/relais/cœur, cible de fuzzing, docs.
Risques sécurité : preuve rejouable ou précalculable ; oracle d'existence de file via la vérification ;
coût de vérification exploitable (DoS du relais) ; difficulté trop faible (spam) ou trop forte (batterie).
Tests prévus : preuve valide acceptée, absente/fausse/d'une autre session/d'une autre commande refusée ;
`NEW` et dépôt non signé refusés sans preuve, dépôt signé sans preuve accepté ; refus identique pour une
file inexistante ; difficulté annoncée par `HELLO` ; bornes de configuration ; décodage du champ.
Résultat boucle : build ✅ (0 warning) tests ✅ (pm-proto 12, relais 23 + 2 unitaires, cœur inchangé et
vert) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ revue ✅ démo ✅
Notes :
- Tests existants modifiés (règle 6, voir DECISIONS) : tests de cycle de vie du relais à `pow_bits = 0` ;
  serveur TCP et cœur calculent une vraie preuve à 8 bits.
- Mesure : 20 bits ≈ 53 ms en moyenne (release, processeur de bureau), vérification ≈ 1 µs.
- Fuzzing (331 s chacune, sans plantage) : `blocks` 1 878 977 exécutions (cov 251, champ de preuve et
  vérification sur difficulté arbitraire), `relay_state` 53 746 (cov 1 511).
- Revue (checklist §7) : SHA-256 de RustCrypto uniquement ; preuve liée au nonce de session et à la
  commande ; vérifiée avant toute recherche (même refus qu'une file inexistante) ; coût de vérification
  constant et faible (deux hachages, corps ≤ 16 Kio) ; difficulté bornée (≤ 28) au décodage et à la
  configuration ; aucun identifiant ni journal.
- Risque résiduel : épuisement du quota de files par un adversaire riche en calcul (THREAT_MODEL, PROTOCOL
  §12 question 6).
- Démo : binaire réel (configuration d'exemple, 20 bits) interrogé par un client Python **indépendant**
  écrit d'après PROTOCOL.md : HELLO annonce 20 bits ; NEW sans preuve → refusé ; preuve calculée en
  Python (1,35 s) → IDS ; preuve altérée → refusé ; 0 octet de journal côté relais.

## Tâche 10 — Test e2e : 2 clients + 1 relais en local
Statut : terminée
Plan :
- Nouvelle crate de test `pm-e2e` dans `/tests` (structure prévue par CLAUDE.md §4) : `TcpLink`, une
  implémentation de `RelayLink` sur TCP direct (lecture du `HELLO`, signature, preuve de travail, blocs de
  16 Kio), **réservée aux tests locaux** — l'application passera exclusivement par Tor (tâche 11).
- Tests : vrai serveur `pm_relay::server` (TCP, tâche de fond tokio), deux clients dont l'identité vient de
  vrais coffres SQLCipher ; invitation par lien texte ; poignée de main ; messages dans les deux sens
  (texte, réponse, modification, suppression, accusé) ; numéros de sécurité identiques et vérification par
  QR ; suppression de contact ; deux relais distincts ; tout octet échangé avec le relais est un multiple
  de 16 384 octets.
- Revue de phase 2 dans `docs/AUDIT.md`, fusion de la phase 2 dans `main` après CI verte.
Fichiers touchés : `Cargo.toml` (membre `tests`), `tests/`, docs.
Risques sécurité : code réseau hors Tor (confiné à une crate de test non publiée, documenté) ; écart entre
le relais en mémoire des tests unitaires et le vrai serveur (couvert par ce test).
Tests prévus : voir plan.
Résultat boucle : build ✅ (0 warning) tests ✅ (102 au total, dont 6 e2e) clippy ✅ fmt ✅ audit ✅ deny ✅
semgrep ✅ fuzz n.a. (aucun nouveau parseur) revue ✅ démo ✅
Notes :
- Les 6 tests e2e passent du premier coup sur le vrai serveur TCP : le relais en mémoire utilisé par les
  tests unitaires du cœur se comporte comme le serveur réel.
- Revue (checklist §7) : connexion directe confinée à une crate de test non livrée ; seuls des blocs de
  16 384 octets traversent le réseau (test dédié) ; pas de nouvelle donnée exposée.
- Démo : `cargo test -p pm-e2e` (sortie ci-dessous, 2,3 s) :
  `two_clients_one_relay_full_conversation`, `safety_numbers_match_and_qr_verification_works`,
  `contacts_on_two_relays_and_many_messages`, `only_fixed_size_blocks_cross_the_network`,
  `deleted_contact_can_no_longer_write`, `invitation_cannot_be_used_twice_over_the_network` : ok.
- Revue de phase 2 ajoutée à `docs/AUDIT.md`.

## Audit des phases 1–2 contre les règles anti-compromission (A, B, C, E)
Statut : terminé
Plan : relire le code des phases 1 et 2 règle par règle (CLAUDE.md §1 bis), corriger chaque écart avec un
test dédié ; ajouter les contrôles transverses demandés (D12 semgrep, F18, F19).
Fichiers touchés : `core/src/{secrets,bundle,prekeys}.rs` (nouveaux), `keys.rs`, `store.rs`, `queue.rs`,
`session.rs`, `invitation.rs`, `messenger.rs`, `error.rs` ; `proto/src/secrets.rs` (nouveau) ; tests ;
`.semgrep/dynamic-code.*` ; CI ; README ; docs.
Risques sécurité : régression du protocole (invitation v2) ; effacement trop précoce de pré-clés (session
impossible) ; faux sentiment de sécurité d'assertions trop faibles.
Résultat boucle : build ✅ (0 warning) tests ✅ (126, + test unitaire A3) clippy ✅ fmt ✅ audit ✅ deny ✅
semgrep ✅ (15 règles, 0 résultat ; fixtures D12 Rust/Kotlin/Swift ✅) fuzz ✅ (voir ci-dessous) revue ✅
démo ✅ (tests au niveau messagerie avec de vrais états de relais).
Écarts corrigés : voir `docs/AUDIT.md`, « Audit des phases 1 et 2 » (7 corrections, chacune testée).
Revue (checklist §7, dont les 5 nouveaux points) : aucun type secret sérialisable ni affichable (assertion
à la compilation) ; aucun message réseau ne déclenche d'action (tests A3/A4) ; clés usagées effacées
(pré-clés, clés de message ; tests B6/B7) ; aucun code dynamique (semgrep D12) ; aucun destinataire caché
(test E15).

## Tâche 10 bis — Test relais hostile
Statut : terminée
Plan : relais simulé (`core/tests/hostile_relay.rs`) sur le vrai `RelayState`, qui enregistre tout
(octets bruts des blocs, blobs), forge des blobs, rejoue tout le trafic, renvoie des réponses incohérentes,
et substitue la clé d'un contact (lien d'invitation intercepté, usage unique contourné). Vérifier : aucun
secret ne sort ; aucune action déclenchée ; envoi bloqué au changement de clé ; anciens messages illisibles
après vol de l'état courant.
Fichiers touchés : `core/tests/hostile_relay.rs` (nouveau), `core/src/messenger.rs` (événement
`IdentityChanged`), docs.
Risques sécurité : test trop faible (faux sentiment de sécurité) → vérifié par mutations.
Tests : `no_secret_ever_reaches_the_relay`, `forged_and_replayed_traffic_triggers_nothing`,
`replaced_contact_key_blocks_sending_until_explicit_approval`,
`stealing_current_state_does_not_reveal_past_messages` (d'abord en échec : l'événement d'alerte n'existait
pas).
Résultat boucle : build ✅ (0 warning) tests ✅ (130) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a.
(aucun nouveau parseur) revue ✅ démo ✅ (le test est la démonstration : relais réel en mémoire, coffre
SQLCipher réel pour Bob).
Mutations (non commitées) : blocage C9 retiré → 2 tests échouent ; effacement de la pré-clé signée retiré →
1 test échoue.
Revue (checklist §7) : aucun type secret sérialisable ; aucun message réseau ne déclenche d'action
(vérifié sur le trafic forgé et rejoué) ; clés usagées effacées ; aucun code dynamique ; aucun destinataire
caché. Détail : `docs/AUDIT.md`, « Tâche 10 bis ».

# Phase 3 — Transport anonyme

- [x] Tâche 11 — Intégration Arti : tout le trafic client passe par Tor
- [x] Tâche 12 — Relais accessible en service onion
- [x] Tâche 13 — Padding uniforme + bruit de trafic optionnel
- [x] Tâche 14 — Test e2e complet via Tor

## Tâche 11 — Intégration Arti : tout le trafic client passe par Tor
Statut : terminée (job CI `tor` vert, run 50233583772)
Plan :
- `pm-transport` : `Link<C>` implémente `RelayLink` (interface synchrone du cœur) au-dessus d'un runtime
  tokio interne et d'un `Connector`. `TorConnector` (Arti 0.49, client de services onion) : n'accepte que
  des relais `.onion`, chaque connexion sur un **circuit isolé** (`IsolationToken` neuf).
- Une connexion par **file** (clé d'isolation locale dérivée de l'identifiant de file de la commande,
  jamais transmise) : deux files ne partagent jamais connexion ni circuit (PROTOCOL §3.4). `NEW` utilise
  une connexion jetable.
- Session de blocs partagée (`HELLO`, signature, preuve de travail, délais) ; reconnexion unique et sûre si
  une connexion réutilisée a été fermée par le relais (inactivité) avant toute réponse.
- Aucun journal : aucun abonné `tracing` installé ; erreurs génériques (`Error::Network`).
- Dépendances : `arti-client` 0.49 (rustls, sans TLS système), alignement de `rusqlite` sur 0.42 (même
  bibliothèque SQLCipher pour le coffre et le cache d'annuaire d'Arti), exceptions d'advisories analysées.
Fichiers touchés : `transport/`, `core/Cargo.toml`, `deny.toml`, `.cargo/audit.toml`, docs.
Risques sécurité : connexion hors Tor (adresse non onion, fuite DNS) ; corrélation de files par un circuit
ou une connexion partagés ; journaux d'Arti ; dépendances massives (≈ 350 crates) ; état d'Arti sur disque
(gardes, cache d'annuaire).
Tests prévus : refus de toute adresse non `.onion` par le connecteur Tor sans connexion ; client Arti créé
hors ligne sans démarrage ; `Link` sur un connecteur TCP de test et un vrai relais : poignée de main
complète, une connexion distincte par file, connexion jetable pour `NEW`, reprise après fermeture pour
inactivité, adresse refusée → erreur sans connexion.
État : `Link`, session de blocs et `TorConnector` écrits ; 108 tests verts (dont 6 de transport) ; audit,
deny, fmt verts. **Clippy échoue** : le fournisseur `ring` de rustls 0.23.49 (TLS du lien client ↔ relais
Tor, exigé par Arti) est déprécié faute d'échange de clés post-quantique. Choix à trancher par le
propriétaire (voir DECISIONS, « Question ouverte : TLS du lien Tor ») : `aws-lc-rs` (post-quantique, mais
bibliothèque C hors de la liste de la règle 1) ou `ring` (liste de la règle 1, mais nécessite
`#[allow(deprecated)]`, soit désactiver un lint — règle 6) ou TLS natif.
Non testable ici : connexion réelle au réseau Tor (accès réseau de l'environnement refusé).
Reprise (décision du propriétaire, option (b)) : `#[allow(deprecated)]` sur la seule ligne qui installe le
fournisseur `ring`, commentaire renvoyant à DECISIONS. Test réel ajouté : `transport/tests/tor_network.rs`
(fonctionnalité `tor-network-tests`) — deux liens `tor_link` (Alice, Bob), amorçage d'Arti, invitation,
demande de contact, connexion dans les deux sens et messages dans les deux sens via un relais `pm-relay`
publié en service onion par le démon `tor` du job CI `tor` (`PM_TEST_ONION`).
Échec CI n° 1 : le flux de données d'Arti retient la dernière cellule partielle jusqu'au `flush` ; la
session de blocs ne faisait que `write_all` (suffisant en TCP), donc chaque bloc restait incomplet et chaque
requête expirait. Diagnostic par étapes ajouté au test réel (Arti seul : amorçage 13,6 s, flux onion
8,5 s), puis test de régression `every_block_is_flushed_on_buffered_streams` (flux tamponné comme Arti :
échec avant correction) et correction (`flush` après chaque bloc, dans le même délai).
Résultat boucle (local) : build ✅ (0 warning) tests ✅ (131, 0 ignoré) clippy ✅ (y compris avec
`--features tor-network-tests`) fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (aucun nouveau parseur)
revue ✅ (aucune connexion hors `.onion`, circuit isolé par connexion, aucun journal, aucun secret
transmis) démo ✅ : job CI `tor`, réseau Tor réel — amorçage d'Arti 17,1 s, flux vers le service onion 4,4 s,
conversation complète (invitation, connexion, messages dans les deux sens) : 2 tests verts en 72 s.

## Tâche 12 — Relais accessible en service onion
Statut : terminée (job CI `tor` vert : déploiement Docker vérifié, test Tor réel à travers lui, déploiement
fautif refusé — run 50235575603)
Plan : déploiement `relay/compose.yml` : `pm-relay` sur un réseau Docker interne (aucun port publié, aucune
route vers Internet), conteneur `tor` (`relay/tor/`, Debian trixie épinglée, paquet `tor`) qui le publie en
service onion v3 ; script de vérification du déploiement ; job CI qui déploie, vérifie, puis lance le test
Tor réel (tâche 11) contre ce service onion.
Fichiers touchés : `relay/compose.yml`, `relay/tor/{Dockerfile,torrc}`, `relay/tests/compose.exposed.yml`,
`scripts/check-onion-relay.sh`, `.github/workflows/ci.yml`, docs.
Risques sécurité : relais exposé directement (port publié, réseau ouvert) ; relais en root ou modifiable ;
clé du service onion lisible par d'autres ; journaux de Tor ; image de base non épinglée.
Tests : `scripts/check-onion-relay.sh` (d'abord écrit, puis vérifié) ; en CI sur le déploiement normal et
sur un déploiement fautif qui doit être refusé ; mutations locales (réseau non interne, système de fichiers
modifiable, root) toutes refusées ; test Tor réel via le service onion déployé.
Résultat boucle : build ✅ tests ✅ clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (aucun parseur)
revue ✅ démo : déploiement local vérifié (`PM_TEST_ONION=…onion:5223`, droits du service privés) ; le
réseau Tor n'est pas joignable d'ici, la démonstration complète est le job CI `tor`.
Revue (checklist §7) : aucune crypto ajoutée ; aucune nouvelle connexion hors Tor (le relais n'a aucune
route vers Internet) ; aucun journal (relais muet, Tor : erreurs fatales seulement) ; aucune nouvelle
métadonnée (le relais voit moins qu'avant : plus d'adresse IP du tout) ; aucun code dynamique.

## Tâche 13 — Padding uniforme + bruit de trafic optionnel
Statut : terminée
Plan : vérifier l'uniformité au niveau des octets du flux ; module `pm_core::noise` (niveaux, délais
exponentiels bornés) ; `Messenger::send_noise` (message `Noise` chiffré vers un contact prêt tiré au hasard,
jamais vers un contact bloqué par C9).
Fichiers touchés : `core/src/{noise,messenger,lib}.rs`, `core/tests/{noise,hostile_relay}.rs`,
`transport/tests/link.rs`, docs.
Risques sécurité : bruit distinguable (taille, commande, file, régularité) ; bruit qui contourne le blocage
C9 ; bruit qui déclenche une action chez le destinataire ; régularité des délais.
Tests : `core/tests/noise.rs` (6 : désactivé par défaut, délais aléatoires bornés et moyenne par niveau,
bruit jeté sans événement, indiscernable sur le fil — même commande, file et taille de bloc qu'un texte
court ou long —, rien sans contact prêt, répartition sur tous les contacts) ; C9 dans
`hostile_relay.rs` ; `every_request_and_response_is_exactly_whole_blocks` (octets réels du flux TCP).
Mutation : filtre C9 retiré → `replaced_contact_key_blocks_sending_until_explicit_approval` échoue.
Revue (checklist §7) : aucune crypto ajoutée (session libsignal existante) ; aucune nouvelle connexion ;
aucune nouvelle métadonnée (le bruit en retire) ; aucun journal ; aucun code dynamique ; le bruit ne part
qu'aux vrais contacts (aucun destinataire caché).

## Tâche 14 — Test e2e complet via Tor
Statut : terminée (job CI `tor` vert, run 50238222060 : scénario complet via Tor en 258 s, amorçage d'Arti
et première requête en 22 s)
Plan : `tests/tests/tor_e2e.rs` (fonctionnalité `tor-network-tests` de `pm-e2e`) ; job CI `tor` étendu
d'un second relais (binaire seul + démon `tor`) ; Alice sur le relais A (Docker), Bob sur le relais B.
Fichiers touchés : `tests/{Cargo.toml,tests/tor_e2e.rs}`, `.github/workflows/ci.yml`, docs.
Risques sécurité : connexion hors Tor dans un chemin de test (impossible : `tor_link` refuse toute adresse
non `.onion`) ; test qui masquerait un doublon par répétition d'envoi (aucune répétition d'envoi).
Scénario : invitation par lien texte, acceptation, poignée de main sur deux relais, invitation non
réutilisable (refus du relais, pas panne réseau), numéros de sécurité identiques et vérification par QR,
texte / réponse / modification / accusé / suppression / texte long, rafale mêlée de bruit (seuls les vrais
messages arrivent, dans l'ordre), suppression de contact (écriture refusée ensuite).
Échec CI n° 1 : le coffre était créé dans un sous-dossier inexistant (`Store::create` attend un dossier
existant) ; corrigé, et la mise en place du test vérifiée en local jusqu'à l'étape réseau.
Résultat boucle (local) : build ✅ (0 warning) tests ✅ (138, 0 ignoré) clippy ✅ (y compris
`--features tor-network-tests`) fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. revue ✅ démo ✅ : job CI `tor`.
Revue (checklist §7) : aucun code de production modifié ; aucun secret affiché (seules des durées) ;
aucune connexion hors Tor.

# Phase 4 — Fonctionnalités de messagerie

- [x] Tâche 15 — Pièces jointes chiffrées par blocs + suppression EXIF
- [x] Tâche 16 — Messages éphémères
- [x] Tâche 17 — Expiration des contacts inactifs et de l'identité
- [x] Tâche 18 — Groupes OpenMLS

## Tâche 15 — Pièces jointes chiffrées par blocs + suppression EXIF
Statut : terminée (le passage par Tor est vérifié par le job CI `tor` : envoi d'une image dans `tor_e2e.rs`)
Plan : `pm_core::media` (détection par contenu ; nettoyage par liste blanche JPEG et PNG, sans réencodage) ;
types de message 2 (en-tête) et 11 (bloc) ; `Messenger::send_attachment` (nettoyage, validation, en-tête +
blocs, dépôts arrondis à la puissance de deux par du bruit) ; réassemblage strict et borné ;
`Event::Attachment`.
Fichiers touchés : `core/src/{media,message,messenger,lib}.rs`, `core/tests/{media,attachments,message}.rs`,
`core/tests/fixtures/` (images produites par Pillow, avec métadonnées), `core/fuzz/` (cible `media`,
graines), docs.
Risques sécurité : fuite de métadonnées d'image (GPS, appareil, auteur, données cachées après la fin ou
entre balayages) ; analyseur d'images (entrées arbitraires) ; type ou nom de fichier piégé (chemin,
caractères de contrôle) ; mémoire épuisée par des pièces jointes inachevées ; taille du fichier révélée par
le nombre de dépôts ; confusion de types avec la poignée de main.
Tests : `media.rs` (7 : détection par contenu, EXIF/GPS/XMP/ICC/COM retirés avec données d'image
identiques, segments entre balayages progressifs et données après EOI/IEND retirés, PNG réduit à
IHDR/IDAT/IEND, idempotence, autres formats inchangés, images corrompues refusées) ; `message.rs`
(aller-retour, limites, décodage strict, aucune confusion avec la poignée de main) ; `attachments.rs`
(7 : image reçue sans métadonnées en blocs de taille fixe, 1 Mio intact et 1 Mio + 1 refusé sans envoi,
une « image » doit en être une, séquences forgées sans effet, inachevées bornées, suppression du contact,
nombre de dépôts arrondi).
Échecs en cours de tâche : blocs d'abord en type 8, pris pour des messages de poignée de main (tests
rouges) ; corrigé (type 11) avec test de non-collision.
Démo : images nettoyées décodées par Pillow — pixels identiques à l'original, aucun EXIF ni texte
(gps.jpg 1 193 → 660 o ; progressive.jpg 837 → 798 o ; meta.png 489 → 86 o).
Résultat boucle : build ✅ (0 warning) tests ✅ (156, 0 ignoré) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅
fuzz ✅ (`media` : 16,7 M exécutions en 311 s ; `app_message` avec les nouveaux types : 4,7 M en 311 s ;
aucun plantage) revue ✅ démo ✅.
Revue (checklist §7) : aucune crypto ajoutée (blocs chiffrés par la session libsignal) ; entrées bornées et
validées (en-tête, blocs, images) ; aucun `unwrap` ; aucune nouvelle connexion ; nouvelle métadonnée
(ordre de grandeur de la taille) justifiée dans THREAT_MODEL et atténuée ; aucun message réseau ne déclenche
d'action (réassemblage local seulement) ; aucun destinataire caché ; aucun code dynamique.

## Tâche 16 — Messages éphémères
Statut : terminée
Plan : réglage éphémère par conversation (`Messenger::ephemeral` / `set_ephemeral`, propagé au contact par
le type 6) ; durée imposée aux contenus à l'envoi (`compose`, refus dans `send`, pièces jointes) ;
échéance portée par le message (`AppMessage::expires_at`) ; historique chiffré dans le coffre (schéma v2 :
`save_message`, `messages`, `purge_expired`, `delete_conversation`).
Fichiers touchés : `core/src/{message,messenger,session,store}.rs`, `core/tests/{ephemeral,attachments}.rs`,
`tests/tests/tor_e2e.rs`, docs.
Risques sécurité : message cru éphémère mais conservé (durée non imposée, bogue d'interface) ; message
échu encore affiché avant purge ; restes en clair dans le fichier de base ; réglage changé à distance
utilisé comme commande ; données du coffre lues sans borne.
Tests : `ephemeral.rs` (4 : réglage partagé et appliqué chez le contact, contenu d'une autre durée refusé
sans envoi, pièces jointes à la durée de la conversation, valeurs hors bornes refusées sans envoi ;
échéance portée par le message, saturée ; messages et pièce jointe échus jamais rendus puis effacés,
effacement définitif après réouverture, autres conversations intactes, aucun contenu en clair dans
`vault.db` ; historiques d'Alice et de Bob effacés à partir de l'envoi et de la réception).
Démo : scénario `outgoing_and_incoming_ephemeral_history_disappears_on_both_devices` (deux appareils,
coffres réels) ; e2e Tor mis à jour (pièce jointe sans durée explicite).
Résultat boucle : build ✅ (0 warning) tests ✅ (tous verts, 0 ignoré) clippy ✅ fmt ✅ audit ✅ deny ✅
semgrep ✅ fuzz n.a. (aucun nouveau parseur : l'historique relit le format `AppMessage` déjà fuzzé, avec
bornes) revue ✅ démo ✅.
Revue (checklist §7) : aucune crypto ajoutée (SQLCipher existant) ; données relues du coffre bornées
(pièce jointe ≤ 1 Mio, message décodé strictement) ; aucun `unwrap` ; aucun secret journalisé ; aucune
connexion ni métadonnée nouvelle (la durée voyage chiffrée dans le message de taille fixe) ; réglage reçu
limité à la conversation et visible (DECISIONS) ; aucun destinataire caché ; aucun code dynamique.
Limite : l'état du `Messenger` n'est pas encore persisté (tâche 19).

## Tâche 17 — Expiration des contacts inactifs et de l'identité
Statut : terminée
Plan : décompte d'inactivité par contact dans `Messenger` (dernier signe de vie, avertissement, destruction,
report explicite) ; classe d'inactivité de file dans `NEW` (`QueueLifetime`), appliquée par le relais au plus
juste ; magasins de session et d'identité qui effacent réellement (`contact_keys`).
Fichiers touchés : `proto/src/lib.rs`, `relay/src/state.rs`, `core/src/{contact_keys,lib,messenger,session}.rs`,
`core/tests/inactivity.rs`, tests existants (champ `lifetime`), `relay/fuzz` (cible et graine), docs.
Risques sécurité : destruction d'un contact encore actif (message en attente, horloge) ; clés d'un contact
détruit restant en mémoire ; durée choisie servant de marqueur entre files ; client prolongeant une file
au-delà de la limite du relais ; nouveau champ du protocole mal validé.
Tests : `inactivity.rs` (6 : désactivé par défaut et bornes ; avertissement unique puis destruction avec la
file sur le relais ; message, bruit et report relancent le décompte ; destruction hors ligne et clés
effacées ; classe des files créées ; file d'Alice effacée par le relais après 7 jours sans relève, celle de
Bob conservée) ; relais `queue_lifetime_chosen_by_the_recipient_never_exceeds_the_relay_limit` ; protocole
`queue_lifetime_roundtrips_and_unknown_classes_are_rejected` ; unitaire
`forgetting_a_contact_erases_its_session_and_identity_key`.
Échecs en cours de tâche : test de report mal calculé (avertissement attendu à l'échéance) corrigé ; clé
d'identité d'un contact détruit encore présente (magasin libsignal sans suppression) → magasins propres.
Démo : scénarios de `inactivity.rs` sur le vrai état du relais (files réellement effacées par `sweep`).
Résultat boucle : build ✅ (0 warning) tests ✅ (169, 0 ignoré) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅
fuzz ✅ (`blocks` : 1,8 M exécutions en 306 s ; `relay_state` : 44,7 k en 306 s ; aucun plantage)
revue ✅ démo ✅.
Revue (checklist §7) : aucune crypto ajoutée ; nouveau champ réseau validé (3 valeurs, sinon mal formé) ;
aucun `unwrap` ; aucun secret journalisé ; métadonnée nouvelle (classe) justifiée dans THREAT_MODEL ;
aucun message réseau ne déclenche la destruction (horloge locale et absence de messages seulement) ; clés
d'un contact détruit effacées (test) ; aucun destinataire caché ; aucun code dynamique.

## Tâche 18 — Groupes OpenMLS
Statut : terminée
Plan : `pm_core::group` sur OpenMLS 0.9.2 (suite hybride ML-KEM-768 + X25519) ; consentement par key package
envoyé en 1-à-1 (type 12) ; boîte de groupe par membre (carte dans l'extension de feuille) ; découpe en blocs
arrondis ; administrateur unique ; file d'attente hors ligne et tampon d'époque future.
Fichiers touchés : `core/Cargo.toml`, `core/src/{group,error,lib,message,messenger}.rs`, `core/tests/{groups,message}.rs`,
`core/fuzz` (cible `group_frames`), `deny.toml`, `.cargo/audit.toml`, docs.
Risques sécurité : membre ajouté sans consentement ; commit forgé par un membre ; ancien membre (seul ou avec le
relais) lisant la nouvelle époque ; relais déduisant la composition du groupe ; parseurs de blocs et de cartes ;
destinataire caché ; dépendances MLS (avis de sécurité).
Tests : `groups.rs` (7 : membres non contacts ; retrait et rotation ; seul l'administrateur change la
composition ; contenu limité ; un dépôt de taille fixe par membre et message, aucun destinataire en trop ;
reprise hors ligne et messages en avance ; départ) ; unitaires (blocs, cartes, commit non administrateur
ignoré, ancien membre complice du relais ne lit rien) ; `message.rs` (type 12, voir DECISIONS règle 6).
Échecs en cours de tâche : conflit `sqlite3` (fonctionnalité PQ sur openmls) contourné ; test de type inconnu
adapté (12 → 13) ; lint `single_match`.
Démo : scénarios de `groups.rs` sur le vrai état de deux relais (Alice, Bob, Carol, Dave).
Résultat boucle : build ✅ (0 warning) tests ✅ (181, 0 ignoré) clippy ✅ (aussi toutes fonctionnalités) fmt ✅
audit ✅ deny ✅ (exceptions justifiées) semgrep ✅ fuzz ✅ (`group_frames` : 12,6 M exécutions en 311 s ;
`app_message` relancée : 3,6 M en 311 s ; aucun plantage) revue ✅ démo ✅.
Revue (checklist §7) : aucune crypto maison (OpenMLS) ; blocs et cartes lus strictement et bornés, réassemblage
borné ; aucun `unwrap` sur données externes ; types secrets masqués (`Debug`), graines en `Zeroizing` ; aucun
secret journalisé ; métadonnées nouvelles dans THREAT_MODEL ; un message réseau ne déclenche que des étapes
MLS prévues (commit de l'administrateur, Welcome sollicité) ; destinataires = feuilles de l'arbre MLS (test) ;
aucun code dynamique. Limites : état MLS en mémoire non persisté ni effacé, pas de mise à jour périodique des
feuilles (THREAT_MODEL).

# Phase 5 — Applications

- [x] Tâche 19 — Bindings UniFFI (avec persistance de l'état)
- [x] Tâche 20 — App Android (Compose)
- [x] Tâche 21 — Notifications Android (connexion persistante ; UnifiedPush en attente de décision)
- [-] Tâche 22 — App iOS : **abandonnée (décision du propriétaire)** — Android uniquement (DECISIONS « Abandon d'iOS » ; code archivé dans la branche `claude/ios-archive`)

## Tâche 19 — Bindings UniFFI (avec persistance de l'état)
Statut : terminée
Plan : (a) persistance de tout l'état de la messagerie dans le coffre (instantané strict, versionné, avec
empreinte) ; (b) crate `pm-ffi` (UniFFI 0.33) : objet `PrivateMessenger` sur Tor, historique tenu dans le
coffre, erreurs sans détail ; relais en mémoire (fonctionnalité de test) ; générateur `pm-ffi-bindgen` ;
scénario Kotlin exécuté sur la JVM ; liaisons Swift générées.
Fichiers touchés : `core/src/{snapshot,secrets,contact_keys,prekeys,session,messenger,group,store,lib}.rs`,
`core/tests/persistence.rs`, `core/fuzz` (cible `snapshot`), `ffi/` (crate, tests, `bindgen`, `kotlin-test`),
`scripts/kotlin-bindings-test.sh`, CI, `deny.toml`, `.cargo/audit.toml`, docs.
Risques sécurité : secrets écrits hors du coffre ; état corrompu ou piégé relu sans contrôle ; secrets
traversant la liaison ; chemin réseau hors Tor ; contact modifiant les messages de l'utilisateur ; clés
d'un contact supprimé ressuscitées par un ancien état.
Tests : `persistence.rs` (8 : conversation après redémarrage des deux appareils, invitation acceptée après
redémarrage, réglages, contact supprimé ne revient pas, groupes et clés en attente, dépôts de groupe hors
ligne, rien en clair sur le disque, mauvaise phrase de passe) ; unitaires (encodage, empreinte, troncatures,
instantané altéré refusé, migration v2 → v3) ; `pm-ffi` (3 unitaires + 3 scénarios : historique,
modification, suppression pour tous, auteur seul, redémarrage, éphémère, réglages, groupes) ; scénario
Kotlin `BindingsTest` sur la JVM.
Ordre : les tests de persistance ont été écrits après le code de sérialisation (écart à l'étape 2,
signalé) ; ils ont révélé la panique d'OpenMLS sur une valeur altérée → empreinte (DECISIONS).
Échecs en cours de tâche : `KeyPackageRef::from_slice` réservé aux tests d'OpenMLS (→ encodage TLS) ;
test des numéros de sécurité faux (le QR diffère selon le côté, seuls les chiffres sont communs) ;
avis RUSTSEC-2026-0374 (générateur seulement, exception justifiée).
Démo : `scripts/kotlin-bindings-test.sh` — « Liaison Kotlin : conversation, vérification, historique et
redémarrage OK » (JVM, liaisons générées, bibliothèque native) ; scénarios `ffi/tests/bindings.rs`.
Résultat boucle : build ✅ (0 warning) tests ✅ (196 + 3 scénarios `pm-ffi`, 0 ignoré ; Kotlin 1/1) clippy ✅
(aussi toutes fonctionnalités) fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (`snapshot` : 20,5 M exécutions en
311 s, aucun plantage) revue ✅ démo ✅.
Revue (checklist §7) : aucune crypto ajoutée (SHA-256 de `sha2` pour l'intégrité) ; instantané lu
strictement et borné ; aucun `unwrap` sur données externes ; secrets en `Zeroizing`/`ZeroizeOnDrop`,
jamais exposés hors du crate ni par la liaison (sortants : identifiants opaques, textes, numéros de
sécurité) ; aucune journalisation ; aucune nouvelle connexion (Tor seulement ; relais en mémoire réservé
aux tests) ; aucun destinataire caché ; aucun code dynamique ; clés d'un contact supprimé absentes après
rechargement (test). Limites : magasin OpenMLS qui panique (Phase 6), historique de groupe à tenir
(tâche 20), Swift non compilé ici (tâche 22).

## Tâche 20 — App Android (Compose)
Statut : terminée
Plan : application Kotlin + Compose sur la liaison de la tâche 19 : création du compte (phrase de passe
+ secret d'appareil du keystore matériel), déverrouillage et verrouillage automatique, contacts
(invitation par lien et QR, acceptation par lien ou scan), conversation (envoi, modification,
suppression pour tous, pièces jointes, éphémère), numéro de sécurité et vérification par QR, réglages
dans le coffre ; FLAG_SECURE, clavier incognito, aucune sauvegarde ; script de construction et job CI.
Fichiers touchés : `android/` (projet Gradle, sources, tests, `uniffi-android.toml`,
`gradle/verification-metadata.xml`), `core/src/store.rs` (schéma v4 : `prefs`), `ffi/` (préférences,
effacement des secrets reçus), `scripts/android-build.sh`, `.semgrep/android.{yml,kt}`, CI, docs.
Risques sécurité : secret ou contenu qui fuit par l'écran, le clavier, la sauvegarde, le presse-papiers
ou les journaux ; réglages en clair ; réseau hors Tor depuis Kotlin ; identifiants d'appareil ;
phrase de passe gardée en mémoire ; image piégée envoyée par un contact ; permissions ajoutées par les
bibliothèques ; dépendances Gradle altérées.
Tests : Robolectric `AppTest` (14 : FLAG_SECURE, sauvegarde et trafic en clair désactivés, permissions
exactes, champs incognito non sauvegardés, création de compte avec contrôles et effacement des tampons,
invitation lien + QR, conversation complète, clé changée qui bloque l'envoi, vérification par QR,
verrouillage / déverrouillage, verrouillage automatique (arrière-plan et inactivité), réglages dans le
coffre, images décodées avec taille bornée, erreurs sans détail) ; `UnitTest` (5 : QR binaires aller-retour,
image sans QR, correctif de sécurité ancien (F17), facteur de réduction d'image, durées) ; Rust :
`preferences_are_bounded_and_can_be_cleared`, migration v2 → v4, scénario de liaison avec préférences.
Ordre : les tests Kotlin ont été écrits après le code de l'interface (écart à l'étape 2, signalé) ; ils
ont révélé un écran de sécurité qui n'actualisait pas l'alerte de clé (corrigé). La revue (étape 9) a
révélé le décodage d'images non borné (corrigé, test dédié).
Échecs en cours de tâche : versions AndroidX trop récentes pour AGP 8.13 / SDK 36 (versions figées) ;
cible JVM incohérente ; bibliothèque de release sans métadonnées UniFFI (liaisons lues dans la
bibliothèque hôte) ; `java.lang.ref.Cleaner` (API 33) signalé par le lint (configuration Android
d'UniFFI) ; disque plein (local et runner CI de la tâche 19, corrigé dans la CI) ; limitation de débit de
Maven Central sur un artefact de 165 Mo (miroir local, hors dépôt) ; règle de journalisation trop large
(tests exclus) ; mode graphique simulé de Robolectric (mode natif pour le test d'images).
Démo : `scripts/android-build.sh` → APK `app-release-unsigned.apk` (arm64-v8a, 48 Mo dont 15,8 Mo de
cœur Rust), permissions vérifiées par `aapt2` (INTERNET, CAMERA) ; 19 tests Android verts. Pas
d'émulateur ici (pas de virtualisation) : APK non exécuté sur appareil (noté THREAT_MODEL et AUDIT).
Résultat boucle : build ✅ (0 warning Rust ; Kotlin sans avertissement de code) tests ✅ (197 Rust + 3 + 3
`pm-ffi`, 0 ignoré ; Android 19/19) clippy ✅ fmt ✅ audit ✅ deny ✅ (+ vérification Gradle par empreinte)
semgrep ✅ (règles Android ajoutées, `p/kotlin`, 0 résultat) lint ✅ (0 erreur ; avertissements de
versions assumés) fuzz n.a. (aucun nouveau parseur Rust ; QR décodés par zxing puis validés par le cœur)
revue ✅ démo ✅ (APK, tests JVM ; pas d'appareil).
Revue (checklist §7) : aucune crypto écrite (keystore Android, AES-GCM du système) ; données reçues
validées par le cœur, images bornées avant décodage, pièces jointes lues dans la limite de 1 Mio ;
aucun `!!` ni exception non gérée sur données externes ; phrase de passe et secret d'appareil en octets
effacés (côté Kotlin et Rust) ; aucune journalisation (semgrep) ; aucun réseau hors du cœur (semgrep) ;
aucun identifiant d'appareil (semgrep) ; aucune nouvelle métadonnée vers le relais ; aucun code
dynamique ; aucun destinataire caché. Limites : chaînes Java non effaçables, clavier tiers, décodeur
d'images du système, groupes et export de sauvegarde absents de l'interface (THREAT_MODEL).

## Tâche 21 — Notifications Android
Statut : terminée pour la connexion persistante ; UnifiedPush en attente de décision (règle 10, voir
DECISIONS)
Plan : mode optionnel « Rester connecté en arrière-plan » : service de premier plan, relève continue,
notifications sans contenu, verrouillage automatique de l'interface seule, retour par vérification de
la phrase de passe (`verify_passphrase`, sans rouvrir Tor).
Fichiers touchés : `ffi/src/{lib,in_process}.rs`, `ffi/tests/bindings.rs`, `android/app/src/main`
(`Notifications.kt`, `AppModel.kt`, `Backend.kt`, `PmApplication.kt`, `ui/Screens.kt`, manifeste),
tests Android, docs.
Risques sécurité : contenu ou nom dans une notification (écran verrouillé) ; coffre ouvert pendant le
verrouillage ; service exporté ou démarrable par une autre application ; relève hors Tor ; métadonnées
données à un serveur de push.
Tests : liaison (`verify_passphrase` vrai, faux pour la phrase et pour le secret d'appareil, coffre
toujours utilisable) ; Robolectric : mode désactivé par défaut (le verrouillage automatique ferme le
coffre, aucun service démarré) ; mode activé : service démarré, interface verrouillée mais coffre
ouvert, rien d'affiché, notification « Nouveau message » sans nom ni contenu, mauvaise phrase refusée,
bonne phrase acceptée sans rouvrir le coffre, tampons effacés, « Verrouiller » ferme le coffre et arrête
le service ; permissions exactes mises à jour.
Résultat boucle : build ✅ (0 warning) tests ✅ (197 Rust + 3 + 3 `pm-ffi`, 0 ignoré ; Android 21/21) clippy ✅
fmt ✅ audit ✅ deny ✅ (aucune nouvelle dépendance) semgrep ✅ (0 résultat) lint ✅ (0 erreur) fuzz n.a.
(aucun parseur) revue ✅ démo ✅ (tests Robolectric ; pas d'appareil ici).
Revue (checklist §7) : aucune crypto ajoutée ; aucune donnée du réseau dans les notifications ;
service non exporté, sans action déclenchable de l'extérieur (règle A4) ; aucun réseau hors du cœur ;
aucun journal ; phrase de passe effacée (Kotlin et Rust) ; aucun identifiant d'appareil. Compromis du
mode connecté documenté (THREAT_MODEL) et désactivé par défaut.

## Tâche 22 — App iOS (SwiftUI) + notifications aveugles
Statut : **abandonnée (décision du propriétaire)** le 2026-12-18 : Android uniquement (DECISIONS
« Abandon d'iOS »). Code retiré du dépôt, conservé dans la branche `claude/ios-archive` (3ad3ce3).
Historique ci-dessous (auparavant : bloquée — terminée seulement après une compilation réussie du job
CI macOS, décision du propriétaire). Tentative 1 : `sysinfo` incompatible iOS (corrigé, DECISIONS « sysinfo iOS ») ;
tentative 2 : version minimale iOS différente entre Rust et le code C (`___chkstk_darwin`, corrigé dans
`scripts/ios-build.sh`) ; tentative 3 : **non exécutée**, GitHub refuse de démarrer les jobs (« recent
account payments have failed or your spending limit needs to be increased »). Notifications : réveils
APNs livrés (tâche 21/22 bis).
Plan : paquet Swift `ios/` (PmFFI, PMKit, tests), modèle identique à Android, Secure Enclave, cache
d'écran, clavier, exclusion de sauvegarde, scripts de build Linux et macOS, CI.
Fichiers touchés : `ios/**`, `scripts/{swift-install,swift-test,ios-build}.sh`, `ffi/src/lib.rs`,
`ffi/tests/bindings.rs`, `.semgrep/ios.{yml,swift}`, `.github/workflows/ci.yml`, docs.
Risques sécurité : sauvegarde iCloud du coffre ; aperçu du sélecteur d'apps ; clavier tiers ;
secret d'appareil exportable ; journal ou réseau depuis Swift ; erreurs bavardes.
Tests : 9 tests Swift — phrase de passe vérifiée avant l'appel au cœur, invitation et conversation,
clé changée qui bloque l'envoi jusqu'à acceptation, verrouillage qui ferme le coffre et masque tout,
verrouillage automatique (arrière-plan et inactivité), réglages stockés dans le coffre, erreurs sans
détail, vrai cœur Rust qui refuse un coffre absent sans détail, formats et avertissement de version ;
test Rust du coffre absent → `Vault`.
Résultat boucle : build ✅ (0 warning) tests ✅ (197 Rust + `pm-ffi`, 0 ignoré ; Swift 9/9 sur Linux)
clippy ✅ fmt ✅ audit ✅ deny ✅ (aucune nouvelle dépendance Rust) semgrep ✅ (49 règles, 0 résultat ;
règles iOS testées) fuzz n.a. (aucun parseur) revue ✅ démo ⚠️ (tests Swift sur Linux seulement :
vues, Secure Enclave et caméra non compilées faute de macOS ; job CI `ios` manuel).
Revue (checklist §7) : aucune crypto maison (CryptoKit/Security pour le secret d'appareil, ECIES du
système) ; aucun réseau ni journal en Swift ; aucun identifiant d'appareil ; erreurs sans détail ;
coffre exclu des sauvegardes ; limites documentées (THREAT_MODEL).

# Phase 6 — Confiance et durcissement

- [x] Tâche 23 — Builds reproductibles + script de vérification (relais, APK non signé)
- [x] Tâche 24 — Mises à jour signées + journal de transparence (clé de release à générer hors ligne par le propriétaire)
- [x] Tâche 25 — Campagne de fuzzing longue, revue complète, `docs/AUDIT.md` final
- [x] Tâche 26 — Préparation d'un audit externe (`docs/EXTERNAL_AUDIT.md`)

## Tâche 23 — Builds reproductibles + script de vérification
Statut : terminée (relais et APK non signé ; image Docker et iOS hors portée, documentés)
Plan : script de build depuis un commit propre avec chemins et environnement fixés, empreintes
`SHA256SUMS`, script de vérification d'une release, job CI qui construit deux fois depuis deux dossiers.
Fichiers touchés : `scripts/{reproducible-build,verify-build,android-build}.sh`,
`.github/workflows/ci.yml`, `README.md`, docs.
Risques sécurité : fausse impression de reproductibilité (comparer un build avec lui-même) ;
chemins locaux gravés dans les binaires ; chaîne d'outils compromise (hors portée, documenté).
Tests : relais construit depuis deux clones aux chemins différents → SHA-256 identiques ;
`verify-build.sh` accepte ; APK et `.so` : premier essai **différent** (chemins d'OpenSSL), corrigé
par le dossier fixe, puis identiques (`d16552a2…` / `e322a6e1…`) depuis deux dossiers ; empreinte du
relais inchangée avec un autre `CARGO_HOME` ; job CI `reproducible`.
Résultat boucle : build ✅ tests ✅ (aucun code Rust modifié) clippy ✅ fmt ✅ audit ✅ deny ✅ (aucune
dépendance) semgrep ✅ fuzz n.a. revue ✅ démo ✅ (empreintes identiques ci-dessus).
Revue (checklist §7) : aucun secret ni donnée utilisateur dans les chaînes gravées ; aucun réseau
ajouté aux applications ; le script refuse un arbre modifié ; les deux builds de la CI partent de deux
extractions distinctes.

## Tâche 24 — Mises à jour signées + journal de transparence
Statut : terminée (outil, format, procédure, CI) ; clé de release à générer hors ligne par le
propriétaire (aucune release publiée avant)
Plan : outil `pm-release` (keygen, sign, verify, witness, check), journal `transparency/releases.log`
signé (Ed25519) et chaîné (SHA-256), procédure `docs/RELEASE.md`, vérification du journal en CI.
Fichiers touchés : `release/**` (nouveau crate, fuzz compris), `transparency/`, `Cargo.toml`,
`.github/workflows/ci.yml`, docs.
Risques sécurité : clé de release exposée (A1, D14) ; journal réécrit sans être vu ; parseur de
journal ou de manifeste qui panique ou accepte des variantes ; chemin d'artefact sortant du dossier.
Tests : 12 tests (release inscrite et vérifiée ; version absente ou manifeste différent refusés ;
retrait, échange, modification, duplication d'entrée et autre clé refusés ; journaux raboutés de même
clé refusés par le chaînage ; version publiée deux fois refusée ; ajout avec une autre clé refusé ;
réécriture détectée par `extends` ; formats non canoniques refusés ; clé publique stricte ; A1 à la
compilation ; scénario CLI complet : clé `0600` jamais écrasée, artefact piégé refusé, témoin).
Tests de mutation : retirer la vérification de signature ou du chaînage fait échouer un test (le
second a demandé l'ajout du test des journaux raboutés).
Résultat boucle : build ✅ (0 warning) tests ✅ (210, 0 ignoré) clippy ✅ fmt ✅ audit ✅ deny ✅ (aucune
nouvelle dépendance dans `Cargo.lock`) semgrep ✅ (0 résultat après correction : `tempfile`, exemption
`args_os` ciblée) fuzz ✅ (`release_log`, 331 s, 2,09 M exécutions, 0 plantage) revue ✅ démo ✅ (binaire :
keygen, sign, verify OK, version absente refusée code 1, usage code 2).
Revue (checklist §7) : aucune primitive maison (ed25519-dalek strict, sha2) ; entrées bornées
(16 Kio, 64 artefacts, 4 Mio de journal, noms et versions en liste blanche) ; aucun unwrap sur données
externes ; graine effacée (`Zeroizing`, `ZeroizeOnDrop`) ; clé secrète jamais affichée ; aucun réseau ;
outil jamais livré dans les applications (D13).

## Tâche 25 — Campagne de fuzzing longue, revue complète, `docs/AUDIT.md` final
Statut : terminée

### 25 a — Magasin d'état OpenMLS (erreur au lieu de plantage, effacement à la destruction)
Plan : remplacer `openmls_memory_storage::MemoryStorage` (qui panique sur une donnée corrompue ou un
verrou empoisonné, et garde les clés de groupe en clair après destruction) par `SafeStorage`, adapté
du même code (licence MIT, attribution dans l'en-tête) : `?` au lieu de `unwrap`, valeurs en
`Zeroizing`, `Drop` qui vide la table.
Fichiers touchés : `core/src/mls_storage.rs` (nouveau), `core/src/group.rs`, `core/src/lib.rs`,
`core/Cargo.toml`, `core/fuzz/**`, `DECISIONS.md`, docs.
Risques sécurité : divergence avec le magasin amont (un état mal relu casserait un groupe) ; clés de
groupe laissées en mémoire ; panique sur un instantané corrompu (A3, §7).
Tests : chaque valeur d'un vrai groupe remplacée par `{`, `[]`, `null` ou tronquée de moitié →
`MlsGroup::load` renvoie une erreur ou un groupe, jamais une panique ; quitter un groupe ne laisse
aucune proposition en file (bogue amont de `clear_proposal_queue`, mauvaise clé, corrigé) ; tests de
groupes existants inchangés et verts.
Tests de mutation : remettre la clé amont dans `clear_proposal_queue` ou paniquer dans `read` fait
échouer un test.
Résultat boucle : build ✅ (0 warning) tests ✅ (212, 0 ignoré) clippy ✅ fmt ✅ audit ✅ deny ✅
(`serde`, `serde_json` déjà présents dans `Cargo.lock`, inscrits dans DECISIONS) semgrep ✅ fuzz ✅
(`mls_storage`, 331 s, 171 886 exécutions, 0 plantage) revue ✅ démo ✅ (test de corruption ci-dessus).
Revue (checklist §7) : aucune primitive maison (cryptographie OpenMLS inchangée) ; aucune donnée
externe en `unwrap` ; valeurs effacées à la destruction et au remplacement ; aucune clé ni valeur
dans les erreurs (`StorageError` sans contenu) ; aucun réseau.
Note : décision « TLS vers le garde Tor : ring conservé » inscrite dans DECISIONS (à réexaminer quand
Tor adoptera des circuits post-quantiques ou si rustls retire le fournisseur ring).

### 25 b — Dépendances Android contre la base OSV
Plan : interroger api.osv.dev (requête groupée Maven) pour chaque composant de
`verification-metadata.xml` ; échec si une vulnérabilité touche une dépendance **livrée** (classpath
`releaseRuntimeClasspath`) sans justification dans `android/osv-exceptions.txt` ; alertes des outils de
build signalées sans échec.
Fichiers touchés : `scripts/osv-gradle.py`, `android/app/build.gradle.kts`,
`android/gradle/verification-metadata.xml`, `.github/workflows/ci.yml`, `DECISIONS.md`.
Résultat : 575 dépendances, 143 livrées ; une vulnérabilité livrée trouvée (Guava 33.3.1-android,
GHSA-xxph-c9ww-hj94, tirée par une dépendance transitive) corrigée par contrainte vers 33.7.2-android ;
0 restante. 96 alertes sur les seuls outils de build (netty, bouncycastle, protobuf…), non livrées.
Contre-épreuve : l'ancien arbre fait échouer le script. Build Android complet (tests, lint) ✅.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. revue ✅ démo ✅.

## Tâche 21/22 bis — Réveils groupés (notifications, option c)
Statut : terminée (Android uniquement ; la partie iOS — réveils APNs, tests Swift — a été retirée avec
l'abandon d'iOS, voir « Abandon d'iOS » en fin de fichier)
Décision du propriétaire (règle 10) : option (c), une seule file de réveil par appareil, **désactivée
par défaut** ; par défaut Android garde la connexion persistante.
Plan :
- Protocole (`pm-proto`) : commandes `WREG` (enregistrement signé par une clé propre au réveil, preuve
  de travail), `WAKE` (non signée, preuve de travail, sans contenu), `WTOUCH`, `WDEL` ; cible de push
  (UnifiedPush : URL https) ; classes de réveils factices (aucun, faible, fort).
- Relais de réveil (`wake/`, binaire `pm-wake`, distinct de `pm-relay` qui refuse ces commandes et ne
  fait aucune connexion sortante) : délai aléatoire avant chaque push, regroupement des réveils proches,
  plafond horaire, réveils factices tirés au hasard, expiration des inscriptions, aucune journalisation ;
  push sans information (UnifiedPush : corps RFC 8291 chiffrant un octet constant, exigence de la
  spécification, voir DECISIONS).
- Cœur : inscription via Tor, refus si le relais de réveil est l'un de nos relais de messages ;
  adresse de réveil partagée avec les contacts par message chiffré (`Body::WakeAddress`, `WakeClear`) ;
  après chaque dépôt chez un contact, `WAKE` best effort ; réception d'un réveil = relève normale
  (`poll`), rien d'autre ; rotation de l'adresse.
- FFI, Android (UnifiedPush sans bibliothèque tierce si possible) ; écran d'activation qui
  explique ce que le réveil révèle et ne révèle pas.
Fichiers touchés : `proto/src/{lib,wake}.rs`, `relay/src/state.rs`, `wake/**` (nouveau),
`transport/src/lib.rs`, `core/src/{messenger,message,wake}.rs`, `ffi/**`, `android/**`, `ios/**`,
`tests/**`, docs, DECISIONS (fichiers iOS retirés depuis).
Risques sécurité : fuite vers le service de push (horaires de réveil : documentée, masquée par délai,
regroupement et réveils factices) ; relais de réveil et relais de messages complices (corrélation
temporelle dépôt → réveil : relais distincts, délai, documenté) ; ancien contact qui réveille en boucle
(preuve de travail, plafond horaire, rotation) ; réveil qui déclencherait une action (A4) ; cible de
push ou identifiant de réveil dans les logs (règle 5) ; parseurs nouveaux (fuzz).
Tests prévus : décodage strict des nouvelles commandes ; relais de messages qui refuse les commandes
de réveil et inversement ; délai, regroupement, plafond, réveils factices, expiration, existence non
révélée ; requête push sans contenu (octet constant chiffré) contre un vrai serveur HTTP local ; cœur :
réveil = exactement la même trace de commandes qu'une relève, adresse partagée et oubliée, refus du
relais de messages comme relais de réveil ; bout en bout : 2 clients, relais, relais de réveil, puits
de push local ; Kotlin : le récepteur ne lit pas la charge utile.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ revue ✅ démo ✅
Notes :
- Tests : 257 Rust (`cargo test --all`) dont proto (14, décodage strict, graines de fuzz valides), relais
  de messages qui refuse les réveils, `pm-wake` (état 13, serveur TCP, push WebPush contre un vrai
  serveur HTTP local, configuration), cœur (12 : réveil = même trace qu'une relève, désactivé par défaut,
  refus du relais de messages, rotation, perte, prolongation quotidienne, clés neuves), liaison FFI,
  bout en bout `tests/tests/wake_e2e.rs` (2 coffres réels, 2 relais, vrai `pm-wake`, puits de push) ;
  Android 25 (Robolectric : désactivé par défaut, activation par l'écran, réveil = `handleWake` seul quel
  que soit le corps, jeton forgé ignoré, coffre fermé ignoré, désactivation par l'utilisateur, le
  distributeur ou le mode arrière-plan ; analyse stricte des intentions).
- Corrections de tests justifiées dans DECISIONS (règle 6) : clair constant de `ece` (refus du clair
  vide) ; version d'instantané « inconnue » devenue valide.
- Fuzz (331 s chacun, aucun plantage) : `wake_state` 92 602 exécutions (chemin de clé P-256 valide
  ajouté), `blocks` 2 063 768 (nouvelle graine d'inscription UnifiedPush), `app_message` 4 863 792
  (types 13 et 14), `snapshot` 22 492 692 (version 2).
- Revue (checklist §7) : aucune crypto maison (`ece`, `p256`, rustls) ; entrées réseau bornées (cible
  ≤ 1000 o, décodage strict, point P-256 validé) ; aucun `unwrap` sur donnée externe ;
  cibles jamais dans un `Debug` ni un log (aucune journalisation) ; comparaisons de jeton
  en temps constant (Android) ; le relais de messages ne fait toujours aucune connexion sortante ; seul
  `pm-wake` contacte les services de push (HTTPS direct, justifié dans THREAT_MODEL) ; nouvelles
  métadonnées (instants de réveil) documentées et désactivées par défaut ; un réveil ne déclenche
  qu'une relève (A4, testé à chaque niveau) ; aucun destinataire caché (l'adresse de réveil ne va
  qu'aux contacts dont la clé est validée).
- Avertissement lint Android `ExportedReceiver` conservé et justifié (DECISIONS).
- Limites ouvertes (AUDIT) : messages de groupe sans réveil.


### 25 c — Campagne longue, revue complète, AUDIT final
Plan : 900 s par cible de fuzzing (toutes, puis relance des cibles modifiées par les réveils et le
magasin OpenMLS) ; revue de tout le dépôt contre la checklist §7 ; `docs/AUDIT.md` : état des
protections à jour, résultats, risques restants consolidés.
Résultat boucle : build ✅ (0 warning) tests ✅ (257 Rust, 25 Android, 12 Swift, 0 ignoré) clippy ✅
fmt ✅ audit ✅ deny ✅ semgrep ✅ (0 alerte, 150 fichiers) fuzz ✅ (16 cibles × 900 s, 0 plantage)
revue ✅ démo ✅ (CI : Tor réel, builds reproductibles, journal).
Notes :
- Fuzz (exécutions) : app_message 13 194 487, handshake 14 608 720, group_frames 26 248 260,
  invitation 87 410 314, public_bundle 111 864 325, media 68 538 138, queue_blob 1 960 452,
  scanned_fingerprint 2 911 122, session_wire 1 112 934, snapshot 60 038 090, vault_params
  360 071 357, mls_storage 465 397, blocks 5 036 600, relay_state 97 493, wake_state 122 777,
  release_log 5 845 452.
- Revue : aucune primitive maison ; aucun `unwrap`/`panic` hors tests ; trois `allow` justifiés ;
  aucune journalisation ; aucun réseau côté Kotlin/Swift ; entrées réseau bornées ; secrets non
  sérialisables et effacés.
- Job « Liaisons UniFFI » : disque du runner saturé (artefacts de débogage) → `line-tables-only`
  comme le job Android (aucun test retiré).

## Tâche 26 — Préparation d'un audit externe
Statut : terminée
Plan : document destiné aux auditeurs : périmètre, mise en route, zones critiques par priorité avec
fichiers et points à vérifier, questions ouvertes, limites déjà connues, attentes du rapport.
Fichiers touchés : `docs/EXTERNAL_AUDIT.md` (nouveau), `docs/AUDIT.md`, `README.md`.
Résultat boucle : documentation seule (aucun code) ; build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅
fuzz n.a. revue ✅ démo n.a.
Notes : 11 zones critiques (libsignal, machine d'état, chiffrement de file, MLS, coffre, relais, Tor,
réveils, applications, release, chaîne d'approvisionnement) ; 12 questions ouvertes, dont la protection
de fichiers iOS et l'activation par défaut du bruit de trafic.

## Abandon d'iOS — Android uniquement (décision du propriétaire)
Statut : terminée (fusion dans `main` après CI verte)
Plan : (1) archiver 3ad3ce3 (tag `ios-archive` : envoi refusé par le proxy, 403 → branche
`claude/ios-archive` poussée) ; (2) retirer `ios/`, job macOS, liaisons et tests Swift, chemin APNs de
`pm-wake` (UnifiedPush gardé), `third_party/sysinfo` et son correctif, `check-vendored.sh`, règles
semgrep iOS ; (3) docs (CLAUDE, README, FEATURES, THREAT_MODEL, PROTOCOL, BUILD, RELEASE, AUDIT,
EXTERNAL_AUDIT, DECISIONS) ; (4) tâche 22 abandonnée ; (5) Android sans service Google, targetSdk à
jour ; (6) boucle complète, CI verte, fusion dans `main`.
Fichiers touchés : voir DECISIONS « Abandon d'iOS ».
Risques sécurité : retrait incomplet laissant un chemin APNs accepté (→ types 2/3 refusés et testés) ;
dépendance qui pointerait encore vers la copie vendue (→ `[patch]` supprimé, checksum crates.io) ;
montée AGP 9 / Gradle 9.6 (→ métadonnées de vérification régénérées, OSV) ; dépendance Google
transitive (→ semgrep, étape CI, test).
Tests : décodage des types 2/3 refusé ; `[apns]` refusé ; toute cible part en UnifiedPush chiffré ;
`the_app_runs_without_any_google_service` ; règle semgrep avec fixtures.
Résultat boucle : build ✅ (0 warning) tests ✅ (253 Rust, 0 ignoré ; Android 26 : AppTest 20 dont le
nouveau test sans Google, UnitTest 6 ; scénario Kotlin des liaisons 1/1) clippy ✅ (aussi toutes
fonctionnalités) fmt ✅ audit ✅ deny ✅ (aucune dépendance ajoutée ; `h2` retiré) semgrep ✅ (44 règles,
135 fichiers, 0 alerte ; fixtures 5/5, 1/1, 1/1, 3/3) fuzz ✅ (331 s chacun, 0 plantage : `wake_state`
39 331 exécutions, `blocks` 2 198 917) revue ✅ démo ✅ (APK de release construit, lint 0 erreur et les
8 mêmes avertissements ; OSV : 451 dépendances, 143 embarquées, aucune vulnérabilité livrée ; arbre de
l'APK sans aucun service Google).
Revue (checklist §7) : aucune crypto ajoutée (code retiré seulement) ; décodage strict conservé, types de
cible inconnus refusés ; aucun journal ; `pm-wake` ne contacte plus que les points de terminaison
UnifiedPush inscrits ; aucun code dynamique (la règle D12 a d'ailleurs refusé un `Class.forName` dans le
nouveau test, remplacé par une simple recherche de fichier `.class`).
Notes : tests Robolectric sur l'API 36 (Robolectric 4.18.1 ne gère pas l'API 37, DECISIONS) ; tag
`ios-archive` à pousser par le propriétaire.


## Campagne red team interne (docs/REDTEAM.md)
Statut : terminée pour les corrections possibles sans décision ; **RT-06 et RT-15 (hautes) en attente de
décision du propriétaire** (règle 10).
Plan : attaques sous forme de tests (`redteam/`) contre relais, relais de réveil, cœur, liaison, coffre,
application ; un test qui échoue, la correction, le test reste. Outils : cargo-mutants, fuzzing ASan et
structuré, proptest, cargo-geiger, analyse de l'APK, inventaire du code exécuté à la compilation.
Revue indépendante par un sous-agent (dépôt + THREAT_MODEL seulement), comparée à la fin.
Risques sécurité : correction qui affaiblit un contrôle (→ chaque correction a son test et un témoin
positif) ; test « faux » modifié (→ deux cas, justifiés dans DECISIONS avant correction).
Résultat boucle : voir le dernier commit de la branche `claude/redteam` (build, tests, clippy, fmt,
audit, deny, semgrep, fuzz, APK, CI).
Notes : 16 constats (1 haute corrigée, 2 hautes ouvertes, 9 moyennes corrigées dont une partiellement,
1 moyenne ouverte, 2 basses corrigées, 1 basse ouverte).

## Red team, suites — RT-12, RT-13, zones prioritaires de l'audit externe (décisions du propriétaire)
Statut : terminée (RT-06 et RT-15 : conceptions présentées au propriétaire avant tout code).
Plan : RT-12 — clé d'envoi des boîtes de groupe dérivée de chaque époque MLS (exportateur) et
ré-enregistrée par `KEY` devenu remplaçable par le destinataire ; RT-13 — rétablissement automatique
d'une file perdue par l'annonce `Handshake::Move` (type 15) déposée dans la file du contact ;
EXTERNAL_AUDIT — zones P1 (code C de décompression exposé au réseau, `ring`) et P2 (RT-14).
Fichiers : `relay/src/state.rs`, `core/src/{group,handshake,messenger,snapshot}.rs`, `ffi/src/lib.rs`,
`AppModel.kt`, tests `relay/tests/state.rs`, `core/tests/hostile_relay.rs`,
`redteam/tests/restart_attacks.rs`, docs.
Risques sécurité : `KEY` remplaçable (→ seul le destinataire, test) ; action déclenchée par une réponse
du relais (→ une seule fois par contact et par lancement, test du relais hostile) ; nouveau format
(→ décodage strict, fuzzing) ; secrets dans le nouveau message (→ `Zeroizing`, `Debug` masqué, test).
Tests d'abord : `rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes` (échouait : dépôt
accepté), `rt13_a_lost_queue_is_restored_through_the_other_direction` (échouait : `QueueLost`),
`rt13_without_a_surviving_direction_the_loss_is_reported_and_nothing_leaks`, `move_is_strict`.
Deux tests modifiés, justifiés dans DECISIONS (règle 6) : `only_one_unsigned_deposit_and_none_after_key`
et `forged_and_replayed_traffic_triggers_nothing` (qui a trouvé le rétablissement répétable à volonté).
Résultat boucle : build ✅ (0 warning) tests ✅ (66 suites, 0 échec, 0 ignoré) clippy ✅ fmt ✅ audit ✅
deny ✅ (aucune dépendance ajoutée) semgrep ✅ (44 règles, 149 fichiers, 0 constat) fuzz ✅ (332 s
chacun, 0 plantage : `snapshot` v3 23 449 196 exécutions, `relay_sessions` 99 257, `handshake` avec le
type 15 5 291 355) revue ✅ démo ✅ (tests de bout en bout à deux relais ; APK : voir commit).
Revue (checklist §7) : aucune crypto maison (exportateur MLS d'OpenMLS) ; décodage strict ; aucun
journal ; graine transmise uniquement chiffrée par libsignal ; le relais ne peut pas forger l'annonce ;
aucun destinataire caché ; nouvelle métadonnée (ré-inscriptions `KEY`, rétablissement) dans THREAT_MODEL.

## Facteur — service d'arrière-plan sans coffre (conception validée : A1, B, C, D + ajouts 1 à 4)
Statut : terminée.
Plan : (a) `pm-transport` rendu indépendant du cœur (`NetError`, `Link::request`, `Link::prepare` /
`Link::submit` : signature et preuve de travail faites hors du facteur) ; (b) crate `pm-courier` sans
libsignal, OpenMLS, SQLCipher ni `pm-core` : table des files (adresse, identifiant, graine
d'authentification ; jamais de clé de file, d'identité, de session, d'état MLS ni de clé du coffre),
sortie scellée (blobs déjà chiffrés de bout en bout), entrée brute (plafond 512 blobs par file), rythme
propre à chaque file (loi exponentielle, Discret 300 s / Équilibré 60 s, relève à T/2), dépôts factices
aléatoires, format d'échange principal ↔ facteur strict et borné, état enregistré sans aucun horodatage ;
(c) cœur : `ChannelLink` (RECV/ACK servis par l'entrée, SEND des conversations mis en sortie, le reste par
préparer/signer/soumettre), export de la table, ré-scellement des envois en attente après `Move`, signe de
vie quotidien, « renouveler toutes mes files » (type 16 `SenderRekey`) et rotation périodique ;
(d) Android : processus `:facteur`, service lié non exporté avec contrôle de l'UID appelant, premier plan
`remoteMessaging`, verrou de veille partiel, exemption d'optimisation de la batterie, coffre fermé au
verrouillage, notifications selon A1.
Fichiers : `proto`, `transport`, `courier` (nouveau), `core`, `ffi`, `tests`, `redteam`, `android`,
docs (PROTOCOL, FEATURES, THREAT_MODEL, DECISIONS, DEVICE_TESTING, AUDIT).
Risques sécurité : le facteur détient les graines d'authentification (→ test de mémoire : aucune clé
d'identité, de session, de file ni du coffre dans son processus) ; nouvelle surface d'échange entre
processus (→ format strict, fuzzing, service non exporté, UID vérifié, test d'une app tierce) ; journal ou
horodatage écrit (→ aucun, test sur l'état enregistré, règle semgrep) ; accès réseau du processus
principal (→ test : aucune socket ouverte par le principal) ; rythme qui trahit l'activité (→ rythme
constant par file, mesures RT-15).
Tests prévus : formats stricts et bornés (aller-retour, rejet de tout octet en trop, propriétés), machine
à états (rythme, factices, plafond, perte de file), `pm-transport` sans cœur, bout en bout avec un facteur
dans un processus enfant (scan mémoire, aucune socket dans le parent), arbre de dépendances, Robolectric
(UID étranger refusé, coffre fermé au verrouillage), cibles de fuzzing `courier_ipc` et `courier_state`.
Résultat boucle : build ✅ (0 avertissement, Rust et Kotlin) tests ✅ (74 suites Rust ; 36 tests
Robolectric) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ (47 règles, 0 résultat) fuzz ✅ (`ipc` 141 092 et
`state` 9 615 535 exécutions en 332 s, aucun plantage) APK ✅ (audit statique conforme) revue ✅ démo ✅.
Revue §7 : aucune primitive maison (AES-GCM du Keystore Android pour l'état du facteur, rien d'autre) ;
entrées du Binder bornées et UID vérifié avant toute lecture ; aucun secret ni horodatage écrit (état sans
heure, date de fichier remise à zéro, compteurs de debug en mémoire) ; aucune connexion hors Tor, aucune
socket dans le processus principal (test) ; aucun type secret sérialisable ajouté ; un réveil ne fait
qu'une relève (A4) ; pas de code dynamique ; aucun destinataire caché.
Démo : `tests/tests/courier_process.rs` (relais et deux facteurs dans des processus séparés, application
verrouillée : dépôts et relèves continuent, mémoire des facteurs sans clé d'identité, de file, de coffre ni
texte clair ; déverrouillage : les deux messages arrivent ; aucune socket ouverte par le processus de
l'application).
Notes : écran « Mesures (debug) » et artefact CI `apk-debug-mesures` pour le test de 24 h
(docs/DEVICE_TESTING.md) ; restent à mesurer sur téléphone : batterie, données, tenue 24 h. Limites
documentées : pas de relance du facteur après redémarrage du téléphone avant ouverture de l'app ;
ré-scellement des envois en attente au mieux ; groupes non renouvelés par « renouveler toutes mes files ».

## RT-06 — Quotas globaux du relais (décision du propriétaire)
Statut : terminée.
Plan : difficulté adaptative (base / +1 bit à 50 % / +2 bits à 80 % de remplissage, blobs ou files),
256 dépôts par file et par heure, partage équitable au-dessus de 80 % (16 blobs par file), aucune
suppression ; écran de mesure du temps de preuve sur téléphone (APK de debug, fait avec le facteur).
Fichiers : `relay/src/state.rs`, `relay/tests/state.rs`, `redteam/tests/relay_attacks.rs`, docs
(PROTOCOL §9, FEATURES, THREAT_MODEL, REDTEAM, AUDIT, DECISIONS).
Risques sécurité : oracle d'existence par la réponse (→ preuve absente toujours « refusé », vérifiée
avant toute recherche) ; perte de messages légitimes (→ aucune éviction, « quota » seulement) ;
nouvelle métadonnée (palier de remplissage annoncé, → THREAT_MODEL).
Tests : `relay/tests/state.rs::rt06_*` (4, échouaient avant le code), `relay_attacks::rt06_*` (attaque
refaite : coût ×14 ; file légitime servie près du plein).
Résultat boucle : voir l'entrée suivante (boucle commune avec RT-15).
Revue §7 : aucune primitive ; entrées déjà bornées ; arithmétique saturante ; aucun log ; pas de
nouvelle connexion ; nouvelle métadonnée documentée.

## RT-15 — Corrélation des dépôts (décisions du propriétaire)
Statut : terminée.
Plan : rythme par file du facteur (fait avec le facteur), avertissement du mode Rapide, conseil de relais
distincts par sens, simulation avec le facteur réel, coûts recalculés dans la documentation.
Fichiers : `redteam/tests/metadata_correlation.rs`, `redteam/Cargo.toml`, `Cargo.toml` (profil de dév.),
`android/.../ui/Screens.kt`, `AppTest.kt`, docs (PROTOCOL §5.1 et §13, THREAT_MODEL, REDTEAM, AUDIT,
DECISIONS).
Risques sécurité : surestimer la protection (→ simulation avec le vrai facteur, limites écrites :
Rapide, groupes, relèves non simulées).
Tests : `rt15_the_courier_rhythm_defeats_deposit_timing_correlation` ; textes vérifiés dans `AppTest`.
Résultat boucle (RT-06 et RT-15) : voir le commit ; revue §7 : rien de nouveau côté secrets, réseau ou
code dynamique ; nouvelle métadonnée : aucune (le rythme en retire).


## RT-17 — Coupures réseau simultanées (partie A, point 1)
Statut : simulation et constat terminés ; atténuations présentées au propriétaire (décision attendue).
Plan : ajouter à la simulation RT-15 des coupures réalistes (1 h à 8 h par jour, heure variable,
redémarrages), mesurer le regroupement des files par appareil et la liaison des conversations avec un
relais, plusieurs relais, relais distincts par sens ; chiffrer relance au démarrage, reprise décalée,
pauses leurres, renouvellement quotidien des files.
Fichiers : `redteam/tests/outage_correlation.rs`, docs (REDTEAM, THREAT_MODEL, AUDIT).
Risques sécurité : surestimer une atténuation (→ témoin sans coupure au niveau du hasard, limites du
modèle écrites).
Tests : `rt17_simultaneous_outages_group_a_devices_queues` (constat et effet des atténuations).
Résultat boucle : build ✅ tests ✅ clippy ✅ fmt ✅ (aucun code de production modifié : audit, deny,
semgrep, fuzz n.a.) revue ✅ démo ✅ (tableau imprimé par le test).
Revue §7 : test seulement ; aucune primitive, aucun secret, aucune connexion.

## A3 — Messages en attente non rechiffrés après un changement de file (RT-19)
Statut : terminée.
Plan : test qui montre la perte (annonce traitée pendant une coupure, coffre rechargé), puis correction :
messages repris gardés dans le coffre jusqu'au dépôt effectif.
Fichiers : `core/src/messenger.rs` (`Upkeep::unsent`, `reseal_pending`, `flush_unsent`), `core/src/courier.rs`
(`take_pending` rend un lot déjà repris), `core/tests/courier.rs`, docs (PROTOCOL §4.2, FEATURES, REDTEAM,
AUDIT).
Risques sécurité : nouveau champ lu depuis le coffre (→ borné : 512 messages, taille ≤ charge utile d'un
blob, cible de fuzzing `snapshot`) ; contenu gardé = chiffré libsignal, dans le coffre chiffré, `Zeroizing`.
Tests : `pending_blobs_survive_a_move_handled_while_offline` (échouait : Bob ne recevait rien).
Résultat boucle : build ✅ tests ✅ clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz `snapshot` ✅ (24,3 M essais en 332 s,
aucun plantage ; bornes du nouveau champ aussi vérifiées par `unsent_messages_round_trip_and_their_reading_is_bounded`)
revue ✅ démo ✅ (test). Format du coffre : version 5.
Revue §7 : aucune primitive ; entrée bornée ; aucun `unwrap` ; aucun log ; aucune nouvelle connexion ;
limite documentée (dépôt hors créneau au déverrouillage, événement rare).

## A4 — Durcissement du scan QR
Statut : terminée (après 3 échecs, reprise sur décision du propriétaire : test qui ressaisit les champs
après « Annuler », empreinte placée sous le lien ; DECISIONS).
Résultat boucle : build ✅ (0 warning) tests ✅ (Rust ; Android 40 tests) clippy ✅ fmt ✅ audit ✅ deny ✅
semgrep ✅ (nouvelle règle `no-camera-capture-android`) APK ✅ lint ✅ fuzz `scanned_fingerprint` ✅ revue ✅
démo ✅ (tests).
Plan : classement des QR dans le cœur (`scan_qr`, sans effet : invitation avec empreinte et relais,
vérification, ignoré) ; filtre de forme et borne de taille côté Android avant le cœur ; écran de
confirmation obligatoire (invitation : empreinte et relais ; vérification : « Comparer ») ; empreinte de
notre clé sur l'écran d'invitation ; images effacées après décodage, caméra coupée au premier QR retenu,
aucune capture (semgrep).
Fichiers : `core/src/{bundle,session}.rs`, `ffi/src/lib.rs`, `ffi/tests/bindings.rs`, `android/.../{Qr.kt,
AppModel.kt, ui/QrViews.kt, ui/Screens.kt}`, tests Android, `.semgrep/android.yml`, docs (FEATURES,
THREAT_MODEL, REDTEAM, DECISIONS).
Risques sécurité : nouveau parseur exposé à des données hostiles (→ composé de parseurs déjà fuzzés,
`invitation` et `scanned_fingerprint`, cible relancée) ; action déclenchée par un QR (→ aucune avant
confirmation, testé).
Tests : un par point demandé (voir REDTEAM, « QR hostile »).

## Plan de travail complet — Partie 1 : RT-17 (atténuations)

Conception (DECISIONS.md, « RT-17 — renouvellement par files de réserve ») :
- [x] Facteur : table v2 (IPC 2) avec demandes de **files de réserve** (relais, graine fournie par le
      principal, clé publique d'expéditeur), période moyenne de renouvellement, pauses leurres (0 à 3/j,
      défaut 0). Le facteur crée chaque réserve (NEW avec preuve de travail, puis KEY) à un instant
      exponentiel propre à la file, puis la relève comme les autres ; seul le couple d'identifiants
      revient au principal (`Spares`) ; aucune graine ne sort du facteur.
- [x] Facteur : liste de suppression persistante (`Retire`) : vidage puis DEL signé à un instant
      aléatoire ; ensuite la file est « perdue » (relève refusée) une fois son entrée vidée.
- [x] Facteur : pauses leurres par file (1 h à 8 h, instants aléatoires), désactivées par défaut.
- [x] Cœur : réserve par conversation (relais ≠ relais du contact si possible), adoption au
      déverrouillage (annonce `Move` déposée à un créneau), retrait de l'ancienne file au premier blob
      reçu dans la nouvelle (ou au bout de la grâce). Rotation : 1 j (défaut), 7, 30, 90, 365 j ou
      désactivée.
- [x] Cœur : liste de relais de l'utilisateur ; file de réponse d'une invitation sur un autre relais que
      celui de l'invitant ; avertissement « un seul relais / deux sens sur le même relais ».
- [x] Android : liste de relais, avertissement, relance du facteur au démarrage (BOOT_COMPLETED),
      réglage des pauses leurres, rotation 1 j par défaut.
- [x] Simulation refaite avec la combinaison (sens séparés + renouvellement quotidien décalé + relance au
      démarrage, avec et sans leurres).
- [x] Boucle complète, docs, commit.

Résultats : facteur 25 + 8 tests, cœur (`core/tests/courier.rs`) 10, FFI 7, Android 42 (dont relance au
démarrage et réglages), simulation refaite (tableau dans docs/REDTEAM.md, RT-17). Boucle : build 0
avertissement, fmt, clippy `-D warnings`, `cargo test --all`, audit, deny, semgrep 0 constat, APK conforme,
fuzz 332 s sans plantage sur `courier_ipc` (4,1 M), `courier_state` (2,8 M) et `snapshot`.
Reste ouvert : regroupement par appareil ≈ 0,5 sans leurres ; utilisateur à un seul relais (averti) ;
boîtes de groupe non renouvelées (partie 4) ; essai sur téléphone de la relance au démarrage (propriétaire).

## Plan de travail complet — Partie 1 : A2 (protocole relais v2)

Plan :
- [x] `pm-proto` v2 : `RECV` porte `ack_blob_id`, plus de commande `ACK` ; petits blocs de 498 octets
      (contrôle) et grands blocs de 16 Kio (dépôt, inscription de réveil, toute réponse à une relève) ;
      taille fixée par la commande seule ; tests de format ; graines et cible de fuzz `blocks`.
- [x] Relais et relais de réveil : lecture en deux temps, réponse de la taille imposée par la commande,
      acquittement dans la relève ; test des octets réellement échangés.
- [x] Transport : taille de réponse d'après la commande envoyée.
- [x] Facteur : exactement deux échanges par créneau de relève, un par appel à `tick`, acquittement
      après enregistrement, rattrapage fixe (8) après un arrêt, entrée pleine sans changement de forme,
      retrait pas à pas ; IPC 3, état 3.
- [x] Test d'attaque RT-18 (`rt18_a_collection_slot_has_the_same_shape_whatever_the_queue_holds`).
- [x] Cœur : acquittement chaîné (contacts, anciennes files, boîtes de groupe), `ChannelLink`.
- [x] Mesures : `courier/tests/cost.rs` (coût et latence).
- [x] Android : enregistrement avant l'échange suivant, textes (chiffres mesurés, avertissement Rapide).
- [x] Docs : PROTOCOL §3.2, §5, §12 ; REDTEAM (RT-18 corrigé) ; THREAT_MODEL ; FEATURES ; AUDIT ;
      DECISIONS ; étude A2.
- [x] Boucle complète, commit.

Résultats : build sans avertissement ; `cargo test --all` vert ; tests FFI verts ; fmt et clippy
`-D warnings` propres ; `cargo audit` et `cargo deny` propres ; semgrep sans résultat ; fuzz 331 s par cible
sans défaut (`blocks`, `relay_state`, `relay_sessions`, `courier_ipc`, `courier_state`) ; Android :
assemblage, 42 tests unitaires, lint, audit de l'APK conforme. Mesures : Discret 23,4 Mio par jour et par
conversation, Équilibré 116,7, Rapide 93,9 ; latence moyenne 472 s et 92 s (rythme seul : 450 s et 90 s).

Reste ouvert (signalé au propriétaire) : Rapide ne baisse presque pas tant que deux échanges par relève
sont imposés ; la durée du retrait d'une ancienne file dépend de ce qui y restait ; les relèves directes
du processus principal (invitations, boîtes de groupe) n'ont pas la forme d'un créneau.

## Plan de travail complet — Partie 2 : déploiement du relais depuis un téléphone
Statut : terminée
Plan :
- [x] Test d'abord : `scripts/check-relay-host.sh` (pare-feu avec essai réel, journaux, mises à jour,
      relais conforme, adresse affichée, secrets à usage unique effacés) et étapes CI.
- [x] `relay/cloud-init.yaml` (à coller) + `scripts/relay-host-setup.sh` + commandes `relay/host/pm-relay-*`
      (adresse, sauvegarde, mise à jour, rafraîchissement de Tor, destruction).
- [x] CI : tâche « Tor réel » déployée par cloud-init ; aller-retour sauvegarde/destruction/réinstallation.
- [x] `docs/RELAY_DEPLOY.md` : pas à pas, deux hébergeurs, adresse depuis le téléphone, ajout dans
      l'application, mises à jour, sauvegarde, destruction, coût et trafic, limites.
- [x] CI verte, fusion.
Résultat : la tâche CI « Tor réel » installe le relais par le fichier cloud-init, vérifie le serveur, fait
passer les tests de bout en bout Tor par ce relais, puis sauvegarde, détruit et réinstalle à la même
adresse ; paquets vérifiés sous Debian 13 et Ubuntu 24.04 ; semgrep propre. Cinq passages de CI ont été
nécessaires (rien de cela n'est exécutable dans mon environnement, sans Docker ni systemd) ; chacun a
révélé un défaut distinct, corrigé : client `docker` séparé sous Debian 13, répertoire `/run/sshd`,
ordre de lecture de `sshd_config`, tube sous `pipefail`, `sshd -T` qui affiche `SILENT` pour `QUIET`.
Non testé : un vrai premier démarrage chez un hébergeur (à faire par le propriétaire).
Risques sécurité : redémarrage du relais = files effacées (redémarrage mensuel au plus, jours décalés) ;
jeton de lecture dans les données cloud-init (courte durée, lecture seule) ; SSH (fermé par défaut).

## Plan de travail complet — Partie 3 : phase 7
Statut : en cours
Études présentées au propriétaire (aucun code avant accord) : `docs/studies/P3_3_VOIX_ANONYMISEE.md`,
`P3_4_COFFRE_LEURRE.md`, `P3_5_MIXNET.md`, `P3_7_COEUR_ISOLE.md`.

### 3.0 Règle permanente « aucun appel » + 3.1 photos isolées
Plan :
- [x] CLAUDE.md §1, règle 11. Audit de l'APK : aucune classe ni bibliothèque d'appel (WebRTC, pjsip,
      linphone, jitsi, android.telecom), aucune permission d'appel. (Le test de la permission du
      microphone arrive avec les messages vocaux, 3.2.)
- [x] Tests d'abord (Robolectric) : rien n'est décodé avant un appui ; seuls JPEG et PNG, taille et
      dimensions bornées ; le service refuse de travailler s'il n'est pas isolé ; un bac à sable qui
      meurt ou répond n'importe quoi ne fait pas tomber l'application ; l'envoi réencode (aucun octet
      d'origine, donc aucune métadonnée) ; le manifeste déclare le service isolé, non exporté.
- [x] `sandbox/ImageSandbox.kt` (service `android:isolatedProcess`, un processus jetable par image),
      `Media.kt` (client : mémoire partagée, pixels bruts redessinés), écran (toucher pour ouvrir).
- [x] semgrep : aucun décodeur d'image hors du paquet `sandbox` ; le paquet `sandbox` ne touche ni au
      coffre ni au réseau. Audit de l'APK : service isolé et non exporté.
- [x] Docs : FEATURES, THREAT_MODEL, DEVICE_TESTING (essais sur appareil), DECISIONS.
Risques sécurité : analyse d'images hostiles (confinée) ; réponse du bac à sable traitée comme hostile
(dimensions et taille revérifiées) ; aucune permission nouvelle.
Résultat boucle (3.0 + 3.1) : build Android ✅ (0 avertissement Kotlin) tests ✅ (50 tests : AppTest 30,
MediaTest 5, FacteurTest 6, UnitTest 9) lint ✅ audit APK ✅ (« APK conforme », contre-épreuve de la règle
d'appel) semgrep ✅ (0 résultat ; tests des règles 7/7 et 1/1) fuzz n.a. (aucun analyseur nouveau dans le
processus principal ; le décodeur est celui du système, confiné) revue ✅ démo ✅ (aller-retour réel par
le Binder et la mémoire partagée dans `MediaTest`). Rust inchangé (cargo non relancé ; la CI le refait).
Revue §7 : aucune crypto ; données du bac à sable bornées et revérifiées ; aucune journalisation ; aucune
connexion ; aucune permission nouvelle ; aucun code dynamique. Reste à faire sur appareil :
docs/DEVICE_TESTING.md §3. API 28 : deux décodages simultanés peuvent partager un même processus isolé
(pas d'instance nommée avant Android 10) ; l'isolement vis-à-vis du coffre est le même.

### 3.2 Messages vocaux
Plan :
- [x] Tests d'abord : `core/tests/voice.rs` (vrai enregistrement libopus, mal formés, métadonnées
      absentes, paliers), `attachments.rs` (seul le conteneur du projet part comme message vocal),
      `UnitTest` (enregistreur), `AppTest` (permission, microphone relâché, écoute à la demande),
      `MediaTest` (décodage dans le bac à sable).
- [x] `pm_core::voice` (conteneur `PMV1`, décodage `opus-decoder`), liaison `pm-ffi`, cibles de fuzzing
      `voice` et `voice_decode`.
- [x] Android : `Voice.kt` (microphone, encodeur Opus du téléphone, lecture `AudioTrack`), décodage dans
      le processus isolé (`SandboxBinder.DECODE_VOICE`), écran (bouton, avertissement, écoute).
- [x] Règle 11, second test : microphone demandé au moment d'enregistrer et relâché aussitôt.
- [x] semgrep, audit de l'APK (`RECORD_AUDIO` admis, type de service microphone interdit), docs.
Risques sécurité : décodeur face à des octets hostiles (confiné, RT-20) ; microphone (ouvert seulement
pendant un enregistrement visible) ; identification par la voix (avertissement) ; nouvelle dépendance.
Statut : terminée (vérifications sur téléphone à faire par le propriétaire, DEVICE_TESTING §4)
Résultat boucle (3.2) : build ✅ (0 warning Rust, 0 avertissement Kotlin) tests ✅ (Rust : suite complète
et `pm-ffi --features in-process-relay` ; Android 61 tests : AppTest 35, MediaTest 8, FacteurTest 6,
UnitTest 12) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ (règles testées 9/9 et 1/1) audit APK ✅
fuzz ✅ conteneur `voice` (42 970 134 essais en 332 s, aucun défaut) ; décodeur `voice_decode` : un
dépassement arithmétique trouvé dans `opus-decoder` 0.1.1 en mode vérifié (RT-20), aucun défaut en 601 s
dans la configuration livrée (259 300 essais) revue §7 ✅ démo ✅ (tests de bout en bout Robolectric).
Notes :
- RT-20 : le décodeur ne tourne que dans le processus isolé ; le processus principal ne lit que le
  conteneur. Choix du décodeur (garder `opus-decoder` confiné ou libopus en C dans le même bac à sable)
  laissé au propriétaire (règle 10) ; aucun signalement externe sans son accord.
- Test du relais `rt06_difficulty_rises_with_the_relay_fill` : faux une fois sur seize, corrigé
  (DECISIONS, règle 6).
- Non vérifiable ici : microphone réel, encodeur Opus du téléphone, lecture `AudioTrack`, chargement de la
  bibliothèque Rust dans le processus isolé.

### 3.6 Reprises de Signal
Statut : terminée (vérification sur téléphone : DEVICE_TESTING §5)
Plan :
- [x] Médias à vue unique (photo, message vocal) : indicateur dans l'en-tête de pièce jointe (bit de
      poids fort de l'octet de genre ; interdit pour un fichier) ; l'expéditeur ne garde aucune copie ;
      le destinataire ouvre une seule fois (`Store::take_attachment` : lecture puis effacement dans la même
      transaction, `secure_delete`) ; l'historique ne rend jamais le contenu ; aucun accusé « vu ».
- [x] Minuterie par défaut : réglage du coffre (0 ou 5 min à 4 semaines), appliqué à toute nouvelle
      conversation. Nouveau message `ProposeEphemeral` envoyé une fois à l'établissement ; à la réception,
      la durée la plus courte non nulle l'emporte ; ignoré après un réglage manuel ; n'entraîne aucun
      envoi (A4).
- [x] Aucun aperçu de lien, aucun contenu distant : test (un texte avec liens n'entraîne aucune requête ni
      aucun lien cliquable) + règle semgrep.
- [x] DECISIONS : liste de ce qui n'est pas repris de Signal, avec raisons.
Fichiers : `core/src/message.rs`, `messenger.rs`, `store.rs`, `ffi/src/lib.rs`, Android (`AppModel`,
`Screens`, tests), `core/fuzz` (cible `message`), docs.
Risques sécurité : la vue unique ne protège pas d'un destinataire qui photographie l'écran ou modifie son
application (à dire clairement) ; nouveau type de message (liste fermée A3, fuzzing ≥ 5 min) ; format de
l'instantané modifié (lecture stricte) ; divergence de minuterie entre les deux côtés.
Tests prévus : format (bit vue unique, fichier refusé, `ProposeEphemeral` borné) ; vue unique de bout en
bout (une seule ouverture, absent du coffre et de l'historique, expéditeur sans copie) ; minuterie par
défaut (convergence dans les quatre cas, réglage manuel prioritaire, aucune réponse envoyée) ; Android.
Résultat boucle (3.6) : build ✅ (0 warning Rust, 0 avertissement Kotlin) tests ✅ (Rust : suite complète
et `pm-ffi --features in-process-relay`, dont 10 tests `view_once_and_default_timer` et 2 tests de
liaison ; Android 67 tests : AppTest 41, MediaTest 8, FacteurTest 6, UnitTest 12) clippy ✅ fmt ✅ audit ✅
deny ✅ semgrep ✅ (règles testées 10/10 et 1/1) audit APK ✅ fuzz ✅ `app_message` (5 262 743 essais en
332 s), `app_message_structured` (8 378 757 en 332 s), `snapshot` (22 478 218 en 332 s), aucun défaut
revue §7 ✅ démo ✅ (tests de bout en bout cœur, liaison et Robolectric).
Revue §7 : aucune primitive maison ; proposition et en-tête bornés et décodés strictement ; aucun
`unwrap` sur données externes ; la proposition n'entraîne aucun envoi (A4, testé) ; contenu d'une vue
unique effacé du coffre avant d'être rendu, tampon remis à zéro côté Android après décodage ; rien dans
les journaux ; relais : mêmes blobs de taille fixe ; aucune connexion nouvelle ; métadonnée nouvelle : un
dépôt de plus à l'établissement d'une conversation (THREAT_MODEL) ; aucun code dynamique.
Notes :
- Bogue corrigé : la liaison ne gardait pas les pièces jointes envoyées dans l'historique de l'expéditeur.
- Collision de codes (15) entre la proposition et une étape de poignée de main, trouvée par les tests
  avant tout commit ; code 17 retenu, garde ajoutée à la cible de fuzzing structurée.
- Instantané du coffre : version 7 (un coffre de test existant doit être recréé).
- Ce qui n'est pas repris de Signal : tableau dans DECISIONS.

## Plan de travail complet — Partie 4 : fonctions en attente

### 4.1 Écran des groupes (Android), mention « groupes moins discrets »
Statut : terminée
Plan :
- [x] Coffre (schéma 5, migration additive) : historique des groupes (`group_messages` : groupe,
      identifiant, sens, nom de l'expéditeur au moment de la réception, instant, message).
- [x] Cœur : `Messenger::group_key_received(contact)` (qui peut être ajouté).
- [x] Liaison : `group_history`, `group_candidates`, historique tenu à l'envoi et à la réception, effacé
      quand on quitte le groupe ou qu'on en est retiré.
- [x] Android : liste des groupes, création, écran d'un groupe (messages, membres, ajout, retrait,
      quitter), consentement « autoriser ce contact à m'ajouter à un groupe », nom local du groupe ;
      bandeau « Les groupes sont moins discrets » tant que les groupes envoient immédiatement.
- [x] Tests : coffre (migration 4 → 5, historique, effacement), liaison, Android.
Fichiers : `core/src/store.rs`, `core/src/group.rs`, `ffi/src/lib.rs`, Android (`AppModel`, `Screens`,
tests), docs.
Risques sécurité : noms de membres choisis par eux-mêmes et non vérifiés (à dire à l'écran) ; nom de
groupe local seulement (jamais envoyé) ; l'historique des groupes doit disparaître avec le groupe ; aucun
nouveau message réseau, aucun nouveau format sur le réseau.
Résultat boucle : build ✅ (0 avertissement) tests ✅ (`cargo test --all` : 81 lignes « ok », 0 échec ;
liaison avec relais en processus ✅ ; Android : 74 tests, 0 échec, dont 7 nouveaux pour les groupes)
clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ audit APK ✅ (« APK conforme ») fuzz n.a. (aucun parseur
nouveau : l'historique réutilise l'encodage strict des messages) revue ✅ démo ✅ (tests de liaison à
trois clients et un relais : création, consentement, ajout, messages, historique, retrait, départ).
Revue §7 : aucun message réseau nouveau ; noms de membres bornés par le cœur (64 octets, sans caractère
de contrôle) avant d'entrer dans le coffre ; historique effacé avec le groupe (coffre et mémoire de
l'application : un défaut trouvé par un test, les messages d'un groupe quitté restaient en mémoire
jusqu'au changement d'écran, corrigé) ; consentement explicite avant tout ajout ; rien dans les journaux.
Notes : non vérifiable ici, à faire sur appareils : docs/DEVICE_TESTING.md §6 (trois téléphones).
Dans les groupes : texte seulement. Les groupes envoient toujours immédiatement (avertissement affiché).

### 4.2 Reprise d'une poignée de main interrompue
Statut : terminée
Plan :
- [x] Tests d'abord (`core/tests/handshake_resume.rs`) : coupure à chacune des requêtes d'une mise en
      relation, requête perdue ou réponse perdue ; les deux côtés finissent connectés, chaque événement
      une seule fois, puis la conversation fonctionne ; même chose avec un redémarrage des deux appareils
      après chaque relève ; demande non confirmée gardée et redéposée ; invitation prise par un autre.
- [x] Cœur : l'étape décidée (clé d'expéditeur à enregistrer, message de poignée de main déjà chiffré)
      est gardée dans l'état (étapes `Requesting`, `Accepting`, `Finishing`), enregistrée avant
      l'acquittement du message reçu, et rejouée à chaque relève jusqu'à confirmation par le relais.
- [x] Instantané version 8 ; cible de fuzzing `snapshot` relancée ≥ 5 min.
Fichiers : `core/src/messenger.rs`, `core/src/snapshot.rs`, tests, docs (PROTOCOL §4.2, AUDIT,
EXTERNAL_AUDIT, FEATURES).
Risques sécurité : aucun message nouveau sur le réseau ; la reprise ne rejoue que les commandes déjà
prévues (`KEY` sur notre file, dépôt dans la file annoncée par la session authentifiée) ; le même
chiffré est redéposé (pas de nouvelle clé de message par tentative) ; un message reçu ne déclenche rien
de plus qu'avant (A4) ; chiffré en attente gardé dans le coffre et effacé de la mémoire (`Zeroizing`).
Résultat boucle : build ✅ (0 avertissement) tests ✅ (`cargo test --all` : 82 lignes « ok », 0 échec ;
liaison avec relais en processus ✅) clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (`snapshot` :
22 444 642 exécutions en 332 s, aucun défaut) revue ✅ démo ✅ (`handshake_resume` : chaque requête d'une
mise en relation coupée, avant et après application par le relais, avec et sans redémarrage).
Deux passages de boucle ont échoué à l'étape qualité avant le passage vert (un type trop complexe dans
le cœur, puis un `expect()` dans le fichier de test) : corrigés, boucle reprise à l'étape 4 chaque fois.
Revue §7 : aucun message nouveau ; la reprise n'émet que `KEY` sur notre file et le dépôt du chiffré
déjà calculé dans la file annoncée par la session ; chiffré en attente en `Zeroizing`, dans le coffre ;
lecture de l'instantané stricte (étape présente si et seulement si l'état est un état de reprise).
Notes : défaut voisin trouvé et corrigé : une relève coupée par le réseau perdait les événements déjà
produits (message déchiffré mais jamais rendu). Android non reconstruit pour ce point (aucun fichier
Kotlin touché) : fait en fin de partie et par la CI.

### 4.3 Renouvellement des pré-clés signées (règle B7)
Statut : terminée
Constat : il n'existe aucune pré-clé signée durable. Chaque invitation porte un lot neuf (pré-clé
unique, signée, Kyber), effacé dès qu'il sert ou quand l'invitation expire (7 jours au plus). La règle
B7 est donc tenue par construction ; ce point la rend **vérifiée dans tous les cas** :
- [x] Tests d'abord : pré-clés d'une invitation expirée effacées même relais injoignable ; même chose
      après un redémarrage ; une pré-clé qui n'appartient à aucune invitation en attente (orpheline) est
      effacée à la relève et au chargement de l'état.
- [x] Cœur : balayage `Client::retain_bundles` (ne garde que les pré-clés des invitations en attente),
      appelé à chaque relève et au chargement.
Fichiers : `core/src/session.rs`, `core/src/prekeys.rs`, `core/src/messenger.rs`, tests, docs.
Risques sécurité : ne jamais effacer la pré-clé d'une invitation encore valide (test) ; aucun message
réseau, aucun format modifié.
Résultat boucle : build ✅ tests ✅ (`cargo test --all` : 82 lignes « ok », 0 échec ; liaison ✅)
clippy ✅ fmt ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (aucun parseur) revue ✅ démo ✅ (tests
`expired_invitation_prekeys_are_erased_even_when_the_relay_is_unreachable`,
`prekeys_without_a_pending_invitation_are_swept`,
`prekeys_do_not_outlive_their_invitation_across_a_restart`).
Un premier passage a échoué à l'étape tests sur un test du facteur sans rapport, faux sur ses nombres
(1 échec sur 40) : expliqué dans DECISIONS.md puis corrigé (règle 6), 0 échec sur 60 ; boucle reprise à
l'étape 4.
Revue §7 : le balayage n'efface jamais la pré-clé d'une invitation valide (test) ; rien sur le réseau.

### 4.8 Groupes inclus dans « Renouveler toutes mes files »
Statut : terminée
Plan :
- [x] Tests d'abord (`core/tests/groups.rs`, `persistence.rs`, tests internes de `group.rs`) : après
      « renouveler », la boîte de groupe change ; les messages arrivent avant et après que les membres
      ont relevé l'annonce ; l'ancienne boîte est détruite après 3 jours ; un membre ajouté ensuite
      l'apprend ; l'annonce d'un autre membre pour une boîte qui n'est pas la sienne est ignorée ;
      recevoir une annonce ne déclenche aucun envoi ; tout survit à un redémarrage.
- [x] Cœur : nouvelle boîte, annonce chiffrée dans le groupe (type 18, « boîte déplacée »), ancienne
      boîte relevée pendant la grâce puis détruite ; chez les autres, la carte annoncée remplace celle
      de la feuille MLS et les dépôts en attente sont redirigés ; ré-annonce à l'entretien après un
      changement d'époque (nouveaux membres).
- [x] Instantané version 9 ; fuzzing `app_message`, `app_message_structured`, `snapshot` ≥ 5 min.
Fichiers : `core/src/group.rs`, `core/src/message.rs`, `core/src/messenger.rs`, `core/src/snapshot.rs`,
tests, cible de fuzzing, docs (PROTOCOL §6 et §8, THREAT_MODEL, FEATURES, DECISIONS).
Risques sécurité : nouveau type de message (liste fermée, lecture stricte) valable seulement dans un
groupe et seulement pour la boîte de son auteur (signature MLS de sa feuille) ; aucune réponse à
réception (A4) ; pas de commit par un non-administrateur (pas de bifurcation du groupe) ; un membre
malveillant ne peut détourner que ses propres messages entrants.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz ✅ revue ✅ démo ✅
Notes : `cargo test --all` : 82 séries « ok », code de sortie 0 ; tests de la liaison : 0 ; fmt, clippy,
audit, deny : 0 ; semgrep : aucun résultat. Fuzzing, 332 s chacun, sans défaut : `app_message`
3 376 170 exécutions, `app_message_structured` 5 072 840, `snapshot` 16 311 335. Android : construction
réussie, 74 tests, 0 échec, APK conforme.
Deux échecs avant le passage vert, corrigés puis boucle reprise : (1) lint clippy dans un fichier de
test (conversion `as`) ; (2) un test Android attendait l'ancien texte du message de confirmation
(DECISIONS, règle 6). Après le second, seule la partie Android a été relancée : aucun fichier Rust
n'avait changé depuis le passage vert.
Démo : `core/tests/groups.rs` (cinq tests : la boîte change, les messages arrivent avant et après
l'annonce, l'ancienne boîte est détruite après 3 jours, un membre ajouté ensuite l'apprend) et
`a_moved_group_box_survives_a_restart`.
Revue §7 : type 18 dans la liste fermée, lecture stricte, carte validée avant usage ; un membre ne
déplace que sa boîte (test interne) ; aucune réponse à réception (test) ; aucune connexion nouvelle ;
la carte contient des secrets de file et n'est jamais journalisée (`Debug` masqué).
Limites : clés de groupe partagées mais pas encore utilisées non remplacées ; un membre ajouté après un
déplacement dépose d'abord dans l'ancienne boîte, jusqu'à la ré-annonce (PROTOCOL §8).

### 4.5 Plusieurs relais par invitation
Statut : bloquée (décision du propriétaire attendue)
Plan : aucun code. En préparant ce point, j'ai constaté qu'une invitation à plusieurs files retire une
garantie documentée (PROTOCOL §4.1, « usage unique garanti par le relais » : le vrai destinataire d'un
lien intercepté est refusé tout de suite). Règle 10 : arrêt et question. Note de conception avec quatre
options et une recommandation : `docs/studies/P4_5_INVITATION_MULTI_RELAIS.md`.
Risques sécurité : voir la note (§2).
Résultat boucle : n.a. (aucun code)

## Partie 5 — Phase 8 : durcissement final et préparation à la distribution

### 5.1 Menaces Android locales : claviers tiers et services d'accessibilité
Statut : terminée
Plan :
- [x] Tests d'abord : lecture des réglages du système (`LocalThreatsTest`, Robolectric : clavier
      installé, clavier du système, application qu'on ne peut pas examiner, services d'accessibilité) ;
      parcours à l'écran (`AppTest`) : avertissement avant la création du compte et sur l'écran
      verrouillé, « J'ai compris » coffre ouvert, retour de l'avertissement quand quelque chose change.
- [x] Code : `LocalThreats.kt` (lecture sans permission), état dans `AppModel` (relu à chaque retour
      au premier plan et au déverrouillage), bandeau dans `Screens.kt`, deux lignes `<queries>` dans le
      manifeste.
Fichiers : `android/app/src/main/kotlin/app/privatemessenger/LocalThreats.kt`, `AppModel.kt`,
`PmApplication.kt`, `ui/Screens.kt`, `AndroidManifest.xml`, tests, docs (FEATURES, THREAT_MODEL,
DEVICE_TESTING, DECISIONS).
Risques sécurité : le nom affiché vient d'une autre application (borné, sans caractère de contrôle) ;
aucune permission nouvelle, aucune dépendance ; rien n'est envoyé ni journalisé ; le choix « J'ai
compris » est gardé dans le coffre. L'application ne détecte qu'un clavier ou un service déclaré au
système : un logiciel espion qui a les droits du système reste hors périmètre (THREAT_MODEL).
Résultat boucle : build ✅ tests ✅ clippy n.a. audit n.a. semgrep ✅ fuzz n.a. revue ✅ démo ✅
Notes : modification Android seulement (aucun fichier Rust touché, aucune dépendance) : les étapes
Rust de la boucle n'ont pas été relancées. Construction Android réussie, lint compris ; 80 tests,
0 échec (AppTest 49, LocalThreatsTest 5, MediaTest 8, FacteurTest 6, UnitTest 12) ; APK conforme ;
semgrep : aucun résultat. Les tests et le code ont été écrits ensemble : je n'ai pas vu les tests
échouer avant le code.
Démo : `third_party_keyboard_and_accessibility_services_are_announced` (parcours complet à l'écran).
Revue §7 : aucune connexion, aucune permission, rien dans les journaux ; nom d'application borné.
Non vérifiable ici : le comportement sur un vrai téléphone (DEVICE_TESTING §7), en particulier la
visibilité des claviers selon les versions d'Android.

### 5.2 [ÉTUDE] Vérification formelle (Tamarin ou ProVerif)
Statut : bloquée (accord du propriétaire attendu)
Plan : étude écrite, aucun modèle : `docs/studies/P5_2_VERIFICATION_FORMELLE.md` (ce qu'un modèle peut
prouver ou non, outils, proposition en deux modèles, quatre questions). Les outils ne sont pas installés
dans cet environnement : rien n'a été exécuté.
Résultat boucle : n.a. (aucun code)

### 5.3 Reconstruction indépendante de l'APK
Statut : terminée (documentation)
Plan : `docs/REBUILD.md` : outils et versions, reconstruction, comparaison avec `SHA256SUMS`,
authenticité de `SHA256SUMS` (journal de transparence), comparaison de l'APK signé, limites.
Résultat boucle : n.a. (documentation seule ; les scripts cités existent et tournent en CI)
Notes : la marche à suivre n'a pas été suivie par une personne extérieure sur une autre machine
(inscrit dans `docs/OWNER_CHECKLIST.md`). La commande `apksigcopier compare` n'a pas été exécutée ici
(aucun APK signé n'existe encore).

### 5.4 Distribution : F-Droid, Accrescent, releases GitHub
Statut : terminée (préparation ; rien n'est publié)
Plan : `docs/DISTRIBUTION.md` ; brouillon de recette `distribution/fdroid/app.privatemessenger.yml` ;
textes de la fiche en français et en anglais dans `fastlane/metadata/android/`.
Résultat boucle : n.a. (documentation et métadonnées ; aucun code de l'application)
Notes : recette F-Droid **non testée** (`fdroidserver` non lancé ici ; disponibilité de Gradle 9.6, du
SDK 37 et du NDK sur leur serveur inconnue). Accrescent demande un jeu d'APK (`bundletool`) et une icône
512 × 512 : pas prêt. Exigences d'Accrescent lues sur leur site le 2026-12-20.

### 5.5 Maintenance
Statut : terminée (documentation)
Plan : `docs/MAINTENANCE.md` (déroulé quand une faille est signalée, politique de mise à jour des
dépendances, contrôle mensuel) ; renvoi depuis `docs/SECURITY.md`.
Résultat boucle : n.a.
Notes : le signalement privé de vulnérabilités annoncé par `docs/SECURITY.md` doit être activé par le
propriétaire dans les réglages du dépôt (`docs/OWNER_CHECKLIST.md`, §2).

### 5.7 docs/OWNER_CHECKLIST.md
Statut : terminée (documentation)
Plan : compte GitHub (clés physiques, commits signés), réglages du dépôt, clés hors ligne, tests sur
téléphone, serveurs, décisions attendues, conditions avant diffusion.
Résultat boucle : n.a.

### 5.6 Facilité d'utilisation : textes relus, anglais, accessibilité
Statut : terminée (ce qui se vérifie sans téléphone)
Plan : sortir tous les textes du code (français et anglais), les relire pour un non-spécialiste, rendre
l'application lisible par un lecteur d'écran et utilisable avec une grande police ; `docs/ACCESSIBILITY.md`.
Fichiers : `res/values/strings.xml` (anglais, défaut), `res/values-fr/strings.xml`, `res/xml/locales_config.xml`,
`Texts.kt`, `AppModel.kt`, `ui/Screens.kt`, `ui/QrViews.kt`, `Notifications.kt`, `LocalThreats.kt`,
`facteur/FacteurService.kt`, `build.gradle.kts` (lint : traduction manquante ou en trop = erreur) ; tests
`AccessibilityTest.kt`, `EnglishTest.kt`, `TextsTest.kt`.
Risques sécurité : aucun comportement ne change. Vérifié : les messages d'erreur restent sans détail
(`error_messages_never_carry_details`), aucune permission ajoutée, aucun réseau, aucune dépendance.
Résultat boucle : build ✅ (Android, lint compris) tests ✅ (87, 0 échec, 0 ignoré) clippy n.a. audit n.a.
semgrep ✅ fuzz n.a. revue ✅ démo ✅ (APK conforme ; tests Robolectric en français, en anglais et avec
une police doublée)
Notes :
- L'extraction des 281 textes a été faite par un sous-agent ; j'ai relu les deux fichiers et
  reconstruit moi-même avant de m'y fier.
- Étapes Rust (4 à 7) non relancées : aucun fichier Rust touché depuis la dernière boucle verte ; la CI
  les rejoue.
- Deux échecs de compilation pendant le point, tous deux dans mon nouveau fichier de test
  (`AccessibilityTest.kt` : constantes d'un autre test inaccessibles) ; corrigés, construction relancée
  en entier à chaque fois. Les tests d'accessibilité ont été écrits avec le code, pas vus en échec avant.
- Textes corrigés à la relecture (détail dans DECISIONS) : rythme réel des pauses leurres (l'ancien
  libellé surestimait), titre et explication de l'expiration des files (c'est le téléphone qui ne
  relève plus, pas l'application qu'on n'ouvre plus : `docs/PROTOCOL.md` corrigé aussi), explication de
  ce qu'est un relais au premier écran, « pas encore proposé » réduit à l'export de sauvegarde.
- Test existant déplacé (règle 6) : `durations_are_readable`, de `UnitTest` vers `TextsTest`, mêmes
  affirmations.
- Non vérifié ici : TalkBack réel, très grandes polices sur les autres écrans, qualité de l'anglais par
  une personne de langue maternelle (`docs/ACCESSIBILITY.md`, `docs/OWNER_CHECKLIST.md` §4).
- Revue §7 : rien de cryptographique, aucune donnée externe nouvelle, aucun secret dans un texte, aucune
  métadonnée nouvelle, aucun code dynamique.

## Partie 6 — Préparation de l'audit externe
Statut : terminée
Plan :
- [ ] Version candidate : **reportée par le propriétaire** (ni étiquette ni gel ; elle viendra après ses
      décisions et après des émulateurs verts). Version affichée inchangée, 0.0.1 ; aucune
      release, aucun APK signé).
- [x] `docs/EXTERNAL_AUDIT.md` : version à auditer, périmètre, zones P1 à P5 puis zones numérotées,
      questions ouvertes (dont 13 et 14), tableau des failles connues non corrigées et des limites,
      résultats sur téléphone (aucun).
- [x] `docs/AUDIT.md` : lignes périmées corrigées (groupes, B7), section « Audit final de la version
      candidate » (contenu, règles, risques restants par ordre d'importance, décisions attendues).
Risques sécurité : aucun code touché.
Résultat boucle : n.a. (documentation) ; CI rejouée sur le commit étiqueté.
Notes : les nombres de tests cités (environ 430 côté Rust, 87 côté Android) viennent de la dernière
boucle locale complète et de la construction Android du point 5.6. Rien n'a tourné sur un vrai
téléphone ; rien n'est publié.

## Suite du plan — partie A : faire tourner l'app
Statut : bloquée
Plan :
- [x] A3 CI fiable : `scripts/ci-retry.sh` (tentatives bornées, pannes de réseau seulement, testé par
      `ci-retry-test.sh`), `wait-onion.py`, `--refresh-dependencies` à la nouvelle tentative, test de
      latence du facteur stabilisé (échantillon agrandi, expliqué dans DECISIONS).
- [x] A2 `docs/LOCAL_EMULATOR.md`, `scripts/emulator-run.sh` (commande unique), `emulator-diagnose.sh`.
- [ ] A1 Workflow « Émulateurs » : construction ✅, deux relais onion ✅, émulateurs ✅ (API 34 et 36).
      Scénario « coffres » ✅ ; « contact » instable (Tor indisponible après 60 s) ; suite jamais
      atteinte. Détail : `docs/EXTERNAL_AUDIT.md`, §4 bis B.
- [ ] A4 Corrections révélées : coffre sans verrouillage d'écran (corrigé, tests ajoutés) ; harnais
      (`field()`, relance bornée `network()`) ; image API 37 défectueuse remplacée par API 36.
Statut réel : **bloquée** depuis le 2026-12-20 21:17 UTC — GitHub Actions ne démarre plus aucune
exécution sur le dépôt (annulations extérieures, file d'attente sans tâche, poussée sans
déclenchement). Rien à corriger côté code ; attente du propriétaire. `4763d5f` et `ff2e1fe` non
vérifiés en CI ; `main` reste à `8e53ac3`.
Risques sécurité : artefacts de CI (liens d'invitation et adresses onion retirés) ; dépendances de test
uniquement dans `androidTest`.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. revue ✅ démo ⏳ (CI émulateurs)

## Suite du plan — partie B : sécurité du relais et relecture indépendante
Statut : en cours
Plan :
- [x] B1 RT-21 : test d'attaque (constat ouvert) et étude `docs/studies/RT21_CONNEXIONS_MUETTES.md`.
- [x] B2 Relecture indépendante : G1, G2, G4, G7, M2, M3, M4, M5 corrigés ; M1, G3, G5 atténués ; reste
      consigné dans REDTEAM (M6, M7, G6, L1–L8). G4 et G7 : tests écrits avec leur correction, non vus
      en échec avant.
- [x] B3 Découpage de `messenger.rs` (11 fichiers) et `group.rs` (7 fichiers) : déplacements seuls,
      visibilité élargie à `pub(super)` au plus, liste des 210 tests du cœur identique avant et après.
- [x] B4 Étude Opus et rapport de bug préparé (non envoyé).
- [x] B5 Décodage des QR codes dans le processus isolé (91 tests Android, APK conforme, semgrep ✅).
- [x] B6 Inventaire des dépendances (`docs/DEPENDENCY_REDUCTION.md`) : rien de retirable sans risque.
Résultat boucle (B1, B2, B5) : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. revue ✅ démo ✅ (tests)
Notes : revue §7 du lot : aucune primitive nouvelle ; entrées réseau bornées (tampon d'époques futures,
dimensions d'image) ; aucun secret journalisé ; aucune métadonnée nouvelle vers le relais.

## Tout coder en local — A1 : RT-21, éviction des connexions muettes et places
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : inverser le test d'attaque ; registre des connexions dans `relay/src/server.rs` (la plus ancienne
muette cède quand c'est plein) ; 16 384 places ; grand tampon alloué au premier grand bloc ; places
bornées par la limite de descripteurs. Fichiers : `relay/src/{server,config}.rs`, `relay.example.toml`,
`redteam/tests/relay_attacks.rs`, docs.
Risques sécurité : le registre ne doit rien retenir sur les clients (numéro d'ordre local seulement) ;
une connexion prouvée ne doit jamais être évincée ; aucun changement de protocole.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. (aucun format nouveau) revue ✅ démo ✅ (test d'attaque sur le vrai serveur TCP)
Notes : le test inversé a été écrit avant le code, mais c'est l'ancien test « ouvert » qui tient lieu
d'échec constaté avant correction. Limite restante : connexions payées par preuve de travail (RT-06).

## Tout coder en local — A2 : M1, aucune perte de message à la réception
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : test d'arrêt brutal juste après un acquittement (échoue d'abord : « un » perdu) ; `RelayLink::deliver`
appelé avant chaque acquittement (1-à-1, file en fin de vie, boîtes de groupe, invitations de groupe) ;
liaison : historique + état dans une transaction (`Store::atomically`). Fichiers :
`core/src/messenger/{mod,inbox}.rs`, `core/src/group/transport.rs`, `core/src/store.rs`,
`ffi/src/{lib,in_process}.rs`, tests `redteam/tests/vault_attacks.rs`, `core/tests/handshake_resume.rs`.
Risques sécurité : ne pas doubler un message (transaction) ; ne pas acquitter sur échec d'écriture ;
aucun changement de format ni de protocole.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. revue ✅ démo ✅ (tests d'arrêt brutal sur le coffre réel)
Notes : coût d'une écriture du coffre par blob relevé, non mesuré sur téléphone (à faire sur appareil).

## Tout coder en local — A3 : « Tor indisponible » après l'ouverture
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : retirer la relance des tests (`4763d5f`) ; `Connector::ready` attendu avant chaque connexion avec
un délai séparé (`STARTUP_TIMEOUT`) ; Tor lancé par le facteur à son démarrage ; transaction `READY` ;
`AppModel.connectingTor` et texte « Connexion à Tor… ». Fichiers : `transport/src/{lib,tor}.rs`,
`courier/src/courier.rs`, `ffi/src/courier.rs`, Android (`Facteur*.kt`, `Courier.kt`, `AppModel.kt`,
`Screens.kt`, textes), tests `transport/tests/startup.rs`, `AppTest`, `FacteurTest`.
Risques sécurité : la transaction `READY` ne doit rien révéler (un booléen, UID vérifié) ; aucune
connexion hors Tor ; hors réseau, pas de réveil en boucle serrée (essais espacés jusqu'à 1 min).
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. revue ✅ démo ⏳ (émulateur : seul un vrai démarrage de Tor le montrera)
Notes : le comportement réel d'Arti (durée du démarrage, reprise après une coupure) n'est pas vérifié
ici ; le test « Tor réel » de la CI et les émulateurs le diront.

## Tout coder en local — A5 : verrouillage d'écran exigé sur toutes les versions d'Android
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : tests d'abord (`without_a_screen_lock_no_key_is_even_requested…`, avertissement à l'écran) ;
refus dans `create` et `load` ; texte d'avertissement ; étape d'émulateur `screenLockRequired` sur les
deux émulateurs. Fichiers : `DeviceSecret.kt`, `AppModel.kt`, `Screens.kt`, textes, tests, `Steps.kt`,
`scripts/emulator-e2e.sh`.
Risques sécurité : ne jamais créer de clé moins protégée ; ne rien effacer quand le verrouillage est
retiré.
Résultat boucle : build ✅ tests ✅ (Robolectric 97, 0 échec) clippy n.a. (aucun Rust) audit n.a. semgrep ✅ fuzz n.a. revue ✅ démo ⏳ (émulateur et appareil)
Notes : sort de la clé du keystore après retrait du verrouillage : à vérifier sur tablette puis Pixel.

## Tout coder en local — A6 : défauts restants de la relecture indépendante (M6, M7, G6)
Statut : M6 terminée (vérifié en local, CI et émulateur à faire) ; M7 et G6 laissés ouverts (pas simples)
Plan : test d'abord (`m6_an_ambiguous_failure_on_the_move_announcement_never_cuts_the_contact_off`, vu
en échec : réponse perdue sur le dépôt du `Move`, Alice ne reçoit plus rien de Bob) ; `announce_move` :
l'annonce chiffrée entre dans `unsent` et l'état est enregistré avant le dépôt ; après cet
enregistrement, plus de retour à l'ancienne file ; l'ancienne file est mise en retrait avant
l'enregistrement. Fichiers : `core/src/messenger/{queue_rotation,sending}.rs`,
`core/tests/handshake_resume.rs`.
Risques sécurité : ne jamais détruire une file où le contact écrit peut-être ; ne pas perdre l'annonce
(refus avant chiffrement si `unsent` est plein) ; aucun changement de format.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz n.a. (aucun format nouveau) revue ✅ démo ✅ (test sur relais en mémoire, coupure avant et après)
Notes : M7 (créations groupées de files) demande de faire passer « renouveler tout » et le
rétablissement RT-13 par les réserves du facteur, de préférence sur un autre relais : lié à la décision
en attente sur les relais. G6 demande un compteur dans `Move`, `GroupBox` et l'état enregistré
(changement de format). La clé de file d'une réserve reste tirée à l'adoption : sans danger depuis M6,
car un nouveau tirage n'a lieu que si l'annonce précédente n'est jamais partie.

## Tout coder en local — A4 : décodeur Opus, essai des deux autres décodeurs Rust (RT-20)
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : banc d'essai hors dépôt (même conteneur, mono 16 kHz) pour `ruopus` 0.2.0 et `opus-rs` 0.1.42 ;
lecture de leur code (`unsafe`) ; test d'abord (`the_packet_that_crashed_the_first_decoder_is_now_decoded_or_refused_without_panic`,
vu en échec avec `opus-decoder`) ; remplacement dans `core/src/voice.rs` ; fuzzing de la cible
`voice_decode` du dépôt. Fichiers : `core/Cargo.toml`, `core/src/voice.rs`, `core/tests/voice.rs`,
`core/fuzz/fuzz_targets/voice_decode.rs`, DECISIONS, étude RT-20 (§9).
Risques sécurité : nouvelle dépendance jeune (un auteur) ; `unsafe` SIMD sur x86-64 ; ne pas retirer le
confinement dans le processus isolé.
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz ✅ (`voice_decode`, arithmétique vérifiée, 901 s, 1 638 130 essais, aucun arrêt) revue ✅ démo ⏳ (écoute d'un vocal sur appareil arm64)
Notes : les deux candidats ont tenu 10 min de fuzzing, arithmétique vérifiée. `opus-rs` écarté : son
code publié est plein d'`unsafe`, contrairement à son README. `ruopus` retenu : aucun `unsafe` compilé
pour arm64, aucune dépendance. L'heure de fuzzing par candidat proposée dans l'étude n'a pas été faite.

## Tout coder en local — B2 : verrouillage d'urgence
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : `AppModel.emergencyLock` (fermeture immédiate du coffre, état effacé, fin du processus principal) ;
geste « trois appuis sur volume bas » (`PanicGesture`, `MainActivity.onKeyDown`) ; bouton de la
notification du facteur (`EmergencyLockReceiver`, non exporté) ; bouton et explication dans les
réglages. Fichiers : `EmergencyLock.kt`, `AppModel.kt`, `PmApplication.kt`, `MainActivity.kt`,
`FacteurService.kt`, manifeste, textes, tests `AppTest`, `PanicGestureTest`.
Risques sécurité : aucune donnée effacée ; récepteur non exporté, intention immuable sans donnée ; les
clés ne quittent vraiment la mémoire que par la mort du processus (zéroïsation Rust au mieux avant).
Résultat boucle : build ✅ tests ✅ (Robolectric) clippy n.a. (aucun Rust) audit n.a. semgrep ✅ fuzz n.a. revue ✅ démo ⏳ (appareil : DEVICE_TESTING §10)
Notes : tests écrits avec le code (non vus en échec avant). « Aucune clé en mémoire » repose sur la fin
du processus : vérifiable seulement sur appareil. Geste choisi par moi (volume bas ×3) : à confirmer.

## Tout coder en local — B3 : rythme par conversation
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : facteur — octet `fast` par file dans la table (IPC 4, état 4), rythme lu par file (`recv_mode`,
`send_mode`), `set_table` ne replanifie que les files dont la marque change ; cœur — `Contact.fast`
(instantané 10), `set_fast` / `is_fast`, marque exportée dans `courier_table` ; liaisons —
`set_contact_fast`, `ContactView.fast` ; Android — menu de la conversation, confirmation, marque
permanente (en-tête et liste). Fichiers : `courier/src/{table,courier,ipc}.rs`, `core/src/messenger/*`,
`core/src/snapshot.rs`, `ffi/src/lib.rs`, `Screens.kt`, `AppModel.kt`, textes, tests.
Risques sécurité : une conversation Rapide est reliée par le relais (affiché) ; ne pas dégrader les
conversations Discrètes du même facteur (créneaux inchangés, simulation) ; nouveau champ d'un format
analysé (octet strict, fuzzé).
Résultat boucle : build ✅ tests ✅ (Rust, FFI, Robolectric 102/102, audit de l'APK) clippy ✅ audit ✅ semgrep ✅ fuzz ✅ (310 s chacun, aucun crash : courier_ipc 40 400 exécutions, courier_state 1 075 469, snapshot 20 247 057) revue ✅ démo ⏳ (DEVICE_TESTING §11). **Vérifié en local, CI et émulateur à faire.**
Notes : tests écrits avec le code (non vus en échec avant). Seuil du test d'étude C3 corrigé (5 % → 10 %,
DECISIONS : le hasard y vaut 2 %, le test échouait par hasard une fois sur vingt). La notification
« Nouveau message possible » n'est pas étendue aux conversations Rapides (question au propriétaire).
Batterie non mesurée.

## Tout coder en local — B1 : présentations de contacts
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : trois types de message (proposition, réponse, transmission) ; module
`core/src/messenger/introductions.rs` (liste locale, gestes `introduce`, `accept_introduction`,
`decline_introduction`, `forward_introduction`, `finish_introduction`, réception sans effet réseau) ;
`Contact.introduced_by` ; instantané 11 ; liaisons ; Android (menu « Présenter », lignes de
présentation dans la liste, bandeau « présenté par, non vérifié » jusqu'au QR). Tests :
`core/tests/introductions.rs` (9, dont l'attaque par interposition), `core/tests/message.rs` (formats,
graines), `ffi/tests/bindings.rs`, `AppTest` (4). Docs : PROTOCOL §6.1, THREAT_MODEL, REDTEAM, FEATURES,
DEVICE_TESTING §12, DECISIONS, étude C1.
Risques sécurité : interposition de celui qui présente (limite acceptée, bornée par le QR et testée) ;
nouveaux formats analysés (stricts, fuzzés) ; règle A4 (aucun envoi à la réception, testé sur le journal
du relais) ; liste bornée contre le remplissage.
Résultat boucle : build ✅ tests ✅ (Rust, liaisons, Robolectric, audit de l'APK) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (310 s chacun, aucun crash : app_message 4 258 559 exécutions, app_message_structured 7 415 733, snapshot 20 676 324) revue ✅ démo ⏳ (DEVICE_TESTING §12). **Vérifié en local, CI et émulateur à faire.**
Notes : tests du cœur écrits juste après le code (non vus en échec avant ; ils sont passés du premier
coup). Transmission et fin de mise en relation rendues explicites (un bouton chacune), plus strict que
l'étude : à confirmer. Non mesuré : durée réelle d'une présentation en Discret (cinq messages, chacun à
un créneau).

## Tout coder en local — B4 : sauvegarde chiffrée manuelle
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : `core/src/backup.rs` (phrase de six mots EFF, format « PMBK », Argon2id + XChaCha20-Poly1305,
paliers de taille, lecture stricte, `collect` / `restore`) ; coffre schéma 6 (table `archives`) ;
liaisons `export_backup`, `import_backup`, `archives`, `delete_archive` ; Android (section des réglages
désactivée par défaut, phrase montrée une fois, archives en lecture seule). Tests :
`core/tests/backup.rs` (11), `ffi/tests/bindings.rs` (1), `AppTest` (2), cible de fuzzing `backup`.
Docs : FEATURES, PROTOCOL §12 bis, THREAT_MODEL, DEVICE_TESTING §13, DECISIONS, étude P4_4.
Risques sécurité : le fichier sort du périmètre du keystore (phrase générée, Argon2id fort) ; nouveau
format analysé (strict, borné, fuzzé) ; ne jamais exporter de clé, d'éphémère ni de vue unique (testé) ;
restauration sans effet sur les contacts et les clés (testé).
Résultat boucle : build ✅ tests ✅ (Rust, liaisons, Robolectric, audit de l'APK) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (cible `backup`, 310 s, 120 411 exécutions, aucun crash) revue ✅ démo ⏳ (DEVICE_TESTING §13). **Vérifié en local, CI et émulateur à faire.**
Notes : tests écrits avec le code (non vus en échec avant, sauf le test des graines de fuzzing). Écarts
par rapport à l'étude (éphémères exclus, restauration à tout moment en archives, phrase du coffre non
redemandée, ni réglages ni groupes) : à confirmer par le propriétaire. Durée d'Argon2id et mémoire non
mesurées sur téléphone.

## Tout coder en local — B5 : ponts Tor, étape 1 (ponts simples)
Statut : terminée (vérifié en local, CI et émulateur à faire ; **aucune connexion réelle par un pont**)
Plan : `pm_transport::tor::Bridges` (analyse d'Arti, bornes, refus des transports enfichables),
`TorDirs::with_bridges`, client Arti avec ponts exigés ; `CourierService::set_bridges` / `bridge_count`
(tout ou rien, client Tor recréé) ; Android : transaction Binder `BRIDGES` bornée, fichier scellé du
facteur, section « Ponts Tor » des réglages. Tests : `transport/src/tor.rs` (3), `transport/tests/tor.rs`
(1), `ffi/tests/bridges.rs` (1), `FacteurTest` (1 + UID étranger), `AppTest` (1). Docs : FEATURES,
THREAT_MODEL, DEVICE_TESTING §14, DECISIONS, étude P4_6.
Risques sécurité : repli silencieux vers une connexion directe (exclu : `enabled = true`, à vérifier par
capture réseau) ; adresse de pont dans un journal (`Debug` ne montre que le nombre, testé) ; transport
enfichable = second exécutable ou WebRTC (refusé, testé) ; texte venu d'un autre UID (refusé, testé).
Résultat boucle : build ✅ tests ✅ (Rust, liaisons, Robolectric 110/110 à ce stade, audit de l'APK) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (analyse des lignes par Arti ; nos bornes sont testées) revue ✅ démo ⏳ (DEVICE_TESTING §14, **pont réel jamais joint**). **Vérifié en local, CI et émulateur à faire.**
Boucle : deux reprises depuis l'étape 4 (fmt, puis clippy `useless_vec` dans les tests des ponts) ; B1, B4 et B5 sont dans un seul commit (DECISIONS).
Notes : tests écrits avec le code (non vus en échec avant). Étapes 2 et 3 de l'étude non codées
(décision du propriétaire).

## Tout coder en local — B6 : retour en arrière du coffre (RT-14), partie faisable sans téléphone
Statut : terminée (vérifié en local, CI et émulateur à faire ; **keystore réel jamais exercé**)
Plan : époque dans le coffre (réglages réservés `vault.*`, liaisons `vault_epoch`, `touch_vault_epoch`,
`advance_vault_epoch` ; avance à la suppression ou à l'expiration d'un contact, au départ d'un groupe,
à « renouveler toutes mes files », une fois par jour) ; Android : `VaultEpoch.kt` (`EpochGuard`, fichier
scellé par une clé du keystore par époque, ancienne clé détruite), contrôle à l'ouverture, fenêtre
« Continuer avec ce coffre » / « Verrouiller ». Tests : `ffi/tests/bindings.rs` (1),
`redteam/tests/vault_attacks.rs` (rt14, modifié : DECISIONS), `UnitTest` (3), `AppTest` (2). Docs :
REDTEAM (RT-14), THREAT_MODEL, FEATURES, DEVICE_TESTING §15, étude P4_7 (« Suite : codé »), AUDIT,
EXTERNAL_AUDIT, DECISIONS.
Risques sécurité : enfermer l'utilisateur dehors sur un défaut du keystore (exclu : avertir seulement,
le secret d'appareil ne dépend pas des clés d'époque) ; époque falsifiable par l'application (préfixe
réservé, testé) ; faux avertissements répétés si un keystore refuse les clés (à voir sur appareil).
Résultat boucle : build ✅ tests ✅ (Rust, liaisons, Robolectric 115/115, audit de l'APK) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (aucun format reçu du réseau ; fichier d'époque de longueur fixe, testé altéré et tronqué) revue ✅ démo ⏳ (DEVICE_TESTING §15). **Vérifié en local, CI et émulateur à faire.**
Notes : test de liaison et tests Kotlin écrits avant le code mais compilés avec lui (non vus en échec).
Écart par rapport à l'étude : secret d'appareil non réenveloppé (DECISIONS). Reste pour les appareils :
destruction réelle des clés, durée de création d'une clé, mises à jour du système (DEVICE_TESTING §15).

## Tout coder en local — B7 : vérification formelle, premier modèle (1-à-1) ; RT-22
Statut : terminée (vérifié en local, CI et émulateur à faire)
Plan : modèle Tamarin `formal/one_to_one.spthy` (invitation, poignée de main, message, « file
déplacée », « renouvellement », relais malveillant) et `formal/README.md` (correspondance avec
PROTOCOL.md, abstractions, limites, résultats). Point relevé par le modèle (demande d'invitation
détournée vers une autre invitation) : test d'attaque sur le code, puis correction. PROTOCOL.md corrigé
là où il s'écartait du code.
Risques sécurité : croire prouvé ce qui ne l'est pas (README : libsignal abstrait en canal idéal, pas de
groupes, pas d'absence de lien, pas de conformité du code) ; correction RT-22 qui casserait une reprise
de poignée de main (tests de reprise et de relais hostile verts).
Résultat boucle : build ✅ tests ✅ (Rust, liaisons) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. (aucun nouveau format) Tamarin ✅ (35 lemmes, deux exécutions) revue ✅ démo ✅ (sortie de l'outil recopiée dans `formal/README.md`). **Vérifié en local, CI et émulateur à faire.**
Boucle : une reprise depuis l'étape 4 (test statistique du facteur, échec par hasard : DECISIONS).
Notes : 35 lemmes « verified », aucun « falsified » ; exécution refaite à part (302 s, code 0). Test
RT-22 **vu en échec** avant la correction. Le modèle décrit le code d'avant la correction et n'a pas été
réécrit. Second modèle de l'étude (ProVerif, absence de lien) et groupes : non faits (hors demande).

## Tout coder en local — B8 : points encore « en attente » dans ce fichier
Statut : terminée (inventaire ; rien à coder sans décision)
Relecture de tout PROGRESS.md. Ce qui restait « en attente » ou « bloqué » :

| Point | État | Pourquoi ce n'est pas codé |
|---|---|---|
| Plusieurs relais par invitation (question 16) | en attente | consigne C : ne pas coder |
| Déploiement des relais (images, cloud-init publié, hébergeurs) | en attente | consigne C |
| Version candidate (gel, étiquette) | reportée | décision du propriétaire (« pas maintenant ») |
| Essais sur émulateur (partie A du plan précédent) | bloqué | GitHub Actions désactivé ; reporté par la consigne |
| M7, G6 (relecture indépendante) | ouverts | pas de correction simple (A6) ; question au propriétaire |
| Ponts Tor étapes 2 et 3 | non codé | décision : étape 1 seulement |
| Notification « Nouveau message possible » pour une conversation en Rapide | non codé | demande une décision (B3) |
| Coffre leurre, voix anonymisée, mixnet | non codé | hors périmètre de la première version |
| Second modèle formel (absence de lien), groupes | non codé | hors de la demande B7 (« premier modèle, 1-à-1 ») |

Aucun point ne s'est révélé codable sans décision. Seul reliquat traité : un test statistique du
facteur qui échouait par hasard une fois sur 300 (DECISIONS).

## Tout coder en local — C : étude « mode sans relais » (aucun code d'application)
Statut : terminée (étude et simulation ; rien n'est codé côté relais ni multi-relais, comme demandé)
Livré : `docs/studies/C5_MODE_SANS_RELAIS.md` ; simulation `redteam/tests/direct_mode_study.rs`
(`c5_study_direct_onion_mode_delays_and_linkability`) ; réponses du propriétaire consignées dans
`docs/studies/DECISIONS_A_PRENDRE.md`.
Résultat boucle : build ✅ tests ✅ (la simulation passe) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz n.a. **Vérifié en local, CI à faire.**
Notes : la batterie n'est **pas** chiffrée (aucune mesure possible ici) ; les délais viennent d'un
modèle de présence simplifié, pas de téléphones réels.


# Réponses du propriétaire (2026-12-22) — corrections, puis dernier module

Toutes ces tâches : **vérifié en local, CI et émulateur à faire**. Résultat de la boucle commune : fin de
cette section. Ensuite, plus aucun nouveau module : seulement les émulateurs, sur l'ordinateur du propriétaire.

## RT-21 rouvert (haute) ; course du registre
Statut : course du registre corrigée ; RT-21 traité plus bas (« RT-21 : P1 + P2 »)
Plan : écrire l'attaque « un seul NEW, puis un RECV signé par connexion » ; présenter les parades avant
de coder ; corriger la phrase fausse ; vérifier la course entre l'éviction et la fin normale.
Notes : test vu en échec (0 client servi sur 20, 500 places, 1 preuve), gardé comme constat ouvert.
Parades : plafond de connexions protégées par file, éviction de la plus ancienne inactive même prouvée,
preuve de travail quand le relais est presque plein (`docs/studies/RT21_CONNEXIONS_MUETTES.md`,
« Réouverture »). Course confirmée : une place rendue deux fois ; test vu en échec, corrigé. Constat de
lecture : le relais de réveil n'a aucune éviction.

## G6 — annonces de file et de boîte numérotées
Statut : terminée
Notes : trois tests vus en échec. Formats modifiés : `Move`, `GroupBox`, instantané v12. Fuzz : voir plus bas.

## M7 — files de réserve du facteur et autre relais
Statut : terminée
Plan : ne plus rien créer sur-le-champ quand le facteur est là ; réserve « urgente » à dix minutes de
moyenne, sur un autre relais ; adoption à l'entretien.
Notes : trois tests vus en échec (facteur, renouveler tout, files perdues) ; deux écrits après le code
(autre relais et redémarrage, seconde perte). Quatre tests existants adaptés (DECISIONS). Formats modifiés :
table du facteur, IPC v5, état v5.
Risques sécurité : délai pendant lequel un état de facteur copié reste utile (dit dans THREAT_MODEL) ; contact
qui ne peut pas écrire après une perte jusqu'au déverrouillage suivant (dit à l'écran).

## B2 et B3 — cinq appuis ; notification Rapide en option
Statut : terminée (geste et notification réels : DEVICE_TESTING §10 et §17)

## RT-20 — une heure de fuzzing d'Opus
Statut : terminée. 3 601 s, 2 824 821 entrées, aucun arrêt.

## Modèle Tamarin réécrit après RT-22
Statut : terminée. 37 lemmes vérifiés, aucun falsifié (354 s) ; contrôle de sensibilité dans les deux sens.
Second modèle : plus tard (décision).

## Question 16 — invitation, autre relais proposé (option B) ; transport séparé du cœur
Statut : terminée (DEVICE_TESTING §18)
Notes : deux tests Robolectric vus en échec. Aucun changement de cœur ni de format. La séparation du
transport était déjà respectée ; un test la fige désormais (`courier_deps.rs`), vérifié par un témoin,
pas par un échec préalable.

## Boucle commune (2026-12-22)
Résultat boucle : build ✅ tests ✅ (Rust, liaisons, Robolectric 120/120, audit de l'APK) fmt ✅ clippy ✅ audit ✅ deny ✅ semgrep ✅ fuzz ✅ (courier_ipc, courier_state, app_message, app_message_structured, handshake, snapshot, backup : 311 s chacun, aucun arrêt) revue ✅ démo ⏳ (DEVICE_TESTING §16 à §18). **Vérifié en local, CI et émulateur à faire.**


# Consigne du propriétaire (2026-12-22) — finir, puis fusionner

Aucune nouvelle fonction avant la fin. Ordre : RT-21 ; mutants et boucle complète ; passage sur
l'ordinateur du propriétaire ; message par Tor entre deux émulateurs puis tous les scénarios ; fusion dans
`main` seulement quand tout est vert.

## Options à décider à la fin
Mise à jour (2026-12-23) : tout est codé, sauf le retrait du type « accusé ». Les modules attendent une décision, avec
une recommandation pour chacun : `docs/studies/PARTIE_2_BILAN.md`.
- Écran de réponse à un message.
- Retrait du type « accusé ».
- Réglage pour désactiver les vocaux.
- Voix anonymisée, en module séparé.
- Coffre leurre.
- Mixnet.
- Bluetooth.
- Mode direct (`docs/studies/C5_MODE_SANS_RELAIS.md`).

## RT-21 : P1 + P2 (K = 2), relais et relais de réveil
Statut : codée ; mutants et boucle commune : voir la tâche suivante
Plan : retourner le test d'attaque ; test d'attaque de `pm-wake` vu en échec ; registre commun ; client qui
calcule sa preuve pendant l'attaque ; mesure du débit nécessaire ; mutants sur le registre.
Fichiers touchés : `admission/` (nouveau, sans dépendance), `relay/src/{server,state}.rs`,
`wake/src/{server,config}.rs`, `redteam/tests/{relay,wake}_attacks.rs`, docs.
Risques sécurité : erreur de comptage (une place rendue deux fois, une file protégée trop de fois) : le
registre est vérifié à chaque pas d'une longue suite d'événements quelconques.
Tests vus en échec avant le code : cinq sur le relais (dont 0 servi sur 20), deux sur `pm-wake` (0 sur 5).
Notes : la moitié des places reste réservée aux connexions sans preuve, précision ajoutée au codage
(DECISIONS). Débits calculés avec un aller-retour Tor et un temps de preuve **supposés**, à mesurer.

## Passage sur l'ordinateur du propriétaire (étape 3)
Statut : prête côté scripts et guide ; **aucun essai sur Windows ni macOS**
Fichiers touchés : `scripts/emulator-{setup,run,start,relays}.sh`, `scripts/android-build.sh`,
`relay/tests/compose.second.yml`, `.dockerignore`, `android/gradle/verification-metadata.xml`,
`docs/LOCAL_EMULATOR.md`.
Défauts trouvés en préparant : `emulator-relays.sh down` pouvait effacer la clé d'un vrai relais hébergé
sur la même machine ; `emulator-start.sh stop` arrêtait n'importe quel émulateur sur ces ports ; un échec du
démarrage des relais passait inaperçu.


# Nouvelle consigne du propriétaire (2026-12-22) — petits ajouts, puis modules

Remplace « aucune nouvelle fonction avant la fin ». D'abord finir : mutants, boucle complète, paquet
d'essai téléphone + tablette. Règles communes : la sécurité et l'anonymat d'abord, l'option la plus
prudente en cas de doute (DECISIONS) ; tests vus en échec ; boucle complète ; fuzzing des nouveaux
formats ; mutants sur le nouveau code ; ce qu'un attaquant gagne dans THREAT_MODEL et REDTEAM, avec un
test d'attaque par module. Un module qui affaiblit l'application de base, même désactivé, est arrêté.
Après trois échecs sur un point : noté, puis suivant.

- **Partie 1, sur `claude/redteam`** : [x] répondre à un message (vérifié en local, CI et
  émulateur à faire) ; [x] désactiver l'envoi de vocaux ;
  [x] photos et vocaux dans les groupes (vérifié en local, CI et émulateur à faire). Rapport.
- **Partie 2, une branche `claude/mod-…` par module, désactivé par défaut, rien dans `main`** :
  [x] coffre leurre ; [x] ponts obfs4 ; [x] voix anonymisée (application compagnon sans Internet) ;
  [x] mode direct ; [x] Bluetooth ; [x] mixnet (prototype hors de l'application, non intégré : aucun gain mesuré contre le relais).
  Tous vérifiés en local, CI et émulateur à faire. Tableau « garder / améliorer / abandonner » :
  `docs/studies/PARTIE_2_BILAN.md`.
- **Interdit** : appels audio et vidéo, position, partage d'écran, aperçus de liens, services Google,
  sauvegarde cloud.

## Partie 1.3 — Photos et vocaux dans les groupes
Statut : vérifié en local, CI et émulateur à faire
Fichiers touchés : `courier/src/{table,ipc,courier}.rs`, `core/src/group/`, `core/src/store.rs` (schéma v7),
`core/src/courier.rs`, `ffi/src/lib.rs`, `redteam/tests/group_media_timing.rs`, application Android (écran du
groupe, `Voice.kt`, `AppModel.kt`), documentation.
Risques sécurité : média repéré par le rythme des dépôts (RT-24, mesuré) ; boîtes des membres confiées au
facteur ; perte de messages en désordre.
Tests vus en échec avant correction : texte qui double seize médias (0 reçu sur 16, puis 6, puis 16).
Vérifications locales (2026-12-22) : boucle complète verte ; 131 tests Robolectric ; APK de publication conforme,
50 865 370 octets (+84 Kio par rapport à la partie 1.2) ; aucune dépendance ajoutée. Fuzzing, 311 s par cible, aucun
plantage : `courier_ipc` 38 419 exécutions (lent : grosses trames), `courier_state` 548 781, `snapshot` 15 277 866,
`group_frames` 8 691 121. Mutants du nouveau code (350) : `pm-ffi`
aucun survivant sur 68 ; `pm-courier` 6 survivants sur 109, `pm-core` 41 sur 173, dont une bonne part couverte par
des tests d'intégration absents de la première série. Dix tests ajoutés (enregistrement par paquets, pauses leurres,
oubli des boîtes et médias, bornes de l'instantané, second déménagement, membre sans carte, lien avec le facteur, type
d'une photo, dépôts redirigés, longueur d'un nom), puis survivants repassés. Restent sans effet observable :
`noise_frame` (même octet), `RelayLink::spread_room` par défaut (même valeur), la double vérification du nombre
de blocs dans `send_group_attachment`. Les autres survivants de la seconde passe (`Groups::read`, pauses leurres)
portent sur du code d'avant cette partie.

## RT-26 — Ponts illisibles : jamais de connexion directe
Statut : vérifié en local, CI et émulateur à faire
Fichiers touchés : `SavedBridges.kt` (nouveau), `FacteurService.kt`, `Facteur.kt`, `Courier.kt`, `AppModel.kt`,
`Screens.kt`, `ffi/src/courier.rs`, tests, documentation. Aucune dépendance ajoutée.
Vérifications locales (2026-12-22) : boucle complète verte ; 133 tests Robolectric.
Risques sécurité : l'effacement du fichier des ponts par quelqu'un qui a les droits de l'application reste invisible.

## RT-27 — Stockage plein : aucun message perdu
Statut : vérifié en local, CI et émulateur à faire
Fichiers touchés : `ffi/src/lib.rs`, `redteam/tests/vault_attacks.rs`, `docs/REDTEAM.md`, `DECISIONS.md`. Aucune dépendance.
Test vu en échec avant la correction (deux messages perdus sur deux, conversation et groupe).
Vérifications locales (2026-12-22) : boucle complète verte.

## RT-33 — Mode Rapide : plus de boucle sans pause
Statut : vérifié en local, CI et émulateur à faire
Fichiers touchés : `courier/src/courier.rs`, `courier/tests/courier.rs`, documentation. Aucune dépendance.
Test vu en échec avant la correction (150 essais à la même milliseconde).
Risques sécurité : aucun nouveau ; le mode Rapide montre déjà l'heure de chaque envoi.
Note : `claude/mod-obfs4` et `claude/mod-voix` partent d'avant cette correction ; elles la recevront à la fusion.

## RT-34 — Coffres ouverts ensemble au démarrage
Statut : vérifié en local, CI et émulateur à faire
Fichiers touchés : `core/src/store.rs`, documentation. Aucune dépendance.
Test du verrou vu en échec sans lui. Essai statistique : 5 et 6 processus en échec sur 2 400 avant, aucun après (cinq séries).
Risques sécurité : aucun nouveau ; l'ancien échec était franc, sans lecture ni écriture en clair.
Note : `claude/mod-coffre-leurre`, `claude/mod-obfs4`, `claude/mod-voix` et `claude/mod-mixnet` recevront la correction
à la fusion.

# Consigne du propriétaire (2026-12-23) — essais de ce soir

Le comportement de l'application ne change pas sur `claude/redteam`, sauf faille haute. Ordre :
1. paquet d'essai téléphone et tablette ; 2. reprise des essais après une coupure (`claude/essais-reprise`) ; 3. échec de
« contact » du 22/12 : hypothèses, sans correction ; 4. relecture indépendante d'obfs4 et du coffre leurre ; 5. fusion
d'obfs4 préparée sur `claude/integration`.

## Paquet d'essai téléphone et tablette
Statut : scripts vérifiés en local ; à essayer sur l'ordinateur du propriétaire et de vrais appareils
Plan : APK de debug arm64 remis hors de Git ; relais seuls avec QR codes ; guide d'une page.
Fichiers touchés : `scripts/{test-relays,pc-power,emulator-relays}.sh`, `scripts/tests/relays-test.sh`,
`docs/FIRST_DEVICE_TEST.md`. Aucun code de l'application ni du relais.
Risques sécurité : adresses des relais d'essai affichées dans un terminal ; relais jetables, à effacer après l'essai.
Vérifications : 19 contrôles avec de faux outils (celui du redémarrage vu en échec sans la garde) ; puis vrais conteneurs
Docker : relais retrouvés sans redémarrage, redémarrage détecté, relais manquant détecté. Tor et Windows : non essayés ici.

# Corrections après le premier essai sur téléphone — branche `claude/corrections-essai`
Statut : vérifié en local, CI, émulateur et téléphone à faire
Plan : A texte illisible en mode clair ; B acquittement seulement après écriture (RT-37) ; C relais par QR code.
Fichiers touchés : `courier/src/courier.rs`, `ffi/src/courier.rs`, `facteur/{Facteur,FacteurService}.kt`, `Qr.kt`,
`ui/{Theme,IncognitoField,QrViews,Screens}.kt`, `res/values*/`, manifeste, tests, documentation. Aucune dépendance.
Tests vus en échec avant : contraste en mode clair (API 28 et 36) ; acquittement sans écriture.
Risques sécurité : une adresse de relais scannée est montrée avant usage. Protocole et relais inchangés.

### Boucle de la partie 1 (2026-12-23)

- Première boucle : échec de `courier_process` (dépôt et relève, app verrouillée). Le programme d'essai
  `pm_courier_child` ne confirmait jamais l'écriture de son état, donc rien n'était acquitté : c'est lui qui
  est corrigé (il confirme si l'écriture a réussi), pas le test. Reprise depuis l'étape 4.
- Seconde boucle : build 0 avertissement, clippy, fmt, semgrep, `cargo audit`, `cargo deny` verts ; 587 tests
  Rust réussis, 0 échec, 0 ignoré ; 140 tests Android, lint et audit de l'APK de release verts.
- `pm-ffi` est testé avec sa fonction `in-process-relay`, comme dans `cargo test --all` ; lancé seul sans
  elle, un de ses fichiers de test ne compile pas (déjà vrai avant).
- Vérifié en local, CI et émulateur à faire.

## Nouveau design (branche `claude/design`)
Statut : vérifié en local, CI, émulateur et téléphone à faire
Plan :
- **Existe déjà** : toutes les fonctions (contacts, conversations, groupes, réglages), le champ incognito, le
  blocage des captures, les confirmations, le lecteur de QR isolé, les textes en deux langues.
- **Manque** : écran d'accueil et explication du relais, tutoriel du premier contact, onglets, liste des
  discussions (aperçu, heure, non lus, recherche, filtres), réglages d'une conversation et d'un groupe sur leur
  propre écran, réglages rangés par thème, listes vides, bulles avec l'heure, icônes, palette.
- **Non connu de l'application** : ni « attend de partir » ni « déposé sur le relais » pour un message donné. Ni
  horloge ni coche ne sont donc affichées ; rien n'est inventé.
- **Proposition** : interface seulement (Kotlin et ressources), aucune dépendance, permission ni connexion en plus.
  Non lus : un repère « dernier message lu » par conversation, dans le coffre SQLCipher. Recherche : parcours de
  l'historique en mémoire, coffre ouvert, sans index.
Risques sécurité : phrase de passe entre deux étapes (elle reste dans le champ natif, jamais dans l'état Compose) ;
aperçus et recherche effacés au verrouillage et à l'échéance d'un message éphémère ; repère de lecture effacé avec le
contact ou le groupe ; alerte de changement de clé et avertissements toujours visibles.
Tests prévus : `DesignTest` (navigation, non lus, recherche, bouton Envoyer, alerte de clé, numéro entier, QR noir sur
blanc, contrastes, police à 200 %, petit écran, tablette), `ScreensTest` (images de chaque écran).

Fait : tout ce qui est prévu ci-dessus. En plus, vu sur les images et corrigé avec un test : saisie poussée hors de l'écran à
200 % ; avertissement de batterie périmé au retour dans l'app ; coche affichée pour un contact non vérifié et sur l'alerte de
clé changée ; indications de champs coupées.

Vérifications (2026-12-23) :
- Rust (aucune ligne changée) : build 0 avertissement, clippy, fmt, semgrep, `cargo audit`, `cargo deny` ; 587 tests, 0 échec,
  0 ignoré.
- Android : 160 tests, dont `DesignTest` (15) et `ScreensTest` (56 images × 5 configurations) ; lint et audit de l'APK de release.
- Dix-sept défauts volontaires : seize font échouer un test. Le dix-septième (cadre sombre autour du QR) ne gêne pas la
  lecture : la marge blanche fait partie de l'image.
- Compilés, non joués : les étapes d'émulateur (`Steps.kt`).
- Non vérifié sur un vrai appareil : lecture par TalkBack, clavier, caméra, encoches et navigation par gestes, fluidité.

## Disposition d'après l'image (branche `claude/design`)
Statut : FAIT (vérifié en local ; CI et émulateur à faire)
Plan :
- **Existe déjà** : tous les écrans et toutes les fonctions.
- **Manque** : la disposition de l'image, reçue le 2026-12-23.
- **Proposition** : Kotlin et ressources seulement ; corriger la disposition, lister le reste sans y toucher.
Risques sécurité : avertissement caché par un bouton fixe ; chiffres du numéro coupés ou mal ordonnés ; phrase de passe copiée
entre deux étapes ; appui long sur une photo qui l'ouvrirait.
Tests prévus : bouton en bas, avancement, douze cases, trombone et heure, contacts et réglages (`DesignTest`), 56 images × 5.

Résultat : 587 tests Rust et 166 tests Android passent, 0 avertissement, audit, deny et semgrep propres, APK conforme. Six nouveaux
tests de disposition, vus en échec avant le code. 56 images dans cinq formats relues.

## Étude « horloge et coche » (docs/studies/HORLOGE_COCHE.md)
Statut : à valider par le propriétaire ; aucun code.

## Message envoyé perdu, RT-38 (branche `claude/corrections-envoi`)
Statut : FAIT (vérifié en local ; CI, émulateur et téléphone à faire)
Plan :
- **Existe déjà** : file d'envoi du cœur (`unsent`) avec reprise ; le facteur sait si son écriture a réussi (RT-37).
- **Manque** : la réponse du facteur ne tient pas compte de l'écriture ; l'historique et la file d'envoi ne sont pas écrits
  ensemble ; les photos de groupe n'ont pas de file d'envoi.
- **Proposition** : enregistrer d'abord, confier ensuite, ne lâcher la copie qu'après l'écriture du facteur.
Risques sécurité : réutiliser un numéro d'envoi libsignal (le message est chiffré une seule fois, puis représenté tel quel) ;
doublon chez le contact ; file sans borne ; ancien coffre illisible.
Tests prévus : facteur tué après un échec d'écriture (texte, photo, groupe), réponse perdue, file bornée, ancien coffre, avis.
Résultat : 597 tests Rust et 168 tests Android passent, 0 avertissement, audit, deny et semgrep propres, APK conforme. Les essais
échouent sans la correction. Fuzzing de 310 s sur l'état du coffre (83 756 essais, cible refaite : voir DECISIONS) et sur l'état du
facteur (234 351 essais). Restes : docs/REDTEAM.md, RT-38.

## Corrections d'envoi, suite (branche `claude/corrections-envoi`)
Statut : A, B, C FAITS (vérifié en local ; CI, émulateur et téléphone à faire) ; D : proposition à valider
Plan :
- **A, RT-39** : texte de groupe hors ligne enregistré puis déposé, comme RT-38 ; plus d'erreur trompeuse ; borne franche.
- **B** : seul le scan vérifie ; une phrase le dit à l'écran.
- **C, RT-40** (L4) : la file remplacée reste notée jusqu'à la fin de la reprise. Pas de changement de protocole.
- **D, RT-41** : vérifier ce que devient un message expiré ou supprimé qui attend ; proposition, sans code.
Risques sécurité : doublon ; texte accepté puis jeté ; file abandonnée gardée après la suppression d'un contact ; ancien coffre illisible.
Tests prévus : hors ligne, réponse perdue, borne ; facteur arrêté à trois moments, application tuée ou non ; coffres 13 et 14 ; écran.
Résultat : 603 tests Rust et 169 tests Android passent, 0 avertissement, audit, deny et semgrep propres, APK conforme. Les essais de
RT-39 (hors ligne, borne), de RT-40 (facteur arrêté) et de l'écran ont été vus en échec avant. Fuzzing de 311 s sur l'état du coffre, avec une
file remplacée (75 963 essais, aucun défaut). Premier passage refusé par clippy (conversion dans un test), corrigé, boucle refaite.
D : 18 cas essayés, règle non tenue pour un message expiré ou supprimé : docs/studies/MESSAGE_FINI_EN_ATTENTE.md, attend une décision.
D, version 2 (2026-12-23, étude seule) : durée à l'écran et limite de départ séparées ; pertes calculées et vérifiées sur le vrai facteur avec une
horloge simulée (essai temporaire, non gardé) ; limites par rythme et nombre de blocs. À coder avec l'horloge et la coche, après les essais.
