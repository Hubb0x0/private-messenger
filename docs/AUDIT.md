# Audit interne et risques restants

Document mis à jour à chaque revue de phase. Il ne remplace **pas** un audit externe, obligatoire avant
toute diffusion publique.

**Plate-forme : Android uniquement** depuis le 2026-12-18 (décision du propriétaire, DECISIONS « Abandon
d'iOS ») ; système recommandé : GrapheneOS. Les revues de phase antérieures mentionnent l'application
iOS : elles sont conservées telles quelles comme historique ; l'état courant est celui des tableaux
ci-dessous et de la section « Abandon d'iOS ».

## État des protections

| Protection (THREAT_MODEL) | État |
|---|---|
| Chiffrement de bout en bout 1-à-1 (libsignal PQXDH + Double Ratchet) | **implémenté** (tâche 4), état persistant dans le coffre (tâche 19) |
| Groupes (MLS) | **implémenté** dans le cœur et la liaison (tâche 18), magasin d'état durci (tâche 25) ; écrans Android (partie 4 du plan de travail) : texte seulement ; boîtes de groupe renouvelables (partie 4, point 8) |
| Vérification des clés, alerte de changement | **implémenté** (tâche 6), affiché dans l'application Android (tâche 20) |
| Format de message de taille fixe | **implémenté** (tâche 5) |
| Files anonymes par contact, invitations à usage unique, chiffrement de file | **implémenté** (tâches 7, 8), testé de bout en bout sur TCP local (tâche 10) |
| Anti-spam anonyme | **implémenté** : preuve de travail (tâche 9), à usage unique (red team RT-01) ; difficulté adaptative 20/21/22 bits, 256 dépôts par file et par heure, partage équitable au-dessus de 80 % (RT-06 corrigé : remplir un relais coûte ×14 ; toujours possible avec une carte graphique) |
| Tor (client Arti, relais en service onion), padding, bruit de trafic | **implémenté** (tâches 11–13), testé sur le vrai réseau Tor en CI (tâche 14) ; corrélation des dépôts par un relais qui héberge les deux files : **écartée en Discret et Équilibré** par le rythme du facteur (RT-15 corrigé, simulation au niveau du hasard en une semaine) ; mode Rapide et groupes toujours reliables (signalé dans l'application) |
| Stockage local chiffré (SQLCipher, Argon2id + secret d'appareil) | **implémenté** (tâche 3) ; secret d'appareil en keystore matériel Android (StrongBox / TEE, tâche 20), non vérifié sur appareil réel. (L'ancienne mention « Secure Enclave, compilé en CI macOS » était inexacte : le job iOS n'a jamais réussi ; iOS est abandonné.) |
| Notifications | **implémenté** : connexion persistante optionnelle (Android, tâche 21) ; réveils groupés UnifiedPush via relais de réveil séparé, désactivés par défaut (tâches 21/22 bis) |
| Builds reproductibles, mises à jour signées | **implémenté** : relais et APK non signé reproductibles, vérifiés en CI (tâche 23) ; `pm-release` et journal de transparence signé et chaîné (tâche 24). Image Docker non reproductible (documenté) ; clé de release à générer hors ligne par le propriétaire |
| Garde-fous de développement (lints, audit des dépendances, semgrep, CI) | **en place** (tâche 1) ; dépendances Android contre OSV (tâche 25) ; aucun code tiers vendu ; aucun service Google (semgrep, étape CI sur l'arbre de l'APK, test Robolectric) |

## Règles anti-compromission (CLAUDE.md §1 bis) — état

| Règle | Application dans le code | Vérification |
|---|---|---|
| A1 types secrets | modules `pm_core::secrets`, `pm_proto::secrets` ; ni `Debug`/`Display`/`Serialize`, `ZeroizeOnDrop`, aucun accesseur public d'octets | `core/tests/secrets.rs`, `proto/tests/secrets.rs` (assertions **à la compilation**) |
| A2 seules des clés publiques sortent | `PublicKeyBundle` ; `Client::prekey_bundle` ne rend que lui | `public_key_bundle_never_contains_the_identity_private_key` ; `no_secret_ever_reaches_the_relay` |
| A3 liste fermée, version stricte | décodeurs stricts `AppMessage`, `Handshake` ; rejet silencieux | `unknown_or_malformed_messages_are_dropped_without_response` (unitaire, `messenger/tests.rs`) ; fuzzing |
| A4 aucune commande à distance | `Messenger::process` : seuls événements locaux et 3 étapes de poignée de main | `incoming_messages_never_trigger_relay_actions` ; `forged_and_replayed_traffic_triggers_nothing` |
| B5 ratchet, jamais de clé statique | libsignal Double Ratchet (1-à-1) ; MLS en Phase 4 | tests de session (tâche 4) ; groupes : tâche 18 |
| B6 clés usagées effacées | `prekeys.rs` (enregistrements `Zeroizing`, suppression à la consommation) ; clés de message : libsignal | `consumed_prekeys_are_erased`, `message_keys_are_erased_after_decryption`, `invitation_prekeys_are_erased_when_used_or_expired` |
| B7 pré-clés signées renouvelées | une pré-clé signée par invitation, effacée à l'usage ou à l'expiration (≤ 7 jours) ; balayage à chaque relève et au chargement (partie 4) | `discarded_bundle_is_erased`, `invitation_prekeys_are_erased_when_used_or_expired` |
| B8 trafic enregistré | PQXDH (ML-KEM) ; voir THREAT_MODEL A8 | `stealing_current_state_does_not_reveal_past_messages` |
| C9 changement de clé bloque l'envoi | `Client::encrypt` refuse tant qu'un changement est en attente ; événement `IdentityChanged` | `sending_is_blocked_until_identity_change_is_accepted` ; `identity_change_via_incoming_message_is_refused` ; `rt09_a_genuine_identity_change_on_a_live_bundle_is_still_reported` |
| C10 groupes MLS uniquement | `pm_core::group` (OpenMLS), aucune clé de groupe distribuée | tests de groupe de la tâche 18 |
| C11 empreinte dans l'invitation | invitation v2 ; décodage et `accept_invitation` vérifient | `invitation_with_foreign_identity_fingerprint_is_refused` ; fuzzing `invitation` |
| D12 aucun code dynamique | aucun chargement dynamique dans le code | règle semgrep `.semgrep/dynamic-code.yml` en CI (avec fixtures) |
| D13 pas de canal de mise à jour propre | aucun code de mise à jour ; aucun réseau hors du cœur dans les applications | règle semgrep `android.yml` (aucun réseau depuis Kotlin) ; `only_the_network_and_camera_permissions_are_requested` (aucune permission d'installation de paquets) ; le journal de transparence n'est lu par aucune application (tâche 24) |
| D14 clés de release hors ligne, journal | `pm-release` : clé générée hors ligne, journal signé et chaîné ; builds reproductibles (tâche 23) | `release/tests/{log,cli}.rs` (falsification, réécriture, version absente, artefact piégé) ; job CI `reproducible` ; fuzzing `release_log` |
| E15 aucun destinataire caché | un seul dépôt par message, dans la file du destinataire | `each_message_reaches_only_its_recipient` |
| E16 relais interchangeables | adresse de relais choisie par l'utilisateur ; relais auto-hébergeable (Docker + service onion) | test e2e à deux relais (tâche 10) ; via Tor sur deux relais de déploiements différents (tâche 14) |
| F17 correctif de sécurité de l'OS | avertissement Android (`SECURITY_PATCH` > 90 jours) ; GrapheneOS recommandé (README, THREAT_MODEL) | `UnitTest.kt` |
| F18 aucun identifiant d'appareil au relais | commandes limitées à des identifiants de file et clés jetables | `relay_never_receives_a_device_identifier` |
| F19 README honnête | section protège / ne protège pas | `tests/tests/readme.rs` |

## Audit des phases 1 et 2 contre les règles A, B, C et E (2026-12-18)

Écarts trouvés et corrigés (un test par correction, voir tableau ci-dessus) :
1. **A1** — `AuthKey::secret_bytes()` était public (export des octets de la clé d'authentification) :
   supprimé. `QueueKey::as_bytes()`, `QueueKey::from_bytes`, `Store::identity_key_pair()` (qui rendait la
   paire libsignal, clé privée comprise) : remplacés par des accesseurs internes et le type `Identity`.
   Les types secrets avaient un `Debug` masqué : supprimé (plus aucun `Debug`).
2. **A1** — la phrase de passe circulait en `&[u8]` : type `Passphrase` (borné, effacé).
3. **A1** — `random_auth` laissait une copie de la graine Ed25519 sur la pile : graine en `Zeroizing`,
   effacée par `AuthKey::from_seed`.
4. **A2** — le bundle libsignal circulait sous forme brute dans l'invitation : type `PublicKeyBundle`.
5. **B6/B7** — les magasins libsignal en mémoire ne supprimaient ni les pré-clés signées ni les pré-clés
   Kyber, et une invitation expirée laissait ses pré-clés privées en mémoire : magasins effaçables.
6. **C9** — un changement de clé en attente n'empêchait pas d'envoyer (vers l'ancienne session) : bloqué.
7. **C11** — l'invitation ne portait pas d'empreinte d'identité : invitation v2.

Conformes sans correction : A3, A4 (décodeurs stricts, rejet silencieux, seules 3 étapes de protocole) ;
B5 ; E15, E16 ; aucune clé statique ne chiffre de message (la clé de file ajoute une couche, le contenu
reste chiffré par le ratchet).

Limites restantes (à traiter, non bloquantes pour un prototype) :
- libsignal désérialise les enregistrements de pré-clés et garde les sessions et la clé d'identité dans
  des structures qu'il n'efface pas ; les sessions ne sont pas encore persistées dans le coffre (« en
  base » : sans objet tant que la persistance n'existe pas ; à tester lors de son ajout).
- La clé de file est un secret transmis au contact par l'invitation (décision du 2026-12-18) : une
  interception du lien avant le contact n'est détectée que par le numéro de sécurité.

## Tâche 10 bis — test « relais hostile » (2026-12-18)

`core/tests/hostile_relay.rs` : un relais simulé, bâti sur le vrai état de relais, enregistre l'intégralité
du trafic (octets bruts des blocs et blobs), puis :

| Attaque | Résultat vérifié |
|---|---|
| Lecture de tout ce que les clients envoient | aucun des secrets suivants dans aucun bloc : clé privée d'identité, phrase de passe, secret d'appareil, clé de file de l'invitation, textes clairs |
| Blobs forgés (aléatoires, nuls, altérés) — seule forme possible d'une « demande de clé » | aucun événement, seule commande émise : `RECV` (qui porte l'acquittement du blob précédent) |
| Rejeu intégral du trafic enregistré (poignée de main comprise) | aucun événement, aucune action ; la conversation continue normalement |
| Réponses incohérentes (`HELLO`, `IDS`, `ERR` à un `RECV`) | relève interrompue, aucune commande |
| Substitution de la clé d'un contact (lien d'invitation intercepté, usage unique contourné par le relais) | message écarté sans fausse alerte ni blocage (il vise des pré-clés effacées, il ne peut ouvrir aucune session ; red team RT-09) ; la conversation continue dans les deux sens. Un vrai changement d'identité (bundle encore valide) lève toujours l'alerte et bloque l'envoi (C9) |
| Vol de l'état courant complet de l'appareil + rejeu de tout le trafic enregistré | aucun message passé relu (confidentialité persistante) ; aucune pré-clé restante |

Vérification que les tests détectent une régression (mutations temporaires, non commitées) : suppression du
blocage C9 → `sending_is_blocked_until_identity_change_is_accepted` échoue ; suppression de l'effacement de la pré-clé
signée → `invitation_prekeys_are_erased_when_used_or_expired` échoue.

Ajout issu de la tâche : événement local `IdentityChanged` (avant, un changement de clé reçu n'était visible
qu'en interrogeant `Client::identity_changed`).

Limites du test : le relais simulé ne voit que ce qui passe par `RelayLink` (le transport Tor est testé en
tâche 11) ; le « vol » porte sur l'état en mémoire (la persistance des sessions n'existe pas encore).

## Revue de phase 0 — Fondations (2026-12-17)

**Livré** : workspace Rust sans dépendance, lints stricts, politique de dépendances (`deny.toml`), règles
semgrep testées, CI GitHub Actions (fmt, clippy, build, test, audit, deny, semgrep), modèle de menace v0,
protocole v0, politique de divulgation.

**Résultats** : tous les contrôles au vert (voir `PROGRESS.md`).

**Risques restants / points d'attention**
1. Le protocole v0 est une **conception non revue par un tiers** ; plusieurs valeurs sont provisoires
   (`docs/PROTOCOL.md` §13).
2. Dépendances majeures à venir (libsignal via git, Arti, OpenMLS) : surface importante, versions multiples
   probables ; chaque ajout sera évalué (licence, advisories, maintenance).
3. La règle semgrep `no-unwrap-expect-in-production` repose sur la convention « tests dans `mod tests` » ;
   clippy (`unwrap_used`, `expect_used`) reste la protection principale.
4. Une exemption semgrep ciblée existe (`args-os`, `relay/src/main.rs`), justifiée dans `DECISIONS.md`.
5. Le signalement privé de vulnérabilités GitHub doit être activé dans les réglages du dépôt (action du
   propriétaire).

## Revue de phase 1 — Cœur crypto sans réseau (2026-12-17)

**Livré** : coffre local chiffré à deux facteurs, identité libsignal, sessions PQXDH + Double Ratchet,
format de message strict de taille fixe, numéro de sécurité, vérification par QR et alerte de changement de
clé. 4 cibles de fuzzing (`vault_params`, `session_wire`, `app_message`, `scanned_fingerprint`), chacune
lancée ≥ 5 minutes sans crash.

**Résultats** : tous les contrôles au vert (voir `PROGRESS.md`), CI GitHub verte.

**Risques restants / points d'attention**
1. **Sessions en mémoire** : l'état libsignal (sessions, pré-clés, identités des contacts) et l'état de
   confiance ne sont pas encore persistés dans le coffre ; un redémarrage perd les conversations. À traiter
   en Phase 2 (implémentation des traits de magasin libsignal sur SQLCipher).
2. **Secret d'appareil** : fourni par l'appelant ; tant que le keystore matériel n'est pas intégré
   (Phase 5), la protection contre le vol d'appareil repose sur la seule phrase de passe.
3. **Pré-clés** : un bundle par invitation ; pas encore de nettoyage des pré-clés inutilisées ni de
   rotation de la pré-clé signée (à prévoir avec l'expiration des invitations, tâche 8).
4. **Effacement mémoire** : nos types sensibles sont effacés (`zeroize`) ; l'effacement interne des clés
   libsignal et du texte clair renvoyé (`Vec<u8>`) dépend de libsignal et de l'appelant.
5. **Messages PreKey** : une fois la session établie, les champs d'établissement d'un message PreKey ne sont
   pas authentifiés par le destinataire (comportement de libsignal, sans impact sur l'authenticité du texte ;
   voir DECISIONS.md, tâche 4).
6. **Dépendance git** à libsignal (tag figé) ; exception `RUSTSEC-2026-0173` (macro de compilation) à
   réévaluer à chaque mise à jour.

## Revue de phase 2 — Relais et files (2026-12-18)

**Livré** : relais (`pm-relay`, binaire + Docker, sans journal, en mémoire, TTL ≤ 14 jours, quotas),
protocole de blocs de 16 Kio (`pm-proto`), chiffrement de file XChaCha20-Poly1305, invitations à usage
unique (QR / lien, 7 jours), poignée de main à trois messages, deux files par contact, preuve de travail
anti-spam, crate de test `pm-e2e` (2 clients aux coffres SQLCipher réels + vrais serveurs relais sur TCP
local). Fuzzing : `blocks`, `relay_state`, `invitation`, `handshake`, `queue_blob`, ≥ 5 minutes chacune
sans plantage.

**Résultats** : 102 tests, tous les contrôles au vert (voir `PROGRESS.md`), CI GitHub verte.

**Risques restants / points d'attention**
1. **Aucun transport anonyme encore** : les tests e2e passent par TCP direct (`pm-e2e::TcpLink`, crate de
   test jamais livrée). L'application ne doit être connectée qu'au transport Tor (Phase 3).
2. **Persistance** : *corrigé en tâche 19* — tout l'état est enregistré dans le coffre chiffré
   (instantané avec empreinte, relu strictement). Avant : sessions libsignal, contacts, clés de file et
   état de confiance étaient en mémoire ; un redémarrage du client perdait les conversations. Le relais aussi est en mémoire (choix assumé) :
   un redémarrage perd **toutes les files**, pas seulement les blobs en attente (correction de la red team,
   constat RT-13) : chaque conversation hébergée sur ce relais est rompue et doit être rétablie par une
   nouvelle invitation. Le client le signale désormais (`Event::QueueLost`) au lieu de croire la file vide,
   et rétablit seul la file quand celle du contact est sur un autre relais qui a tenu (`Handshake::Move`,
   `Event::QueueRestored`).
3. **Effacement des clés à la suppression d'un contact** : *corrigé en tâche 17* — magasins propres
   (`pm_core::contact_keys`) : sessions sérialisées dans des tampons `Zeroizing` (écrasées à chaque pas du
   ratchet et à la suppression), clé d'identité du contact réellement supprimée (test unitaire). Reste :
   copies transitoires désérialisées par libsignal le temps d'une opération ; persistance à faire.
4. **Reprise de la poignée de main** : une coupure réseau au milieu d'une étape la laisse inachevée
   (l'invitation expire) ; logique de reprise à ajouter avec le transport réel.
5. **Déni de service** : la preuve de travail (20 bits ≈ 50 ms) renchérit le spam sans empêcher un
   adversaire riche en calcul de saturer le quota de files d'un relais (PROTOCOL §13, question 6).
6. **Métadonnées côté relais** : moment des relevés, enchaînement « dépôt non signé puis `KEY` » sur une
   file neuve (mise en relation), volume par file. Atténuations prévues en Phase 3 (circuits Tor distincts
   par file, décalages aléatoires, bruit de trafic) ; voir le tableau de `THREAT_MODEL.md`.
7. **Pré-clés** : celles des invitations expirées ne sont pas supprimées (magasins en mémoire) ; rotation
   de la pré-clé signée toujours à faire.
8. **Homme du milieu à l'ajout de contact** : quiconque intercepte l'invitation peut l'utiliser en premier ;
   seule la comparaison des numéros de sécurité le détecte. L'interface (Phase 5) devra inciter fortement à
   la vérification, et le QR en personne reste le mode recommandé.

## Revue de phase 3 — Transport anonyme (2026-12-18)

**Livré** : transport `pm-transport` (client Arti embarqué, uniquement des adresses `.onion`, un circuit
isolé par connexion, une connexion par file, aucun journal) ; relais déployable en service onion
(`relay/compose.yml` : relais sans port publié sur un réseau interne, conteneur Tor durci) avec script de
vérification du déploiement ; uniformité des blocs vérifiée au niveau des octets du flux ; bruit de trafic
(messages factices chiffrés, délais de Poisson, trois niveaux, désactivé par défaut) ; test de bout en bout
complet sur le **vrai réseau Tor** en CI, à travers deux relais onion de déploiements différents.

**Défaut trouvé grâce au test réel** : la session de blocs ne vidait pas le flux (`flush`) ; en TCP cela
passait, avec Arti la dernière cellule partielle restait en attente et toute requête expirait. Corrigé,
avec un test de régression sur un flux tamponné.

**Risques restants / points d'attention**
1. **TLS du lien vers le garde Tor non post-quantique** (fournisseur `ring`, dérogation `#[allow(deprecated)]`
   limitée à une ligne, décision du propriétaire) ; à réexaminer en Phase 5 (`aws-lc-rs`). Les circuits Tor
   eux-mêmes ne sont pas post-quantiques ; les messages le sont (PQXDH).
2. **Hébergement du service onion par Tor C** (Debian) : un démon et une image de plus, mis à jour par
   reconstruction de l'image ; Arti à réévaluer pour l'hébergement.
3. **Bruit désactivé par défaut** : sans lui, un relais commun aux deux interlocuteurs peut relier dépôt et
   relève par leurs instants ; avec lui, le volume total par file reste visible (PROTOCOL §5.1, §13 q. 5).
4. **Empreinte de trafic** : un observateur réseau voit l'usage de Tor ; les ponts (bridges, transports
   enfichables) ne sont pas encore proposés.
5. **Clé du service onion** : sa copie permet d'usurper l'adresse d'un relais (au pire un relais
   malveillant, cas A1 déjà couvert) ; sa perte oblige à réinviter les contacts.
6. **Dépendances** : Arti ajoute environ 350 crates ; exceptions d'advisories analysées dans
   `DECISIONS.md` / `deny.toml`, à revoir à chaque mise à jour.
7. **Restent de la phase 2** : persistance des sessions et contacts (points 2, 3, 7), reprise d'une
   poignée de main interrompue (point 4), déni de service par calcul (point 5).

## Revue de phase 4 — Fonctionnalités de messagerie (2026-12-18)

**Livré** : pièces jointes chiffrées en blocs indiscernables des messages, nettoyage des métadonnées
JPEG/PNG par liste blanche (tâche 15) ; messages éphémères par conversation, échéance portée par le
message et effacement du coffre sur les deux appareils (tâche 16) ; expiration des contacts inactifs
(avertissement puis destruction des clés et des files) et classe d'inactivité des files sur le relais
(tâche 17) ; groupes OpenMLS en suite hybride ML-KEM-768 + X25519, consentement par key package,
boîtes de groupe par membre, administrateur unique (tâche 18). 181 tests, 0 ignoré ; cibles de fuzzing
`group_frames` ajoutée, `app_message` relancée.

**Contrôles effectués** : CI verte à chaque tâche (un échec intermittent du job Tor réel en tâche 16 :
relais injoignable après 968 s ; relance verte sans changement de code, même code vert en tâche 17) ;
tests adverses : commit de groupe forgé par un membre ignoré, ancien membre complice du relais incapable
de lire la nouvelle époque, destinataires d'un message de groupe = feuilles de l'arbre MLS.

**Risques restants / points d'attention**
1. **Persistance** : l'état du `Messenger` (sessions, contacts, groupes MLS, réglages) est toujours en
   mémoire ; l'état OpenMLS (`MemoryStorage`) n'est pas effacé par `zeroize`. Priorité de la Phase 5.
2. **Groupes** : pas de mises à jour périodiques des feuilles (la récupération après compromission passe
   par un commit de l'administrateur) ; administrateur unique non transférable ; départ non notifié ; un
   ancien membre garde les cartes et peut remplir les boîtes de blobs rejetés jusqu'à leur rotation ;
   plusieurs boîtes d'un même groupe sur un relais trahissent leur lien par la simultanéité des dépôts.
3. **Dépendances MLS** : suite post-quantique issue d'un brouillon IETF (versions figées) ; exceptions
   RUSTSEC-2026-0330/0331/0620 justifiées dans `DECISIONS.md`, à revoir à chaque mise à jour d'openmls.
4. **Éphémère et expiration** reposent sur l'horloge locale et sur l'honnêteté du client du contact
   (`THREAT_MODEL.md`) ; mémoire flash : anciennes pages chiffrées possibles.
5. **Restent des phases précédentes** : reprise d'une poignée de main interrompue, rotation de la pré-clé
   signée, déni de service par calcul, TLS non post-quantique vers le garde Tor (aws-lc-rs, Phase 5).

## Revue de phase 5 — Applications (2026-12-18)

**Livré** : persistance de tout l'état du `Messenger` dans le coffre SQLCipher (instantané versionné,
schéma v4) et liaisons UniFFI Kotlin/Swift avec erreurs sans détail (tâche 19) ; application Android
Compose complète, clavier incognito, `FLAG_SECURE`, aucune sauvegarde, secret d'appareil en keystore
matériel, avertissement de correctif ancien (tâche 20) ; connexion persistante optionnelle avec
notifications sans contenu (tâche 21) ; application iOS SwiftUI avec le même modèle, Secure Enclave,
cache d'écran, claviers tiers refusés (tâche 22). 197 tests Rust, 6 `pm-ffi`, 21 Android (Robolectric),
9 Swift, 0 ignoré ; règles semgrep Android et iOS.

**Contrôles effectués** : CI à chaque tâche (APK de release, tests Robolectric et lint ; scénario Kotlin
et paquet Swift contre le vrai cœur) ; dépendances Gradle vérifiées par empreinte (test de
falsification fait : build refusé) ; un test Swift a trouvé un écart de la liaison (coffre absent →
`NotFound`), corrigé.

**Réexamen demandé : `ring` → `aws-lc-rs` (dérogation de la tâche 11)**. Constat :
- l'enjeu est le seul TLS entre le client et le garde Tor ; la cryptographie des circuits Tor (ntor v3)
  n'est pas post-quantique non plus, donc un échange TLS hybride ne protège pas les circuits contre un
  adversaire qui enregistre tout ; le contenu reste protégé par PQXDH/MLS hybride de bout en bout ;
- `aws-lc-rs` ajoute une bibliothèque C/assembleur volumineuse (CMake, compilation croisée Android et
  iOS), une licence supplémentaire (OpenSSL/ISC) à valider par `cargo deny`, et un second fournisseur
  cryptographique dans le binaire ;
- **recommandation : garder `ring`** (dérogation d'une ligne inchangée) jusqu'à ce qu'Arti propose des
  circuits post-quantiques, puis réévaluer. Décision laissée au propriétaire (règle 10) ; rien n'a été
  changé.

**Risques restants / points d'attention**
1. **Rien n'a tourné sur un vrai appareil** : APK testé sous Robolectric uniquement (pas de KVM ici) ;
   vues iOS, Secure Enclave et caméra jamais compilées (job CI macOS manuel, non lancé : coût).
   À valider sur appareil avant toute diffusion.
2. **Notifications** : UnifiedPush (Android) et réveils APNs (iOS) non implémentés, question ouverte
   (DECISIONS, tâche 21). Sans eux : connexion persistante sur Android, rien en arrière-plan sur iOS.
3. ~~Mode connecté en arrière-plan : coffre ouvert pendant le verrouillage de l'interface.~~ Remplacé
   (2026-12-19) par le facteur, processus séparé sans coffre (DECISIONS, « Facteur »).
4. **Interface incomplète** : pas d'écran de groupes (cœur et liaison prêts), pas d'export de
   sauvegarde chiffrée (§5.6), un seul relais par invitation.
5. **Dépendances Android** : vérifiées par empreinte mais pas encore contrôlées contre une base de
   vulnérabilités (OSV) : prévu en tâche 25. Captures d'écran non bloquables sur iOS (cache seulement).
6. **État OpenMLS** : stockage en mémoire qui peut paniquer sur données corrompues (instantané
   authentifié par le coffre, mais à durcir) ; campagne de fuzzing longue en tâche 25.
7. **Restent des phases précédentes** : reprise d'une poignée de main interrompue, rotation de la
   pré-clé signée, déni de service par calcul ; points 2–4 de la revue de phase 4 (groupes, horloge).

## Réveils groupés — notifications, option (c) (2026-12-18)

**Livré** (désactivé par défaut) : relais de réveil séparé `pm-wake`, commandes de réveil refusées par
le relais de messages, adresse de réveil partagée par session chiffrée, réveil = relève ordinaire (A4),
délai aléatoire, regroupement, plafond horaire, réveils factices, rotation ; connecteur UnifiedPush
Android et réveils APNs iOS avec écran d'explication. Tests à chaque niveau (proto, relais, `pm-wake`,
cœur, FFI, bout en bout TCP, Android, Swift) ; fuzz `wake_state`, `blocks`, `app_message`, `snapshot`
(331 s chacun, aucun plantage).

**Risques restants**
1. **Corrélation dépôt → réveil** par un adversaire qui voit le relais de messages et le service de push
   (ou le relais de réveil) : atténuée (relais distincts imposés, délai, regroupement, factices), pas
   éliminée ; c'est pourquoi l'option est désactivée par défaut et expliquée à l'activation.
2. **Groupes** : aucun réveil pour un message de groupe (relève de secours, ouverture, connexion
   persistante).
3. **iOS** : réveil sans effet téléphone verrouillé (protection de données « complète » conservée,
   décision du propriétaire attendue) ; relais APNs nécessairement celui de l'éditeur du build iOS ;
   coffre ouvert dans l'application suspendue jusqu'au retour au premier plan (antérieur aux réveils).
4. **Ancien contact** : peut réveiller jusqu'au plafond horaire tant que l'adresse n'a pas été changée.
5. **Récepteur Android exporté sans permission** (imposé par UnifiedPush) : jeton, corps jamais lu,
   effet limité à une relève.
6. **Clair constant** des pushs UnifiedPush (octet `0x00`, exigence de RFC 8291 et de `ece`) : aucune
   information, mais écart à la lettre de « réveil vide » (voir DECISIONS).
7. **Non exécuté sur appareil réel** ni contre un vrai distributeur UnifiedPush ou APNs.


## Audit final — tâche 25 (2026-12-18)

**Campagne de fuzzing longue** (libFuzzer, 900 s par cible, `-rss_limit_mb=3072`) : **16 cibles, aucun
plantage** (code de sortie 0 pour chacune).

| Cible | Exécutions | Cible | Exécutions |
|---|---|---|---|
| core/app_message (types 1–14) | 13 194 487 | core/public_bundle | 111 864 325 |
| core/handshake | 14 608 720 | core/media | 68 538 138 |
| core/group_frames | 26 248 260 | core/queue_blob | 1 960 452 |
| core/invitation | 87 410 314 | core/scanned_fingerprint | 2 911 122 |
| core/session_wire | 1 112 934 | core/snapshot (v2) | 60 038 090 |
| core/vault_params | 360 071 357 | core/mls_storage | 465 397 |
| relay/blocks (avec réveils) | 5 036 600 | relay/relay_state | 97 493 |
| wake/wake_state | 122 777 | release/release_log | 5 845 452 |

Les cibles touchées après la première campagne (réveils, magasin OpenMLS, version d'instantané 2) ont
été relancées ; les chiffres ci-dessus sont ceux de la dernière exécution. Première campagne de
`app_message` et `snapshot` (avant les réveils) : 11 350 119 et 57 015 269 exécutions.

**Revue complète** (checklist CLAUDE.md §7, sur tout le dépôt) :
- aucune primitive cryptographique implémentée ; seules libsignal, OpenMLS, RustCrypto (XChaCha20-
  Poly1305, Argon2id, HKDF, P-256), `ring` (via rustls), `ece`/OpenSSL (RFC 8291) et SQLCipher ;
- aucun `unwrap`/`expect`/`panic`/indexation directe hors tests (lints `deny` sur tout le workspace) ;
  seules exceptions `allow` : la ligne du fournisseur `ring` (dérogation documentée), un
  `unreachable_patterns` de la liaison FFI et le module de test de `pm-release` ;
- aucune journalisation dans le code Rust, Kotlin ou Swift ; aucun réseau côté Kotlin/Swift (semgrep) ;
- toutes les entrées réseau bornées et décodées strictement (fuzzées ci-dessus) ;
- types secrets non sérialisables, effacés (`zeroize`), vérifiés à la compilation (A1) ;
- dépendances : `cargo audit` et `cargo deny` verts (exceptions justifiées dans `deny.toml` et
  DECISIONS) ; Android contre OSV (une vulnérabilité livrée trouvée et corrigée, Guava) ; copie corrigée
  de `sysinfo` vérifiée contre le crate officiel ;
- 257 tests Rust, 25 Android, 12 Swift (Linux), 0 ignoré ; Tor réel, builds reproductibles et
  journal de transparence vérifiés en CI.

**Corrections apportées pendant la tâche 25** : magasin OpenMLS qui paniquait sur un état corrompu et
gardait les clés après destruction (remplacé, bogue amont de `clear_proposal_queue` corrigé) ;
dépendance Android vulnérable (Guava) ; compilation iOS (`sysinfo` + version minimale iOS pour le code
C) ; garde contre la réinscription inutile d'un même jeton de push.

**Risques restants consolidés** (détails dans les revues de phase ci-dessus)
1. **Aucun audit externe** : obligatoire avant diffusion ; préparation dans `docs/EXTERNAL_AUDIT.md`.
2. **Rien n'a tourné sur un vrai téléphone** (Robolectric seulement). L'application iOS, qui n'avait
   jamais été compilée avec succès en CI, est abandonnée (Android uniquement).
3. **Métadonnées** : corrélation dépôt/relève sur un relais commun quand le bruit est désactivé (défaut) ;
   volume par file ; usage de Tor visible (pas de ponts) ; réveils (désactivés par défaut) corrélables
   par un adversaire qui voit relais et service de push.
4. **Groupes** : pas d'interface dans les applications ; pas de mise à jour périodique des feuilles ;
   administrateur unique ; aucun réveil de groupe ; suite post-quantique issue d'un brouillon IETF.
5. **Appareil** : le facteur (sans coffre) garde en mémoire et dans un fichier scellé par le keystore
   les clés des files et les blobs chiffrés : un téléphone saisi verrouillé permet de relever ou de
   déposer à la place de l'utilisateur jusqu'au renouvellement des files (THREAT_MODEL, « Facteur ») ;
   pas de redémarrage du facteur après un redémarrage du téléphone tant que l'app n'est pas ouverte ;
   tests Robolectric sur l'API 36 (Robolectric ne gère pas encore l'API 37 ciblée).
6. **Protocole** : pas de reprise d'une poignée de main interrompue ; preuve de travail fixe (déni de
   service par calcul) ; éphémère et expiration dépendants de l'horloge locale et de l'honnêteté du
   contact.
7. **Chaîne d'approvisionnement** : ~680 crates ; libsignal en dépendance git ; exceptions d'advisories
   à revoir à chaque mise à jour ; TLS vers le
   garde Tor non post-quantique (`ring`).
8. **Distribution** : clé de release à générer hors ligne par le propriétaire, aucune release publiée ;
   image Docker non reproductible ; export de sauvegarde chiffrée non implémenté.

## Abandon d'iOS — Android uniquement (2026-12-18)

**Décision du propriétaire** (DECISIONS « Abandon d'iOS ») : notifications forcément via Apple,
captures d'écran non bloquables, binaire re-signé par l'App Store donc non vérifiable. Code d'origine
conservé dans la branche `claude/ios-archive` (commit 3ad3ce3).

**Retiré** : dossier `ios/`, job CI macOS, liaisons et tests Swift, règles semgrep iOS, chemin APNs du
relais de réveil (types de cible 2 et 3 désormais refusés comme tout type inconnu, clé APNs et
configuration `[apns]` supprimées, HTTP/2 et JWT retirés), copie vendue de `sysinfo` et son correctif
(`sysinfo` revient du registre crates.io, inutile hors iOS), script `check-vendored.sh`.

**Android** : `targetSdk` et `compileSdk` 37 (Android 17), AGP 9.5.3, Gradle 9.6.0 ; changements de
comportement de l'API 37 passés en revue (aucun ne s'applique : pas de réseau local, bibliothèques
natives chargées depuis le dossier en lecture seule du système, pas de lancement d'activité en
arrière-plan). Aucun service Google : règle semgrep `no-google-services-android`, étape CI sur l'arbre
de dépendances de l'APK, test Robolectric `the_app_runs_without_any_google_service`.

**Risques**
1. **Robolectric 4.18.1 ne gère pas l'API 37** : les tests JVM tournent sur l'API 36 ; le comportement
   propre à l'API 37 n'est vérifié que par lint et le build ; à valider sur un vrai téléphone.
2. **Toujours rien sur appareil réel** (keystore matériel, caméra, Tor, UnifiedPush).
3. **AGP 9** : saut de version majeure de la chaîne d'outils ; dépendances revérifiées par empreinte
   (`verification-metadata.xml` régénéré, 455 composants) et contre OSV (aucune vulnérabilité livrée).

## Campagne red team interne (2026-12-19)

Détail, scénarios, mesures et tests : `docs/REDTEAM.md`. 19 constats à cette date (21 aujourd'hui).

| Gravité | Corrigés | Ouverts |
|---|---|---|
| critique | — | — |
| haute | RT-01 (rejeu de la preuve de travail), RT-06 (quotas globaux, coût ×14), RT-18 (forme des relèves : deux échanges par relève, toujours ; protocole v2) | RT-15 en mode Rapide et pour les groupes (risque accepté par le propriétaire, signalé) ; RT-17 (coupures réseau simultanées : atténué par les sens séparés, le renouvellement quotidien décalé et les leurres en option ; reste entier avec un seul relais ou des relais de connivence) |
| moyenne | RT-03, RT-04, RT-05, RT-08, RT-09, RT-10, RT-11, RT-12, RT-13, RT-16, RT-19 | — (RT-13 : pas de rétablissement si les deux sens sont sur le même relais) |
| basse | RT-02, RT-07 | RT-14 (retour en arrière du coffre) |

Outils ajoutés : cargo-mutants (survivants du code de sécurité couverts par des tests), fuzzing avec
AddressSanitizer et cibles structurées (`arbitrary`), proptest (10 propriétés), cargo-geiger (inventaire
et zones à risque), analyse statique de l'APK et inventaire du code exécuté à la compilation (les deux
en CI). Revue indépendante par un relecteur sans historique : 11 points, tous rattachés à un constat ;
6 n'avaient pas été vus par nous (RT-09, RT-10, RT-11, RT-12, RT-13, RT-16).

**Risques restants ajoutés par la campagne**
1. RT-15 corrigé en Discret et Équilibré ; Rapide et groupes restent reliables (choix du propriétaire).
   RT-17 : une coupure réseau arrête toutes les files d'un appareil ensemble. Atténué : sens séparés
   et renouvellement quotidien décalé (aucune conversation reliée par un relais seul avec deux relais,
   regroupement par appareil ≈ 0,5 par jour, ≈ 0,05 avec les leurres) ; un utilisateur à un seul relais
   reste exposé (≈ un tiers des conversations reliées) et en est averti.
   RT-06 corrigé ; reste le remplissage par un attaquant équipé d'une carte
   graphique (jetons anonymes : travail futur) et la mesure du plafond de 22 bits sur téléphone.
2. Code C compilé et exposé au réseau non couvert par nos outils Rust : zstd/lzma (annuaire Tor), ring.
3. Pas de compteur monotone pour le coffre (RT-14) ; tombstones et swap du système hors de notre contrôle.

## Audit de fin du plan de travail, parties 1 à 6 (2026-12-20)

Fin du « plan de travail complet » (parties 1 à 6). Aucune version n'est gelée : le propriétaire a
reporté l'étiquette après ses décisions et après des essais sur émulateurs. Cette section dit où en
est la branche `main` ; le document destiné aux auditeurs est `docs/EXTERNAL_AUDIT.md`.

### Ce que le code contient de plus que l'audit final de la tâche 25

| Partie | Contenu | Vérification |
|---|---|---|
| Red team et suites | 20 constats (`docs/REDTEAM.md`) ; facteur en processus séparé sans coffre ; modes Discret / Équilibré / Rapide ; protocole relais v2 ; preuve de travail adaptative | tests `redteam/`, simulations RT-15 et RT-17, fuzzing |
| 1 | RT-17 atténué (relais par sens, renouvellement quotidien décalé, leurres en option) ; coût en données réduit | simulations, tests du facteur |
| 2 | Relais installable depuis un téléphone (`scripts/relay-host-setup.sh`, `docs/RELAY_DEPLOY.md`) | installé par cloud-init dans la tâche CI « Tor réel », puis sauvegardé, détruit et réinstallé ; **jamais lancé chez un vrai hébergeur** |
| 3 | Règle « aucun appel » ; photos et messages vocaux décodés dans un processus isolé ; vue unique ; liens sans aperçu | audit de l'APK en CI, tests Robolectric ; isolation réelle **à vérifier sur appareil** |
| 4 | Groupes à l'écran ; reprise de poignée de main ; B7 ; boîtes de groupe renouvelables | tests du cœur, fuzzing des nouveaux formats |
| 5 | Avertissement clavier tiers et services d'accessibilité ; français et anglais ; accessibilité ; documents de reconstruction, distribution, maintenance, liste du propriétaire | tests Robolectric ; documents non exécutables ici (F-Droid, `apksigcopier`) |

### Règles §1 et §1 bis

Le tableau « Règles anti-compromission » ci-dessus reste exact ; aucune règle n'a d'exception connue.
Ajouts depuis la tâche 25 : règle 11 (aucun appel : audit de l'APK et test de la permission micro) ;
A4 étendu aux nouveaux messages (`Move`, `Renew`, avis de boîte de groupe : aucun ne déclenche autre
chose que l'étape de protocole prévue, tests dédiés) ; D12 et D13 inchangés (aucun code dynamique,
aucun canal de mise à jour).

### Risques restants, par ordre d'importance

1. **Aucun essai sur un vrai téléphone.** Tout ce qui dépend d'Android réel est non vérifié : keystore
   matériel, survie du facteur écran éteint, isolation du processus des médias, enregistrement vocal,
   réveils UnifiedPush, TalkBack. Protocoles : `docs/DEVICE_TESTING.md` §1 à §8.
2. **Aucun audit externe.** Obligatoire avant toute diffusion (CLAUDE.md §10).
3. **Partie maison du protocole non vérifiée formellement** (files, poignée de main et reprise, `Move`,
   `Renew`, rotation, boîtes de groupe) : couverte par des tests et du fuzzing seulement. Étude
   `docs/studies/P5_2_VERIFICATION_FORMELLE.md`, en attente de décision.
4. **Métadonnées** : RT-15 accepté en mode Rapide et dans les groupes ; RT-17 seulement atténué, un
   utilisateur à un seul relais reste exposé ; pas de ponts Tor (l'usage de Tor est visible) ; adversaire
   global hors périmètre.
5. **Coffre** : pas de protection contre le retour à une ancienne copie (RT-14).
6. **Code C exposé au réseau** (zstd, lzma par l'annuaire Tor ; ring) et décodeur Opus qui panique sur
   un paquet piégé (RT-20, contenu par l'isolation, non signalé à son auteur).
7. **Disponibilité** : un relais peut être rempli par un attaquant bien équipé (RT-06, limite) ; un
   relais redémarré perd ses files (rétablissement automatique seulement si les deux sens sont sur des
   relais différents).
8. **Distribution** : aucune clé de signature, aucune release, recette F-Droid non testée, image Docker
   du relais non reproductible.
9. **Fonctions absentes** : export de sauvegarde ; pièces jointes dans les groupes ; délai propre aux
   étapes de poignée de main en attente.

### Décisions attendues du propriétaire

Toutes les études et leurs questions sont résumées dans `docs/studies/DECISIONS_A_PRENDRE.md`
(30 questions), puis tout `docs/OWNER_CHECKLIST.md`. Rien n'est codé sur ces points et rien n'est publié.

## Suite du plan : émulateurs, RT-21, relecture indépendante (2026-12-20)

Aucune version n'est gelée. Ce qui a changé depuis l'audit de fin du plan de travail :

| Sujet | Résultat |
|---|---|
| **RT-21** (nouveau, gravité haute, disponibilité) | 1 024 connexions muettes bloquent un relais sans aucun calcul. **Ouvert** : test d'attaque en place, étude des parades écrite, décision attendue. Devient le premier risque de disponibilité, devant RT-06. |
| Relecture indépendante de `messenger` et `group` | 14 défauts et 8 remarques mineures. 10 corrigés (dont G1, le plus sérieux : écriture sous l'identité d'un autre membre pour un message d'une époque passée ; M1 et M6 depuis), 2 atténués ou corrigés en partie, 2 ouverts (M7, G6) et les remarques mineures, sans gain direct pour un attaquant. |
| Découpage | `messenger/` et `group/` en modules ; comportement et tests inchangés. |
| QR codes | Décodage déplacé dans le processus isolé. Plus aucun analyseur de données hostiles (image, son, QR) dans le processus qui détient le coffre. |
| Décodeur Opus (RT-20) | Étude : garder confiné, essayer deux autres décodeurs Rust. Rapport de bug prêt, non envoyé. |
| Dépendances | Rien de retirable sans risque (`docs/DEPENDENCY_REDUCTION.md`). |
| CI | Nouvelles tentatives bornées pour les pannes de réseau seulement ; attente du descripteur onion ; test de latence du facteur stabilisé. |
| Émulateurs | **Pas encore verts** : seul le scénario « coffres » passe ; un défaut corrigé (coffre sans verrouillage d'écran). Exécutions bloquées côté GitHub Actions depuis le 2026-12-20. Voir `docs/EXTERNAL_AUDIT.md`, §4 bis B. |
| Études nouvelles | Rythme par conversation (mesuré), mode hors réseau, hébergeurs et coût des relais. |

Ordre des risques restants, mis à jour : (1) aucun essai sur un vrai téléphone ; (2) aucun audit
externe ; (3) **RT-21** ; (4) partie maison du protocole non vérifiée formellement, avec les restes de
la relecture indépendante ; puis la liste précédente, inchangée.

Fonctions du plan non codées à ce jour, parce que le plan les fait attendre des émulateurs verts :
présentations de contacts, verrouillage d'urgence.

## « Tout coder en local » (2026-12-21) — vérifié en local seulement

GitHub Actions est désactivé sur le compte du propriétaire : **aucune CI et aucun émulateur** n'ont
tourné sur ce qui suit. Chaque tâche a passé la boucle en local (build, tests Rust et liaisons,
Robolectric, fmt, clippy, audit, deny, semgrep, fuzzing des nouveaux formats). Rien n'est dans `main`.

| Sujet | État |
|---|---|
| RT-21 (connexions muettes) | **Rouvert** (2026-12-22, gravité haute) : l'éviction arrête les connexions muettes, mais une seule preuve de travail suffit pour occuper toutes les places par des `RECV` gratuits. Test d'attaque en place, parades présentées, décision attendue. |
| M1, M6 (relecture indépendante) | Corrigés. M7 et G6 : corrigés le 2026-12-22 (réserves urgentes ; numéros d'annonce). |
| « Tor indisponible » après l'ouverture | Corrigé dans l'application (attente de Tor, « connexion à Tor… ») ; relance des tests retirée. |
| Décodeur Opus (RT-20) | Remplacé par un autre décodeur Rust qui tient le fuzzing ; toujours dans le processus isolé. |
| Verrouillage d'écran | Exigé sur toutes les versions d'Android. |
| Présentations de contacts (B1) | Codées ; limite acceptée et testée : celui qui présente peut s'interposer jusqu'à la vérification par QR. |
| Verrouillage d'urgence (B2) | Codé ; « aucune clé en mémoire » repose sur la fin du processus. |
| Rythme par conversation (B3) | Codé ; une conversation en Rapide est reliable par le relais (affiché en permanence). |
| Sauvegarde chiffrée manuelle (B4) | Codée ; le fichier sort du périmètre du keystore (phrase de six mots, Argon2id 128 Mio). |
| Ponts Tor simples (B5) | Codés ; **jamais connectés à un vrai pont**. |
| Retour en arrière du coffre (B6, RT-14) | **Annoncé à l'ouverture** ; destruction de clé exercée sur un keystore simulé seulement. |
| Vérification formelle (B7) | Premier modèle 1-à-1 : 37 lemmes vérifiés, modèle réécrit après RT-22. A révélé **RT-22** (demande d'invitation détournée), confirmé par un test et corrigé. |

Ordre des risques restants, mis à jour : (1) aucun essai sur un vrai téléphone ni sur émulateur pour
tout ce tableau, et aucune CI ; (2) aucun audit externe ; (3) partie maison du protocole : un premier
modèle formel couvre le 1-à-1 dans ses abstractions, **pas** les groupes, l'absence de lien, ni la
conformité du code ; RT-22 corrigé et prouvé dans le modèle ; (4) métadonnées (RT-15 en Rapide et en groupe, RT-17 atténué) ;
(5) disponibilité des relais (**RT-21 rouvert**, RT-06) ; (6) code C exposé au réseau.

Fonctions du plan encore non codées, par décision du propriétaire : plusieurs relais par invitation et
tout ce qui touche au déploiement des relais (en attente de la décision sur le mode sans relais, étude
`docs/studies/C5_MODE_SANS_RELAIS.md`) ; ponts Tor étapes 2 et 3 ; coffre leurre, voix anonymisée,
mixnet (hors périmètre de la première version).
