# Audit interne et risques restants

Document mis à jour à chaque revue de phase. Il ne remplace **pas** un audit externe, obligatoire avant
toute diffusion publique.

## État des protections

| Protection (THREAT_MODEL) | État |
|---|---|
| Chiffrement de bout en bout 1-à-1 (libsignal PQXDH + Double Ratchet) | **implémenté en mémoire** (tâche 4) ; persistance des sessions : à faire (voir revue de phase 2) |
| Groupes (MLS) | non implémenté (Phase 4) |
| Vérification des clés, alerte de changement | **implémenté** dans le cœur (tâche 6) ; affichage : Phase 5 |
| Format de message de taille fixe | **implémenté** (tâche 5) |
| Files anonymes par contact, invitations à usage unique, chiffrement de file | **implémenté** (tâches 7, 8), testé de bout en bout sur TCP local (tâche 10) |
| Anti-spam anonyme | **implémenté** : preuve de travail (tâche 9) |
| Tor (client Arti, relais en service onion), padding, bruit de trafic | **implémenté** (tâches 11–13), testé sur le vrai réseau Tor en CI (tâche 14) ; bruit désactivé par défaut |
| Stockage local chiffré (SQLCipher, Argon2id + secret d'appareil) | **implémenté** (tâche 3) ; keystore matériel réel : Phase 5 |
| Builds reproductibles, mises à jour signées | non implémenté (Phase 6) |
| Garde-fous de développement (lints, audit des dépendances, semgrep, CI) | **en place** (tâche 1) |

## Règles anti-compromission (CLAUDE.md §1 bis) — état

| Règle | Application dans le code | Vérification |
|---|---|---|
| A1 types secrets | modules `pm_core::secrets`, `pm_proto::secrets` ; ni `Debug`/`Display`/`Serialize`, `ZeroizeOnDrop`, aucun accesseur public d'octets | `core/tests/secrets.rs`, `proto/tests/secrets.rs` (assertions **à la compilation**) |
| A2 seules des clés publiques sortent | `PublicKeyBundle` ; `Client::prekey_bundle` ne rend que lui | `public_key_bundle_never_contains_the_identity_private_key` ; `no_secret_ever_reaches_the_relay` |
| A3 liste fermée, version stricte | décodeurs stricts `AppMessage`, `Handshake` ; rejet silencieux | `unknown_or_malformed_messages_are_dropped_without_response` (unitaire, `messenger.rs`) ; fuzzing |
| A4 aucune commande à distance | `Messenger::process` : seuls événements locaux et 3 étapes de poignée de main | `incoming_messages_never_trigger_relay_actions` ; `forged_and_replayed_traffic_triggers_nothing` |
| B5 ratchet, jamais de clé statique | libsignal Double Ratchet (1-à-1) ; MLS en Phase 4 | tests de session (tâche 4) ; groupes : tâche 18 |
| B6 clés usagées effacées | `prekeys.rs` (enregistrements `Zeroizing`, suppression à la consommation) ; clés de message : libsignal | `consumed_prekeys_are_erased`, `message_keys_are_erased_after_decryption`, `invitation_prekeys_are_erased_when_used_or_expired` |
| B7 pré-clés signées renouvelées | une pré-clé signée par invitation, effacée à l'usage ou à l'expiration (≤ 7 jours) | `discarded_bundle_is_erased`, `invitation_prekeys_are_erased_when_used_or_expired` |
| B8 trafic enregistré | PQXDH (ML-KEM) ; voir THREAT_MODEL A8 | `stealing_current_state_does_not_reveal_past_messages` |
| C9 changement de clé bloque l'envoi | `Client::encrypt` refuse tant qu'un changement est en attente ; événement `IdentityChanged` | `sending_is_blocked_until_identity_change_is_accepted` ; `replaced_contact_key_blocks_sending_until_explicit_approval` |
| C10 groupes MLS uniquement | à faire (tâche 18) | à faire (tâche 18) |
| C11 empreinte dans l'invitation | invitation v2 ; décodage et `accept_invitation` vérifient | `invitation_with_foreign_identity_fingerprint_is_refused` ; fuzzing `invitation` |
| D12 aucun code dynamique | aucun chargement dynamique dans le code | règle semgrep `.semgrep/dynamic-code.yml` en CI (avec fixtures) |
| D13 pas de canal de mise à jour propre | aucun code de mise à jour dans l'application | à vérifier par test en Phase 5/6 |
| D14 clés de release hors ligne, journal | à faire | tâches 23–24 |
| E15 aucun destinataire caché | un seul dépôt par message, dans la file du destinataire | `each_message_reaches_only_its_recipient` |
| E16 relais interchangeables | adresse de relais choisie par l'utilisateur ; relais auto-hébergeable (Docker + service onion) | test e2e à deux relais (tâche 10) ; via Tor sur deux relais de déploiements différents (tâche 14) |
| F17 correctif de sécurité de l'OS | à faire | Phase 5 (Android) |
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
| Blobs forgés (aléatoires, nuls, altérés) — seule forme possible d'une « demande de clé » | aucun événement, seules commandes émises : `RECV` / `ACK` |
| Rejeu intégral du trafic enregistré (poignée de main comprise) | aucun événement, aucune action ; la conversation continue normalement |
| Réponses incohérentes (`HELLO`, `IDS`, `ERR` à un `RECV`) | relève interrompue, aucune commande |
| Substitution de la clé d'un contact (lien d'invitation intercepté, usage unique contourné par le relais) | événement `IdentityChanged`, envoi bloqué (aucun `SEND` n'atteint le relais) ; la réception du vrai contact continue ; même après validation forcée, la clé substituée ne peut pas ouvrir de session (pré-clés effacées) |
| Vol de l'état courant complet de l'appareil + rejeu de tout le trafic enregistré | aucun message passé relu (confidentialité persistante) ; aucune pré-clé restante |

Vérification que les tests détectent une régression (mutations temporaires, non commitées) : suppression du
blocage C9 → `replaced_contact_key_blocks_sending_until_explicit_approval` et
`sending_is_blocked_until_identity_change_is_accepted` échouent ; suppression de l'effacement de la pré-clé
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
   (`docs/PROTOCOL.md` §12).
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
   état de confiance étaient en mémoire ; un redémarrage du client perdait les conversations. Le relais aussi est en mémoire (choix assumé :
   un redémarrage perd les blobs en attente). Prochaine priorité côté cœur.
3. **Effacement des clés à la suppression d'un contact** : *corrigé en tâche 17* — magasins propres
   (`pm_core::contact_keys`) : sessions sérialisées dans des tampons `Zeroizing` (écrasées à chaque pas du
   ratchet et à la suppression), clé d'identité du contact réellement supprimée (test unitaire). Reste :
   copies transitoires désérialisées par libsignal le temps d'une opération ; persistance à faire.
4. **Reprise de la poignée de main** : une coupure réseau au milieu d'une étape la laisse inachevée
   (l'invitation expire) ; logique de reprise à ajouter avec le transport réel.
5. **Déni de service** : la preuve de travail (20 bits ≈ 50 ms) renchérit le spam sans empêcher un
   adversaire riche en calcul de saturer le quota de files d'un relais (PROTOCOL §12, question 6).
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
   relève par leurs instants ; avec lui, le volume total par file reste visible (PROTOCOL §5.1, §12 q. 5).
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
