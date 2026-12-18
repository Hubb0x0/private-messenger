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
| Tor, padding, bruit de trafic | non implémenté (Phase 3) |
| Stockage local chiffré (SQLCipher, Argon2id + secret d'appareil) | **implémenté** (tâche 3) ; keystore matériel réel : Phase 5 |
| Builds reproductibles, mises à jour signées | non implémenté (Phase 6) |
| Garde-fous de développement (lints, audit des dépendances, semgrep, CI) | **en place** (tâche 1) |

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
2. **Persistance** : sessions libsignal, contacts, clés de file et état de confiance sont toujours en
   mémoire ; un redémarrage du client perd les conversations. Le relais aussi est en mémoire (choix assumé :
   un redémarrage perd les blobs en attente). Prochaine priorité côté cœur.
3. **Effacement des clés à la suppression d'un contact** : `Client::forget` remplace la session, mais les
   magasins en mémoire de libsignal n'effacent pas les anciens octets ; la clé d'identité du contact reste
   dans le magasin d'identités. À corriger avec la persistance (suppression réelle en base, `secure_delete`).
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
