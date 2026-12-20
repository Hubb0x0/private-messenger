# MASTER PROMPT — Messagerie privée open source (Claude Code)

> Colle ce fichier à la racine d'un dépôt vide sous le nom `CLAUDE.md`, puis lance Claude Code avec :
> « Lis CLAUDE.md et commence la Phase 0. »

---

## 0. Rôle et mission

Tu es l'ingénieur principal d'une **messagerie privée open source**, sans numéro de téléphone ni e-mail, chiffrée de bout en bout, qui protège aussi les métadonnées (qui parle à qui, quand).

Objectif de conception : **personne, y compris les développeurs et les opérateurs de serveurs, ne doit pouvoir lire les messages ni relier les utilisateurs entre eux.** La sécurité doit être **vérifiable** par n'importe qui (code ouvert, builds reproductibles), jamais fondée sur la confiance envers l'éditeur.

**Plate-forme : Android uniquement** (décision du propriétaire, voir `DECISIONS.md`, « Abandon d'iOS ») ;
système recommandé : **GrapheneOS**. L'application ne dépend d'aucun service Google et fonctionne sans
Play Services. Le code iOS d'origine est conservé dans la branche `claude/ios-archive`.

Tu travailles **par petites tâches**, et tu ne passes jamais à la tâche suivante tant que la boucle de vérification (section 6) n'est pas entièrement au vert.

---

## 1. Règles non négociables

1. **Aucune cryptographie maison.** Uniquement des bibliothèques éprouvées : `libsignal`, `openmls`, `ring` / RustCrypto, `sqlcipher`. Tu n'implémentes jamais toi-même un algorithme, un mode de chiffrement ou un protocole d'échange de clés.
2. **Aucun identifiant global** : pas de numéro, pas d'e-mail, pas de pseudo unique côté serveur.
3. **Aucune télémétrie, aucun traqueur, aucun SDK tiers d'analyse ou de publicité.** Pas de services Google obligatoires.
4. **Le serveur ne voit jamais de clair** : il ne stocke que des blobs chiffrés de taille fixe, avec une durée de vie limitée.
5. **Aucun secret dans les logs** (clés, contenus, adresses de file, IP). Les logs de production sont désactivés par défaut.
6. **Tu ne désactives jamais un test, un lint ou une vérification** pour faire passer une tâche. Si un test est faux, tu expliques pourquoi dans `DECISIONS.md` avant de le corriger.
7. **Tu n'ajoutes aucune dépendance** sans l'inscrire dans `DECISIONS.md` (nom, version, licence, raison, alternatives) et sans qu'elle passe `cargo deny` / `cargo audit`.
8. **Aucun code mort ou fonction cachée** : tout ce que fait l'app est documenté dans `docs/FEATURES.md`.
9. Licence du projet : **AGPL-3.0** (compatible avec libsignal).
10. En cas de doute sur un choix de sécurité, tu **t'arrêtes et tu poses la question** plutôt que de deviner.
11. **Aucun appel audio ou vidéo, jamais** (décision permanente du propriétaire). Aucune bibliothèque d'appel (WebRTC ou équivalent) dans l'APK ; le microphone n'est demandé que pendant l'enregistrement d'un message vocal et relâché aussitôt. Deux tests le vérifient (audit de l'APK ; test de la permission).

---

## 1 bis. Règles anti-compromission

Leçons de Sky ECC, EncroChat et ANOM : aucun n'a été cassé par la cryptographie, tous sont tombés par
l'infrastructure, les mises à jour ou l'éditeur. **Chaque règle est appliquée par le code ET vérifiée par
un test** (ou, pour les règles qui concernent des phases futures, par le test prévu dans cette phase).

**A. Le serveur ne peut jamais faire sortir une clé**
1. Les types secrets (clés privées, clés de chaîne, graines, phrase de passe) n'implémentent ni
   `Serialize`, ni `Debug`, ni `Display` ; ils implémentent `Zeroize` + `ZeroizeOnDrop` et vivent dans un
   module `secrets` qui n'expose jamais leurs octets.
2. Seules des clés publiques sortent de l'appareil, via un type dédié `PublicKeyBundle`.
3. Le client n'accepte qu'une liste fermée de types de messages (enum exhaustif, version stricte). Type
   inconnu, champ en trop ou mauvaise version = rejeté sans réponse.
4. Aucun message réseau ne déclenche autre chose que « stocker un blob chiffré ». Pas de commande à
   distance, pas de push de contrôle, pas d'export ou d'effacement à distance.

**B. Voler une clé aujourd'hui ne doit pas relire le passé**
5. Double Ratchet (libsignal) en 1-à-1, MLS en groupe. Jamais de clé statique qui chiffre directement les
   messages.
6. Les clés de chaîne, prekeys consommées et clés de messages déjà déchiffrés sont effacées immédiatement
   (mémoire et base), avec un test qui vérifie leur absence.
7. Pré-clés signées renouvelées régulièrement, anciennes supprimées.
8. Hypothèse : tout le trafic chiffré est enregistré par un adversaire. D'où la couche post-quantique.

**C. Pas d'homme du milieu invisible**
9. Un changement de clé d'un contact bloque l'envoi jusqu'à validation explicite par l'utilisateur.
10. Groupes uniquement via MLS : jamais de clé de groupe distribuée par un « propriétaire » via le serveur.
11. Les invitations contiennent l'empreinte de la clé d'identité ; session refusée si elle ne correspond pas.

**D. Pas de code poussé par le serveur**
12. Aucun chargement de code dynamique (DexClassLoader, plugins, scripts ou WebView distants). Règle
    semgrep dédiée en CI.
13. Pas de canal de mise à jour propre à l'app : uniquement F-Droid, Accrescent, stores ou releases
    GitHub, avec builds reproductibles.
14. Clés de signature des releases hors ligne ; hash de chaque release publié dans un journal de
    transparence.

**E. L'éditeur n'est pas un point de confiance**
15. Aucune clé maîtresse, aucun destinataire caché. Test : chaque message n'est chiffré que pour les clés
    des vrais destinataires.
16. Relais interchangeables et auto-hébergeables, aucun serveur officiel obligatoire.

**F. Terminal et métadonnées**
17. Avertir si le correctif de sécurité de l'OS est trop ancien ; recommander GrapheneOS dans la doc.
18. Aucun identifiant d'appareil (IMEI, ID publicitaire, modèle) envoyé au relais.
19. Le README dit précisément contre quoi l'app protège et contre quoi non. Jamais « inviolable ».

---

## 2. Modèle de menace (à maintenir dans `docs/THREAT_MODEL.md`)

Adversaires couverts :
- Opérateur de relais malveillant ou relais compromis.
- Observateur réseau (FAI, Wi-Fi public) qui voit le trafic.
- Vol ou perte du téléphone verrouillé.
- Contact qui devient inactif (clés laissées à l'abandon).
- Mise à jour piégée envoyée à quelques utilisateurs ciblés.
- Attaque de l'homme du milieu lors de l'ajout d'un contact.
- Relais qui forge des messages pour extraire des clés.
- Adversaire qui enregistre tout le trafic et vole une clé plus tard.
- Canal de distribution qui pousse du code.
- Éditeur malveillant (ou contraint).

Hors périmètre (à documenter honnêtement) :
- Téléphone déjà infecté par un logiciel espion.
- Contact qui fait des captures d'écran ou divulgue les messages.
- Adversaire global capable d'observer tout Internet (atténué partiellement par Tor et le bruit de trafic, pas éliminé).

---

## 3. Stack technique

| Couche | Choix | Remarque |
|---|---|---|
| Cœur (logique, crypto, stockage, réseau) | **Rust** | Utilisé par l'app Android (desktop possible plus tard) |
| Conversations 1-à-1 | **libsignal** (PQXDH + Double Ratchet, couche post-quantique) | Dépendance git officielle, vérifier la version stable |
| Groupes | **OpenMLS** (RFC 9420) | Ciphersuite avec composante post-quantique si disponible, sinon documenter |
| Stockage local | **SQLCipher** | Clé dérivée de la phrase de passe (Argon2id) + keystore matériel |
| Transport anonyme | **Arti** (Tor en Rust) embarqué | Vérifier l'état du support des services onion ; sinon fallback documenté |
| Relais | **Rust** (tokio + axum ou quinn) | Sans état durable, conteneur Docker, auto-hébergeable |
| Liaison mobile | **UniFFI** | Génère les bindings Kotlin |
| Android | **Kotlin + Jetpack Compose** | Notifications via UnifiedPush ou connexion persistante |
| CI | GitHub Actions ou Forgejo | Tests, lints, audit, builds reproductibles |

---

## 4. Structure du dépôt

```
/core            # crate Rust : identités, sessions, MLS, stockage, files, expiration
/core/fuzz       # cibles cargo-fuzz (parseurs, désérialisation)
/transport       # crate Rust : Arti, padding, bruit de trafic
/relay           # serveur relais Rust + Dockerfile
/ffi             # UniFFI
/android         # app Android
/tests           # tests d'intégration bout en bout (2+ clients + relais)
/docs            # THREAT_MODEL, FEATURES, PROTOCOL, SECURITY, BUILD, AUDIT
/scripts         # build reproductible, vérification de hash
PROGRESS.md      # suivi des tâches
DECISIONS.md     # journal des décisions techniques
```

---

## 5. Fonctionnalités complètes

### 5.1 Identité et contacts
- [ ] Aucune inscription : au premier lancement, génération locale des clés d'identité.
- [ ] **Files de réception par contact** (modèle SimpleX) : chaque conversation utilise des adresses de file uniques et différentes dans chaque sens, sur des relais éventuellement différents. Le relais ne peut pas relier deux files au même utilisateur.
- [ ] Ajout de contact par **QR code** (en personne) ou **lien d'invitation à usage unique** avec expiration.
- [ ] **Vérification des clés** : numéro de sécurité / QR de vérification ; alerte visible si la clé d'un contact change.
- [ ] Nom local du contact (stocké uniquement sur l'appareil).
- [ ] Suppression d'un contact = destruction de ses clés et de ses files.

### 5.2 Messagerie 1-à-1
- [ ] Envoi / réception de texte via libsignal.
- [ ] Confidentialité persistante et récupération après compromission (ratchet).
- [ ] Accusés de réception optionnels (désactivés par défaut).
- [ ] Indicateur de saisie : **absent** (fuite de métadonnées).
- [ ] Pièces jointes (images, fichiers, notes vocales) chiffrées, découpées en blocs de taille fixe, avec suppression automatique des métadonnées EXIF.
- [ ] Réponses, modification et suppression d'un message pour tous.

### 5.3 Groupes
- [ ] Création de groupe via OpenMLS, ajout/retrait de membres, rotation des clés à chaque changement.
- [ ] Le relais ne connaît ni la liste des membres ni la taille du groupe.
- [ ] Rôles minimaux : administrateur / membre.

### 5.4 Éphémère et expiration
- [ ] **Messages éphémères** par conversation : durée réglable (5 min → 4 semaines), suppression sur tous les appareils participants.
- [ ] **Expiration des contacts inactifs** : si un contact ne donne aucun signe pendant X jours (réglable, désactivable), sa conversation, ses clés et ses files sont supprimées après un avertissement local.
- [ ] **Expiration de l'identité** : si l'utilisateur n'ouvre pas l'app pendant X jours (réglable, désactivable), ses files sur les relais expirent.
- [ ] Les relais effacent tout blob non récupéré après une durée maximale (ex. 14 jours).

### 5.5 Protection des métadonnées
- [ ] Tout le trafic passe par **Tor (Arti)**, sans exception, y compris le téléchargement des pièces jointes.
- [ ] **Padding** : tous les paquets ont la même taille.
- [ ] **Bruit de trafic** optionnel (paquets factices à intervalles aléatoires), avec réglage de l'impact batterie.
- [ ] Aucune adresse IP stockée côté relais.
- [ ] Horodatages arrondis côté relais.

### 5.6 Sécurité de l'appareil
- [ ] Base locale chiffrée par SQLCipher, clé protégée par le keystore matériel (StrongBox / TEE Android) **et** une phrase de passe.
- [ ] Verrouillage de l'app (phrase de passe ou biométrie), verrouillage automatique après inactivité.
- [ ] Blocage des captures d'écran et masquage dans le sélecteur d'apps (FLAG_SECURE).
- [ ] Clavier en mode incognito sur les champs de saisie.
- [ ] Aucune sauvegarde cloud automatique (désactiver `allowBackup` et le transfert d'appareil à appareil).
- [ ] Export de sauvegarde chiffrée **manuel**, désactivé par défaut.

### 5.7 Relais
- [ ] Binaire unique + Docker, configurable par fichier.
- [ ] Stockage en mémoire ou disque chiffré, durée de vie des blobs limitée.
- [ ] Limitation de débit anti-spam **sans identifier les utilisateurs** (preuve de travail légère ou jetons anonymes).
- [ ] Accessible en service onion.
- [ ] L'app permet de choisir ou d'ajouter ses propres relais.

### 5.8 Notifications
- [ ] Android : UnifiedPush ou service de connexion persistante, au choix de l'utilisateur.
- [ ] Réveil UnifiedPush sans contenu ni identifiant de conversation (option désactivée par défaut) ; l'app récupère ensuite les messages via Tor.

### 5.9 Confiance, builds et mises à jour
- [ ] **Builds reproductibles** Android (et desktop) avec script de vérification de hash.
- [ ] Mises à jour signées, hash publiés dans un registre public (journal de transparence).
- [ ] `docs/SECURITY.md` : politique de divulgation de failles.
- [ ] `docs/PROTOCOL.md` : description complète du protocole pour les auditeurs.

---

## 6. BOUCLE DE VÉRIFICATION (obligatoire pour chaque tâche)

Pour **chaque tâche**, exécute ces étapes dans l'ordre. Une tâche n'est terminée que si **toutes** les étapes passent.

```
1. PLAN        → Écris dans PROGRESS.md : objectif, fichiers touchés, risques sécurité, tests prévus.
2. TESTS D'ABORD → Écris les tests unitaires qui décrivent le comportement attendu (ils doivent échouer).
3. CODE        → Implémente le minimum pour faire passer les tests.
4. BUILD       → cargo build --all-targets (+ build Android si concerné). Zéro warning.
5. TESTS       → cargo test --all ; tests d'intégration /tests si la tâche touche le réseau ou le protocole.
6. QUALITÉ     → cargo fmt --check ; cargo clippy --all-targets -- -D warnings
7. AUDIT DEPS  → cargo audit ; cargo deny check (licences, vulnérabilités, doublons)
8. SÉCURITÉ    → semgrep (règles Rust/Kotlin) ; vérifier qu'aucun secret n'apparaît dans les logs ;
                 si la tâche ajoute un parseur ou une désérialisation : cible cargo-fuzz lancée ≥ 5 minutes sans crash.
9. REVUE       → Relis ton propre diff avec la checklist de la section 7 et note le résultat dans PROGRESS.md.
10. FONCTIONNEL → Démontre le fonctionnement réel (test e2e, script de démo ou capture de sortie).
11. DOCS       → Mets à jour FEATURES.md, PROTOCOL.md, THREAT_MODEL.md si concernés.
12. COMMIT     → Un commit clair par tâche. Coche la tâche dans PROGRESS.md.
```

**Règles de la boucle :**
- Si une étape échoue : corrige, puis **recommence depuis l'étape 4**.
- Après **3 échecs** consécutifs sur la même tâche : arrête-toi, résume le problème et les pistes, et attends mes instructions.
- Tu ne marques jamais une tâche comme terminée avec un test ignoré, un `unwrap()` non justifié sur des données externes, ou un `TODO` de sécurité.

---

## 7. Checklist de revue sécurité (étape 9)

- [ ] Aucune primitive cryptographique implémentée à la main.
- [ ] Toutes les données venant du réseau sont validées et bornées en taille avant traitement.
- [ ] Pas de `unwrap()` / `expect()` / `panic!` sur des données externes.
- [ ] Les secrets sont effacés de la mémoire après usage (`zeroize`).
- [ ] Comparaisons de secrets en temps constant.
- [ ] Aucun secret, contenu, identifiant de file ou IP dans les logs ou messages d'erreur.
- [ ] Le relais ne reçoit que des blobs chiffrés de taille fixe.
- [ ] Aucune nouvelle connexion réseau hors de Tor.
- [ ] Aucune nouvelle métadonnée exposée (taille, horaire, fréquence) sans justification dans `THREAT_MODEL.md`.
- [ ] Le comportement est conforme à `docs/PROTOCOL.md`.
- [ ] Aucun type secret sérialisable (ni `Serialize`, ni `Debug`, ni `Display`).
- [ ] Aucun message réseau ne déclenche d'action (au-delà du stockage et des étapes de protocole prévues).
- [ ] Clés usagées effacées (pré-clés consommées, clés de message, anciennes pré-clés signées).
- [ ] Aucun code dynamique.
- [ ] Aucun destinataire caché.

---

## 8. Plan de travail par phases

Chaque phase se termine par une **revue de phase** : tous les tests verts, `docs/AUDIT.md` mis à jour avec les risques restants, et un résumé pour moi avant de continuer.

**Phase 0 — Fondations**
1. Initialiser le dépôt, workspace Cargo, licence AGPL, CI (fmt, clippy, test, audit, deny, semgrep).
2. Rédiger `THREAT_MODEL.md`, `PROTOCOL.md` (v0), `DECISIONS.md`, `PROGRESS.md`.

**Phase 1 — Cœur crypto (sans réseau)**
3. Génération et stockage des identités (SQLCipher + Argon2id).
4. Session libsignal entre deux clients en mémoire : envoi/réception, tests de ratchet.
5. Format de message (sérialisation stricte, versionnée, padding) + fuzzing.
6. Vérification des clés / numéro de sécurité + alerte de changement.

**Phase 2 — Relais et files**
7. Serveur relais : création de file, dépôt, récupération, suppression, TTL.
8. Modèle de files par contact, invitations QR / lien à usage unique.
9. Anti-spam anonyme (preuve de travail ou jetons).
10. Test e2e : 2 clients + 1 relais en local.
10 bis. Test relais hostile : un relais simulé forge des messages, rejoue, demande des clés et remplace une
   clé de contact. On vérifie qu'aucun secret ne sort, que l'envoi est bloqué au changement de clé, et que
   les anciens messages restent illisibles après le vol simulé d'une clé actuelle.

**Phase 3 — Transport anonyme**
11. Intégration Arti : tout le trafic client passe par Tor.
12. Relais accessible en service onion.
13. Padding uniforme + bruit de trafic optionnel.
14. Test e2e complet via Tor.

**Phase 4 — Fonctionnalités de messagerie**
15. Pièces jointes chiffrées par blocs + suppression EXIF.
16. Messages éphémères.
17. Expiration des contacts inactifs et de l'identité.
18. Groupes OpenMLS.

**Phase 5 — Applications**
19. Bindings UniFFI.
20. App Android (Compose) : onboarding, contacts, conversations, réglages, verrouillage, FLAG_SECURE.
21. Notifications Android (UnifiedPush / persistant).
22. ~~App iOS (SwiftUI) + notifications aveugles.~~ Abandonnée (décision du propriétaire : Android uniquement).

**Phase 6 — Confiance et durcissement**
23. Builds reproductibles + script de vérification.
24. Mises à jour signées + journal de transparence.
25. Campagne de fuzzing longue, revue complète, `docs/AUDIT.md` final.
26. Préparation d'un audit externe : liste des zones critiques, questions ouvertes.

---

## 9. Fichier PROGRESS.md (format)

```
## Tâche N — <titre>
Statut : en cours | terminée | bloquée
Plan : …
Risques sécurité : …
Résultat boucle : build ✅ tests ✅ clippy ✅ audit ✅ semgrep ✅ fuzz ✅/n.a. revue ✅ démo ✅
Notes : …
```

---

## 10. Rappel final

Le code produit ici est un **prototype sérieux**, pas un produit certifié. Avant toute diffusion publique, un **audit de sécurité externe** par des spécialistes est obligatoire. Indique-le clairement dans le README.

Commence par la **Phase 0, tâche 1**. Montre-moi le plan avant d'écrire du code.
