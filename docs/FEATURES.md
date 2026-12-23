# Fonctionnalités

Liste exhaustive de ce que fait le logiciel (règle 8 de `CLAUDE.md` : aucune fonction cachée).
Toute fonctionnalité ajoutée au code doit être décrite ici dans le même commit.

## Relais (`pm-relay`)

- `pm-relay --version` : affiche la version.
- `pm-relay --config <fichier.toml>` : démarre le relais (voir `relay/relay.example.toml`). Configuration
  invalide ou illisible → message générique, code de sortie 1. Tout autre argument → usage, code 2.
- Service de files (PROTOCOL §3.2) : création (`NEW`), enregistrement ou remplacement de la clé d'envoi
  par le destinataire (`KEY`), dépôt
  (`SEND`), lecture (`RECV`, qui acquitte au passage le blob reçu à la relève précédente ; pas de commande
  d'acquittement séparée), destruction (`DEL`). Deux tailles de bloc fixées par la commande seule :
  498 octets (contrôle) et 16 Kio (dépôt, toute réponse à une relève) — protocole v2.
- Expiration : blobs non récupérés effacés après `blob_ttl_hours` (≤ 14 jours) ; files sans activité du
  destinataire détruites après `queue_inactivity_days`, ou plus tôt si le destinataire a demandé la classe
  d'inactivité 7 ou 30 jours à la création (`NEW`, tâche 17) ; vérification toutes les 10 minutes.
- Quotas : files, blobs par file, blobs au total, connexions simultanées (16 384 par défaut, bornées par
  la limite de descripteurs du système) ; relais plein : jamais de refus, une autre connexion cède sa
  place (`pm-admission`, RT-21) : la plus ancienne non protégée, ou la protégée inactive depuis le plus
  longtemps si les protégées dépassent la moitié des places ; une commande acceptée protège sa connexion,
  au plus deux par file ; connexions inactives fermées ;
  256 dépôts par file et par heure ; au-dessus de 80 % de remplissage, partage équitable (une file de 16
  blobs ou plus reçoit « quota ») ; aucun blob n'est jamais évincé (red team RT-06).
- Anti-spam anonyme : preuve de travail (`pow_bits`, défaut 20, adaptative : +1 bit à 50 % de
  remplissage, +2 bits à 80 %, annoncée dans `HELLO`) exigée pour la
  création de file et le dépôt non signé de premier contact ; aucune identification des clients. Chaque
  preuve ne sert qu'une fois par connexion, 1 024 preuves au plus par connexion (`PowLedger`, red team
  RT-01).
- Aucune journalisation, aucune adresse IP lue ni stockée, état uniquement en mémoire.
- Image Docker : `relay/Dockerfile` (distroless, utilisateur non root).
- Déploiement en service onion (`relay/compose.yml`, tâche 12) : conteneur `pm-relay` sans port publié,
  relié au seul réseau Docker interne `onion` (sans route vers Internet), et conteneur `tor`
  (`relay/tor/`, Tor du paquet Debian) qui le publie en service onion v3 : défenses anti-DoS de Tor
  (points d'introduction, preuve de travail), au plus 8 flux par circuit, journaux limités aux erreurs
  fatales. Systèmes de fichiers en lecture seule, aucune capacité, `no-new-privileges`. Clé du service
  onion dans le volume `tor-data`.
- `scripts/check-onion-relay.sh` : vérifie un déploiement en cours (aucun port publié, réseau interne
  uniquement, durcissement, relais non root, adresse onion v3, dossier du service privé) et affiche
  l'adresse onion. Code ≠ 0 au premier écart.
- Installation d'un serveur loué sans commande à taper (partie 2, guide `docs/RELAY_DEPLOY.md`) :
  - `relay/cloud-init.yaml` : texte à coller à la création du serveur ; télécharge le dépôt au commit
    `PM_REF` (vérifié), puis lance le script d'installation. Paramètres : `PM_REPO`, `PM_REF`, `PM_TOKEN`
    (lecture du dépôt tant qu'il est privé), `PM_REBOOT_DAY`, `PM_ONION_KEY` (restauration).
  - `scripts/relay-host-setup.sh` : Docker de la distribution, fichier d'échange si peu de mémoire,
    pare-feu nftables (entrée refusée ; SSH seulement si une clé publique existe, sans mot de passe),
    journaux en mémoire uniquement, mises à jour de sécurité automatiques, redémarrage au plus mensuel
    (`pm-relay-reboot.timer`), conteneur Tor reconstruit chaque semaine (`pm-relay-refresh.timer`),
    démarrage de `relay/compose.yml`, adresse écrite dans `/etc/pm-relay/address` et sur la console
    (`/etc/issue`).
  - Commandes installées sur le serveur (`relay/host/`) : `pm-relay-address` (affiche l'adresse),
    `pm-relay-backup` (affiche la clé du service onion, secret), `pm-relay-update <commit> --oui`,
    `pm-relay-refresh`, `pm-relay-destroy --oui` (efface conteneurs et clé).
  - `scripts/check-relay-host.sh` : vérifie un serveur installé ; `scripts/cloud-init-local.py` : applique
    le fichier cloud-init sur une machine jetable (outil de test de la CI).

## Relais de réveil (`pm-wake`, tâches 21/22 bis)

Facultatif : utilisé seulement par les appareils qui ont activé les réveils (désactivés par défaut).
- `pm-wake --version` ; `pm-wake --config <fichier.toml>` (voir `wake/wake.example.toml`) : mêmes codes
  de sortie que `pm-relay`. Aucune clé à fournir (UnifiedPush sans VAPID) ; une section `[apns]` est
  refusée comme tout champ inconnu.
- Connexions simultanées : 16 384 par défaut, mêmes règles d'éviction que `pm-relay` (`pm-admission`,
  RT-21), une inscription comptant comme une file.
- Service d'inscriptions (PROTOCOL §11.1) : `WAKE_REG`, `WAKE`, `WAKE_TOUCH`, `WAKE_DEL` ; refuse toute
  commande de file (et le relais de messages refuse ses commandes).
- Envoi des pushs : UnifiedPush uniquement (corps RFC 8291 chiffrant un octet constant,
  sans VAPID, HTTP/1.1) ; cibles de type APNs (anciens types 2 et 3) refusées ; délai aléatoire,
  regroupement, réveils factices selon la classe choisie par l'appareil, plafond horaire par inscription ; au plus `MAX_CONCURRENT_PUSHES` (256) pushs en cours, les suivants attendent (red team RT-16) ; inscription oubliée sur 404/410 du service de push,
  effacée après `registration_ttl_days` sans prolongation.
- Connexions sortantes : HTTPS direct vers les seuls points de terminaison inscrits (rustls, racines du système, `https` uniquement).
  Hôte obligatoirement un nom de domaine complet (ni IP littérale sous aucune forme, ni `localhost`, ni
  nom sans point, ni identifiants dans l'URL) ; le relais résout lui-même le nom (`PublicResolver`) et ne
  se connecte qu'à des adresses publiques (`is_public` : ni boucle locale, ni réseau privé, lien local,
  CGNAT, métadonnées du nuage…) — red team RT-05. Preuve de travail à usage unique par connexion ;
  `pow_bits` ≤ 22 (`MAX_WAKE_POW_BITS`, au-delà les clients refuseraient : configuration refusée).
- Aucune journalisation, aucune adresse IP lue ni stockée, état uniquement en mémoire.
- Image Docker : `wake/Dockerfile` (distroless, utilisateur non root, `wake/docker.toml`) ; à publier en
  service onion comme `pm-relay`, et chez un autre opérateur que les relais de messages.

## Protocole (`pm-proto`)

- Encodage et décodage stricts des blocs, commandes et réponses ; signatures Ed25519 liées à la session ;
  types d'identifiants dont la sortie de débogage est masquée.
- `pow::solve` / `pow::check`, `SignedCommand::solve_pow`, `needs_pow`, `check_pow` : preuve de travail
  hashcash (SHA-256) liée à la session et à la commande.

## Cœur (`pm-core`)

### Types secrets (`pm_core::secrets`, `pm_proto::secrets`) — règle A1
- `Passphrase::new(octets)` (1 à 1 024 octets), `DeviceSecret::from_bytes(&mut octets)` (efface la copie
  de l'appelant), `StorageKey`, `QueueKey::random()`, `Identity::generate()` / `Identity::from(paire)` /
  `Identity::public_key()`, `AuthKey::from_seed(&mut graine)` (efface la graine) / `AuthKey::public()`.
- Aucun de ces types n'implémente `Debug`, `Display` ni `Serialize` ; tous s'effacent à la destruction ;
  aucun accesseur public ne rend leurs octets (on peut y faire entrer un secret, pas l'en faire sortir).

### Bundle de clés publiques (`pm_core::bundle`) — règle A2
- `PublicKeyBundle` : seul type par lequel des clés quittent l'appareil (clés publiques et signatures) ;
  `as_bytes`, `decode` (strict et canonique), `identity_key`, `identity_fingerprint`.
- `identity_fingerprint(clé)` : empreinte SHA-256 d'une clé d'identité (règle C11).

### Coffre local (`pm_core::store`, `pm_core::keys`)
- `Store::create(dossier, phrase_de_passe, secret_appareil, paramètres)` : crée un coffre chiffré
  (`vault.params` + `vault.db` SQLCipher, mode 0600) et génère l'identité libsignal de l'utilisateur.
  Aucune inscription, aucune donnée envoyée sur le réseau.
- `Store::open(dossier, phrase_de_passe, secret_appareil)` : ouvre le coffre ; erreur unique
  `WrongCredentials` si l'un des deux facteurs est faux.
- `Store::identity()` : relit l'identité de l'utilisateur (type secret, octets jamais exposés).
- Historique des conversations (schéma v2, tâche 16) : `Store::save_message(&StoredMessage)` (contact,
  sens, instant, échéance, message, pièce jointe ≤ 1 Mio) ; `Store::messages(contact, maintenant)` (ordre
  d'insertion, messages échus jamais rendus) ; `Store::purge_expired(maintenant)` (efface les messages
  et pièces jointes échus) ; `Store::delete_conversation(contact)`. Effacement avec
  `secure_delete = ON`. Un coffre de schéma v1 (prototype) est refusé (`Corrupted`).
- Schéma v3 (tâche 19) : table `state` (instantané de la messagerie) ; un coffre v2 est migré à
  l'ouverture. `Store::edit_message(contact, message, sortant, texte)` et
  `Store::delete_message(contact, message, sortant)` : modification et suppression pour tous dans
  l'historique, limitées aux messages texte **du même auteur** (un contact ne touche jamais aux messages
  de l'utilisateur).
- Schéma v4 (tâche 20) : table `prefs` (nom 1 à 64 octets, valeur ≤ 1024 octets) pour les réglages de
  l'application (relais, délai de verrouillage, bruit de trafic…), chiffrés dans le coffre plutôt qu'en
  clair dans les préférences du système ; `Store::set_pref` / `Store::pref`. Migration v2 → v3 → v4
  automatique.
- Schéma v5 (partie 4) : table `group_messages` (historique des groupes : groupe, identifiant, sens, nom
  affiché par l'expéditeur à la réception, ≤ 256 octets, instant, message encodé) ;
  `Store::save_group_message`, `Store::group_messages(groupe)`, `Store::delete_group_history(groupe)`.
  Migration v4 → v5 additive et automatique ; l'historique d'un groupe est effacé (`secure_delete`)
  quand on le quitte ou qu'on en est retiré.
- `Messenger::save(&store)` / `Messenger::load(&store)` : enregistrement et rechargement de **tout**
  l'état (sessions, pré-clés, contacts, invitations en cours, files, groupes MLS et leurs files
  d'attente, réglages) ; `Messenger::restore(identité, instantané)` : relecture stricte (utilisée par
  `load` et par la cible de fuzzing `snapshot`). Les conversations, invitations et groupes continuent
  après un redémarrage.
- Journalisation interne de SQLCipher désactivée (`cipher_log_level = NONE`).
- `derive_storage_key` : dérivation Argon2id + HKDF de la clé de la base (deux facteurs).
- `VaultParams::parse` / `to_bytes` : lecture et écriture strictes de l'en-tête du coffre.

### Sessions 1-à-1 (`pm_core::session`)
- `Client::new(identité)` : client libsignal (état persisté par `Messenger::save`, tâche 19).
- Démarrage de Tor : lancé par le facteur dès son démarrage (essais espacés de 2 s à 1 min hors
  réseau) ; chaque opération l'attend avec un délai séparé de 3 min (`STARTUP_TIMEOUT`), puis dispose de
  son propre délai de 60 s. Pendant l'attente, l'application affiche « Connexion à Tor… »
  (`AppModel.connectingTor`, transaction `READY` du facteur : un booléen, aucune donnée).
- Réception sans perte (relecture indépendante, M1) : pendant une relève, l'état et les messages reçus
  sont écrits dans le coffre en une transaction avant l'acquittement de chaque blob
  (`RelayLink::deliver`, `Store::atomically`). L'application tuée juste après la réception ne perd rien, un stockage plein non plus (RT-27).
- `Client::prekey_bundle()` : génère un bundle de pré-clés neuf (unique, signée, Kyber1024) et n'en
  renvoie que la partie publique (`PublicKeyBundle`).
- `Client::start_session(contact, bundle)` : établit une session PQXDH ; refuse une identité modifiée.
- `Client::encrypt` / `Client::decrypt` : chiffrement Double Ratchet, format filaire `[type] || message`.
  `encrypt` est refusé (`IdentityChanged`) tant qu'un changement de clé du contact attend une validation
  (règle C9).
- **Effacement des pré-clés** (règles B6, B7) : pré-clés unique, Kyber et signée d'un bundle effacées dès
  le premier message accepté ; `Client::discard_bundle(bundle)` efface un bundle abandonné ;
  `Client::stored_prekeys()` compte les pré-clés privées encore conservées (contrôle).
- `Client::identity_fingerprint(contact)` : empreinte de l'identité de confiance d'un contact.
- `ContactId::random()` : identifiant local aléatoire d'un contact (jamais transmis).
- `parse_wire` : validation stricte de l'en-tête et de la taille d'un message reçu.

### Vérification des clés (`pm_core::session`)
- `Client::safety_number(contact)` : numéro de sécurité (60 chiffres) et contenu du QR de vérification,
  identiques chez les deux contacts, calculés par libsignal (`Fingerprint` v2, 5 200 itérations).
- `Client::verify_scanned(contact, qr)` : compare le QR scanné (temps constant) ; marque le contact vérifié.
- `Client::trust(contact)` : `Verified` ou `Unverified`.
- **Alerte de changement de clé** : toute nouvelle clé d'identité d'un contact connu (bundle ou message) est
  refusée et mise en attente ; `identity_changed(contact)` signale l'alerte, `pending_identity_change`
  donne le numéro de sécurité de la nouvelle clé, `accept_identity_change` la remplace explicitement
  (contact repassé « non vérifié »). Un message `PreKey` qui vise des pré-clés que nous ne détenons plus
  (bundle déjà consommé ou abandonné) ne peut ouvrir aucune session : il est rejeté comme indéchiffrable,
  **sans** alerte ni blocage (red team RT-09).

### Format des messages (`pm_core::message`)
- `AppMessage::new(id, reply_to, expiration, corps)` : message validé (texte, modification, suppression
  pour tous, accusé de réception, réglage éphémère, factice).
- `AppMessage::encode` : encodage en exactement 8 192 octets (padding nul), effacé de la mémoire après usage.
- `AppMessage::decode` : décodage strict ; toute violation est refusée.
- `MessageId::random()` : identifiant aléatoire de message.
- `AppMessage::expires_at(instant)` : échéance d'effacement local d'un message éphémère ;
  `AppMessage::is_content()` : vrai pour les messages gouvernés par le réglage éphémère.

### Files et chiffrement de file (`pm_core::queue`)
- `seal_blob(clé, send_id, message)` / `open_blob` : chiffrement XChaCha20-Poly1305 avec padding vers un
  blob de taille fixe (12 328 octets), lié à sa file ; tout blob altéré ou déplacé est refusé.

### Invitations (`pm_core::invitation`)
- `Invitation` (format v2) : invitation à usage unique valable 7 jours (file d'invitation, clé de file,
  empreinte de la clé d'identité, bundle de clés publiques) ; `encode` / `decode` (QR code, décodage
  strict et canonique ; empreinte non conforme = `IdentityMismatch`), `to_link` / `from_link`
  (`pm://invite/<base64url>`), `identity_fingerprint`, `bundle`.

### Contacts et messagerie (`pm_core::messenger`, `pm_core::handshake`)
- `Messenger::create_invitation(lien, relais, maintenant)` : crée une file et une invitation.
- `Messenger::accept_invitation(lien, invitation, mon_relais, nom, maintenant)` : refuse une invitation
  expirée (`Expired`), déjà utilisée, ou dont l'identité ne correspond pas à l'empreinte
  (`IdentityMismatch`) ; crée la file de réponse et envoie la demande.
- `Messenger::poll(lien, maintenant)` : relève toutes les files, mène la poignée de main à trois messages
  (événements `ContactRequested`, `ContactConnected`) et **reprend une étape interrompue** par une coupure
  réseau (étape gardée dans le coffre, rejouée à chaque relève : PROTOCOL §4.2 ; une invitation acceptée
  dont la demande n'a pas pu être déposée reste un contact en attente au lieu d'échouer), renvoie les messages reçus (`Message`), signale un
  changement de clé d'un contact (`IdentityChanged` : alerte, envoi bloqué jusqu'à validation), ignore les
  messages factices et tout blob illisible ou inattendu (type inconnu, mauvaise version, champ en trop),
  détruit les invitations expirées et efface leurs pré-clés. Un message reçu ne déclenche jamais d'autre
  commande que `RECV` (aucune commande à distance, règle A4).
- `Messenger::send(lien, contact, message)` : envoie un message applicatif (`NotReady` avant la fin de la
  poignée de main) ; chaque dépôt est signé par la clé d'envoi de la file.
- `Messenger::delete_contact` : détruit la file de réception sur le relais et oublie session et clés.
- `Messenger::set_name` / `name` : nom local du contact (≤ 256 octets), jamais transmis.
- `Messenger::contacts`, `pending_invitations`, `client_mut` (numéros de sécurité, vérification).
- `RelayAddress` : adresse de relais validée (`[a-z0-9._:-]`, ≤ 255 octets), masquée en débogage.
- `RelayLink` : interface vers les relais, implémentée par le transport ; le cœur ne fait aucune E/S.
- `Client::forget(contact)` : efface la session libsignal (octets écrasés) et la clé d'identité mémorisée
  d'un contact (`contact_keys` : magasins qui suppriment réellement, tâche 17).

## Réveils groupés (`pm_core::wake`, `Messenger::enable_wake`, tâches 21/22 bis)

**Désactivés par défaut.**
- `enable_wake(relais de réveil, cible, réveils factices)` : refuse un relais qui héberge une file de
  l'appareil ou qui est son relais par défaut ; inscrit l'appareil (clé de propriétaire jetable), supprime
  l'inscription précédente, partage l'adresse de réveil avec chaque contact (message chiffré de type 13),
  sauf ceux dont la clé a changé sans validation.
- `unified_push_target(point de terminaison)` : génère la clé WebPush (P-256) et le secret de
  l'appareil, jette la clé privée.
- Après chaque message 1-à-1 déposé, demande au relais de réveil du contact (s'il en a annoncé un) de le
  réveiller ; un échec n'empêche pas l'envoi.
- `handle_wake()` : une relève ordinaire, rien d'autre ; le contenu du push n'est jamais lu.
- Entretien à chaque relève : prolongation quotidienne ; inscription perdue → événement `WakeLost`,
  contacts prévenus (type 14).
- `disable_wake()` : supprime l'inscription et prévient les contacts (type 14).
- Les messages de groupe ne déclenchent pas de réveil.

## Expiration des contacts inactifs et de l'identité (tâche 17)

- `Messenger::set_inactivity_limit(None | Some(jours))` (14 à 365 ; désactivé par défaut),
  `inactivity_limit()`, `last_seen(contact)`.
- `Event::InactivityWarning { contact, deletes_at }` (une fois, 7 jours avant) puis
  `Event::ContactExpired { contact }` (contact détruit) ; `Messenger::postpone_expiry(contact, maintenant)`
  pour le garder ; `Messenger::expire_inactive(link, maintenant)` (appelée par `poll`, utilisable hors
  ligne).
- `Event::QueueLost { contact }` : la relève de notre file reçoit « refusé » (relais redémarré — il est
  sans état durable —, file expirée ou supprimée) ; le contact ne peut plus nous écrire, il faut une
  nouvelle invitation. Une fois par contact et par lancement ; l'application affiche une alerte
  (red team RT-13). Les boîtes de groupe ne sont pas encore couvertes.
- Rétablissement automatique (red team RT-13, M7) : avant de signaler la perte, le client demande au
  facteur une file de remplacement (réserve « urgente », créée à un instant aléatoire de moyenne 10 min,
  sur un autre relais si la liste en offre un) et émet une seule fois `Event::QueueRestored { contact }`
  (l'application affiche qu'une file est en cours de création, que le contact ne peut pas écrire d'ici le
  déverrouillage suivant et que les messages envoyés pendant la panne sont perdus). À l'entretien qui
  suit la création, la file est adoptée et annoncée (`Handshake::Move`, PROTOCOL §4.2). Une file de
  remplacement perdue à son tour dans la même session donne `QueueLost`. Possible seulement si la file du
  contact a survécu (relais différents par sens). Sans facteur (lien direct des tests) : création immédiate.
- Messages en attente après un changement de file du contact (`Handshake::Move`) : repris au facteur,
  gardés dans le coffre jusqu'au dépôt effectif dans la nouvelle file, dans l'ordre ; rien n'est perdu
  si le réseau est coupé ou l'application arrêtée (nouvel essai à chaque relève, entretien ou envoi ;
  test `core/tests/courier.rs::pending_blobs_survive_a_move_handled_while_offline`).
- `Messenger::set_queue_lifetime(QueueLifetime::{Relay, Week, Month})` / `queue_lifetime()` : classe
  d'inactivité des nouvelles files (expiration de l'identité sur les relais).

## Groupes OpenMLS (tâche 18, `pm_core::group`)

- `Messenger::share_key_package(link, contact, relais, nom)` : crée une boîte de groupe et envoie un key
  package au contact (consentement explicite à être ajouté ; `Event::KeyPackageReceived` chez lui).
- `Messenger::create_group(link, relais, nom)` → `GroupId` (on en est l'administrateur) ;
  `add_member(link, groupe, contact)` (exige un key package reçu de ce contact) ;
  `remove_member(link, groupe, index)` (rotation des clés par commit MLS) ; réservés à l'administrateur
  (`Error::NotAdmin`), 32 membres au plus (`Error::GroupFull`).
- `send_group(link, groupe, message)` (texte, modification, suppression) ; `leave_group(link, groupe)`.
- `groups()`, `group_members(groupe)` → `MemberInfo { index, name, admin, me }`, `group_epoch(groupe)`,
  `group_outbox_len(groupe)` (dépôts en attente : réseau injoignable ou boîte du membre pleine ; un
  dépôt refusé pour boîte pleine est renvoyé à la relève suivante, jamais abandonné : red team RT-10).
- Clé d'envoi des boîtes par époque MLS (red team RT-12) : à chaque changement d'époque, chaque membre
  ré-enregistre (`KEY`) la clé de sa boîte dérivée par l'exportateur MLS ; un membre retiré ne peut plus
  y déposer. Dépôt refusé (boîte pas encore ré-enregistrée) : essai avec l'époque précédente, puis
  nouvel essai à chaque relève, 32 au plus.
- Événements : `GroupJoined`, `GroupMessage { group, sender, message }`, `GroupMembersChanged`,
  `GroupRemoved` ; la relève des groupes se fait dans `Messenger::poll`.
- Parseurs publics, sans effet de bord, pour le fuzzing et les auditeurs : `FrameReader::feed` (blocs de
  boîte), `frames_of` (découpe), `check_member_card` (carte de membre). Cible `core/fuzz` :
  `group_frames`.
- Magasin d'état MLS `pm_core::mls_storage::SafeStorage` (tâche 25) et fournisseur `MlsProvider` :
  remplace le `MemoryStorage` d'OpenMLS ; erreur au lieu de panique sur toute valeur illisible ;
  valeurs effacées à chaque remplacement, suppression et à la destruction ; supprimer un groupe efface
  aussi ses propositions en attente. `SafeStorage::entries` / `from_entries` : copie et construction
  du magasin pour les tests, le fuzzing (`mls_storage`) et les auditeurs, sans autre effet.

## Liaisons pour les applications (tâche 19, crate `pm-ffi`)

Interface UniFFI appelée par les l'application Android (Kotlin) ; elle ne fait que
traduire vers `pm-core`. Objet `PrivateMessenger` (appels bloquants, sérialisés par un verrou) :
- `create` / `open(dossier_coffre, phrase_de_passe, secret_appareil, facteur)` : coffre chiffré
  (Argon2id par défaut : 64 Mio, 3 itérations) ; secret d'appareil de 32 octets fourni par le keystore
  matériel ; `facteur` : canal IPC (`CourierChannel`, implémenté par l'application) vers le facteur, seul
  chemin vers le réseau. Le cœur n'ouvre aucune connexion.
- Facteur : `sync_courier(rythme)` (table des files confiée au facteur), `maintain()` (signe de vie
  quotidien, rotation automatique, destruction des anciennes files : à appeler au déverrouillage),
  `renew_all_queues()` (« renouveler toutes mes files » : conversations et boîtes de groupe, nombre de
  files remplacées), `set_rotation(jours)` /
  `rotation()` (renouvellement automatique décalé : 1 jour par défaut, 7, 30, 90, 365 ou désactivé ;
  files de réserve créées par le facteur, RT-17), `set_relays(liste)` / `relays()` (16 relais au plus ;
  les deux sens d'une conversation et les réserves sur des relais différents si possible),
  `relay_warning()` (un seul relais, ou deux sens sur le même relais), `set_decoy_pauses(n)` /
  `decoy_pauses()` (pauses leurres du facteur, 0 par défaut, 3 au plus).
- `CourierService` (processus `:facteur` seulement) : `new(dossier_tor, état, maintenant_ms)`,
  `handle(requête, maintenant_ms)`, `tick` (un échange par appel), `next_in_ms`, `collect_now` (réveil),
  `take_state` (état à chiffrer, sans horodatage ; à écrire avant le `tick` suivant), `state_saved(fait)` (écriture
  réussie ou non : aucun message n'est acquitté sans cela, RT-37), `settle(réponse, écrit)` (réponse à rendre à
  l'application : un message pas encore écrit n'est pas « pris », RT-38), `pending_len`, `mode`, `inbox_len`, `expected_slots_per_hour` (mesures de
  debug). Seul détenteur du client Tor (`pm-transport`).
- `has_unsent()` : des messages envoyés sont encore dans le coffre, pas encore pris par le facteur (stockage plein, service
  arrêté) ou, pour un texte de groupe, pas encore déposés faute de réseau (RT-39). `send_group_text` réussit alors, et rend
  « trop de messages en attente » au-delà de 256 dépôts en attente dans ce groupe. L'application l'affiche sur les discussions et dans la conversation, et demande de ne pas les renvoyer (RT-38).
- `measure_pow(bits, essais)` : temps moyen et maximal d'une preuve de travail calculée localement
  (1 à 22 bits, 1 à 100 essais, aucun réseau) ; utilisée uniquement par l'écran « Mesures (debug) ».
- Contacts : `invite(relais)` → lien `pm://invite/…` (aussi contenu du QR) ; `accept(lien, mon_relais,
  nom)` ; `contacts()` (connecté, vérifié, alerte de clé, durée éphémère) ; `rename` ; `delete_contact`
  (clés, files et historique détruits) ; `pending_invitations()`.
- Messages : `send_text(contact, texte, réponse_à)`, `edit_text`, `delete_for_everyone`,
  `send_attachment`, `send_noise`, `poll()` → événements (`Message`, `MessageEdited`, `MessageDeleted`,
  `ContactRequested`, `ContactConnected`, `IdentityChanged`, `InactivityWarning`, `ContactExpired`,
  `QueueLost`, `QueueRestored`, `GroupKeyReceived`, `GroupJoined`, `GroupMessage`, `GroupMembersChanged`, `GroupRemoved`) ;
  `history(contact)` (messages échus exclus).
- Vérification : `safety_number` (chiffres et QR), `verify_scanned`, `accept_identity_change`.
- Scan QR (partie A, point 4) : `scan_qr(octets)` classe sans aucun effet (`ScannedQr::Invitation` avec
  lien, empreinte de la clé du contact, relais et expiration ; `Verification` ; `Ignored` pour tout le
  reste, contenu vide ou au-delà de `MAX_QR_BYTES` = 4 096 octets compris) ; `own_fingerprint()` :
  empreinte de notre clé (16 groupes de 4 caractères hexadécimaux), affichée avec nos invitations.
- Réglages : `set_ephemeral`, `set_inactivity_limit` / `inactivity_limit`, `postpone_expiry`,
  `set_queue_expiry` ; `set_preference(nom, valeur)` / `preference(nom)` (préférences de l'application
  dans le coffre, tâche 20).
- Les copies de la phrase de passe et du secret d'appareil reçues par `create` / `open` sont effacées
  (`Zeroizing`) dès le coffre ouvert.
- Groupes : `share_group_key`, `create_group`, `add_member`, `remove_member`, `send_group_text`,
  `leave_group`, `groups`, `group_members`, `group_history(groupe)` → `GroupMessageView { sender,
  message }` (textes envoyés et reçus, gardés dans le coffre), `group_candidates()` (contacts qui ont
  partagé leur clé de groupe et peuvent donc être ajoutés ; `Messenger::group_key_received`).
- Avant tout dépôt chiffré (message 1-à-1, message ou commit de groupe), l'état est enregistré dans le
  coffre (`RelayLink::checkpoint`) : un arrêt brutal après l'envoi ne fait jamais réutiliser une clé de
  message au redémarrage (red team RT-11).
- Après chaque opération qui modifie l'état, celui-ci est enregistré dans le coffre ; l'historique 1-à-1
  y est tenu (envois, réceptions, modifications, suppressions pour tous, réglages éphémères, purge des
  messages échus). Erreurs `MessengerError` sans détail (ni chemin, ni adresse, ni donnée reçue).
- Fonctionnalité Cargo **`in-process-relay`** (désactivée par défaut, jamais dans une application) :
  `InProcessRelay` et `create_in_process` / `open_in_process`, relais en mémoire pour tester les liaisons
  sans réseau ; `set_reachable(false)` simule un relais injoignable (red team RT-03) ;
  `crash_after_next_send()` simule un arrêt brutal juste après le prochain dépôt accepté (déroulement de
  pile rattrapable par le test, red team RT-11).
- Outil de développement `pm-ffi-bindgen` (binaire `uniffi-bindgen`) : génère les sources Kotlin depuis la bibliothèque compilée. `scripts/kotlin-bindings-test.sh` : génère les liaisons Kotlin et
  exécute `ffi/kotlin-test` (scénario complet sur la JVM).

## Application Android (tâche 20, `android/`)

Kotlin + Jetpack Compose, minSdk 28 (Android 9), cible 36, arm64-v8a. Aucune dépendance Google Play,
aucun SDK tiers, aucune journalisation, aucun réseau depuis Kotlin : tout passe par le facteur (Rust,
Tor), dans son propre processus.
- **Premier lancement** : accueil, relais expliqué en trois dessins, phrase de passe (12 caractères au moins,
  confirmée, toujours masquée), adresse du relais, rythme, exemption de batterie si le rythme la demande, tutoriel ;
  identité créée sur l'appareil. Coffre dans `noBackupFilesDir`.
- **Secret d'appareil** (`KeystoreDeviceSecret`) : 32 octets aléatoires chiffrés en AES-256-GCM par une
  clé du keystore matériel (StrongBox si disponible, sinon TEE), utilisable seulement téléphone
  déverrouillé ; combiné par le cœur à la phrase de passe (Argon2id). Un verrouillage d'écran
  (code, schéma ou mot de passe) est **exigé sur toutes les versions d'Android** : sans lui, rien n'est
  créé et l'application demande d'en définir un ; elle ne crée jamais de clé moins protégée. L'écran de
  création avertit de ne pas le retirer ensuite. S'il est retiré, le coffre reste fermé (rien n'est
  effacé) et l'application le dit ; ce qu'Android fait alors de la clé reste à vérifier sur appareil.
- **Verrouillage** : cadenas des trois onglets (« Verrouiller ») ; automatique après passage en arrière-plan (délai réglable :
  immédiat, 30 s, 1 min par défaut, 5 min, 15 min) et après 5 minutes sans interaction au premier plan.
  Verrouiller (manuel ou automatique) confie la table à jour au facteur, **ferme le coffre** et efface
  l'état affiché ; déverrouiller le rouvre (phrase de passe), traite ce que le facteur a relevé, puis
  entretient les files (`maintain`).
- **Verrouillage d'urgence** (`EmergencyLock.kt`, `AppModel.emergencyLock`) : cinq appuis sur « volume
  bas » en moins de 2,5 s sur n'importe quel écran (les appuis ne sont pas consommés), le bouton
  « Verrouiller maintenant » de la notification permanente du facteur (récepteur non exporté, intention
  sans donnée), ou le bouton des réglages. Effet : le coffre est fermé **tout de suite** (sans confier la
  table au facteur ni attendre les appels en cours), l'état affiché et la notification de message sont
  retirés, la tâche quitte les applications récentes et **le processus principal est tué** : sa mémoire,
  clés comprises, est rendue au système. **Aucune donnée n'est effacée** ; la prochaine ouverture demande
  la phrase de passe. Le facteur (autre processus, sans clé de message) continue. Limites : ne protège
  pas contre quelqu'un qui obtient ensuite la phrase de passe ; l'effacement réel des pages mémoire par
  le système ne se vérifie que sur appareil (DEVICE_TESTING §10).
- **Écran** : `FLAG_SECURE` (ni capture, ni enregistrement, ni aperçu dans les applications récentes) ;
  aperçu des récents désactivé aussi sur Android 13+.
- **Clavier incognito** : tous les champs sont des `EditText` avec `IME_FLAG_NO_PERSONALIZED_LEARNING`,
  sans suggestions, exclus de la saisie automatique et de l'état sauvegardé de l'activité ; la phrase de
  passe est lue en octets sans passer par une `String`, puis effacée.
- **Anti-tapjacking** : tout toucher reçu pendant qu'une fenêtre d'une autre application recouvre,
  même partiellement, l'application est ignoré (`MainActivity.dispatchTouchEvent`, red team RT-08).
- **Sauvegardes** : `allowBackup=false`, règles d'extraction excluant tout (cloud et transfert
  d'appareil), trafic en clair interdit. Permissions : `INTERNET`, `CAMERA`, et pour le facteur
  `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE(_REMOTE_MESSAGING)`, `WAKE_LOCK`,
  `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (la permission réseau ajoutée par une dépendance de CameraX est
  retirée).
- **Discussions et contacts** : liste (en attente, vérifié / non vérifié, alerte « clé changée », durée éphémère),
  invitations en attente, état du facteur, bouton « Relever » (traite ce que le facteur a relevé),
  bandeau rouge si l'exemption de batterie manque en Discret ou Équilibré. « Inviter » : lien à usage unique et QR code
  (copie du lien marquée sensible dans le presse-papiers, **effacée au bout de 60 s** si elle est toujours
  là : red team RT-08) et **empreinte de notre clé**, à faire comparer. « Accepter » : lien collé ou QR
  scanné, puis **écran de confirmation** obligatoire (empreinte de la clé du contact, relais ; « Accepter »
  ou « Annuler ») : aucun QR ni lien ne déclenche d'action automatique. Lecteur QR : CameraX limité à
  l'aperçu et à l'analyse en mémoire (aucune capture, règle semgrep `no-camera-capture-android`) ;
  **le décodage du QR se fait dans le processus isolé des médias** (`sandbox.QrSandbox`, un processus
  neuf par ouverture de la caméra, détruit à sa fermeture ; règle semgrep `qr-decoder-only-in-sandbox`) :
  le processus qui détient le coffre ne reçoit que le contenu du QR, borné à 4 096 octets,
  décodage local zxing, chaque image effacée après décodage, contenu borné à 4 096 octets avant le cœur,
  seuls les QR du type attendu sont retenus (invitation ici, vérification sur l'écran du numéro de
  sécurité ; tout autre QR est ignoré sans détail et le scan continue), caméra coupée dès le premier QR
  retenu.
- **Conversation** : historique, envoi, modification et suppression pour tous (appui long sur ses
  propres messages), pièces jointes (sélecteur de fichiers du système, 1 Mio au plus, enregistrement
  manuel ; photos : voir « Photos isolées » ci-dessous), messages éphémères (5 min à 4 semaines),
  renommer, repousser l'expiration, supprimer le contact (confirmation). Envoi bloqué avec message clair
  si la clé du contact a changé.
- **Sécurité du contact** : une phrase rappelle que comparer les chiffres à distance est possible, mais que seul un scan en personne
  rend le contact « vérifié » ; numéro de sécurité (60 chiffres) et QR ; scan du QR du contact, puis
  confirmation « Comparer » avant `verify_scanned` ; acceptation explicite d'une nouvelle clé.
- **Invitation, repli proposé** (question 16, option B) : si le relais des invitations ne répond pas ou
  refuse au moment de créer une invitation, l'application propose d'utiliser un autre relais de la
  liste, un à la fois, pour cette invitation seulement. Rien n'est essayé sans accord ; le relais des
  réglages ne change pas ; l'invitation ne porte toujours qu'un relais (format inchangé, usage unique
  inchangé). Plus de relais à proposer : l'erreur est affichée.
- **Réglages** (dans le coffre) : relais des invitations, délai de verrouillage, expiration des contacts
  inactifs (désactivée, 30, 90, 180, 365 jours), expiration de l'identité (limite du relais, 7 ou 30
  jours), bruit de trafic (message factice à intervalle aléatoire de 30 s à 5 min), rythme du facteur,
  « Renouveler toutes mes files » (files recréées une à une par le facteur, dix minutes de moyenne, si
  possible sur un autre relais, en service au déverrouillage suivant), renouvellement automatique des files (chaque jour par défaut, 7, 30,
  90, 365 jours en moyenne, ou désactivé), liste « Vos relais » (ajout, retrait, avertissement rouge
  s'il n'y en a qu'un ou si une conversation a ses deux sens sur le même relais), pauses leurres
  (désactivées par défaut, réglage 1 ou 3 : en comptant la durée des pauses elles-mêmes, un peu moins
  d'une ou environ deux pauses par jour et par file ; coût affiché : jusqu'à 8 h de retard).
- **Langues et accessibilité** (partie 5, `docs/ACCESSIBILITY.md`) : textes en français et en anglais
  (`res/values-fr`, `res/values` ; anglais par défaut ; langue de l'application réglable dans les
  réglages du téléphone, Android 13+, sans sélecteur dans l'application). Pour un lecteur d'écran :
  description des boutons réduits à un symbole (menus, microphone), titres d'écran marqués comme titres,
  erreurs et informations annoncées dès leur apparition, choix exclusifs annoncés comme boutons radio.
  Texte très agrandi : titre réduit plutôt que coupé, sous-titre et indications écrits sur toute la largeur. Texte
  d'aide sous le champ du relais (ce qu'est un relais) et sous le réglage d'expiration des files.
- **Relance du facteur au démarrage du téléphone** (`facteur/BootReceiver.kt`, non exporté, processus
  `:facteur`) : seulement si le facteur a déjà servi ; le coffre reste fermé.
- **Correctif de sécurité ancien** (règle F17) : avertissement si `SECURITY_PATCH` date de plus de 90
  jours (GrapheneOS recommandé).
- **Clavier tiers et services d'accessibilité** (`LocalThreats.kt`, partie 5) : l'application lit, sans
  aucune permission, le clavier actif et les services d'accessibilité actifs dans les réglages du
  système, à chaque retour au premier plan et au déverrouillage. Elle avertit en rouge si le clavier
  n'est pas fourni avec le système (il voit tout ce qui est tapé, phrase de passe comprise) et pour tout
  service d'accessibilité actif (il peut lire l'écran), en donnant le nom de l'application concernée.
  L'avertissement s'affiche dès l'écran de création du compte et sur l'écran verrouillé ; coffre ouvert,
  « J'ai compris, ne plus afficher » le masque jusqu'à ce que le clavier ou la liste des services
  change (choix gardé dans le coffre). L'application n'empêche rien et n'envoie rien : elle informe.
  Limites : un clavier fourni avec le système (celui du constructeur, par exemple) n'est pas signalé ;
  un logiciel espion qui ne se déclare ni clavier ni service d'accessibilité n'est pas vu.
- **Facteur** (processus `:facteur`, `facteur/FacteurService.kt`), démarré au déverrouillage puis
  permanent (relancé par le système s'il est tué, sans phrase de passe) :
  - service lié **non exporté**, UID appelant vérifié à chaque transaction (`FacteurBinder`), messages
    bornés (requête IPC ≤ 512 Kio, jeton ≤ 100 caractères) ;
  - service de premier plan « messagerie à distance » avec notification permanente discrète, verrou de
    réveil partiel, boucle de créneaux dans son propre fil (aucun job, aucune alarme) ;
  - état chiffré AES-256-GCM par une clé du keystore (utilisable téléphone verrouillé), écrit à chaque
    créneau et requête, sans horodatage, date de modification remise à zéro ; aucun journal ;
  - réveil UnifiedPush : jeton comparé en temps constant, une relève de chaque file ;
  - notification « Nouveau message possible » (texte fixe) **seulement en Rapide**, application
    verrouillée (décision A1) ; en Discret et Équilibré, aucune notification tant que l'application est
    verrouillée, sauf option « Notifier les conversations en Rapide ».
- **Mesures (debug)** (APK de debug seulement, identifiant `app.privatemessenger.debug`, Réglages) :
  créneaux exécutés et attendus du facteur depuis son démarrage, écart maximal entre deux créneaux
  (compteurs en mémoire du facteur, code Binder `STATS` refusé dans la release), temps moyen et maximal
  de la preuve de travail à 20, 21 et 22 bits. Rien n'est écrit ni envoyé (docs/DEVICE_TESTING.md).
- **Rythme** (écran « Bienvenue : le facteur » au premier lancement, puis Réglages) : Discret (défaut),
  Équilibré, Rapide, chacun expliqué avec son délai, ses données (calculées) et sa batterie (« estimée »
  jusqu'aux mesures) ; groupes signalés moins discrets ; demande directe d'exemption d'optimisation de la
  batterie, obligatoire en Discret et Équilibré.
- **Présentations de contacts** (menu de la conversation, « Présenter à un autre contact… ») : A
  présente deux de ses contacts ; chacun voit la proposition dans la liste des contacts, avec le nom que
  A donne à l'autre et l'avertissement « ce contact ne sera pas vérifié », et accepte ou refuse ; quand
  les deux ont accepté, A touche « Transmettre l'invitation » ; le second touche « Terminer la mise en
  relation ». Chaque étape est un geste : rien ne part à la réception d'un message. Le contact obtenu
  porte « présenté par A, non vérifié » dans la liste et un bandeau rouge dans la conversation, qui
  mène au numéro de sécurité, jusqu'à la vérification par QR. Refuser ou annuler n'envoie rien.
  Liaisons : `introduce`, `introductions`, `accept_introduction`, `decline_introduction`,
  `forward_introduction`, `finish_introduction`, `ContactView.introduced_by`, événement
  `Introduction`. Cœur : `Messenger::introduce` et suivantes, `introduced_by` ; format : PROTOCOL
  §6.1. Limite connue et affichée : celui qui présente peut s'interposer, ce que seule la
  vérification par QR révèle.
- **Rythme par conversation** (menu de la conversation, « Rythme Rapide pour cette conversation… ») :
  confirmation obligatoire qui reprend l'avertissement du mode Rapide et précise la portée (cette
  conversation seulement, contact non prévenu, groupes au rythme général) ; marque permanente
  « Rapide · moins discret » dans l'en-tête de la conversation et dans la liste ; retour au rythme
  général sans confirmation. Liaisons : `set_contact_fast`, `ContactView.fast`. Cœur :
  `Messenger::set_fast` / `is_fast`, enregistré dans le coffre. Par défaut, aucune notification
  supplémentaire ; voir l'option suivante.
- **Notifier les conversations en Rapide** (Réglages, désactivé par défaut) : application verrouillée,
  le facteur affiche « Nouveau message possible » (même texte fixe, sans nom, ni contenu, ni nombre)
  quand il vient de relever un blob dans la file d'une conversation en Rapide, même si le rythme général
  est Discret ou Équilibré. Les autres conversations ne notifient jamais dans ces deux rythmes. Le
  facteur ne sait pas distinguer un vrai message d'un message factice : la notification peut donc
  apparaître pour rien. L'option est un fichier vide (présent ou absent) dans le dossier du facteur,
  réglée par une transaction Binder bornée, réservée à l'application.
- **Notification « Nouveau message »** (application déverrouillée en arrière-plan) : texte fixe, ni nom
  de contact, ni contenu, ni nombre, même sur l'écran verrouillé ; retirée au retour dans l'application ;
  aucun service de notification tiers.
- **Réveils UnifiedPush (tâches 21/22 bis)**, **désactivés par défaut**, écran « Réveils : explication et
  réglage » (ce que cela révèle et ne révèle pas) :
  - connecteur UnifiedPush écrit dans l'application (`UnifiedPush.kt`, spécification AND_3, aucune
    bibliothèque tierce) : liste des distributeurs installés (`<queries>`), choix de l'utilisateur,
    inscription par jeton aléatoire (UUID), accusés de réception `MESSAGE_ACK` ;
  - récepteur exporté `WakeReceiver` : ne lit que le jeton, le point de terminaison et l'identifiant
    d'accusé, **jamais le corps du message** ; un réveil est relayé au facteur, coffre ouvert ou fermé,
    qui compare le jeton en temps constant et relève une fois chaque file (blobs gardés chiffrés) ; les
    autres intentions exigent le coffre ouvert et le jeton exact ;
  - point de terminaison reçu → `enableWake` (relais de réveil choisi par l'utilisateur, différent du
    relais de messages ; réveils factices : aucun, environ 6 ou 24 par jour) ; nouveau point de
    terminaison → nouvelle inscription ; retrait par le distributeur, refus, désactivation par
    l'utilisateur → `disableWake` (et jeton retiré du facteur).
- **Groupes** (partie 4) : filtre « Groupes » de l'onglet Discussions. Liste des groupes, « Créer un
  groupe » (nom du groupe : local, gardé dans les réglages du coffre, jamais envoyé ; nom montré aux
  membres : envoyé dans le groupe, proposé de nouveau la fois suivante). Écran d'un groupe : membres
  (« noms choisis par eux, non vérifiés », administrateur signalé), messages en texte simple avec le nom
  de l'expéditeur, envoi, renommage local, « Quitter le groupe » (confirmation : les autres membres ne
  sont pas prévenus ; clés et messages effacés de l'appareil). L'administrateur seul ajoute et retire des
  membres ; un contact ne peut être ajouté que s'il l'a autorisé depuis sa conversation (⋮,
  « Autoriser à m'ajouter à un groupe », consentement explicite qui envoie sa clé de groupe et vaut pour
  un ajout). La liste des groupes et l'écran d'un groupe affichent en permanence « Les groupes sont moins
  discrets… » : les textes de groupe partent tout de suite, sans le rythme du facteur, donc le relais
  voit à quels moments un membre écrit (jamais le contenu ni la liste des membres).
- **Photos et vocaux dans les groupes** : trombone → « Envoyer une photo » (JPEG ou PNG), bouton micro (absent
  si l'envoi de vocaux est désactivé). Même chemin qu'à deux : photo décodée par le processus isolé puis
  réencodée depuis ses pixels, vocal dans le conteneur du projet, rien décodé à la réception sans un appui.
  Limites : photo réduite à 240 Kio, vocal arrêté seul à 90 secondes ; pas de fichier. **Envoi étalé** par
  le facteur sur une heure environ, même application verrouillée : toujours 32 dépôts par membre, quelle
  que soit la taille (RT-24). L'écran le dit ; l'application ne sait pas quand l'envoi est terminé. Seize
  médias au plus en attente par membre, puis erreur claire, rien n'est envoyé à moitié. Vue unique : comme
  à deux. Durée éphémère **propre à chacun** (⋮, « Mes messages ici ») : elle porte sur les textes,
  photos et vocaux que l'on envoie ; un nouveau groupe prend la durée par défaut des nouvelles
  conversations. Un message dont l'identifiant est déjà dans l'historique est ignoré.
- **Répondre à un message** (`pm_ffi::quote`) : appui long → « Répondre », dans une conversation comme
  dans un groupe ; une barre montre à quoi l'on répond, avec « Annuler ». La réponse n'emporte que
  l'identifiant du message d'origine (16 octets, déjà prévus dans le format de taille fixe) : **jamais sa
  copie**. L'extrait (une ligne, 80 caractères au plus, sans caractère de contrôle ni marque de sens
  d'écriture) est recalculé à chaque affichage à partir des messages encore présents : message échu,
  supprimé ou inconnu → « Message d'origine indisponible ». Un message à vue unique ne se cite jamais ;
  un média se cite par son genre seulement. À l'envoi, une référence à un message absent, à vue unique
  ou d'une autre conversation est retirée (le texte part sans elle).
- **Message éphémère échu** : il quitte l'écran à la relève suivante, même si rien n'arrive et même hors
  ligne ; une photo ouverte ou un vocal en lecture disparaît avec lui.
- **Désactiver l'envoi de vocaux** (Réglages, désactivé par défaut, enregistré dans le coffre) : le bouton
  d'enregistrement disparaît, le microphone n'est jamais demandé, un enregistrement en cours est
  abandonné, et une permission déjà accordée est rendue au système (Android 13 et plus). L'écoute des
  vocaux reçus reste possible.
- **Sauvegarde chiffrée manuelle** (B4, `pm_core::backup`, §5.6) : Réglages → « Sauvegarde chiffrée
  (manuelle) », **désactivée par défaut** (un interrupteur à actionner à chaque visite de l'écran ; rien
  d'automatique, rien de programmé, aucun message réseau ne peut la déclencher). « Créer une sauvegarde »
  (texte seul, ou avec pièces jointes) produit un fichier chiffré et affiche **une seule fois** une
  phrase de six mots tirée au hasard (liste EFF, ≈ 77 bits) ; l'utilisateur enregistre le fichier où il
  veut par le sélecteur du système (aucune permission de stockage). Contenu : texte et pièces jointes
  **durables** des conversations à deux, nom local des contacts. Jamais : clés, files, adresses de
  relais, messages éphémères, contenus à vue unique, groupes, réglages. « Restaurer une sauvegarde »
  (six mots + fichier) recrée les conversations en **archives en lecture seule**, listées sous les
  contacts avec la mention « archive · lecture seule » ; on ne peut que les lire ou les effacer ; pour
  écrire de nouveau à la personne, il faut la réinviter. Chiffrement : Argon2id (128 Mio, 3 passes) puis
  XChaCha20-Poly1305, taille arrondie par paliers (64 Kio, puis doublement, 32 Mio au plus).
- **Ponts Tor simples** (B5, étape 1 de l'étude `P4_6_PONTS_TOR.md` ; `pm_transport::tor::Bridges`) :
  Réglages → « Ponts Tor ». L'utilisateur colle une ligne par pont (`adresse:port empreinte`, 8 au
  plus), obtenue par ses propres moyens (aucune demande automatique de ponts : ce serait une connexion
  hors de Tor vers un tiers). Le texte va au facteur par une transaction Binder bornée (4 096
  caractères, UID vérifié) ; le facteur le valide (analyse d'Arti), le garde dans un fichier scellé par
  le keystore et recrée son client Tor. Avec des ponts, Tor n'est **jamais** joint directement
  (`bridges.enabled = true` : pas de repli) ; s'ils deviennent illisibles, le réseau est bloqué et l'écran
  le dit (RT-26). Un texte refusé ne change rien. L'écran affiche seulement
  le **nombre** de ponts en service, jamais leurs adresses. **Refusés par construction** : tout
  transport enfichable (obfs4, Snowflake, webtunnel) — aucun exécutable auxiliaire, aucune
  bibliothèque WebRTC (règles 11 et D12 intactes ; l'option `pt-client` d'Arti n'est pas compilée).
- **Ancienne copie du coffre annoncée à l'ouverture** (B6, RT-14 ; `VaultEpoch.kt`, liaisons
  `vault_epoch`, `touch_vault_epoch`, `advance_vault_epoch`) : le coffre porte une époque qui avance à
  chaque effacement volontaire (contact supprimé ou expiré, groupe quitté, « renouveler toutes mes
  files ») et au plus une fois par jour ; l'application en garde une copie hors du coffre
  (`noBackupFilesDir/vault_epoch`, scellée par une clé du keystore propre à l'époque, l'ancienne clé
  étant détruite à chaque avance). À l'ouverture, si le coffre est plus ancien que cette copie, ou si
  la copie a disparu ou ne se lit plus, une fenêtre le dit et propose « Continuer avec ce coffre » ou
  « Verrouiller ». Rien n'est effacé, l'ouverture n'est jamais refusée, rien n'est envoyé. L'époque
  n'est pas une préférence : l'application ne peut ni la lire ni l'écrire par `set_preference`
  (préfixe `vault.` réservé).
- Pas encore dans l'application : choix de plusieurs relais par conversation.
- Construction : `scripts/android-build.sh` (bibliothèque Rust via le NDK, liaisons Kotlin générées avec
  `android/uniffi-android.toml`, APK, tests Robolectric, lint). Voir `docs/BUILD.md`.

## Plate-forme (Android uniquement)

- Seule application : Android (minSdk 28, **targetSdk 37**, Android 17). Système recommandé :
  **GrapheneOS**. L'application iOS (tâche 22) est abandonnée (décision du propriétaire, `DECISIONS.md`,
  « Abandon d'iOS ») ; son code est conservé dans la branche `claude/ios-archive`.
- **Aucun service Google** : ni Play Services, ni Firebase, ni Play Integrity, ni bibliothèque de
  facturation ; l'application fonctionne sur un téléphone sans Play Services. Vérifié par la règle
  semgrep `no-google-services-android`, par l'étape CI « Aucun service Google dans l'APK » (arbre des
  dépendances de l'APK) et par le test Robolectric `the_app_runs_without_any_google_service`.

## Builds reproductibles (tâche 23, outils de build, jamais livrés)

- `scripts/reproducible-build.sh` : construit le relais, la bibliothèque Android et l'APK non signé du
  commit courant et écrit `SHA256SUMS` ; `scripts/verify-build.sh` : reconstruit et compare à un
  `SHA256SUMS` publié. Détails : `docs/BUILD.md`.

## Releases signées et journal de transparence (tâche 24, outil `pm-release`, jamais livré)

- `pm-release keygen` (clé Ed25519 hors ligne, fichier `0600`, jamais écrasé), `sign` (inscrit une
  version et l'empreinte de son `SHA256SUMS` au journal), `verify` (release inscrite, manifeste et
  artefacts identiques), `witness` (le nouveau journal prolonge l'ancien), `check` (journal entier).
- Journal `transparency/releases.log` : lignes signées et chaînées par SHA-256, format strict
  (`docs/RELEASE.md`). La CI vérifie le journal dès que la clé publique est versionnée.
- Les applications n'ont toujours aucun canal de mise à jour (règle D13).

## Contrôles automatiques (CI)

- Job `tor` (tâches 11 et 12) : déploiement Docker du relais en service onion, vérifié par
  `scripts/check-onion-relay.sh`, puis test sur le vrai réseau Tor (Arti) ; un déploiement volontairement
  fautif (`relay/tests/compose.exposed.yml`) doit être refusé par le script.
- Test « relais hostile » (`core/tests/hostile_relay.rs`, tâche 10 bis) : relais simulé qui enregistre
  tout, forge, rejoue, renvoie des réponses incohérentes et substitue une clé de contact.

- Règle semgrep `.semgrep/dynamic-code.yml` (règle D12) : interdit tout chargement de code dynamique
  (Rust : `libloading`, `dlopen`, `Command::new` côté client ; Android : chargeurs de classes, réflexion,
  WebView), avec fixtures de test.
- Job `reproducible` (tâche 23) : chaque commit construit deux fois depuis deux dossiers
  différents ; empreintes identiques exigées (relais, `libpm_ffi.so`, APK non signé).
- Job `android` (tâche 20) : bibliothèque Rust pour arm64-v8a (NDK), liaisons Kotlin, APK de release,
  tests Robolectric et lint ; dépendances Gradle vérifiées par empreinte
  (`android/gradle/verification-metadata.xml`).
- **Photos isolées** (plan de travail, partie 3, point 1) :
  - *Rien n'est affiché d'office.* Une photo reçue ou envoyée apparaît comme un bouton
    « Photo (N Kio) — toucher pour afficher » ; aucun octet n'est analysé avant cet appui. Quitter la
    conversation ou verrouiller oublie les photos ouvertes.
  - *Décodage hors du processus principal.* `sandbox.MediaSandboxService` tourne dans un processus
    `android:isolatedProcess` (`:medias`) : aucune permission, aucun réseau, aucun accès aux fichiers de
    l'application ni au coffre ; non exporté. **Un processus neuf par image** (Android 10 et plus :
    instance isolée nommée ; Android 9 : service délié après chaque image). Le service refuse de décoder
    s'il ne tourne pas dans un processus isolé.
  - *Formats et bornes.* JPEG et PNG seulement, reconnus par leur signature (le type annoncé par
    l'expéditeur est ignoré) ; fichier de 24 Mio au plus ; dimensions déclarées de 16 384 px au plus par
    côté ; image réduite à 2 048 px au plus par côté ; orientation EXIF appliquée dans le bac à sable.
  - *Pixels bruts redessinés.* Le bac à sable rend des pixels ARGB dans une mémoire partagée en lecture
    seule ; le processus principal revérifie l'état, les dimensions (1 à 2 048) et la taille de la mémoire,
    puis copie les pixels dans une image neuve. Réponse absente, fausse ou en retard (20 s), processus
    isolé tué par l'image : « Image illisible. », rien d'autre.
  - *Envoi.* Une photo choisie (JPEG ou PNG) est décodée dans le bac à sable puis **réencodée** en JPEG
    depuis ses pixels (qualité 85, 70 puis 55, puis dimensions réduites, jusqu'à tenir dans 1 Mio) : aucun
    octet du fichier d'origine ne part, donc aucune métadonnée (EXIF, GPS, appareil, vignette, profil),
    et le nom du fichier n'est pas envoyé. Le cœur nettoie encore le résultat (liste blanche de segments).
    Les autres formats d'image (WebP, HEIC, GIF…) sont refusés.
  - Tests : `MediaTest` (vrai décodeur ; aller-retour par le Binder ; bac à sable mort ou menteur),
    `AppTest` (rien avant l'appui, envoi réencodé), `FacteurTest` (manifeste : service isolé, non exporté),
    `scripts/apk-audit.py` (seul service isolé prévu, non exporté, sans filtre d'intention), règles semgrep
    `image-decoders-only-in-sandbox` et `sandbox-is-self-contained` (`.semgrep/sandbox.yml`).
    Ce que seul un appareil peut montrer (le processus isolé n'a vraiment aucun droit ; une image qui tue
    le décodeur ne tue que lui) : `docs/DEVICE_TESTING.md`, §3.
- **Médias à vue unique** (reprise de Signal, partie 3, point 6) : trombone de la conversation, « Vue
  unique : oui / non ». Le choix vaut pour **un** envoi (la prochaine photo ou le prochain message
  vocal) et un rappel est affiché tant qu'il est actif : « … Cela n'empêche pas votre contact de
  photographier son écran. » Un fichier n'est jamais à vue unique (refusé). Chez l'expéditeur : « envoi
  sans copie ». Chez le destinataire : « toucher pour ouvrir (une seule fois) » ; le contenu est retiré
  du coffre avant d'être montré (même s'il se révèle illisible) ; la photo reste à l'écran jusqu'à
  « Fermer (définitif) », au changement d'écran ou au verrouillage ; un message vocal est joué une fois.
  Pas de bouton « Enregistrer ». Décodage dans le bac à sable isolé, comme tout média.
- **Aucun aperçu de lien, aucun contenu distant** : un texte reçu est affiché tel quel ; les adresses
  qu'il contient ne sont ni cliquables ni chargées, et rien n'est jamais téléchargé à cause d'un message
  (test `links_in_a_message_are_plain_text_with_no_preview_and_no_request`, règle semgrep
  `no-link-previews-or-remote-content-android`). Le processus principal n'a de toute façon aucun accès
  au réseau.
- **Messages vocaux** (plan de travail, partie 3, point 2) :
  - *Enregistrer.* Bouton du microphone dans la conversation (absent si le téléphone n'a pas d'encodeur Opus :
    Android 9). La permission du microphone n'est demandée qu'à ce moment. Pendant l'enregistrement :
    avertissement « Votre voix et les bruits autour de vous peuvent permettre de reconnaître une personne
    ou un lieu. », « Abandonner » ou « Envoyer ». Cinq minutes au plus (arrêt automatique).
  - *Microphone relâché aussitôt.* Il est rendu dès l'arrêt, avant l'encodage, et dans tous les autres
    cas : abandon, retour, verrouillage, passage en arrière-plan, durée maximale. Sur Android 13 et
    plus, la permission elle-même est rendue au système à la fermeture de l'application
    (`revokeSelfPermissionOnKill`). Aucun service au premier plan de type microphone : l'application ne
    peut pas enregistrer hors de l'écran. Source audio « MIC », jamais un mode d'appel (règle 11).
  - *Ce qui part.* Son brut 16 kHz mono, complété par du silence jusqu'au palier de durée (5 s jusqu'à
    une minute, 15 s ensuite), encodé en Opus (16 kbit/s) par l'encodeur du téléphone, rangé dans le
    conteneur du projet : ni date, ni nom de logiciel, ni étiquette, ni nom de fichier. Le son brut est
    effacé de la mémoire après l'encodage. Un fichier audio choisi dans le téléphone part comme un
    fichier ordinaire, jamais comme un message vocal.
  - *Écouter.* « Message vocal (≈ N s) — toucher pour écouter » : la durée affichée est celle du palier ;
    rien n'est décodé avant l'appui. Le décodage se fait par le décodeur Rust du cœur **dans le
    processus isolé jetable** du bac à sable (un par message) ; le processus principal ne vérifie que le
    conteneur. Le système ne reçoit que des échantillons bruts (`AudioTrack`) : jamais `MediaPlayer`,
    jamais d'extracteur de conteneur. Second appui : arrêt. Message mal formé : « Message vocal
    illisible ». Pas d'enregistrement dans un fichier.
  - Verrouillage pour inactivité suspendu pendant un enregistrement ou une écoute (cinq minutes au plus).
  - Tests : `core/tests/voice.rs` (vrai enregistrement libopus décodé ; mal formés ; aucune métadonnée ;
    paliers), `core/tests/attachments.rs`, cibles de fuzzing `voice` et `voice_decode`, `UnitTest`
    (enregistreur : microphone relâché, silence jusqu'au palier, durée maximale), `AppTest` (permission
    demandée au moment d'enregistrer, microphone relâché dans tous les cas, rien de décodé avant l'appui),
    `MediaTest` (décodage par le bac à sable, réponses hostiles), règles semgrep
    `voice-decoder-only-in-sandbox` et `microphone-only-in-voice-recorder`. Sur appareil :
    `docs/DEVICE_TESTING.md`, §4.
- **Aucun appel audio ou vidéo** (règle 11) : `scripts/apk-audit.py` refuse toute bibliothèque d'appel
  (WebRTC, pjsip, linphone, jitsi, ringrtc, livekit, mediasoup, Twilio, Agora — code ou bibliothèque
  native), tout appel aux API `android.telecom`, `android.net.sip`, `android.net.rtp`, et toute permission
  ou fonction de téléphonie ; règle semgrep `no-call-libraries-android`.
- Règles semgrep `.semgrep/android.yml` (tâche 20) : aucune journalisation (règle 5), aucune connexion
  réseau depuis Kotlin (Tor seulement, via le cœur), aucun identifiant d'appareil (règle F18), aucune
  préférence en clair (`SharedPreferences`, `DataStore`), aucun service Google (Play Services,
  Firebase, Play, facturation) ; plus le jeu `p/kotlin`.
- Test `tests/tests/readme.rs` (règle F19) : le README dit contre quoi l'application protège et contre quoi
  non, sans jamais se dire « inviolable ».

## Campagne red team (`pm-redteam`, outil de test, jamais livré)

- Crate `redteam/` : code d'attaque **uniquement sous forme de tests**, contre nos composants en local
  (relais TCP, relais de réveil, cœur, liaison avec relais en mémoire). Chaque test démontrait une faille
  avant sa correction et reste comme test de non-régression ; voir `docs/REDTEAM.md`.
- Tests de propriétés (`proptest`, `properties.rs`), attaques par rejeu MLS (`group_attacks.rs`),
  saut de compteur (`session_attacks.rs`), coffre modifié, tronqué ou restauré (`vault_attacks.rs`),
  simulation de corrélation des dépôts avec et sans bruit (`metadata_correlation.rs`, graine fixe).
- Cibles de fuzzing structuré : `core/fuzz` `app_message_structured`, `relay/fuzz` `relay_sessions`.
- Scripts exécutés en CI : `scripts/build-time-code.py` (inventaire du code exécuté à la compilation,
  échec si un `build.rs` contient du code réseau) et `scripts/apk-audit.py` (analyse statique hors ligne
  de l'APK de release : manifeste, permissions, composants exportés, bibliothèques natives, DEX).

## Tests de bout en bout (`pm-e2e`, outil de test, jamais livré)

- `TcpLink` : implémentation de `RelayLink` sur TCP **direct** (sans Tor), réservée aux tests locaux :
  lecture du `HELLO`, signature, preuve de travail, blocs de 16 Kio, comptage des octets échangés.
- Tests : conversation complète (texte, réponse, modification, suppression, accusé), numéros de sécurité
  et vérification par QR, deux relais, blocs de taille fixe uniquement, suppression de contact, invitation
  à usage unique — avec de vrais coffres SQLCipher et de vrais serveurs relais.
- Fonctionnalité Cargo `tor-network-tests` : active `tests/tor_e2e.rs` (tâche 14), bout en bout complet
  **via le vrai réseau Tor** : trois clients (coffres réels, un client Arti chacun), deux relais onion
  différents (Docker et binaire seul), invitation par lien, invitation non réutilisable, vérification des
  clés, conversation complète dans les deux sens, bruit de trafic, suppression de contact. Exécuté par le
  job CI `tor`.

## Pièces jointes (tâche 15)

- `pm_core::media` : `detect(data)` (JPEG, PNG ou autre, d'après le contenu) et `sanitize(data)` (retire
  toutes les métadonnées d'une image JPEG ou PNG par liste blanche de segments, sans réencoder les pixels ;
  autre contenu rendu inchangé ; image corrompue refusée). L'orientation EXIF est perdue.
- Messages `Body::Attachment(AttachmentInfo)` (genre image / fichier / note vocale, taille ≤ 1 Mio,
  type MIME, nom facultatif) et `Body::Chunk` (blocs de 8 132 octets au plus).
- `Messenger::send_attachment(link, contact, &OutgoingAttachment)` : nettoie, vérifie (une image doit être
  un JPEG ou un PNG ; type MIME déduit du contenu), envoie l'en-tête et les blocs, complète par des messages
  factices jusqu'à `attachment_deposits(n)` dépôts (puissance de deux) ; renvoie l'identifiant.
- Réception : `Event::Attachment { contact, header, data }` une fois la pièce jointe complète et
  cohérente ; au plus `MAX_INCOMING_ATTACHMENTS` (2) inachevées par contact ;
  `Messenger::incoming_attachments()` (nombre en cours).
- Non retiré : les métadonnées des autres formats (PDF, documents, audio) — l'interface devra le signaler.
- **Vue unique** (reprise de Signal, partie 3, point 6) : `OutgoingAttachment::view_once` (image ou
  message vocal ; refusé pour un fichier, rien n'est envoyé). L'en-tête porte un indicateur
  (`AttachmentInfo::once`, `view_once`). `Store::take_attachment(contact, message, instant)` rend le
  contenu reçu une seule fois et l'efface du coffre avant de le rendre ; le message reste dans
  l'historique, sans contenu. Liaison : `send_attachment(…, view_once)`, `open_once(contact, message)`,
  et `Content::Attachment { view_once, opened }` (le contenu d'une vue unique n'est jamais dans
  l'historique ni dans un événement). Aucun accusé « vu ».
- **Historique de l'expéditeur** : `send_attachment` renvoie l'en-tête et le contenu réellement envoyé
  (`SentAttachment`) ; la liaison les garde dans l'historique de l'expéditeur, sauf pour une vue unique.
- **Messages vocaux** (`pm_core::voice`, partie 3, point 2) : conteneur du projet `PMV1` (signature,
  durée audible, nombre de paquets, paquets Opus préfixés par leur longueur ; aucun champ libre, aucun
  octet en trop) ; `pack` (assemble et vérifie), `inspect` (durées, sans décoder), `decode` (échantillons
  mono 16 bits à 16 kHz, limités à la durée audible ; décodeur `ruopus`, Rust sans dépendance, `unsafe` limité à des noyaux SIMD x86-64),
  `padded_duration_ms` (paliers : 5 s jusqu'à une minute, 15 s ensuite, 5 minutes au plus).
  `send_attachment` n'accepte comme note vocale que ce conteneur, impose le type `audio/x-pm-voice` et
  retire le nom. Liaison : `voice_pack`, `voice_inspect`, `voice_decode`, `voice_padded_duration_ms`,
  `voice_sample_rate`, `voice_max_duration_ms` (fonctions pures : ni coffre ni réseau).

## Messages éphémères (tâche 16)

- `Messenger::ephemeral(contact)` : durée de la conversation (0 = désactivé, valeur par défaut).
- `Messenger::set_ephemeral(link, contact, secondes)` : 0 ou 5 min à 4 semaines ; envoie le réglage au
  contact (message de type 6) et l'applique ; valeur hors bornes refusée sans envoi. Le message renvoyé
  est à afficher dans l'historique.
- Réception d'un réglage : appliqué à la conversation et rendu comme `Event::Message` (visible).
- `Messenger::compose(contact, corps, réponse)` : message de contenu à la durée de la conversation ;
  `Messenger::send` refuse un contenu d'une autre durée ; les pièces jointes prennent la durée de la
  conversation (`OutgoingAttachment` n'a plus de champ d'expiration).
- **Durée par défaut** (reprise de Signal, partie 3, point 6) : `Messenger::default_ephemeral()` /
  `set_default_ephemeral(secondes)` (0 par défaut, sinon 5 min à 4 semaines, conservée dans le coffre).
  Appliquée à toute nouvelle conversation au moment où elle est établie, et proposée une fois au contact
  (message de type 17). Si les deux côtés ont une durée par défaut, la plus courte non nulle l'emporte des
  deux côtés ; un réglage fait à la main l'emporte toujours sur une proposition ; une proposition ne fait
  rien envoyer. Les conversations existantes ne changent pas. Réglages de l'application : « Messages
  éphémères des nouvelles conversations ».
- Effacement : `AppMessage::expires_at(instant)` (envoi ou réception), puis `Store::messages` /
  `Store::purge_expired` (voir Coffre local). L'application appelle `purge_expired` à l'ouverture et
  périodiquement (phase 5).

## Bruit de trafic (`pm_core::noise`, tâche 13)

- `NoiseLevel` : `Off` (défaut), `Low` (≈ 30 min), `Normal` (≈ 5 min), `High` (≈ 1 min) ;
  `mean_interval()`, `next_delay(rng)` (loi exponentielle bornée à [`MIN_DELAY` = 1 s,
  `MAX_DELAY_FACTOR` × moyenne]).
- `Messenger::send_noise(link)` : envoie un message factice à un contact prêt tiré au hasard (jamais à un
  contact bloqué par un changement de clé) ; `false` sans requête s'il n'y en a aucun. Indiscernable d'un
  vrai message pour le relais et le réseau ; jeté sans événement à la réception.

## Facteur (`pm-courier`, processus `:facteur` sur Android)

Service d'arrière-plan **sans coffre** : il dépose et relève aux créneaux du rythme choisi, sans jamais
détenir la clé d'identité, les sessions libsignal, l'état MLS ni la clé du coffre (dépendances vérifiées
par `tests/courier_deps.rs`, mémoire vérifiée par `tests/courier_process.rs`).
- `table` : table des files (relais, clés d'authentification et d'envoi des files, blobs scellés en
  attente, plafond de 512 blobs par conversation, décision B), format binaire strict et versionné.
- `ipc` : requêtes et réponses du processus principal (mettre à jour la table, relever la boîte de
  réception, état), trame bornée à 512 Kio, format décrit dans `docs/PROTOCOL.md` §12 ; fuzzé
  (`courier/fuzz`, cibles `ipc` et `state`).
- `courier` : créneaux (Discret 5 min, Équilibré 1 min, Rapide en relève), dépôt réel ou factice
  indistinguable à chaque créneau, relève de chaque file, boîte de réception de blobs **encore chiffrés**,
  `collect_now` (réveil UnifiedPush : le premier échange de chaque file, le second par `tick`, sans
  déplacer les créneaux), état à sauvegarder après chaque appel à `tick` (le rythme des écritures ne
  révèle pas les vrais dépôts).
- Relève de forme fixe (A2, RT-18) : exactement deux échanges `RECV` par créneau (`EXCHANGES_PER_SLOT`),
  file vide ou non ; huit (`CATCH_UP_EXCHANGES`) au premier créneau de chaque file après un arrêt du
  facteur ; `tick` exécute un échange par appel et `mid_slot` dit s'il en reste ; un blob n'est acquitté
  auprès du relais (par l'échange suivant) qu'après `save`. Coût et latence mesurés par
  `courier/tests/cost.rs`.
- Aucun journal, aucun horodatage écrit (décision du propriétaire, ajout 4).

## Transport (`pm-transport`)

- `Link<C: Connector>` : implémente `RelayLink` (interface synchrone du cœur) au-dessus d'un runtime tokio
  interne. Une connexion par file (`IsolationKey::for_command`, clé locale jamais transmise), connexion
  jetable pour `NEW`, au plus `MAX_SESSIONS` connexions, réutilisation limitée à `REUSE_WINDOW` (90 s),
  délai `OPERATION_TIMEOUT` (60 s) par opération, reprise unique si le relais a fermé une connexion
  inactive avant toute réponse. `open_sessions()` (nombre de connexions ouvertes, pour les tests).
- `BlockSession` : échange de blocs de 16 384 octets (`HELLO`, signature, preuve de travail) ; chaque bloc
  est vidé (`flush`) aussitôt écrit.
- `TorConnector` (Arti) : n'accepte que des adresses `.onion` (toute autre adresse est refusée sans
  connexion, donc sans résolution DNS) ; chaque connexion sur un circuit isolé (`IsolationToken` neuf).
  `is_bootstrapped()`. État d'Arti (gardes, cache d'annuaire) dans les dossiers `TorDirs::under(base)`.
- `tor_link(&TorDirs)` : construit le lien client complet via Tor.
- Aucun journal (aucun abonné `tracing`), erreurs génériques (`Error::Network`).
- Fonctionnalité Cargo `tor-network-tests` (tests uniquement) : active le test d'intégration
  `tests/tor_network.rs` : diagnostic par étapes (amorçage d'Arti, puis flux vers le service onion), puis
  conversation complète entre deux clients via un relais publié en service onion (`PM_TEST_ONION`). Exécuté par le job CI `tor` ; n'ajoute aucun code au crate.
- Réveil d'un contact : difficulté annoncée au-delà de `MAX_WAKE_POW_BITS` (22) refusée sans calcul,
  délai total `WAKE_TIMEOUT` (15 s) : un relais de réveil hostile choisi par un contact ne peut pas geler
  l'application (red team RT-04).

## Vérification formelle (`formal/`, jamais livré)

Premier modèle Tamarin du 1-à-1 (`formal/one_to_one.spthy`, B7) : invitation, poignée de main, message,
« file déplacée », « renouvellement », face à un relais entièrement malveillant. 37 lemmes vérifiés par
l'outil (Tamarin 1.10.0, Maude 3.5), aucun falsifié ; dont la preuve qu'une demande n'aboutit que sur son
invitation (RT-22). Ce que le modèle représente, ce qu'il abstrait
(libsignal est un canal authentifié idéal) et ce qu'il ne prouve pas : `formal/README.md`. Aucun code
de l'application n'en dépend ; l'outil n'est ni une dépendance du build ni dans la CI.

## Relais par QR code et thème clair (2026-12-23)

- Champ du relais (premier écran, relais des invitations, autre relais) : une phrase d'explication et « Scanner le QR du
  relais ». Même caméra et même processus isolé que les autres scans. Seule une adresse `<56 caractères>.onion:<port>`
  est retenue ; elle est écrite dans le champ, jamais utilisée sans que l'utilisateur valide.
- Les champs natifs prennent les couleurs de l'interface, en clair et en sombre.

## Interface (branche `claude/design`, 2026-12-23)

Interface seulement : ni la cryptographie, ni le protocole, ni le relais ne changent. Aucune dépendance, permission ou
connexion en plus. Police du système ; clair ou sombre selon le téléphone. Icônes dessinées pour l'application.

- **Disposition** : celle de l'image du propriétaire ; écarts restants dans [ECARTS_IMAGE.md](ECARTS_IMAGE.md). Sur les premiers
  écrans et au verrou, le bouton principal est en bas, ou suit le contenu et défile avec lui si l'écran est petit.
- **Trois onglets** : Discussions, Contacts, Réglages. Les autres écrans ont une flèche de retour.
- **Discussions** : conversations et groupes, du plus récent au plus ancien ; initiale, extrait du dernier message, heure,
  nombre de non lus ; filtres Toutes / Non lues / Groupes ; bouton + (inviter, accepter, créer un groupe).
  - *Non lus* : comptés en mémoire, coffre ouvert. Seul est gardé, dans le coffre SQLCipher (préférence `read_<id>`),
    un repère du dernier message lu ; il est effacé avec le contact ou le groupe.
  - *Recherche* : noms et textes, sans tenir compte des accents ni des majuscules, en parcourant l'historique en mémoire.
    Aucun index, rien n'est écrit ; mots cherchés et résultats sont oubliés au verrouillage.
- **Conversation** : bulles avec l'heure, jour, citation, « s'efface à… ». Trombone : fichier, vue unique. Le microphone
  devient « Envoyer » dès qu'un texte est écrit. Appui long : répondre, modifier, supprimer.
  - *Aucun état d'envoi par message* (ni horloge ni coche) : l'application ne le connaît pas. Les accusés de réception
    restent internes, comme avant.
  - *Clé changée* : alerte rouge en haut de la conversation, envoi bloqué, bouton vers le numéro de sécurité.
- **Tutoriel du premier contact** : trois pages, « Passer », et « Où en êtes-vous ? » qui montre l'avancement réel. Se
  revoit depuis Réglages → Aide.
- **Réglages** rangés en sections : verrouillage et sécurité, vos relais, rythme, messages, files et trafic, réveils,
  ponts Tor, sauvegarde, aide. Aucun réglage n'a disparu. « Montrer mon code », en haut, crée une invitation, comme « Inviter ».
- **Contacts** : trois gestes en haut ; « Créer un groupe » mène à la liste des groupes, où l'avertissement se lit d'abord.
- **Numéro de sécurité** : toujours les soixante chiffres, en douze cases lues ligne par ligne. **QR codes** : noirs sur blanc, même en mode sombre.
