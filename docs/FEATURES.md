# Fonctionnalités

Liste exhaustive de ce que fait le logiciel (règle 8 de `CLAUDE.md` : aucune fonction cachée).
Toute fonctionnalité ajoutée au code doit être décrite ici dans le même commit.

## Relais (`pm-relay`)

- `pm-relay --version` : affiche la version.
- `pm-relay --config <fichier.toml>` : démarre le relais (voir `relay/relay.example.toml`). Configuration
  invalide ou illisible → message générique, code de sortie 1. Tout autre argument → usage, code 2.
- Service de files (PROTOCOL §3.2) : création (`NEW`), enregistrement de la clé d'envoi (`KEY`), dépôt
  (`SEND`), lecture (`RECV`), acquittement (`ACK`), destruction (`DEL`) ; blocs de 16 Kio dans les deux sens.
- Expiration : blobs non récupérés effacés après `blob_ttl_hours` (≤ 14 jours) ; files sans activité du
  destinataire détruites après `queue_inactivity_days` ; vérification toutes les 10 minutes.
- Quotas : files, blobs par file, blobs au total, connexions simultanées ; connexions inactives fermées.
- Anti-spam anonyme : preuve de travail (`pow_bits`, défaut 20, annoncée dans `HELLO`) exigée pour la
  création de file et le dépôt non signé de premier contact ; aucune identification des clients.
- Aucune journalisation, aucune adresse IP lue ni stockée, état uniquement en mémoire.
- Image Docker : `relay/Dockerfile` (distroless, utilisateur non root).

## Protocole (`pm-proto`)

- Encodage et décodage stricts des blocs, commandes et réponses ; signatures Ed25519 liées à la session ;
  types d'identifiants dont la sortie de débogage est masquée.
- `pow::solve` / `pow::check`, `SignedCommand::solve_pow`, `needs_pow`, `check_pow` : preuve de travail
  hashcash (SHA-256) liée à la session et à la commande.

## Cœur (`pm-core`)

### Coffre local (`pm_core::store`, `pm_core::keys`)
- `Store::create(dossier, phrase_de_passe, secret_appareil, paramètres)` : crée un coffre chiffré
  (`vault.params` + `vault.db` SQLCipher, mode 0600) et génère l'identité libsignal de l'utilisateur.
  Aucune inscription, aucune donnée envoyée sur le réseau.
- `Store::open(dossier, phrase_de_passe, secret_appareil)` : ouvre le coffre ; erreur unique
  `WrongCredentials` si l'un des deux facteurs est faux.
- `Store::identity_key_pair()` : relit la paire de clés d'identité.
- Journalisation interne de SQLCipher désactivée (`cipher_log_level = NONE`).
- `derive_storage_key` : dérivation Argon2id + HKDF de la clé de la base (deux facteurs).
- `VaultParams::parse` / `to_bytes` : lecture et écriture strictes de l'en-tête du coffre.

### Sessions 1-à-1 (`pm_core::session`)
- `Client::new(identité)` : client en mémoire (sessions non persistées pour l'instant).
- `Client::prekey_bundle()` : génère un bundle de pré-clés neuf (unique, signée, Kyber1024).
- `Client::start_session(contact, bundle)` : établit une session PQXDH ; refuse une identité modifiée.
- `Client::encrypt` / `Client::decrypt` : chiffrement Double Ratchet, format filaire `[type] || message`.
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
  (contact repassé « non vérifié »).

### Format des messages (`pm_core::message`)
- `AppMessage::new(id, reply_to, expiration, corps)` : message validé (texte, modification, suppression
  pour tous, accusé de réception, réglage éphémère, factice).
- `AppMessage::encode` : encodage en exactement 8 192 octets (padding nul), effacé de la mémoire après usage.
- `AppMessage::decode` : décodage strict ; toute violation est refusée.
- `MessageId::random()` : identifiant aléatoire de message.
- Les pièces jointes (type 2) sont réservées et refusées jusqu'à la tâche 15.

### Files et chiffrement de file (`pm_core::queue`)
- `QueueKey::random()` : clé symétrique de file (32 octets), effacée à la destruction, jamais affichée.
- `seal_blob(clé, send_id, message)` / `open_blob` : chiffrement XChaCha20-Poly1305 avec padding vers un
  blob de taille fixe (12 328 octets), lié à sa file ; tout blob altéré ou déplacé est refusé.

### Invitations (`pm_core::invitation`)
- `Invitation` : invitation à usage unique valable 7 jours (file d'invitation, clé de file, bundle
  libsignal) ; `encode` / `decode` (QR code, décodage strict et canonique), `to_link` / `from_link`
  (`pm://invite/<base64url>`).

### Contacts et messagerie (`pm_core::messenger`, `pm_core::handshake`)
- `Messenger::create_invitation(lien, relais, maintenant)` : crée une file et une invitation.
- `Messenger::accept_invitation(lien, invitation, mon_relais, nom, maintenant)` : refuse une invitation
  expirée (`Expired`) ou déjà utilisée ; crée la file de réponse et envoie la demande.
- `Messenger::poll(lien, maintenant)` : relève toutes les files, mène la poignée de main à trois messages
  (événements `ContactRequested`, `ContactConnected`), renvoie les messages reçus (`Message`), ignore les
  messages factices et tout blob illisible, détruit les invitations expirées.
- `Messenger::send(lien, contact, message)` : envoie un message applicatif (`NotReady` avant la fin de la
  poignée de main) ; chaque dépôt est signé par la clé d'envoi de la file.
- `Messenger::delete_contact` : détruit la file de réception sur le relais et oublie session et clés.
- `Messenger::set_name` / `name` : nom local du contact (≤ 256 octets), jamais transmis.
- `Messenger::contacts`, `pending_invitations`, `client_mut` (numéros de sécurité, vérification).
- `RelayAddress` : adresse de relais validée (`[a-z0-9._:-]`, ≤ 255 octets), masquée en débogage.
- `RelayLink` : interface vers les relais, implémentée par le transport ; le cœur ne fait aucune E/S.
- `Client::forget(contact)` : oubli de la session libsignal d'un contact.

## Tests de bout en bout (`pm-e2e`, outil de test, jamais livré)

- `TcpLink` : implémentation de `RelayLink` sur TCP **direct** (sans Tor), réservée aux tests locaux :
  lecture du `HELLO`, signature, preuve de travail, blocs de 16 Kio, comptage des octets échangés.
- Tests : conversation complète (texte, réponse, modification, suppression, accusé), numéros de sécurité
  et vérification par QR, deux relais, blocs de taille fixe uniquement, suppression de contact, invitation
  à usage unique — avec de vrais coffres SQLCipher et de vrais serveurs relais.

## Transport (`pm-transport`)

- Aucune fonctionnalité pour l'instant (crate vide, documentée).
