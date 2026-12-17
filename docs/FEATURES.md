# Fonctionnalités

Liste exhaustive de ce que fait le logiciel (règle 8 de `CLAUDE.md` : aucune fonction cachée).
Toute fonctionnalité ajoutée au code doit être décrite ici dans le même commit.

## Relais (`pm-relay`)

- `pm-relay --version` : affiche la version et se termine. Tout autre argument provoque l'affichage
  de l'usage et le code de sortie 2. Aucune connexion réseau, aucun fichier lu ou écrit.

## Cœur (`pm-core`)

### Coffre local (`pm_core::store`, `pm_core::keys`)
- `Store::create(dossier, phrase_de_passe, secret_appareil, paramètres)` : crée un coffre chiffré
  (`vault.params` + `vault.db` SQLCipher, mode 0600) et génère l'identité libsignal de l'utilisateur.
  Aucune inscription, aucune donnée envoyée sur le réseau.
- `Store::open(dossier, phrase_de_passe, secret_appareil)` : ouvre le coffre ; erreur unique
  `WrongCredentials` si l'un des deux facteurs est faux.
- `Store::identity_key_pair()` : relit la paire de clés d'identité.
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

## Transport (`pm-transport`)

- Aucune fonctionnalité pour l'instant (crate vide, documentée).
