# private-messenger

Messagerie privée open source : sans numéro de téléphone ni e-mail, chiffrée de bout en bout, avec protection des métadonnées via Tor.

> ⚠️ **Prototype en développement.** Ce logiciel n'a fait l'objet d'aucun audit de sécurité externe. Ne l'utilisez pas pour des communications sensibles.

## Plate-forme

**Android uniquement**, sans aucun service Google : l'application fonctionne sur un téléphone sans Play
Services. Système recommandé : **[GrapheneOS](https://grapheneos.org/)** (mises à jour de sécurité
rapides, durcissement du système, Play Services absents ou isolés). Il n'y a pas de version iOS : sur
iPhone, les notifications passent forcément par Apple, les captures d'écran ne peuvent pas être bloquées,
et le binaire distribué, re-signé par l'App Store, ne peut pas être comparé à un build reproductible
(`DECISIONS.md`, « Abandon d'iOS »).

## Principes

- Aucune cryptographie maison : libsignal, OpenMLS, SQLCipher.
- Aucun identifiant global, aucune télémétrie.
- Sécurité vérifiable : code ouvert et builds reproductibles.

## Contre quoi l'application protège

Objectif de conception, à confirmer par un audit externe (voir `docs/THREAT_MODEL.md` pour le détail) :

- **Lecture des messages par un relais, son opérateur ou quiconque le saisit** : chiffrement de bout en bout
  (libsignal, PQXDH + Double Ratchet) puis chiffrement de file ; le relais ne stocke que des blobs de
  taille fixe, à durée de vie limitée.
- **Relais hostile** qui forge, rejoue ou altère des messages, ou tente d'obtenir des clés : aucun message
  réseau ne déclenche d'action (pas de commande, d'export ni d'effacement à distance), aucune clé privée ne
  quitte l'appareil, un message forgé ou rejoué est rejeté.
- **Enregistrement du trafic puis vol d'une clé plus tard** : confidentialité persistante (les clés
  usagées sont effacées), couche post-quantique contre un déchiffrement futur.
- **Homme du milieu à l'ajout d'un contact** : empreinte de la clé d'identité dans l'invitation, numéro de
  sécurité, et tout changement de clé d'un contact bloque l'envoi jusqu'à votre validation explicite.
- **Identification par un compte** : ni numéro de téléphone, ni e-mail, ni identifiant global.
- **Relier vos conversations entre elles** (côté relais) : une file différente par contact et par sens,
  éventuellement sur des relais différents ; tout le trafic client passe par Tor.
- **Éditeur de l'application** : aucune clé maîtresse ni destinataire caché, relais interchangeables et
  auto-hébergeables, aucun code téléchargé à l'exécution ; relais et APK reconstruits à l'identique par n'importe qui
  (`scripts/verify-build.sh`, builds reproductibles vérifiés en CI).

## Contre quoi elle ne protège pas

- **Téléphone déjà compromis** (logiciel espion, accès root) ou déverrouillé entre de mauvaises mains : il
  voit ce que vous voyez. GrapheneOS est recommandé ; l'application avertit si le correctif de sécurité
  du système est trop ancien, si votre clavier vient d'une application installée ou si un service
  d'accessibilité est actif (deux moyens courants de lire ce que vous tapez ou voyez).
- **Vos contacts** : captures d'écran, transferts, appareil d'un contact saisi.
- **Adversaire global** capable d'observer tout Internet : Tor et le bruit de trafic atténuent la
  corrélation temporelle, sans l'éliminer.
- **Révéler que vous utilisez Tor** ou cette application : un observateur réseau peut le deviner.
- **Réveils (notifications), si vous les activez** (désactivés par défaut) : votre distributeur
  UnifiedPush, ainsi que l'opérateur du relais de réveil, apprennent que votre téléphone utilise
  l'application et à quels moments il est réveillé (jamais le contenu, l'expéditeur ni la conversation) ;
  s'ils s'entendent avec votre relais de messages, ils peuvent rapprocher un dépôt et un réveil.
- **Phrase de passe faible** ou divulguée.
- **Déni de service** : un relais peut refuser ou perdre des messages (il ne peut pas les lire).
- **Défauts non encore découverts** : aucune garantie absolue n'existe ; ce logiciel n'est pas audité.

## Documentation

- `docs/THREAT_MODEL.md` — modèle de menace (ce qui est protégé, contre qui, et ce qui ne l'est pas).
- `docs/PROTOCOL.md` — description du protocole pour les auditeurs.
- `docs/FEATURES.md` — liste exhaustive de ce que fait le logiciel.
- `docs/SECURITY.md` — signaler une vulnérabilité.
- `docs/BUILD.md` — construction et vérifications.
- `docs/AUDIT.md` — risques restants, état des protections.
- `docs/EXTERNAL_AUDIT.md` — préparation de l'audit externe : zones critiques, questions ouvertes.
- `CLAUDE.md` — spécification complète et plan de travail ; `PROGRESS.md`, `DECISIONS.md` — suivi.

> **Un audit de sécurité externe par des spécialistes est obligatoire avant toute diffusion publique.**

## Licence

AGPL-3.0 — voir `LICENSE`.
