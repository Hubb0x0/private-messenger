# Campagne red team interne

Campagne menée contre nos propres composants, **en local uniquement** (relais, relais de réveil, cœur,
liaison, application dans ses tests) : aucune attaque contre un service tiers ni contre le réseau Tor
public. Le code d'attaque n'existe que sous forme de tests (crate `redteam/`, jamais livré). Pour
chaque faille : un test qui la démontre (il échouait), la correction, puis le même test, devenu test de
non-régression.

Gravité : **critique** (lecture de messages, usurpation, clé exfiltrable), **haute** (déni de service
global bon marché, contournement d'un contrôle annoncé), **moyenne** (déni de service ciblé, fuite
limitée, donnée qui reste dans le coffre), **basse** (oracle difficile à exploiter, durcissement).

Une revue indépendante a été faite en parallèle par un relecteur qui n'avait que le dépôt (commit
e95f85f) et `THREAT_MODEL.md` ; la comparaison est à la fin.

## Constats

| N° | Constat | Gravité | État | Test |
|---|---|---|---|---|
| RT-01 | Rejeu d'une preuve de travail dans la même connexion (relais et relais de réveil) | haute | corrigé | `relay_attacks::rt01_*`, `wake_attacks::rt01_*` |
| RT-02 | Oracle de temps : invitation encore inutilisée ou non | basse | corrigé | `relay_attacks::timing::rt02_*` |
| RT-03 | Contact supprimé hors ligne : historique resté dans le coffre ; éphémères échus non purgés sans relève réussie | moyenne | corrigé | `vault_attacks::rt03_*` |
| RT-04 | Relais de réveil choisi par un contact : difficulté 28 ou silence → application gelée | moyenne | corrigé | `contact_attacks::rt04_*`, `wake_attacks::rt04_*` |
| RT-05 | SSRF : le relais de réveil vise le réseau interne de l'hébergeur | moyenne | corrigé | `wake_attacks::rt05_*` |
| RT-06 | Épuisement des quotas globaux du relais (blobs, files) à coût faible | haute | **corrigé** (décision du propriétaire) : coût ×14 | `relay_attacks::rt06_*`, `relay/tests/state.rs::rt06_*` |
| RT-07 | `cargo deny` autorisait toute l'organisation `signalapp` comme source git | basse | corrigé | `deny.toml` (contre-test manuel) |
| RT-08 | Android : tapjacking (superposition) et invitation laissée dans le presse-papiers | moyenne | corrigé | `AppTest.touches_through_an_overlay_are_ignored`, `AppTest.a_copied_invitation_is_wiped_from_the_clipboard` |
| RT-09 | Fausse alerte « clé changée » injectée par un message PreKey forgé (bundle déjà consommé) | moyenne | corrigé | `session_attacks::rt09_*`, `hostile_relay::replayed_invitation_with_another_key_is_dropped_without_false_alert` |
| RT-10 | Groupe : commit refusé par une boîte pleine abandonné → membre exclu pour toujours | moyenne | corrigé | `group_attacks::rt10_*` |
| RT-11 | Arrêt brutal après un envoi → réutilisation d'une clé de message au redémarrage | moyenne | corrigé | `vault_attacks::rt11_*` |
| RT-12 | Groupe : un membre retiré garde la clé d'envoi des boîtes des autres (dépôts parasites) | moyenne | **corrigé** (clé d'envoi par époque MLS) | `core/src/group/tests/mod.rs::rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes` |
| RT-13 | Relais redémarré : files perdues, client silencieux (la relève « refusée » passait pour une file vide) | moyenne | corrigé (signalement, puis rétablissement automatique si l’autre sens a tenu) | `restart_attacks::rt13_*` |
| RT-14 | Coffre : retour à une ancienne copie (contact supprimé qui réapparaît) non détecté | basse | **atténué** : détecté et annoncé à l'ouverture (époque du coffre) ; jamais essayé sur un vrai keystore | `vault_attacks::rt14_*`, `UnitTest` (`EpochGuard`), `AppTest` |
| RT-15 | Métadonnées : un relais qui héberge les deux files relie une conversation par l'heure des dépôts, malgré le bruit, en une semaine | haute | **corrigé** en Discret et Équilibré (facteur) ; Rapide et groupes : risque accepté, signalé | `metadata_correlation::rt15_*` |
| RT-16 | Relais de réveil : nombre de pushs envoyés en même temps non borné (des milliers de connexions HTTPS sortantes d'un coup) | moyenne | corrigé | `wake/tests/server.rs::concurrent_pushes_are_capped` |
| RT-17 | Métadonnées : une coupure réseau (tunnel, mode avion, batterie, redémarrage) interrompt toutes les files d'un appareil en même temps ; un relais qui en héberge plusieurs les regroupe, et relie les conversations dont il héberge les deux sens | haute | **atténué** (sens séparés, renouvellement quotidien décalé, relance au démarrage ; leurres en option) | `outage_correlation::rt17_*`, `courier::spares_*`, `courier::a_retired_queue_*`, `courier::decoy_pauses_*`, `core/tests/courier.rs` |
| RT-18 | Métadonnées : une relève qui trouve un blob fait trois échanges, une relève vide un seul ; un observateur réseau des deux appareils relie deux contacts par les dépôts (factices compris) suivis d'une relève longue | haute | **corrigé** (A2, protocole v2 : deux échanges par relève, toujours ; accusé porté par la relève suivante ; réponse de relève toujours de 16 Kio) | `rt18_a_collection_slot_has_the_same_shape_whatever_the_queue_holds`, `a_collection_has_the_same_shape_whatever_the_queue_holds`, `every_answer_to_a_collection_has_the_same_size` |
| RT-19 | Changement de file du contact pendant une coupure : les messages repris au facteur pour être rescellés sont perdus (signalé par le propriétaire) | moyenne | corrigé | `core/tests/courier.rs::pending_blobs_survive_a_move_handled_while_offline` |
| RT-20 | Décodeur Opus : panique sur un message vocal piégé | basse | contenu (processus isolé), décodeur remplacé | voir la section RT-20 |
| RT-21 | Places des deux relais occupées gratuitement (connexions muettes, puis `RECV` ou `WAKE_TOUCH` signés d'une seule file) | haute (disponibilité) | corrigé après réouverture ; reste un débit de plusieurs milliers de connexions par seconde | `relay_attacks.rs::rt21_*` (6), `wake_attacks.rs::rt21_*` (2), `admission/src/tests/mod.rs` |
| RT-22 | Invitation : la demande faite pour une invitation aboutissait dans le contact d'une autre invitation du même invitant (pré-clés communes à l'appareil) | basse | corrigé | `core/tests/hostile_relay.rs::a_request_moved_to_another_invitation_is_ignored` ; modèle formel, lemme `e4` |
| RT-23 | Message éphémère échu encore affiché dans une conversation ouverte | basse | corrigé | `an_expired_message_leaves_the_screen_even_when_nothing_else_happens` |
| RT-24 | Média de groupe repéré par une rafale de dépôts | moyenne | atténué (75 % au lieu de 100 %) | `redteam/tests/group_media_timing.rs` |
| RT-27 | Stockage plein pendant une relève : le message reçu était acquitté à la relève suivante sans jamais entrer dans l'historique | haute (perte de messages) | corrigé | `vault_attacks::rt27_a_storage_failure_during_a_poll_loses_no_message` |
| RT-26 | Ponts Tor enregistrés mais illisibles : le facteur joignait Tor directement, sans le dire | haute (pour qui utilise des ponts) | corrigé | `FacteurTest.rt26_*`, `ffi/tests/bridges.rs::rt26_*` |
| RT-33 | Relais qui refuse ou ne répond plus pendant qu'un message Rapide attend : le facteur réessayait sans aucune pause | moyenne (batterie, données, usure du stockage) | corrigé | `courier/tests/courier.rs::rt33_a_failing_relay_never_makes_fast_mode_spin` |
| RT-34 | Deux premières ouvertures de coffre simultanées dans un même processus : l'une échouait parfois | basse (aucune donnée exposée ; l'application n'ouvre qu'un coffre) | corrigé | `core/src/store.rs::rt34_vaults_are_opened_one_at_a_time` |
| RT-41 | Un message expiré ou supprimé alors qu'il attend encore part quand même, et sa copie chiffrée reste sur le téléphone | moyenne | **ouvert**, correction proposée | essais temporaires ; `docs/studies/MESSAGE_FINI_EN_ATTENTE.md` |
| RT-40 | Facteur arrêté pendant qu'un contact change de file : les messages qui attendaient étaient perdus | moyenne (perte de messages envoyés) | corrigé | `ffi/tests/lost_send.rs::rt40_*` |
| RT-39 | Texte de groupe écrit hors ligne : gardé pour plus tard **et** annoncé en erreur, donc renvoyé et reçu deux fois | basse (doublon) | corrigé | `ffi/tests/lost_send.rs::rt39_*`, `core/tests/groups.rs::rt39_*` |
| RT-38 | Stockage plein puis arrêt du facteur : un message affiché comme envoyé n'avait jamais été écrit, il ne partait pas | moyenne (perte d'un message envoyé) | corrigé | `ffi/tests/lost_send.rs::rt38_*` |
| RT-37 | Stockage plein puis arrêt du facteur : un message acquitté auprès du relais n'avait jamais été écrit, il était perdu | moyenne (perte d'un message reçu) | corrigé | `courier/tests/courier.rs::rt37_a_message_is_never_acknowledged_before_it_is_written` |

### RT-01 — Rejeu de la preuve de travail (haute, corrigé)

**Scénario.** Un client anonyme ouvre une connexion, calcule **une** preuve pour `NEW`, puis renvoie le
même bloc en boucle. Le défi ne dépend que du nonce de session (fixe pendant la connexion) et de la
commande ; la signature couvre les mêmes données ; le relais ne retenait rien. Chaque renvoi créait une
file : `max_queues` (100 000) épuisé en quelques secondes pour une seule preuve, tout `NEW` légitime
refusé, files prolongées 90 jours par un `RECV` signé gratuit. Même chose sur `pm-wake` avec
`WAKE_REG` (`max_registrations`). La documentation affirmait « aucun rejeu possible ».

**Résultat avant correction.** 50 files créées sans nouvelle preuve ; 20 inscriptions de réveil pour une
preuve.

**Correction.** `pm_proto::pow::PowLedger` : registre par session des défis consommés ; un défi ne sert
qu'une fois, 1 024 preuves au plus par session (mémoire bornée). Les deux serveurs le consultent avant
toute commande à preuve.

### RT-02 — Oracle de temps sur une invitation inutilisée (basse, corrigé)

**Scénario.** Le détenteur d'un lien d'invitation connaît le `send_id`. Une commande `SEND` signée par
n'importe quelle clé était refusée **sans vérification de signature** si la file n'avait pas encore de
clé d'expéditeur, alors qu'une file inexistante ou déjà utilisée coûtait une vérification. Mesuré :
1,9 µs contre 7,9 ms (build de test). Il apprenait, sans la consommer, si l'invitation était encore
inutilisée. Peu exploitable à travers Tor, mais gratuit à corriger.

**Correction.** Exactement une vérification de signature dans chaque cas (`relay/src/state.rs`).

### RT-03 — Données qui restent dans le coffre (moyenne, corrigé)

**Scénario 1.** Relais injoignable (Tor pas prêt, relais en panne) : l'utilisateur supprime un contact.
Le cœur oubliait le contact puis renvoyait l'erreur réseau ; la liaison sortait avant d'effacer
l'historique, qui restait dans le coffre sans plus aucun moyen de l'atteindre ni de l'effacer.
**Scénario 2.** Les messages éphémères échus n'étaient purgés qu'après une relève **réussie** ; la
« purge à l'ouverture » annoncée par THREAT_MODEL n'existait pas. Un adversaire A3 qui obtient plus tard
la phrase de passe lisait ces messages.

**Correction.** L'historique est effacé quel que soit le résultat réseau ; purge à l'ouverture du coffre
et après chaque opération, même en échec (`ffi/src/lib.rs`). Le relais de test en mémoire gagne
`set_reachable` (fonctionnalité de test `in-process-relay`).

### RT-04 — Gel de l'application par un contact (moyenne, corrigé)

**Scénario.** Un contact annonce comme relais de réveil un service qu'il contrôle. Après chaque message
envoyé à ce contact (bruit compris), le client envoie un `WAKE` : le faux relais annonce `pow_bits = 28`
(le client calculait ~2^28 hachages, hors de tout délai, verrou de la messagerie tenu) ou ne répond
jamais (60 s de blocage).

**Résultat avant correction.** 320 s de calcul pour un seul réveil ; 60 s de blocage.

**Correction.** Réveil plafonné à `MAX_WAKE_POW_BITS` = 22 (refus sans calcul) et délai total
`WAKE_TIMEOUT` = 15 s (`pm-transport`) ; `pm-wake` refuse une configuration au-delà de 22.

### RT-05 — SSRF par le relais de réveil (moyenne, corrigé)

**Scénario.** N'importe qui peut inscrire un point de terminaison ; seul le préfixe `https://` était
vérifié. Un attaquant inscrivait `https://127.0.0.1:8443/…`, `https://10.0.0.5/…`,
`https://169.254.169.254/…` (métadonnées du nuage) : le relais y envoyait des POST à chaque réveil (ou
réveil factice), et l'oubli de l'inscription sur 404/410 (`WAKE_TOUCH` refusé ensuite) révélait ce qui
répondait sur le réseau interne.

**Correction.** (1) `PushTarget` refuse les hôtes IP littéraux (y compris `127.1`, `2130706433`,
`0x7f000001`, `[::1]`), `localhost`, les noms sans point et les identifiants dans l'URL ; (2) le client
HTTPS de `pm-wake` résout lui-même les noms et ne garde que les adresses publiques (`is_public`,
résolveur `PublicResolver`) : l'adresse vérifiée est celle utilisée, pas de rebinding DNS. Nouvelle
dépendance directe `tower-service` (déjà dans l'arbre, DECISIONS).

### RT-06 — Épuisement des quotas globaux (haute, corrigé)

**Scénario.** Les quotas du relais sont globaux (`max_total_blobs` = 50 000, `max_queues` = 100 000).
(1) **Blobs** : un attaquant crée une file (`NEW`, une preuve 20 bits), s'y inscrit lui-même comme
expéditeur (`KEY` avec sa propre clé), puis envoie des `SEND` signés, qui n'exigent pas de preuve. Avec
`max_blobs_per_queue` = 256, il faut ~196 files : mesuré ~6 s de calcul sur un cœur. Ensuite tout `SEND`
légitime reçoit `Quota` pendant la durée de vie des blobs (14 jours), renouvelable à volonté.
(2) **Files** : 100 000 preuves à 20 bits = ~52 min sur un cœur (~13 min sur 4 cœurs), même sans rejeu.

**Pourquoi ce n'est pas corrigé.** Toutes les corrections sont des choix de protocole ou de politique,
avec des compromis de sécurité (règle 10) : difficulté adaptative selon l'occupation ; preuve exigée
pour `SEND` au-delà d'un seuil d'occupation ; quota par file par heure ; éviction des files les plus
pleines (perte silencieuse de messages légitimes). Présenté au propriétaire pour décision.

**Correction (variante validée par le propriétaire, aucune suppression).** (a) Difficulté adaptative
selon le remplissage (blobs ou files) : 20 bits sous 50 %, 21 de 50 à 80 %, 22 au-delà (plafond) ; une
preuve devenue insuffisante en cours de connexion reçoit « quota », pas « refusé ». (b) 256 dépôts par
file et par heure. (c) Partage équitable au-dessus de 80 % : une file qui contient déjà 16 blobs reçoit
« quota ». Les options appliquées seules ne changeaient presque rien (l'attaquant crée ses files quand
le relais est vide ; le quota horaire doit laisser passer une pièce jointe de 256 blocs) : c'est le
partage équitable qui oblige à créer des centaines de petites files au plafond.
**Mesure** (`rt06_filling_the_relay_now_costs_an_order_of_magnitude_more_work`, proportions de
production divisées par 50) : avant, 4 preuves (1 024 hachages) ; après, 17 preuves dont 13 au plafond
(14 848 hachages), **×14**. À l'échelle de production : environ 98 preuves à 20 bits, 59 à 21 et 625 à
22, soit ≈ 2,8 milliards de hachages (≈ 2,6 min sur un cœur de serveur, contre ≈ 11 s avant).
`rt06_near_full_a_legitimate_queue_still_receives_while_a_hog_is_held` : près du plein, une file
légitime reçoit encore pendant que la file gonflée est bloquée.
**Risque résiduel** : un attaquant équipé d'une carte graphique remplit toujours un relais en quelques
secondes ; seuls des jetons anonymes (type Privacy Pass) l'empêcheraient (travail futur). Le
remplissage du relais devient visible par la difficulté annoncée (trois paliers, THREAT_MODEL). Le temps
de calcul au plafond sur téléphone se mesure avec l'écran « Mesures (debug) » (docs/DEVICE_TESTING.md
§2).

### RT-07 — Sources git trop larges dans `cargo deny` (basse, corrigé)

**Scénario.** `deny.toml` autorisait `allow-org = { github = ["signalapp"] }` : n'importe quel dépôt
de l'organisation (y compris un dépôt ajouté plus tard ou un fork interne) pouvait entrer dans l'arbre
sans alerte. **Correction.** Liste fermée des deux dépôts utilisés (`libsignal`,
`SparsePostQuantumRatchet`). Contre-test : une URL `signalapp` différente fait échouer
`cargo deny check sources`.

### RT-08 — Tapjacking et presse-papiers (moyenne, corrigé)

**Scénario.** (1) Une autre application dessine une superposition transparente ou trompeuse et fait
toucher « Supprimer », « Accepter la nouvelle clé » ou « Copier le lien ». `filterTouchesWhenObscured`
ne couvre pas les superpositions partielles. (2) Le lien d'invitation copié restait indéfiniment dans le
presse-papiers, lisible par le clavier ou l'application au premier plan.
**Correction.** `MainActivity.dispatchTouchEvent` ignore tout toucher marqué `FLAG_WINDOW_IS_OBSCURED`
ou `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` ; le presse-papiers est vidé 60 s après la copie si son contenu
est toujours l'invitation.

### RT-09 — Fausse alerte « clé changée » (moyenne, corrigé)

**Scénario.** L'opérateur du relais qui a intercepté le lien d'invitation (déjà utilisé par Bob)
fabrique, avec le bundle public de l'invitation, un message `PreKey` portant sa propre identité, et le
dépose dans la file de Bob (il connaît la clé de file de l'invitation). libsignal contrôle la confiance de
l'identité **avant** tout calcul : Bob recevait l'alerte `IdentityChanged`, l'envoi vers Alice était
bloqué (règle C9) et l'application l'invitait à « accepter » une identité qui n'est pas celle d'Alice
(numéro de sécurité faussé s'il acceptait). Aucune session ne pouvait pourtant s'ouvrir : les pré-clés
visées étaient effacées.
**Résultat avant correction.** Alerte levée, envoi bloqué, sans aucune preuve cryptographique.
**Correction.** Une identité proposée n'est retenue que si le message vise une pré-clé signée et une
pré-clé Kyber encore détenues (seul cas où une vraie nouvelle session est possible) ; sinon le message
est rejeté comme indéchiffrable. La règle C9 reste entière sur un vrai changement (test de contrôle
`rt09_a_genuine_identity_change_on_a_live_bundle_is_still_reported`, tests de `verify.rs`). L'ancien
test du relais hostile qui attendait l'alerte a été corrigé (justification dans DECISIONS, règle 6).

### RT-10 — Commit de groupe perdu sur une boîte pleine (moyenne, corrigé)

**Scénario.** La boîte de groupe d'un membre est pleine (afflux d'un ancien membre, voir RT-12, ou longue
absence). L'administrateur retire un membre : le dépôt du commit reçoit `Quota`, que `fan_out`
traitait comme une boîte supprimée et **abandonnait**. Le membre restait à l'ancienne époque, sans
moyen de rattraper : exclu de fait, sans le savoir.
**Correction.** `Quota` est un état temporaire : le dépôt est gardé dans la file d'attente du groupe
(bornée) et renvoyé à chaque relève, comme un dépôt hors ligne. Seul un refus définitif (boîte supprimée)
abandonne le dépôt.

### RT-11 — Réutilisation d'une clé de message après un plantage (moyenne, corrigé)

**Scénario.** L'état (ratchet avancé) n'était enregistré qu'à la fin de chaque opération. Arrêt brutal
(batterie, système qui tue l'application, plantage) entre le dépôt accepté par le relais et
l'enregistrement : au redémarrage, l'ancien état est rechargé et le message suivant est chiffré avec la
**même clé de message et le même IV** que le message déjà parti. Le relais (ou un observateur qui
enregistre tout) détient deux chiffrés sous la même clé ; le destinataire rejette le second comme un
doublon (message perdu).
**Résultat avant correction.** Bob ne reçoit que le premier des deux messages.
**Correction.** Nouveau point de sauvegarde `RelayLink::checkpoint`, appelé après chaque avancée de clé
et avant que le chiffré ne quitte l'appareil (1-à-1, messages et commits de groupe) ; la liaison
l'implémente en enregistrant l'état dans le coffre. Effet de bord accepté : un envoi interrompu par un
plantage n'apparaît pas dans l'historique local de l'expéditeur (il est bien reçu par le destinataire).
Côté réception, un plantage entre l'acquittement et l'enregistrement peut faire perdre un message reçu
(disponibilité seulement, aucune réutilisation de clé) : laissé en l'état et documenté.

### RT-12 — Membre retiré qui écrit encore dans les boîtes (moyenne, corrigé)

**Constat (relecteur indépendant, confirmé par lecture du code).** La boîte de groupe de chaque membre est
une file dont la clé d'envoi (graine) et la clé de file sont publiées dans sa feuille MLS
(`create_inbox`, `MemberCard`). Un membre retiré les connaît toujours : il ne peut plus **lire** ni
**forger** de message accepté (nouvelle époque MLS), mais il peut déposer des blobs dans les boîtes des
autres : remplir une boîte (dépôts signés sans preuve de travail, voir RT-06 ; atténué par RT-10, plus de
perte de commit), remplir le tampon des messages « en avance » (32 messages d'époque future non
authentifiables) ou évincer des réassemblages en cours (8 au plus). Effet : déni de service ciblé sur le
groupe, aucune atteinte à la confidentialité ni à l'authenticité.
**Décision du propriétaire.** Changer le protocole (2026-12-19).
**Test d'exploitation.** `core/src/group/tests/mod.rs::rt12_a_removed_member_can_no_longer_deposit_in_the_inboxes`
(test interne au crate : il lit la carte de Bob dans l'arbre MLS de Carol, comme le ferait un client
modifié). Carol garde la graine de la carte de Bob et celle de l'époque où elle était membre ; Alice la
retire ; Bob relève. **Avant correction** : les dépôts signés de Carol dans la boîte de Bob étaient
acceptés. **Après** : `Refused` pour chacune des graines volées, et le message suivant d'Alice arrive.
**Correction.** La clé d'envoi d'une boîte est dérivée, à chaque époque MLS, par l'exportateur MLS
(`pm-inbox-sender-v1`, contexte = `send_id` de la boîte) et ré-enregistrée par son propriétaire (`KEY`
devient remplaçable par le destinataire, et par lui seul). Aucune nouvelle clé n'est publiée dans
l'arbre ; pas de nouvelle boîte. Repli sur l'époque précédente pour un membre pas encore ré-enregistré
(il était hors ligne) ; dépôts refusés retentés 32 fois au plus. Format de l'instantané : version 3.
**Reste.** Pendant la courte fenêtre entre le retrait et la ré-inscription de chaque boîte (relève
suivante du membre), l'ancien membre peut encore y déposer. Les `KEY` de toutes les boîtes d'un groupe
arrivent peu après chaque commit : un relais qui héberge plusieurs boîtes peut les relier entre elles
(THREAT_MODEL).

### RT-13 — Relais redémarré : conversations mortes en silence (moyenne, corrigé)

**Scénario (relecteur indépendant).** Le relais est sans état durable : un redémarrage (mise à jour,
panne, ou opérateur malveillant qui le fait exprès) efface toutes les files. Le client recevait
« refusé » à la relève de sa propre file et le traitait comme une file vide ; l'envoi vers le contact
échouait, mais rien n'indiquait que **le contact ne pouvait plus nous écrire**. AUDIT.md affirmait à
tort que seuls les blobs en attente étaient perdus.
**Résultat avant correction.** Relève vide, aucun événement, indéfiniment.
**Correction.** `Event::QueueLost { contact }` (une fois par contact et par lancement), relayé par la
liaison et affiché par l'application (« échangez une nouvelle invitation ») ; AUDIT.md corrigé.
**Rétablissement automatique (décision du propriétaire, 2026-12-19).** Tests
`restart_attacks::rt13_a_lost_queue_is_restored_through_the_other_direction` (deux relais d'opérateurs
différents ; celui d'Alice redémarre ; avant correction : `QueueLost` et Bob ne pouvait plus jamais écrire)
et `rt13_without_a_surviving_direction_the_loss_is_reported_and_nothing_leaks` (même relais pour les deux
sens : perte signalée, file neuve détruite). Correction : nouvelle file sur le même relais, clé d'envoi
neuve enregistrée, annonce `Handshake::Move` (type 15) déposée par la file du contact, chiffrée par la
session libsignal ; acceptée seulement d'un contact établi ; `Event::QueueRestored`. Fuzzing du décodeur
de poignée de main (cible `handshake`) avec le nouveau type.
**Reste.** Les deux sens sur le même relais redémarré : rien ne peut porter l'annonce, nouvelle
invitation nécessaire (d'où la recommandation de relais différents par sens). Les messages déposés
pendant la panne sont perdus. Boîtes de groupe : ni signalement ni rétablissement.

### RT-14 — Retour en arrière du coffre (basse, atténué : détecté et annoncé)

**Scénario.** Un attaquant qui a copié le fichier du coffre (accès physique déverrouillé, accès système)
le remet plus tard à la place du fichier courant. Le coffre chiffré et authentifié par SQLCipher
s'ouvre : c'est un état légitime, simplement ancien. Un contact supprimé réapparaît avec son historique.
Modifier ou tronquer le fichier, en revanche, ne donne jamais un état différent (test
`tampered_or_truncated_vault_never_yields_a_different_state`).
**Avant.** Rien ne le signalait (ancien test `rt14_open_finding_*`, qui affirmait que l'attaque passait
inaperçue).
**Parade (B6, étude `docs/studies/P4_7_RETOUR_ARRIERE_COFFRE.md`).** Le coffre porte une **époque** qui
avance à chaque effacement volontaire (contact supprimé ou expiré, groupe quitté, « renouveler toutes
mes files ») et au plus une fois par jour. L'application en garde une copie **hors du coffre**, dans un
fichier scellé par une clé du keystore propre à cette époque ; à chaque avance, la clé précédente est
détruite. À l'ouverture :

| L'attaquant remet… | Résultat | Test |
|---|---|---|
| l'ancien coffre seul | **annoncé** : époque du coffre plus ancienne que celle de l'appareil | `rt14_a_rolled_back_vault_carries_an_older_epoch` (cœur), `an_old_vault_alone_is_detected_by_its_epoch`, `an_old_copy_of_the_vault_is_announced_at_unlock` |
| l'ancien coffre et l'ancien fichier d'époque | **annoncé** : la clé de cette époque n'existe plus, le fichier ne se lit pas | `an_old_vault_with_its_old_epoch_file_is_detected_because_the_key_is_gone` (keystore simulé) |
| le coffre, après avoir supprimé le fichier d'époque | **annoncé** (« le téléphone ne retrouve plus la trace ») | même test, `a_lost_epoch_memory_is_announced_at_unlock` |
| l'ancien coffre, l'ancien fichier **et** l'ancien contenu du keystore | **non couvert** | — |

L'application **avertit** et laisse choisir (continuer avec ce coffre, ou le refermer) ; elle ne refuse
jamais d'ouvrir, pour qu'un défaut du keystore n'enferme personne dehors.
**Limites.** Une copie faite depuis la dernière avance d'époque est acceptée (au plus un jour, et rien
d'effacé depuis ne peut réapparaître). La destruction d'une clé n'a été exercée que sur un keystore
simulé : sur un téléphone, elle dépend du matériel (StrongBox ou TEE) — `docs/DEVICE_TESTING.md` §15.
Écart par rapport à l'étude : le secret d'appareil n'est **pas** réenveloppé à chaque époque (un défaut
du keystore à ce moment rendrait le coffre illisible) ; conséquence, la deuxième ligne du tableau
donne un avertissement et non un coffre qui ne s'ouvre pas.

### RT-15 — Corrélation des dépôts par l'heure (haute, corrigé en Discret et Équilibré)

**Scénario.** Alice et Bob utilisent le même relais (cas courant : relais par défaut). Le relais ne voit
ni qui dépose (Tor, une connexion et un circuit par file) ni le contenu, mais il voit l'instant de chaque
`SEND` sur chaque file. Les réponses suivant les messages, la file « Bob → Alice » reçoit des dépôts peu
après ceux de la file « Alice → Bob ». Simulation (`redteam/tests/metadata_correlation.rs`, graine fixe,
50 conversations, rafales de 2 à 10 messages toutes les 3 h en moyenne, bruit exactement tel que le cœur
le tire) ; pour chaque file, le relais désigne la file qui dépose le plus souvent dans les 3 minutes qui
suivent (au-delà du hasard). Part des conversations correctement reliées (hasard : 0,01) :

| Observation | sans bruit | `Low` (30 min) | `Normal` (5 min) | `High` (1 min) |
|---|---|---|---|---|
| 1 jour, 1 contact par personne | 0,99 | 0,88 | 0,13 | 0,01 |
| 1 jour, 10 contacts | 0,99 | 0,99 | 0,94 | 0,38 |
| 7 jours, 10 contacts | 1,00 | 1,00 | 1,00 | 1,00 |

**Résultat.** Le bruit actuel (ajouté **en plus** des vrais messages) ne fait que diluer le signal ; il
se répartit entre les contacts, et le signal s'accumule avec le temps. PROTOCOL.md §5.1 disait qu'il
« masque les instants » : faux face à un relais patient. C'est un contournement d'une protection
annoncée, d'où « haute ». L'attaque ne s'applique pas si les deux files sont sur des relais d'opérateurs
différents (qui ne coopèrent pas).
**Contre-mesure candidate, chiffrée** (`rt15_countermeasure_*`, non implémentée) : ne déposer qu'aux
instants du processus de bruit, un vrai message attendant le prochain créneau et remplaçant le message
factice. Les instants vus par le relais ne dépendent alors plus de l'activité : 0,01 à 0,02 même après
7 jours. Coût : latence moyenne d'un intervalle **par contact** (le créneau est tiré parmi les
contacts : 5 min × nombre de contacts en `Normal`), dépôts permanents (batterie, données). Autres
options : délai aléatoire avant dépôt (affaiblit sans éliminer), conseiller des relais distincts par
sens. Choix de produit présenté au propriétaire (règle 10) ; PROTOCOL.md et THREAT_MODEL.md corrigés pour
ne plus surestimer le bruit.

**Correction (décisions du propriétaire).** Substitution **par file** et non par utilisateur : le
facteur (`pm-courier`, processus séparé sans coffre, DECISIONS « Facteur ») donne à chaque file de dépôt
son propre rythme (loi exponentielle de moyenne 5 min en Discret, par défaut, 1 min en Équilibré), en
continu, application verrouillée comprise ; un vrai message attend le prochain créneau de sa file et
remplace le factice. La latence ne dépend donc plus du nombre de contacts. Rapide : envoi immédiat sans
factice, signalé comme moins discret dans l'application ; groupes : envoi immédiat, signalés moins
discrets (à réexaminer avec l'étude d'un mixnet).
**Vérification** (`rt15_the_courier_rhythm_defeats_deposit_timing_correlation`, le **vrai**
`pm_courier::Courier` piloté sur une horloge virtuelle, mêmes conversations, réponses écrites après
réception du message réellement déposé, même attaque) : Discret, 7 jours : 0,01 (hasard : 0,01), latence médiane 3 min 45 ; Équilibré, 1 jour : 0,01,
latence médiane 43 s ; Rapide, 7 jours : 1,00 (reliées). Le relais ne voit plus que des
processus de Poisson indépendants de l'activité.
**Coût, mesuré depuis A2** (`courier/tests/cost.rs` : facteur réel, protocole v2, tailles réelles des
blocs, `HELLO` des nouvelles sessions compris, hors surcoût de Tor), par conversation et par jour :
Discret ≈ 23 Mio, Équilibré ≈ 117 Mio, Rapide ≈ 94 Mio. Avant A2 (blocs de 16 Kio partout, `ACK`
séparé, relève finale vide) : 53, 230 et 97 Mio ; une première version de ce paragraphe (28, 135 et
90 Mio) oubliait les `ACK`, la relève finale et les `HELLO`. Batterie : estimée, à mesurer sur téléphone (docs/DEVICE_TESTING.md). Les chiffres de la
première proposition (≈ 10 et 50 Mo) ne comptaient pas les relèves ni la réponse du relais.
**Recommandation aux opérateurs et aux utilisateurs** : des relais d'opérateurs différents dans chaque
sens d'une conversation (l'application le conseille) ; un relais n'a pas à conserver d'heure plus fine
que l'heure arrondie (déjà le cas).
**Limites restantes** : corrélation par les relèves (instants aléatoires eux aussi, non simulée) ;
volume total par file (constant par construction, mais révèle le nombre de conversations d'un relais
partagé) ; un relais qui refuse une relève provoque un dépôt (RT-13), qui part au prochain créneau.

### RT-17 — Coupures réseau simultanées (haute, atténué)

**Scénario (demandé par le propriétaire, extension de RT-15).** Le facteur dépose et relève à des
instants aléatoires indépendants par file, mais une coupure réseau (tunnel, mode avion, batterie vide,
redémarrage du téléphone) arrête **toutes** les files de l'appareil au même instant. Un relais qui
héberge plusieurs de ces files voit des trous qui commencent et finissent ensemble.
**Simulation** (`redteam/tests/outage_correlation.rs`, graines fixes, 11 s) : 100 appareils, 5 contacts
chacun (250 conversations, 500 files), rythme Discret (dépôts toutes les 5 min, relèves toutes les
2 min 30 en moyenne), 7 jours. Chaque appareil subit une coupure par jour de 1 h à 8 h à heure variable,
et un redémarrage un jour sur trois (sans relance automatique, le facteur reste arrêté jusqu'à
l'ouverture de l'application, 3 h en moyenne). Le relais découpe le temps en tranches de 30 min et note
les tranches sans dépôt et sans relève de chaque file. Attaque « appareil » : pour chaque file, la série
la plus corrélée parmi toutes les autres (dépôts et relèves) désigne-t-elle le même appareil ? Attaque
« conversation » : la file dont les relèves suivent les trous de dépôt de X et dont les dépôts suivent
ses trous de relève est-elle bien l'autre sens de la conversation ? Colonnes : l'attaquant est le seul
relais, ou un relais parmi 5 ou 20 (chaque file sur un relais au hasard), ou un relais parmi 5 avec les
deux sens d'une conversation toujours sur des relais différents. Valeurs : part des files de
l'attaquant rattachées à leur appareil / part de **toutes** les conversations reliées.

| Scénario | Un seul relais | 1 relais sur 5 | 1 relais sur 20 | Sens séparés (5) |
|---|---|---|---|---|
| Témoin sans coupure | 0,01 / 0,00 | 0,02 / 0,00 | 0,00 / 0,00 | 0,01 / 0,00 |
| Coupures, facteur actuel | **1,00 / 1,00** | 0,82 / 0,05 | 0,31 / 0,00 | 0,86 / 0,00 |
| + relance au démarrage | 1,00 / 1,00 | 0,82 / 0,05 | 0,31 / 0,00 | 0,86 / 0,00 |
| + reprise décalée de 0 à 2 h par file | 1,00 / 1,00 | 0,82 / 0,05 | 0,31 / 0,00 | 0,86 / 0,00 |
| + 1 pause leurre par file et par jour | 0,94 / 0,90 | 0,67 / 0,05 | 0,29 / 0,00 | 0,71 / 0,00 |
| + 3 pauses leurres par file et par jour | 0,30 / 0,14 | 0,17 / 0,02 | 0,07 / 0,00 | 0,23 / 0,00 |
| Coupures, files renouvelées chaque jour | 0,83 / 0,88 | 0,66 / 0,04 | 0,16 / 0,00 | 0,67 / 0,00 |
| 3 pauses leurres/j + renouvellement quotidien | 0,06 / 0,02 | 0,02 / 0,00 | 0,00 / 0,00 | 0,02 / 0,00 |

**Lecture.**
- Un seul relais pour tout : en une semaine, toutes les files d'un appareil sont regroupées et toutes
  les conversations reliées. Le rythme du facteur (RT-15) n'y peut rien : ce n'est pas l'heure des
  dépôts qui trahit, c'est l'heure où ils **s'arrêtent**.
- Plusieurs relais : la part des conversations reliées tombe vers 1/n² (les deux sens doivent tomber
  chez l'attaquant), mais le regroupement des files d'un appareil reste fort chez chaque relais.
- Sens séparés : aucune conversation reliée par un relais seul ; le regroupement par appareil reste.
  Des relais de connivence (ou un observateur des deux) reviennent au cas « un seul relais ».
- Relance au démarrage et reprise décalée : **aucun effet mesurable** sur la discrétion. La reprise
  décalée brouille la fin des trous, mais leur début reste simultané et suffit. La relance au démarrage
  reste utile pour la latence (pas d'arrêt de plusieurs heures après un redémarrage).
- Pauses leurres (une file s'interrompt seule, de 1 h à 8 h, comme une vraie coupure) : efficaces
  seulement nombreuses, et chères en latence (3 pauses de 4 h 30 en moyenne = une file muette ≈ 13 h par
  jour, messages retardés d'autant).
- Renouvellement quotidien des files (le relais ne suit une file que 24 h) : affaiblit l'attaque seul,
  la neutralise presque combiné aux leurres. À condition que les renouvellements eux-mêmes ne soient
  pas simultanés (sinon ils forment un nouvel événement commun).

**Limites du modèle.** Coupures indépendantes d'un appareil à l'autre (en vrai, la nuit ou une panne
d'opérateur touche beaucoup d'appareils à la fois, ce qui aide la défense) ; un relais qui voit aussi le
volume ou les circuits Tor a plus d'information ; observateur global non simulé (il voit directement la
coupure de l'appareil : aucune défense côté application ne l'empêche, voir l'étude mixnet de la phase 7).
**Atténuations codées (décision du propriétaire, plan de travail partie 1).** Sens séparés (liste de
relais, avertissement s'il n'y en a qu'un) ; renouvellement quotidien décalé (chaque réserve est créée par
le facteur à une heure qui lui est propre, annoncée à un créneau, l'ancienne file détruite plus tard à une
autre heure aléatoire) ; relance du facteur au démarrage ; pauses leurres en option (désactivées par
défaut). Simulation refaite avec cette combinaison (`rt17_combined_defences_staggered_daily_renewal`, même
monde, une graine, 60 s) : chaque file est découpée en tronçons à des instants exponentiels propres
(moyenne 1 jour) ; pour le relais, chaque tronçon est une file distincte, comparée aux autres sur leur
seule période commune ; avec « sens séparés », un tronçon évite le relais du sens opposé en cours.
Valeurs : part des tronçons de l'attaquant rattachés à leur appareil / part de tous les tronçons dont il
retrouve le sens opposé.

| Scénario | Appareil | Conversation |
|---|---|---|
| Avant : un seul relais, sans renouvellement | 1,00 | 1,00 |
| Avant : 5 relais au hasard | 0,79 | 0,04 |
| Renouvellement quotidien décalé, un seul relais | 0,51 | 0,31 |
| **Défaut livré avec 2 relais** : renouvellement quotidien décalé, sens séparés | **0,48** | **0,00** |
| Idem, 5 relais | 0,35 | 0,00 |
| Un seul relais + 1 pause leurre/j | 0,18 | 0,09 |
| Un seul relais + 3 pauses leurres/j | 0,06 | 0,01 |
| 2 relais, sens séparés + 3 pauses leurres/j | 0,05 | 0,00 |
| Renouvellement tous les 7 jours décalé, 2 relais, sens séparés | 0,87 | 0,00 |

Lecture : avec deux relais qui ne coopèrent pas, plus aucune conversation n'est reliée par un relais
seul ; le regroupement des files d'un même appareil tombe de 1,00 à environ 0,5 par tronçon d'un jour
(et le relais doit recommencer chaque jour, sans pouvoir chaîner les tronçons par ces trous seuls) ; les
leurres le ramènent vers 0,05 au prix de la latence. Avec un seul relais, un tiers des conversations
restent reliées : d'où l'avertissement dans l'application.
**Ce qui reste ouvert.** (1) Relais de connivence ou observateur des deux relais : retour au cas « un seul
relais ». (2) Regroupement par appareil à 0,5 sans leurres. (3) Chaînage des tronçons par d'autres signaux
(circuit Tor, volume) non simulé. (4) Observateur global du réseau : il voit la coupure de l'appareil
lui-même (étude mixnet, phase 7). (5) Groupes : boîtes non renouvelées (partie 4).
**Statut.** Atténué ; reste classé « haute » tant que l'utilisateur n'a qu'un relais.

### RT-18 — Forme des relèves visible par un observateur réseau (haute, corrigé)

**Scénario (trouvé pendant l'étude A2).** Le facteur relevait jusqu'à 4 blobs par créneau : `RECV` → `MSG`,
`ACK` → `OK`, puis `RECV` → `EMPTY`. Une relève non vide fait donc trois échanges (96 Kio), une relève vide
un seul (32 Kio). Un observateur qui voit le trafic Tor de deux appareils (pas besoin du relais) repère
chez B les créneaux longs ; pour un vrai contact A, chacun suit un dépôt de A (factices compris, 288 par
jour en Discret) ; pour un appareil quelconque, environ 4 fois sur 10. A et B sont reliés en quelques
heures.
**Correction (A2, décision du propriétaire : deux échanges par relève).** Protocole relais v2 : la
commande `ACK` n'existe plus, `RECV` porte l'identifiant du blob précédent à supprimer ; toute réponse à
`RECV` (`MSG`, `EMPTY`, `ERR`) fait 16 Kio ; les commandes de contrôle tiennent dans une cellule Tor
(498 octets). Le facteur fait **exactement deux échanges par créneau de relève**, que la file soit vide,
contienne un blob ou en déborde ; entrée pleine comprise (le blob rendu est alors écarté sans être
acquitté). Après un arrêt du facteur lui-même (redémarrage, créneau en retard de plus d'une heure), le
premier créneau de chaque file fait 8 échanges, nombre fixe aussi.
**Tests.** `rt18_a_collection_slot_has_the_same_shape_whatever_the_queue_holds` (facteur réel contre la
machine à états du relais : 0, 1, 2, 3 ou 10 blobs en attente, chaque créneau = `RECV`, `RECV`, rien
d'autre ; sur le facteur d'avant, la suite était `RECV`, `ACK`, `RECV`… ou un seul `RECV`),
`catch_up_after_an_interruption_has_a_fixed_shape_too`,
`a_full_inbox_takes_nothing_more_from_that_queue_and_deletes_nothing`,
`a_collection_has_the_same_shape_whatever_the_queue_holds` (octets réellement échangés avec le serveur
relais : petite commande, grande réponse, file vide, pleine ou refusée), 
`every_answer_to_a_collection_has_the_same_size` (format).
**Latence** (`a2_latency_is_that_of_the_rhythm_alone`) : moyenne 472 s en Discret (rythme seul : 450 s),
92 s en Équilibré (90 s).
**Ce qu'un observateur réseau voit encore.** Il distingue un dépôt (gros bloc montant) d'une relève (gros
bloc descendant) ; leurs instants sont tirés au hasard par le facteur, indépendamment de l'activité, sauf
en mode Rapide où **chaque vrai envoi est visible individuellement** (quand, pas à qui ; dit dans
l'application). Le rapport dépôts/relèves révèle le nombre de conversations, déjà visible par le débit.
**Limite restante.** Le retrait d'une ancienne file (une fois par file et par renouvellement, à un
instant aléatoire) enchaîne autant d'échanges qu'il reste de blobs, puis `DEL` : sa longueur dépend du
contenu. Les relèves directes du processus principal (invitations, boîtes de groupe) ne passent pas par
des créneaux : elles ont lieu au déverrouillage, comme avant.

### RT-19 — Messages repris perdus après un changement de file (moyenne, corrigé)

**Signalement du propriétaire.** « Les messages en attente ne sont pas toujours rechiffrés après un
changement de file. »
**Cause.** À l'annonce `Handshake::Move`, le cœur reprend au facteur (`TakePending`, qui les **retire** de
sa sortie) les blobs scellés pour l'ancienne file, les rescelle et les dépose. Au premier échec de dépôt
(réseau coupé, relais injoignable), la boucle s'arrêtait : le blob en cours et tous les suivants
n'existaient plus nulle part. De plus, un échec du canal après un premier lot repris jetait ce lot.
**Test** (`pending_blobs_survive_a_move_handled_while_offline`) : Alice a deux messages en attente, Bob
change de file, Alice traite l'annonce pendant une coupure, l'état est enregistré puis rechargé, le réseau
revient. Avant correction : Bob ne reçoit rien. Après : « un », « deux », dans l'ordre, une seule fois.
**Correction.** Les messages repris sont gardés, chiffrés par libsignal, dans l'état du coffre
(`unsent`, 512 au plus par contact, lecture bornée et fuzzée), enregistrés aussitôt (point de reprise),
et retirés seulement après un dépôt réussi ; nouvel essai à chaque relève, entretien et envoi. Un lot
déjà repris est rendu même si le canal échoue ensuite.
**Limite.** Ces dépôts partent à l'instant du déverrouillage, hors créneau (la nouvelle file n'est pas
encore dans la table du facteur) ; événement rare.

### RT-16 — Pushs simultanés non bornés (moyenne, corrigé)

**Scénario (relecteur indépendant).** Chaque push dû partait dans sa propre tâche. Un attaquant inscrit
des milliers d'adresses (une preuve de 20 bits chacune, jusqu'à 100 000 inscriptions) puis les réveille
dans la même seconde : le relais ouvre autant de connexions HTTPS sortantes simultanées (mémoire, rafale
vers les services de push, donc relais utilisé comme amplificateur).
**Résultat avant correction.** 296 inscriptions réveillées ensemble : 296 pushs en cours en même temps.
**Correction.** `MAX_CONCURRENT_PUSHES` = 256 : l'ordonnanceur attend une place libre avant de lancer
un push ; les suivants partent dès qu'un envoi se termine (délai d'envoi borné à 15 s). Le test vérifie
le plafond **et** que tous les pushs finissent par partir.

### RT-20 — Décodeur Opus : panique sur un message vocal piégé (basse, contenu)
**Trouvé par** : la cible de fuzzing `voice_decode` (alors nommée `voice`), en moins de trois minutes,
pendant le développement des messages vocaux (partie 3, point 2) — avant toute fusion.
**Fait** : un conteneur valide dont un paquet Opus fait exécuter à `opus-decoder` 0.1.1 un décalage de
plus de 7 bits sur un octet (`celt/vq.rs`, `extract_collapse_mask`). Arithmétique vérifiée : panique.
Version livrée (sans vérification) : le décalage est tronqué, le paquet est décodé en un son quelconque ;
10 minutes de fuzzing dans cette configuration (259 300 essais) sans arrêt. Le crate interdit `unsafe` :
pas de corruption de mémoire possible, mais d'autres paniques (indices) ne sont pas exclues, et une
panique arrête le processus (`panic = "abort"`).
**Portée** : un contact accepté envoie un message vocal ; la victime le touche pour l'écouter.
**Correctif** : le décodeur n'est jamais appelé dans le processus du coffre. Il tourne dans le processus
isolé jetable du bac à sable (un par message) ; s'il s'arrête, l'application affiche « Message vocal
illisible ». Règle semgrep `voice-decoder-only-in-sandbox`.
**Tests conservés** : `core/tests/data/decoder-overflow.pmv` et
`a_valid_container_can_still_upset_the_decoder_which_is_why_decoding_is_confined` (remplacé, voir « Suite ») ;
`MediaTest.a_voice_decoder_that_fails_dies_or_lies_only_yields_an_unreadable_message`.
**Suite (A4, tout coder en local)** : `opus-decoder` est remplacé par `ruopus` 0.2.0, qui décode ce
paquet sans panique et a tenu le fuzzing avec l'arithmétique vérifiée (durées dans PROGRESS, A4). Le
test devient `the_packet_that_crashed_the_first_decoder_is_now_decoded_or_refused_without_panic` (vu en
échec avec l'ancien décodeur). Le confinement est conservé : aucun décodeur n'est tenu pour sûr.
**Reste ouvert** : le rapport à l'auteur de `opus-decoder` sera publié par le propriétaire lui-même ;
le chargement du décodeur dans le processus isolé se vérifie sur appareil (DEVICE_TESTING §4).
**Une heure de fuzzing** (2026-12-22, `voice_decode`, 3 601 s, 2 824 821 entrées) : aucun arrêt. C'est une
absence de défaut trouvé, pas une preuve d'absence de défaut ; le bac à sable reste la vraie protection.

### RT-21 — Connexions muettes : le relais n'acceptait plus personne (haute, disponibilité, **corrigé** le 2026-12-22 après réouverture)
**Signalé par** : le propriétaire.
**Fait** : le relais acceptait 1 024 connexions à la fois et gardait 120 s une connexion qui ne dit
rien, avant toute preuve de travail. 1 024 connexions muettes, rouvertes toutes les deux minutes,
fermaient le relais à tous, pour un coût nul. Aucun message n'était lu ni perdu : une panne de service.
**Test d'abord** : `rt21_open_finding_silent_connections_lock_out_legitimate_clients` affirmait que
l'attaque réussissait. Il est devenu `rt21_silent_connections_no_longer_lock_out_legitimate_clients`,
qui affirme le contraire : relais plein de muettes, le client légitime est servi tout de suite, crée
une file, et reste connecté pendant que l'attaquant ouvre deux fois plus de connexions.
**Correction** (parades B et C de `docs/studies/RT21_CONNEXIONS_MUETTES.md`, décision du propriétaire) :
- quand le relais est plein, la plus ancienne connexion qui n'a fait accepter aucune commande cède sa
  place au nouveau venu (`relay/src/server.rs`, `Registry`) ; le registre ne contient qu'un numéro
  d'ordre local ;
- 16 384 places par défaut ; le tampon de 16 Kio n'est alloué qu'au premier grand bloc ;
- le nombre de places est ramené à ce que le système laisse ouvrir (limite de descripteurs lue dans
  `/proc/self/limits`), sinon les descripteurs manqueraient avant que l'éviction se déclenche.
**Rouvert (signalé par le propriétaire).** La correction ci-dessus ne tient pas. Une connexion devient
non évinçable dès qu'**une commande quelconque** réussit, et `RECV` ne demande aucune preuve de travail.
Il était donc faux d'écrire qu'il fallait « une preuve de travail par connexion » : **une seule preuve
suffit pour toutes les places**. L'attaquant crée une file (un `NEW`), puis ouvre autant de connexions
que de places et envoie sur chacune un `RECV` signé de cette même file. Mesuré : 500 places, 1 preuve,
**0 client légitime servi sur 20** (aujourd'hui `rt21_one_proof_of_work_no_longer_locks_the_relay_through_free_recv`,
d'abord écrit pour exiger 20 servis sur 20 et vu en échec). Coût pour l'attaquant : une preuve, puis
une signature et un bloc par connexion, à renouveler avant le délai d'inactivité (120 s).

**Corrigé (P1 + P2, K = 2, choix du propriétaire ; `admission/`, commun aux deux relais).**
- Un nouveau venu n'est **jamais** refusé : plein, le relais ferme une autre connexion.
- P1 : une file protège au plus deux connexions, quel que soit l'identifiant utilisé (envoi ou réception).
- P2 : une connexion protégée peut céder aussi, la moins récemment active d'abord.
- **Précision ajoutée au codage** : les protégées ne gardent que la moitié des places. Avec P1 + P2 seuls,
  un attaquant qui a payé pour toutes les places réduit la zone évinçable à une seule : un client en plein
  calcul de preuve y est chassé par l'arrivée suivante. La moitié réservée lui laisse le temps.

**Client qui calcule sa preuve pour `NEW` pendant l'attaque.** Il garde sa place jusqu'à la
`places / 2`-ième arrivée après la sienne, même si l'attaquant a payé pour tout le reste (vérifié à une
arrivée près : `rt21_a_client_computing_its_proof_survives_half_the_slots_of_arrivals`). Il a donc
`zone / débit` secondes pour l'aller-retour Tor et le calcul. Un essai réussit avec la probabilité
`1 − e^(−(zone/débit − aller-retour)/calcul)`, et chaque essai a de nouveau cette chance : il finit par
réussir tant que `zone/débit` dépasse l'aller-retour. Au-delà, **aucun** essai ne réussit.

Débit de nouvelles connexions que l'attaquant doit tenir en continu, 16 384 places :

| Attaquant | Zone | Un essai sur deux échoue | Client bloqué |
|---|---|---|---|
| N'a rien payé, ou une file | 16 384 | ≈ 9 700 /s | ≈ 16 400 /s |
| A payé pour la moitié des places (4 096 preuves) | 8 192 | ≈ 4 800 /s | ≈ 8 200 /s |

Hypothèses : aller-retour Tor de 1 s et calcul moyen de 1 s sur téléphone. **Ni l'un ni l'autre n'est
mesuré** (DEVICE_TESTING §2) ; les débits varient en proportion inverse. Avant la correction, 137
connexions par seconde (16 384 en 120 s) suffisaient à fermer le relais à tous.
Mesuré sans Tor, sur 4 cœurs, relais réel, preuve de 20 bits (63 ms) : 200 places et 30 000 arrivées/s,
7 essais réussis sur 157 (théorie 7 %) ; 1 000 places et 21 600 arrivées/s, 105 sur 197 (théorie 46 %).

**Reste** : au-delà de ces débits, le relais est inutilisable pour les nouveaux venus, et les clients dont
la connexion cède en rouvrent une (latence, batterie, aucune perte de message). Un client évincé pendant
`NEW` voit une erreur réseau : le facteur réessaie seul plus tard, l'utilisateur réessaie pour une invitation.

**Relais de réveil (`pm-wake`)** : il n'avait aucune éviction, et 1 024 connexions muettes gratuites le
bloquaient (deux tests vus en échec : 0 servi sur 5). Même registre, même règle (une inscription = une
file), 16 384 places, grand tampon alloué à la demande.

### RT-22 — Demande d'invitation détournée vers une autre invitation (basse, corrigé)
**Signalé par** : le modèle formel (`formal/one_to_one.spthy`, lemme `e4` : l'outil a trouvé la trace).
**Fait** : les pré-clés d'un appareil sont communes à toutes ses invitations en attente, et le
déchiffrement ne vérifiait pas que la demande visait les pré-clés de l'invitation dont on relevait la
file. Un attaquant qui tient le relais et a lu **deux** invitations d'Alice (il a donc les deux clés de
file) pouvait retenir la demande de Bob pour l'invitation 1, la resceller pour la file de l'invitation 2
et l'y livrer : Bob apparaissait dans le contact qu'Alice destinait à quelqu'un d'autre (avec le nom
local qu'elle lui avait peut-être déjà donné). Les identités restaient exactes (le numéro de sécurité
est celui de Bob) et aucun secret ne sortait : ce n'est pas un homme du milieu, mais Alice pouvait
écrire à Bob en croyant écrire à l'autre invité, tant qu'elle ne vérifiait pas le numéro de sécurité.
**Test d'abord** : `a_request_moved_to_another_invitation_is_ignored` (`core/tests/hostile_relay.rs`),
vu en échec (`ContactRequested` émis sur la mauvaise invitation), puis vert.
**Correction** : `Client::targets_foreign_prekeys` — un message PreKey qui vise des pré-clés encore
détenues autres que celles du bundle du contact qui le reçoit est ignoré avant tout déchiffrement, sans
rien consommer ni alerter (`core/src/messenger/inbox.rs`). La demande, livrée ensuite dans sa file,
aboutit normalement (même test). Vaut aussi pour un contact établi : une demande destinée à une
invitation en attente ne peut plus y lever une alerte « clé changée ».
**Modèle réécrit** (2026-12-22) : il décrit le code corrigé. `e4` prouve qu'une demande n'est acceptée que
sur l'invitation pour laquelle elle a été faite, `e5` que les deux côtés s'accordent sur l'invitation, `e6`
que le modèle laisse bien coexister deux invitations. Sans la comparaison, l'outil retrouve l'attaque.

### Relecture indépendante de `messenger.rs` et `group.rs` (suite du plan, partie B2, 2026-12-20)

Un relecteur qui n'a pas écrit le code, et n'a reçu que le dépôt, `PROTOCOL.md` et `THREAT_MODEL.md`, a
relu la poignée de main et sa reprise, `Move`, `Renew`, la rotation et les boîtes de groupe. Son rapport
complet est dans `docs/INDEPENDENT_REVIEW.md` (les « présentations » n'existaient pas encore). Il a rendu
14 constats et 8 remarques mineures. Chaque constat traité a d'abord un test qui échoue, puis sa
correction ; le test reste.

| N° | Gravité | Constat | État | Test gardé |
|---|---|---|---|---|
| G1 | haute | Un membre retiré peut encore faire accepter un message d'une ancienne époque : il détourne la boîte du nouveau venu qui a pris sa feuille, ou parle sous son nom | **corrigé** : un message d'une ancienne époque n'est retenu que si la feuille appartient au même membre ; une annonce de boîte d'une ancienne époque n'est jamais suivie | `group::tests::g1_a_removed_member_cannot_act_as_the_newcomer_who_took_its_leaf` |
| G2 | haute | Un membre en retard de deux changements (ou pas encore entré) perd le commit après 32 relèves de l'administrateur et reste désynchronisé | **corrigé** : les dépôts essaient aussi les graines des trois époques passées et celle de la carte ; le commit arrive tout de suite | `groups::g2_a_member_two_epochs_behind_still_gets_the_commit` |
| M1 | haute (fiabilité) | Les blobs sont acquittés avant que l'état et l'historique soient enregistrés : un arrêt brutal en pleine relève perd des messages, un `Move` ou un « prêt » | **corrigé** (voir ci-dessous) | `messenger::tests::m1_*`, `handshake_resume::m1_a_received_message_is_delivered_before_its_blob_is_acknowledged`, `vault_attacks::m1_a_crash_right_after_an_acknowledgement_loses_no_message`, `…_no_group_message` |
| M2 | moyenne-haute | Identifiants de file en double (choisis par un contact ou un relais) : le facteur refuse toute la table | **corrigé** : annonce ignorée si l'identifiant sert déjà ; table toujours sans doublon | `messenger::tests::m2_duplicate_queue_identifiers_never_reach_the_courier_table` |
| G3 | moyenne-haute | La boîte injoignable d'un seul membre ralentit toutes les relèves et peut évincer des dépôts honnêtes | **atténué** (voir ci-dessous) | `groups::g3_*` |
| M3 | moyenne | `Renew` n'est limité que sur réussite : un contact peut déclencher des créations de file (preuve de travail) à volonté | **corrigé** : la limite compte les tentatives | `messenger::tests::m3_renew_requests_are_rate_limited_even_when_they_fail` |
| M4 | moyenne | Un second remplacement de file pendant le délai de grâce détruit l'ancienne file encore utilisée | **corrigé** : un remplacement volontaire attend la fin du délai de grâce | `messenger::tests::m4_a_second_replacement_during_grace_keeps_the_retiring_queue` |
| M5 | moyenne | Poignée de main inachevée : les messages authentifiés du contact sont déchiffrés puis jetés, la conversation ne s'établit jamais | **corrigé** : un message ordinaire du contact prouve l'étape manquante | `messenger::tests::m5_an_application_message_completes_an_unfinished_handshake` |
| G4 | moyenne | Tampon des messages « en avance » rempli pour toujours par des époques lointaines | **corrigé** : fenêtre de 4 époques, le plus ancien cède la place | `group::tests::g4_far_future_messages_do_not_poison_the_early_buffer` |
| M6 | moyenne (lien direct), basse (facteur) | Retour en arrière de `replace_recv` après un échec ambigu : le contact écrit dans une file détruite | **corrigé** : une fois l'annonce `Move` chiffrée et enregistrée, plus de retour en arrière ; elle reste dans les messages à redéposer jusqu'à ce que le relais l'accepte | `handshake_resume::m6_an_ambiguous_failure_on_the_move_announcement_never_cuts_the_contact_off` |
| M7 | moyenne (métadonnées) | « Renouveler toutes mes files » et le rétablissement RT-13 créent toutes les files d'un coup : un relais peut les regrouper par l'heure | **corrigé** : chaque file (conversations et boîtes de groupe) est une réserve « urgente » créée par le facteur à son propre instant (moyenne 10 min), sur un autre relais si la liste le permet. Reste : à dix minutes de moyenne, un relais **peu fréquenté** peut encore voir une densité de créations inhabituelle ; un seul relais dans la liste ne permet pas d'en changer | `courier.rs` (facteur) `m7_urgent_spares_are_created_soon_but_each_at_its_own_time` ; `core/tests/courier.rs::m7_*` (4 tests, 2 vus en échec avant la correction) |
| G5 | moyenne | Commit fusionné avant de savoir s'il est livrable | **corrigé en partie** : sérialisation et découpage vérifiés avant la fusion ; l'échec d'enregistrement après fusion reste possible | couvert par les tests de groupe existants |
| G6 | basse-moyenne | `GroupBox` et `Move` sans fraîcheur ; une annonce de boîte perdue n'est pas réparée avant l'époque suivante | **corrigé** : numéro croissant dans les deux annonces, une plus ancienne est ignorée ; annonce de boîte refaite chaque jour pendant la grâce. Reste : un `Move` accepté puis jeté par un relais malveillant n'est pas réparé (le contact écrit dans l'ancienne file, perdue après 3 jours) | `groups::g6_*` (2 tests), `hostile_relay::g6_an_older_move_delivered_late_does_not_revert_the_queue`, vus en échec |
| G7 | basse-moyenne | Invitation de groupe acceptée même si elle ne vient pas de l'administrateur ; noms de membres non authentifiés | **corrigé** pour l'invitation ; les noms de groupe restent libres (limite documentée) | `group::tests::g7_a_welcome_from_a_non_administrator_is_refused` |

**M1, ce qui est fait et ce qui reste.** Les messages qui changent l'état d'une conversation (`Move`,
« prêt », fin de poignée de main constatée par un message ordinaire) sont maintenant enregistrés avant
que leur blob soit acquitté, et un échec d'enregistrement empêche l'acquittement
(`m1_state_changing_messages_are_saved_before_they_are_acknowledged`). Ensuite (décision du
propriétaire, question 6), les messages ordinaires : avant **chaque** acquittement, le cœur remet au
lien l'état et les événements produits (`RelayLink::deliver`) ; la liaison les écrit dans le coffre dans
**une seule transaction** (historique et état ensemble, `Store::atomically`), et seulement ensuite le
blob est acquitté. Un arrêt brutal à n'importe quel instant donne donc soit « tout écrit » (le blob relu
est rejeté comme doublon), soit « rien écrit » (il est déchiffré à nouveau) : aucun message perdu, aucun
doublé. Même règle pour les messages et les invitations de groupe (une invitation n'est acquittée
qu'une fois le groupe rejoint et enregistré). Les tests tuent l'application juste après un acquittement
et rouvrent le coffre. Coût : une écriture du coffre par blob relevé. Limite : si le coffre ne peut plus
être écrit du tout (disque plein), le message est rendu à l'écran mais pas conservé ; l'erreur est
signalée.

**G3, ce qui est fait et ce qui reste.** Après un échec de réseau vers un relais, les autres dépôts en
attente pour ce relais attendent la relève suivante (`g3_an_unreachable_box_costs_one_attempt_per_poll`).
Reste ouvert : `send_group` répond « réseau » dès qu'un seul membre est injoignable, alors que les autres
ont reçu le message ; et une file d'attente pleine (256) évince le plus ancien dépôt, quel que soit son
destinataire.

Remarques mineures (L1 à L8) : une file en échec interrompt toute la relève en lien direct (L1) ;
invitations expirées sans `forget` (L2) ; re-dépôt de chiffrés déjà produits pendant un changement de clé
en attente (L3) ; pertes silencieuses dans `reseal_pending` (L4, corrigée depuis : RT-40) ; ancienne boîte de groupe re-clée au
mieux (L5) ; poignées de main inachevées jamais ramassées (L6) ; PROTOCOL § 3.1 dit qu'aucune clé privée
ne voyage alors que `Move` et la carte de membre portent une graine d'authentification d'expéditeur (L7) ;
un membre peut annoncer la boîte d'un autre comme la sienne, ce qui double les dépôts chez la victime
(L8). **Ouvertes**, à traiter après le découpage en modules ; L7 est corrigée dans `PROTOCOL.md`.

Ce que le relecteur juge sain : machine à états de la poignée de main, authentification de `Move` et
`Renew` par la session, épinglage d'identité (C11) et blocage de l'envoi (C9), liaison de `GroupBox` à
la feuille dans l'époque courante, commits du seul administrateur, absence de destinataire caché, bornes
et absence de panique sur données externes.

### Présentations de contacts (tout coder en local, B1) : limite documentée, pas de faille

Module neuf, attaqué avant d'être livré (`core/tests/introductions.rs`).

| Tentative | Résultat |
|---|---|
| Celui qui présente s'interpose (chaque victime aboutit chez une identité qu'il tient) | **Réussit**, comme prévu par l'étude : aucun second canal. Le test `an_introducer_who_interposes_is_revealed_by_qr_and_never_looks_verified` vérifie ce qui borne l'attaque : mention « présenté par » sur les deux contacts, aucun « vérifié », numéros de sécurité différents, QR refusé dans les deux sens. |
| Transmission d'invitation sans proposition, avant l'acceptation, ou venant d'un autre contact | Ignorée, aucun événement. |
| Réponse venant du mauvais côté, ou pour une présentation inconnue | Ignorée. |
| Faire créer une file ou un contact par un simple message | Impossible : aucune écriture réseau à la réception (journal du relais vérifié aux trois étapes). |
| Remplir la liste de propositions | Bornée : 4 par contact, 16 en tout ; un doublon ne remplace pas le nom déjà affiché. |
| Invitation transmise illisible | La présentation s'arrête ; ni file ni contact. |
| Formats | Rôle hors 0/1, nom vide ou trop long, invitation trop longue : rejet. Fuzzés (`app_message`, `app_message_structured`). |

Non couvert : ce qu'un observateur du réseau déduit de la suite de messages d'une présentation (cinq
messages de taille fixe, noyés dans le rythme du facteur en Discret) ; non simulé.

### RT-23 — Message éphémère échu encore affiché (basse, corrigé)

Trouvé en écrivant les citations (2026-12-22). Dans une conversation laissée ouverte, un message éphémère
échu était bien effacé du coffre, mais restait **à l'écran** tant qu'aucun autre événement n'arrivait, et
indéfiniment hors ligne. Une photo déjà ouverte restait aussi en mémoire.
- **Gain de l'attaquant** : quelqu'un qui prend le téléphone déverrouillé, application ouverte, lit un
  message qui devait avoir disparu.
- **Correction** : `AppModel.dropExpired`, appelé après chaque relève, réussie ou non ; les images ouvertes
  et le vocal en lecture suivent leur message.
- **Test** : `an_expired_message_leaves_the_screen_even_when_nothing_else_happens` (échec constaté avant la
  correction).
- **Reste** : l'affichage peut durer jusqu'à la relève suivante (période de `timing.pollMs`).

### RT-24 — Un média de groupe repéré par une rafale de dépôts (moyenne, atténué, **pas supprimé**)

Trouvé à la conception (2026-12-22), avant l'intégration des photos et vocaux de groupe.
- **Attaquant** : le relais qui héberge la boîte d'un membre. Il voit l'heure de chaque dépôt.
- **Gain** : savoir qu'une photo ou un vocal a circulé, et quand.
- **Atténuation** : nombre fixe de dépôts (32) quelle que soit la taille, étalés par le facteur avec des
  délais exponentiels indépendants par boîte.
- **Mesure** (`redteam/tests/group_media_timing.rs`, 600 journées simulées, meilleure fenêtre et meilleur
  seuil choisis après coup au profit de l'attaquant ; hasard = 50 %) :

| Délai moyen entre deux dépôts | Durée de l'envoi | Média repéré |
|---|---|---|
| 0,5 s (rafale) | 16 s | 100 % |
| 10 s | 5 min | 100 % |
| 30 s | 16 min | 95 % |
| 60 s | 32 min | 85 % |
| **120 s (retenu)** | **64 min** | **75 %** |
| 300 s | 2 h 40 | 69 % |
| 600 s | 5 h 20 | 68 % |

- **Reste** : 75 %, loin du hasard, avec un modèle de discussion supposé (un groupe plus calme sera plus
  facile à lire). Attendre plus longtemps n'apporte presque rien : c'est le nombre de dépôts de la journée
  qui trahit. Seuls des dépôts factices réguliers dans les boîtes de groupe feraient mieux, au prix de
  données et de batterie ; non fait. L'écran du groupe dit que cela peut se remarquer.
- **Tests** : `rt24_spreading_a_group_media_hides_it_better_than_a_burst_but_not_completely`,
  `every_photo_costs_the_same_deposits_and_a_larger_one_is_refused`,
  `without_an_up_to_date_courier_table_nothing_leaves_in_a_burst`,
  `the_courier_knows_the_members_boxes_only_during_a_media`,
  `rt24_a_member_disturbs_only_its_own_incoming_media`.
- **Défaut trouvé en testant** : avec la tolérance d'OpenMLS (5 messages en désordre), un texte envoyé
  pendant l'heure d'envoi faisait perdre la photo ; avec 512, seize médias en attente en perdaient encore
  dix. Corrigé (1 024) : `a_text_overtakes_a_full_courier_and_nothing_is_lost`.

### RT-41 — Un message expiré ou supprimé avant d'être parti part quand même (moyenne, ouvert)

- **Constat**, sur demande du propriétaire, par des essais temporaires (18 cas) : à l'échéance ou à la suppression, seule la ligne de
  l'historique est effacée. Le message chiffré reste dans le coffre ou chez le facteur, et part. Expiré, le contact le reçoit et sa durée
  ne commence qu'à ce moment. Supprimé pour tous, il part suivi de la demande d'effacement.
- **Déjà correct** : contact supprimé, groupe quitté. Rien ne part, rien ne reste après la table suivante.
- **Correction** : proposée, pas codée, à la demande du propriétaire (docs/studies/MESSAGE_FINI_EN_ATTENTE.md). La première version aurait abandonné
  36,8 % des textes de 5 minutes en Discret ; la deuxième sépare la durée à l'écran et la limite de départ.
- **Vu au passage** : chez le destinataire, une photo reçue en partie reste dans le coffre jusqu'à l'arrivée de deux autres pièces jointes, même
  si une demande d'effacement arrive. Même étude, § 5.

### RT-40 — Facteur arrêté pendant un changement de file : messages perdus (moyenne, corrigé)

- **Constat** (L4 de la relecture indépendante) : quand un contact change de file, l'application reprend au facteur les messages qui
  attendaient dans l'ancienne. Si le facteur s'arrêtait à ce moment, elle n'y revenait jamais, et la table suivante lui faisait détruire
  l'ancienne file. Essayé avec 40 messages : aucun n'arrivait.
- **Correction** : l'application note l'ancienne file dans le coffre, et la laisse dans la table du facteur, tant que tout n'a pas été
  repris **et** enregistré. Elle recommence à chaque relève, entretien ou envoi. L'arrêt d'un des deux processus, ou des deux, ne perd rien.
- **Pas de doublon** : un message repris deux fois est le même message chiffré.
- **Le protocole ne change pas**, ni le format entre l'application et le facteur, ni l'état du facteur. L'état dans le coffre passe à la
  version 15 ; les versions 13 et 14 s'ouvrent, essayées avec de vrais fichiers.
- **Tests** : facteur arrêté avant, après et au milieu de la reprise, application tuée ou non (six cas) ; contact supprimé pendant une reprise.
- **Reste** : huit files remplacées au plus par contact ; au-delà, la plus ancienne est abandonnée avec ce qui y attend. Il faudrait huit changements
  sans une seule reprise réussie. Tant qu'une reprise n'est pas finie, le facteur peut encore déposer dans l'ancienne file, que le
  contact relève pendant son délai de grâce.

### RT-39 — Texte de groupe hors ligne : gardé et annoncé en erreur (basse, corrigé)

- **Constat** : sans réseau, le texte était gardé pour partir plus tard, mais l'application affichait une erreur et ne le montrait pas.
  L'utilisateur le renvoyait ; le groupe le recevait deux fois. Au-delà de 256 dépôts en attente, les plus anciens étaient jetés sans rien dire.
- **Correction** : même méthode que RT-38. Le texte et ses dépôts sont enregistrés ensemble, puis déposés. Hors ligne, l'envoi est accepté, le
  message s'affiche, et l'avis « des messages attendent encore dans l'application » apparaît.
- **Borne** : au-delà de 256 dépôts en attente dans un groupe, un nouveau texte est refusé avec une erreur, et n'est ni affiché ni gardé.
  Aucun texte accepté n'est jeté ; 256 places restent réservées aux changements de membres.
- **Tests** : hors ligne puis en ligne, et borne, vus en échec avant ; réponse du relais perdue et application tuée ; texte refusé absent de l'historique.
- **Reste** : l'application dépose elle-même les textes de groupe, donc seulement quand elle est ouverte. Modifier ou supprimer un texte de
  groupe n'existe pas dans l'application.

### RT-38 — Stockage plein puis facteur tué : un message envoyé était perdu (moyenne, corrigé)

- **Constat** : le facteur répondait « pris » avant d'avoir écrit le message. L'application l'affichait alors comme envoyé
  et n'en gardait aucune copie à déposer. Stockage plein, puis facteur tué : le message ne partait jamais, sans rien dire.
- **Correction** : l'application enregistre, en une seule écriture du coffre, l'historique et les messages chiffrés à
  confier. Elle les confie ensuite. Le facteur ne répond « pris » qu'une fois son état écrit ; sinon il rend le message, et
  l'application le garde et le représente à chaque passage. Les morceaux d'une photo sont enregistrés tous ensemble.
- **Aucun doublon** : c'est le même message chiffré qui est représenté. Le contact ne peut le déchiffrer qu'une fois.
- **Même défaut ailleurs, corrigé** : lors d'un changement de file, les messages repris au facteur n'étaient plus nulle part
  jusqu'à la table suivante. Le facteur les garde jusque-là. Ceux au-delà de la limite ne sont plus jetés.
- **Rien ne change sur le réseau** ni dans le format entre l'application et le facteur. Le format de l'état dans le coffre
  passe de 13 à 14 ; un coffre d'avant s'ouvre, essayé avec un vrai fichier créé par l'ancien code.
- **Avertissement** dans l'application tant qu'un message n'a pas pu être confié : « ne le renvoyez pas ».
- **Tests** : `ffi/tests/lost_send.rs` (7), `courier/tests/courier.rs::rt38_*` (3),
  `FacteurTest.rt38_the_answer_waits_for_the_storage_and_says_what_happened`,
  `DesignTest.messages_kept_in_the_app_are_announced_until_they_leave`.
- **Reste** :
  - texte de groupe hors ligne : corrigé depuis (RT-39) ; facteur arrêté pendant un changement de file : corrigé depuis (RT-40) ;
  - un message resté dans l'application repart seulement quand elle est ouverte ;
  - si le stockage du coffre est plein lui aussi, l'envoi est refusé avec une erreur : rien n'est affiché comme envoyé ;
  - non essayé sur un vrai téléphone au stockage plein.

### RT-37 — Stockage plein : un message acquitté sans avoir été écrit (moyenne, corrigé)

(RT-35 et RT-36 : relectures d'obfs4 et du coffre leurre, sur leurs branches.)

- **Constat** : le facteur considérait un message comme enregistré dès que son état était *préparé*. Si l'écriture
  échouait ensuite (stockage plein, keystore), il l'acquittait quand même ; le relais l'effaçait. Un arrêt du
  facteur à ce moment perdait le message, sans rien dire.
- **Correction** : l'application dit au facteur si l'écriture a réussi (octets synchronisés, puis renommage). Sans
  confirmation, aucun acquittement ; l'état est redemandé au passage suivant. Le protocole ne change pas : le relais
  rend le même message, déjà prévu depuis M1.
- **Tests** : `rt37_a_message_is_never_acknowledged_before_it_is_written` (vu en échec),
  `rt37_a_confirmation_only_covers_what_the_state_held`, `rt37_the_courier_is_told_whether_its_state_reached_the_storage`.
- **Reste** : l'envoi, corrigé depuis (RT-38). La synchronisation du dossier après le renommage est faite au mieux. Non essayé
  sur un vrai téléphone au stockage plein.

### RT-34 — Deux coffres ouverts ensemble au démarrage : l'un échoue parfois (basse, corrigé)

- **Trouvé par** la reprise des mutants du module Bluetooth : un test sans rapport a échoué une fois, sans mutation,
  à la création de son coffre. Pris pour un défaut, pas pour un test instable.
- **Constat** : la première ouverture d'une base initialise SQLCipher 4.6.1 pour tout le processus. Si plusieurs
  premières ouvertures ont lieu en même temps, l'une est parfois refusée (`PRAGMA key`). Mesuré sur SQLCipher seul,
  avec douze ouvertures : 47 processus en échec sur 3 814 ; aucun sur 5 619 quand une base a déjà été ouverte. La
  ligne fautive de SQLCipher n'a pas été identifiée.
- **Effet** : une erreur franche. La clé est refusée et la connexion abandonnée ; rien n'est lu ni écrit sans clé.
  L'application n'ouvre qu'un coffre par processus : aucun cas connu chez un utilisateur.
- **Mesure avant et après** : 2 400 processus neufs ouvrent chacun quatre coffres ; 5 et 6 échecs avant, aucun ensuite
  sur cinq séries.
- **Test gardé** : une ouverture attend la fin de celle en cours ; vu en échec sans le verrou. L'essai statistique
  n'est pas dans le dépôt : il lance des programmes, ce que la règle D12 interdit au cœur, tests compris.
- **Correction** : une seule ouverture à la fois dans le processus.
- **Reste** : le test vérifie le verrou, pas SQLCipher lui-même.

### RT-33 — Un relais hostile fait tourner le facteur sans pause (moyenne, corrigé)

- **Attaque** : la file où l'on dépose est sur un relais choisi par le contact. Si ce relais refuse les dépôts ou coupe
  la connexion dès qu'un message Rapide attend, le facteur se reprogrammait à 0 ms. Il recommençait aussitôt, avec
  une preuve de connexion et une écriture de l'état à chaque tour, tant que le message attendait. Une panne ordinaire
  du relais suffisait aussi. Discret et Équilibré ne sont pas touchés.
- **Trouvé par** le prototype de mixnet (RT-32) : la simulation du mode Rapide avec coupures ne se terminait pas.
- **Test vu en échec** : 150 essais sans que l'horloge avance. Il couvre les deux cas, relais muet et refus.
- **Correction** : essais espacés au hasard, 5 s en moyenne puis le double à chaque échec, jusqu'à 2 min. Le message
  est gardé. Un nouvel envoi de l'utilisateur réessaie tout de suite ; un succès remet le délai à zéro.
- **Reste** : après une panne, un message Rapide peut attendre environ deux minutes de plus.

### RT-27 — Un message reçu pendant que le stockage est plein est perdu (haute, corrigé)

Trouvé par cargo-mutants (2026-12-22) : un mutant du module « coffre leurre » survivait, le test écrit pour lui a
montré la perte. Présent aussi sans ce module.
- **Scénario** : le téléphone n'a plus de place, ou la base refuse une écriture. La relève déchiffre un message ;
  l'enregistrement, atomique, échoue et le blob n'est pas acquitté (M1). Mais l'état de déchiffrement avait avancé **en
  mémoire**. Dès que le stockage revenait, cet état était enregistré ; le blob relu passait pour un doublon, était
  acquitté, et le message disparaissait sans avertissement. Même chose dans un groupe. Un contact qui remplit le
  stockage par des photos pouvait provoquer la situation.
- **Correction** : après un échec d'écriture, l'état en mémoire est abandonné et relu dans le coffre avant toute
  autre opération, exactement comme après un arrêt brutal ; la relève en cours n'enregistre et n'acquitte plus rien.
- **Reste** : un message non relevé avant sa durée de vie sur le relais est perdu, stockage plein ou non.

### RT-26 — Ponts illisibles : retour silencieux à une connexion directe (haute, corrigé)

Trouvé en relisant le code avant d'ajouter les ponts obfs4 (2026-12-22). RT-25 : branche du second coffre.
- **Scénario** : l'utilisateur a mis des ponts, pour cacher Tor ou contourner un blocage. La clé du keystore est
  perdue (mise à jour du système, par exemple) ou le fichier est abîmé. Au démarrage suivant, le facteur lisait
  « pas de pont » et joignait Tor directement. L'écran affichait « Aucun pont », mais rien ne prévenait.
- **Même effet** si l'enregistrement échouait : les ponts servaient jusqu'au redémarrage, puis étaient oubliés.
- **Correction** : l'existence du fichier veut dire « ponts exigés ». Illisible, le réseau est bloqué
  (`block_network` : le client Tor n'est même pas créé) et l'écran dit quoi faire. La trace est créée avant
  d'appliquer les ponts ; un enregistrement qui échoue est signalé.
- **Reste** : l'effacement du fichier par quelqu'un qui a les droits de l'application n'est pas détecté.

## Scénarios essayés sans faille trouvée

- **Vue unique de groupe rejouée** (2026-12-22) : renvoyer un média sous l'identifiant d'une vue unique déjà
  ouverte pour la faire réapparaître. L'identifiant déjà présent est ignoré.
- **Vocaux désactivés** (2026-12-22) : ouvrir le microphone malgré le réglage, par appel direct du modèle,
  après un verrouillage ou pendant un enregistrement. Refusé :
  `turning_voice_messages_off_removes_the_button_and_never_asks_for_the_microphone`,
  `turning_voice_messages_off_while_recording_drops_the_recording`.
- **Citation d'un message disparu** (2026-12-22) : faire survivre un message éphémère, supprimé ou à vue
  unique dans la citation d'une réponse ; faire citer un message d'une autre conversation ; doubler un
  identifiant pour tromper la citation ; cacher du texte par des marques de sens d'écriture. Refusés :
  tests de `ffi/src/quote.rs`, `ffi/tests/quotes.rs`,
  `the_quote_of_an_expired_message_is_gone_before_the_purge`.

| Scénario | Ce qui a été tenté | Résultat | Test |
|---|---|---|---|
| QR hostile (partie A, point 4) | QR d'un autre type (lien web, Wi-Fi, texte), invitation malformée, contenu de 4 097 octets et plus, QR de vérification scanné à la place d'une invitation et inversement, image qui fait échouer le décodeur | ignorés sans détail ni appel au cœur au-delà du classement ; rien n'est accepté ou vérifié sans écran de confirmation ; image effacée dans tous les cas ; caméra coupée au premier QR retenu | `bindings::scanned_qr_codes_are_classified_without_any_effect`, `AppTest::an_invitation_is_accepted_only_after_confirming_fingerprint_and_relay`, `AppTest::only_well_formed_and_bounded_invitations_reach_the_core`, `AppTest::a_scanned_verification_qr_is_compared_only_after_confirmation`, `UnitTest::only_two_kinds_of_qr_code_are_recognised_and_their_size_is_bounded`, `UnitTest::camera_frames_are_wiped_and_the_camera_stops_at_the_first_expected_qr`, semgrep `no-camera-capture-android` |
| Blocs malformés, tronqués, géants, version inconnue | fuzzing des décodeurs (octets bruts et structuré), blocs de 0 à 64 Kio, version ≠ 1, longueur annoncée +1 | rejetés sans réponse, pas de plantage ; octet en trop dans le corps refusé | cibles `blocks`, `relay_state`, `relay_sessions` ; `blocks::trailing_bytes_in_a_body_are_refused` |
| Contournement de la preuve de travail | solution fausse, difficulté au-delà du plafond, rejeu (→ RT-01) | refusé | `pow.rs`, `relay_attacks::rt01_*` |
| Deviner / énumérer des identifiants de file | identifiants aléatoires de 32 octets ; réponses identiques file inconnue / mauvaise clé / mauvaise session | aucune différence de contenu ; différence de temps → RT-02 corrigée | `state::wrong_key_wrong_session_and_unknown_queue_are_indistinguishable`, `relay_attacks::timing::*` |
| Lire ou effacer la file d'un autre | `RECV` (avec ou sans acquittement)/`DEL`/`KEY` signés par une autre clé, rejeu d'une signature d'une autre session | refusé | `state.rs`, fuzz `relay_sessions` (invariant « une file n'obéit qu'à son propriétaire ») |
| Épuisement mémoire / CPU / connexions | blocs bornés à 16 Kio, quotas par file, 1 024 preuves par connexion, délai d'inactivité | borné ; quotas globaux : RT-06 corrigé (coût ×14) ; connexions : risque résiduel, atténué par les défenses DoS des services onion (PoW Tor) | `relay_attacks::*` |
| Rejeu, double usage en parallèle, expiration d'invitation | même invitation acceptée deux fois (séquentiel et concurrent sur le réseau), invitation échue | une seule session ; échue refusée sans aucune requête | `core/tests/contacts.rs::invitation_is_single_use`, e2e `invitation_cannot_be_used_twice_over_the_network`, propriété `expired_invitation_is_refused_without_any_request` |
| Invitation modifiée | chaque octet de l'empreinte, de l'identité et des clés signées modifié, troncatures | refusée (décodage ou ouverture de session) ; les champs non signés (identifiants, pré-clé à usage unique) peuvent être changés sans détection, comme dans Signal : au pire la session échoue, jamais une autre identité | propriété `tampered_or_truncated_invitations_are_refused` |
| Rétrogradation | version de bloc / de message / de suite MLS différente | refusée (version stricte, liste fermée) | `proto/tests/blocks.rs`, `core/tests/message.rs`, cibles `app_message`, `app_message_structured` |
| Confusion de clés ou de contextes | blob d'une file déchiffré avec la clé d'une autre file ; message d'une conversation rejoué dans une autre | refusé (AEAD lié à la file) | propriété `queue_blob_is_bound_to_its_queue_and_key`, `hostile_relay.rs` |
| Désordre, doublons, saut de compteur géant | ordre aléatoire avec doublons ; saut au-delà de la limite libsignal | chaque message délivré exactement une fois ; avance de 25 001 refusée (24 000 acceptée), session intacte | propriété `ratchet_delivers_each_message_exactly_once_whatever_the_order`, `core/tests/session.rs::replay_is_rejected`, `session_attacks::a_giant_counter_jump_is_refused_and_the_session_survives` |
| MLS : commit forgé, membre retiré, ancienne époque | le relais resert à Bob, après un retrait, tout ce qu'il a déjà relevé (Welcome, commits, messages) et des copies falsifiées ; membre retiré qui lit ; non-administrateur qui modifie le groupe | aucun événement, époque et membres inchangés, la conversation continue ; le membre retiré ne lit plus ; dépôts parasites → RT-12 (corrigé) | `core/tests/groups.rs` (`removal_rotates_the_keys_and_shuts_the_member_out`, `only_the_administrator_changes_the_membership`), `group_attacks::replayed_blobs_from_older_epochs_change_nothing` |
| Éphémères : réapparition, horloge | redémarrage, horloge de l'expéditeur décalée | durées relatives à la réception locale, purge au démarrage ; décalage sans effet | `core/tests/ephemeral.rs`, `vault_attacks::rt03_*`, propriété `expiry_is_relative_monotonic_and_survives_encoding` |
| Coffre modifié ou tronqué | chaque page modifiée, troncatures | erreur ou état identique, jamais un autre état | `vault_attacks::tampered_or_truncated_vault_never_yields_a_different_state` |
| Force brute de la phrase de passe | paramètres réels Argon2id (64 Mio, t = 3, p = 1) mesurés sur ce poste | 113 ms par essai et par cœur (19 Mio/t = 2 OWASP : 18 ms ; 256 Mio : 532 ms) ; ≥ recommandations OWASP, deuxième profil de la RFC 9106 (64 Mio, t = 3) ; un GPU fait de l'ordre de quelques milliers d'essais par seconde. Hors appareil, l'attaquant doit **aussi** extraire le secret du keystore matériel. Phrase de 12 caractères minimum, sans politique de robustesse : une phrase faible reste le point faible si le keystore tombe | `vault_attacks::argon2id_defaults_meet_the_recommendations` |
| Secrets en mémoire, swap, fichiers temporaires | types secrets `Zeroize` sans `Debug`/`Serialize` ; SQLCipher `cipher_memory_security`, `secure_delete`, pas de fichier temporaire hors du coffre | conforme ; swap et rapports de plantage du système (tombstones) : hors de notre contrôle, GrapheneOS recommandé | `core/tests/secrets.rs`, `proto/tests/secrets.rs` |
| Android : composants exportés, intents forgés, liens | récepteur UnifiedPush (jeton aléatoire de 122 bits comparé en temps constant), activité de lancement qui ne lit pas l'intent, aucun lien `pm://`, `ProfileInstallReceiver` protégé par `DUMP` | rien à déclencher ; seule action possible : une relève normale | `AppTest.a_unified_push_wake_triggers_only_a_normal_poll_*`, `apk-audit.py` |
| Android : logcat, notifications, aperçu des apps récentes | aucun `Log` dans le code ; notifications sans contenu ; `FLAG_SECURE` | conforme | semgrep `android.yml`, `AppTest` |
| Chaîne logicielle | voir « Outils » : code exécuté à la compilation | aucun accès réseau ; compilation de C (SQLCipher, OpenSSL, ring, zstd, lzma) et `protoc` système | `scripts/build-time-code.py` (CI) |

## Outils

**cargo-mutants** (relais, preuve de travail, format filaire, relais de réveil : 254 mutants).
Première passe : 187 détectés, 29 survivants, 25 non compilables, 13 délais dépassés (boucles de tirage
d'identifiants rendues infinies : détection par délai). Chaque survivant du code de sécurité a reçu un
test (`proto/tests/pow.rs`, `blocks.rs`, `relay/tests/state.rs`, `wake/tests/state.rs`) : difficulté
maximale acceptée et rien au-delà (solution précalculée à 31 bits nuls, aucun calcul au test), registre
des preuves (rejeu, plafond par session), octets en trop dans un corps, tailles du format figées, bornes
des limites, expiration après un toucher, affichages masqués. Survivants **équivalents** (aucun test ne
peut les distinguer) : `MAX_BODY_LEN` `-`→`+` et `len > MAX_BODY_LEN` → `>=`/`==` (un corps
ne peut pas atteindre cette taille dans un bloc de 16 Kio), `fresh_ids` `&&`→`||` (collision aléatoire
de 256 bits). Deuxième passe (`--iterate`, 42 mutants
restants) : 27 détectés, 11 délais dépassés (le test de résolution à la difficulté maximale ne termine
plus quand la vérification est faussée : détection par délai), **4 survivants, tous équivalents**
(les trois ci-dessus et `MAX_BODY_LEN`).

Séries du 2026-12-22 (code ajouté depuis la relecture indépendante, 320 mutants : reprise de survivants,
Tor, liaison, preuve de travail, facteur, sauvegarde, présentations) : 282 détectés ou arrêtés par délai,
6 survivants, 32 non compilables. Les 6 ont reçu un test (tailles limites relues dans l'état, génération
de groupe, changement des seules pauses leurres). Le nouveau code de la partie 1 a sa propre série : voir
`PROGRESS.md`, partie 1.3.

**Fuzzing avec AddressSanitizer et fuzzing structuré.** Nouvelles cibles `app_message_structured`
(valeurs générées par `arbitrary` : encodage de taille fixe, aller-retour exact) et `relay_sessions`
(suites d'opérations typées sur l'état du relais avec vraies preuves de travail et registre :
invariants de quotas, de propriété des files et de non-rejeu), à partir des corpus existants, ASan
actif (option par défaut de `cargo fuzz`). Résultats : `relay_sessions` 109 509 exécutions en 332 s,
`app_message_structured` 8 124 989 exécutions en 332 s, aucun plantage ni erreur ASan.

**proptest** (`redteam/tests/properties.rs`, 10 propriétés) : crypto des files (aller-retour,
altération toujours détectée, liaison à la file et à la clé, taille refusée), expiration (relative,
monotone, encodage, bornes), ratchet (désordre et doublons), invitations (aller-retour, altération,
troncature, expiration sans requête). Un contre-exemple trouvé : les champs non signés de l'invitation
(voir tableau ci-dessus), comportement voulu, propriété reformulée.

**cargo-geiger** (graphe de `pm-ffi`, `pm-relay`, `pm-wake`) : 523 crates, 200 avec du code `unsafe`
utilisé, 41 338 éléments `unsafe` au total ; nos crates : 0 (`unsafe_code = "forbid"` dans le
workspace). Plus gros contributeurs : tokio (2 539), memchr (2 138), hashbrown (~1 400 par version),
bitvec (1 220), poly1305 (~985), time (967), parking_lot_core (936), bytes (881), hashlink (847), rustix
(820), zerovec (811), aes (783), socket2 (694), rusqlite (670), zerocopy (669), chacha20 (611), ring (448).
**Zones à risque**, par exposition :
1. **Code C natif non compté par geiger** : SQLCipher + OpenSSL (fichier du coffre, local) ; ring
   (C/assembleur, TLS vers le nœud d'entrée Tor) ; zstd et lzma (décompression des documents de
   l'annuaire Tor, **données venant du réseau**).
2. Entrées/sorties réseau : tokio, bytes, socket2 (tampons et appels système).
3. Primitives RustCrypto avec SIMD : poly1305, aes, chacha20, curve25519-dalek.
4. FFI SQLite : rusqlite.
5. libsignal et libcrux (ML-KEM) : code cryptographique avec `unsafe` d'optimisation.

**Analyse statique de l'APK** (`scripts/apk-audit.py`, hors ligne, en CI après la construction) :
non débogable, `allowBackup=false`, pas de trafic en clair, permissions et composants exportés en liste
fermée, aucun fournisseur exporté ni lien profond ; bibliothèques natives PIE, RELRO complet, pile non
exécutable, pas de TEXTREL, alignement 16 Kio ; aucun appel à `DexClassLoader`/`InMemoryDexClassLoader`/
`PathClassLoader` ni à WebView (`loadUrl`, `evaluateJavascript`, `addJavascriptInterface`) dans le DEX ;
recherche de secrets. APK actuel conforme. Contre-tests : un APK débogable, avec une permission ou un
récepteur exporté en plus, un lien profond, ou une bibliothèque sans RELRO ou alignée à 4 Kio est
refusé. Seule occurrence WebView relevée : `LinkifyCompat` appelle la méthode statique
`WebView.findAddress` (aucune WebView créée).

**Code exécuté à la compilation** (`scripts/build-time-code.py`, en CI) : 114 crates avec `build.rs`
ou macro procédurale dans le graphe livré (Linux et Android). Aucun motif réseau. Commandes externes :
détection du compilateur (`rustc -V`) pour la plupart ; compilation de C : ring, libsqlite3-sys
(SQLCipher), openssl-sys, zstd-sys, liblzma-sys ; `prost-build` (libsignal) exécute le `protoc` du
système (paquet de la distribution en CI). Liste complète produite par le script.

## Comparaison avec le relecteur indépendant

Le relecteur (sous-agent sans nos notes ni notre historique, avec le dépôt au commit e95f85f et
`THREAT_MODEL.md`) a remonté 11 points.

| Point du relecteur | Notre constat | Commentaire |
|---|---|---|
| Rejeu de la preuve de travail | RT-01 | trouvé des deux côtés ; nous avons aussi mesuré l'aggravation (difficulté payée une fois pour des milliers de `NEW`) |
| Redémarrage du relais | RT-13 | **vu par lui seul** ; AUDIT.md était faux |
| Groupes : membre retiré, `Quota` ignoré, tampon des messages précoces | RT-10 (corrigé), RT-12 (corrigé) | **vus par lui seul** |
| Purge du coffre | RT-03 | trouvé des deux côtés |
| SSRF du relais de réveil | RT-05, RT-16 | SSRF trouvée des deux côtés ; plafond des pushs simultanés **vu par lui seul**, corrigé (RT-16) |
| Relais de réveil hostile | RT-04 | trouvé des deux côtés |
| Injection d'alerte « clé changée » | RT-09 | **vu par lui seul** |
| Ordre plantage / acquittement | RT-11 (envoi) | **côté envoi vu par lui seul** ; côté réception : perte possible d'un message (disponibilité), documentée |
| Oracle de temps | RT-02 | trouvé des deux côtés |
| Android : tapjacking, presse-papiers | RT-08 | trouvé des deux côtés ; il jugeait le récepteur UnifiedPush correct, comme nous ; rapports de plantage système non traités |
| `cargo deny` : organisation entière autorisée | RT-07 | trouvé des deux côtés ; scripts C compilés couverts par l'inventaire |

**Vus par nous seuls** : RT-06 (quotas globaux), RT-14 (retour en arrière du coffre, démontré),
RT-15 (corrélation des dépôts, chiffrée), et les survivants de mutation.
