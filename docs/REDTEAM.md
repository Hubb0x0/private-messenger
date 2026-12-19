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
| RT-06 | Épuisement des quotas globaux du relais (blobs, files) à coût faible | haute | **ouvert : décision demandée** | `relay_attacks::rt06_*` |
| RT-07 | `cargo deny` autorisait toute l'organisation `signalapp` comme source git | basse | corrigé | `deny.toml` (contre-test manuel) |
| RT-08 | Android : tapjacking (superposition) et invitation laissée dans le presse-papiers | moyenne | corrigé | `AppTest.touches_through_an_overlay_are_ignored`, `AppTest.a_copied_invitation_is_wiped_from_the_clipboard` |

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

### RT-06 — Épuisement des quotas globaux (haute, ouvert)

**Scénario.** Les quotas du relais sont globaux (`max_total_blobs` = 50 000, `max_queues` = 100 000).
(1) **Blobs** : un attaquant crée une file (`NEW`, une preuve 20 bits), s'y inscrit lui-même comme
expéditeur (`KEY` avec sa propre clé), puis envoie des `SEND` signés, qui n'exigent pas de preuve. Avec
`max_blobs_per_queue` = 256, il faut ~196 files : mesuré ~6 s de calcul sur un cœur. Ensuite tout `SEND`
légitime reçoit `Quota` pendant la durée de vie des blobs (14 jours), renouvelable à volonté.
(2) **Files** : 100 000 preuves à 20 bits = ~52 min sur un cœur (~13 min sur 4 cœurs), même sans rejeu.

**Pourquoi ce n'est pas corrigé.** Toutes les corrections sont des choix de protocole ou de politique,
avec des compromis de sécurité (règle 10) : difficulté adaptative selon l'occupation ; preuve exigée
pour `SEND` au-delà d'un seuil d'occupation ; quota par file par heure ; éviction des files les plus
pleines (perte silencieuse de messages légitimes). Présenté au propriétaire pour décision. Le test
`rt06_*` mesure l'attaque et est documenté comme constat (voir plus bas).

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
