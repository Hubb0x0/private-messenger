# Étude A2 — Coût en données du facteur (avant tout code)

Demande du propriétaire : réduire le coût en données **sans réduire la fréquence de relève**, en étudiant
(1) l'accusé de réception regroupé avec la relève suivante et (2) une taille fixe plus petite pour les
commandes de contrôle, les dépôts restant à 16 Kio ; vérifier que ça n'apprend rien de plus au relais ni
à un observateur réseau. Statut : **décidée et mise en œuvre** (plan de travail, partie 1) : P1 + P2, **deux** échanges par
relève, Rapide en version légère avec avertissement étendu. Chiffres mesurés après mise en œuvre
(`courier/tests/cost.rs`) : Discret 23,4 Mio, Équilibré 116,7 Mio, Rapide 93,9 Mio par conversation et par
jour ; latence moyenne 472 s (Discret), 92 s (Équilibré). Écarts avec le texte ci-dessous : l'en-tête
garde un champ de longueur du corps (décodage strict) ; le rattrapage après un arrêt du facteur fait un
nombre fixe de 8 échanges, sans bit « encore » ; une erreur en réponse à une relève fait 16 Kio aussi.

## 1. Ce que coûte vraiment un créneau aujourd'hui

Code lu : `courier/src/courier.rs` (`collect`, `deposit`), `transport/src/lib.rs` (sessions réutilisées
90 s), `pm_proto::BLOCK_LEN` = 16 Kio dans les deux sens, y compris `HELLO`.

- Créneau de dépôt : `SEND` (16 Kio) → `OK` (16 Kio).
- Créneau de relève : `RECV` → `EMPTY` (32 Kio) ; s'il y a un blob : `RECV` → `MSG`, `ACK` → `OK`, puis
  `RECV` → `EMPTY` pour constater que la file est vide : **trois échanges, 96 Kio**.
- Nouvelle session (aucun échange depuis plus de 90 s sur cette file) : `HELLO` de 16 Kio en plus.

Modèle direct du facteur (rythmes exponentiels réels ; une conversation vue d'un appareil = son côté
dépôt d'une file + son côté relève de l'autre file ; 20 jours simulés) :

| Mode | Dépôts/j | Relèves/j | Relèves avec blob | `HELLO`/j | **Coût réel** | Chiffre documenté jusqu'ici |
|---|---|---|---|---|---|---|
| Discret | 287 | 578 | 194 | 529 | **53 Mio** | 28 Mio |
| Équilibré | 1 428 | 2 871 | 960 | 469 | **230 Mio** | 135 Mio |
| Rapide | 42 (vrais) | 2 875 | 41 | 182 | **97 Mio** | 90 Mio |

Le chiffre documenté (RT-15) ne comptait ni les `ACK`, ni la relève finale vide, ni les `HELLO` : il était
sous-estimé de moitié. Documentation corrigée (REDTEAM, THREAT_MODEL) ; le texte de l'application sera
corrigé avec la mise en œuvre retenue.

## 2. Fuite trouvée en chemin : RT-18 (forme des relèves)

Une relève qui trouve un blob fait trois échanges, une relève vide un seul. Un observateur réseau qui
voit deux appareils (même FAI, même opérateur national) voit donc, chez B, des créneaux « longs » qui
suivent **systématiquement** un dépôt de A, factices compris (288 par jour en Discret). Pour un vrai
contact, chaque relève longue de B est précédée d'un dépôt de A depuis la relève précédente ; pour un
appareil quelconque, environ 4 fois sur 10. A et B sont reliés comme contacts en quelques heures, sans
toucher au relais (service onion). Le facteur, conçu contre le relais (RT-15), ne protège pas de ça.
Constat enregistré dans `docs/REDTEAM.md` (RT-18, haute, ouvert) ; le test qui le montre sera écrit avec
la correction, qui est la même que celle de la section 3.

Défaut secondaire : l'`ACK` part avant l'enregistrement de l'état du facteur ; un arrêt brutal entre les
deux perd le blob (le relais l'a supprimé). L'accusé regroupé le corrige aussi : on n'accuse qu'au
créneau suivant, après l'enregistrement.

## 3. Proposition

**P1 — Accusé regroupé et forme fixe.** `RECV` porte l'identifiant du blob précédent à supprimer
(`ack_blob_id`, 16 octets, nul s'il n'y en a pas) ; la commande `ACK` disparaît. En Discret et Équilibré,
**exactement un échange par créneau de relève** (un blob au plus), quel que soit le contenu de la file.
Exception : le premier créneau d'une file après une interruption du facteur lui-même (coupure,
redémarrage) vide l'arriéré (jusqu'à 4 blobs, bit « encore » dans la réponse) ; cet instant est déjà
visible (RT-17), il n'apprend rien de plus.

**P2 — Petits blocs de contrôle.** Deux tailles fixes seulement :
- **498 octets** (exactement une cellule Tor `RELAY_DATA` ; en dessous, Tor complète de toute façon) pour
  `HELLO`, `RECV`, `KEY`, `DEL`, `NEW`, `OK`, `ERR`, `IDS` ;
- **16 Kio** pour `SEND` et pour **toute** réponse à `RECV` : `MSG` **et `EMPTY`** (complété à 16 Kio).

La taille est déterminée par le protocole, sans champ de longueur : côté relais par le code de commande
(`SEND` = grand, le reste petit), côté client par la commande envoyée. Version du protocole relevée
(`pm-relay-v2`) ; pas d'utilisateurs déployés, relais et clients changent ensemble. Nouveaux formats
fuzzés (`relay/fuzz`, `courier/fuzz`).

## 4. Gain chiffré (par conversation et par jour, vu d'un appareil)

| Mode | Aujourd'hui | P1 seul | **P1 + P2** | Gain | (Rejeté : `EMPTY` petit) |
|---|---|---|---|---|---|
| Discret | 53 Mio | 35 Mio | **14,2 Mio** | **−73 %** | 9,6 Mio |
| Équilibré | 230 Mio | 142 Mio | **69,5 Mio** | −70 % | 46,9 Mio |
| Rapide | 97 Mio | 94 Mio | **47 Mio** | −51 % | 2,8 Mio |

Non compté (à mesurer sur téléphone, écran « Mesures ») : le surcoût de Tor (circuits de rendez-vous des
services onion, cellules de contrôle), identique avant et après.

**Latence** (forme fixe, un blob par relève ; modèle avec vrais messages toutes les 20 min) : Discret
médiane 441 s → 534 s (+21 %), Équilibré 76 s → 90 s. Variante « deux échanges par relève » : latence
inchangée (450 s), Discret ≈ 24 Mio au lieu de 14,2.

## 5. Analyse de discrétion

| Qui | Aujourd'hui | Après P1 + P2 |
|---|---|---|
| Relais | Voit chaque commande, son type, ses réponses | **Identique** : il décode déjà les commandes ; il garde un blob acquitté jusqu'au créneau suivant (quelques minutes, TTL inchangé). |
| Observateur réseau (Discret, Équilibré) | Échanges de taille égale ; **mais** le nombre d'échanges par créneau révèle les relèves non vides (RT-18) | Distingue un créneau de dépôt (gros vers le haut) d'un créneau de relève (gros vers le bas). Les instants de dépôt sont poissonniens et indépendants de l'activité (factices) ; les instants de relève aussi ; chaque relève a la même forme, pleine ou vide. Le rapport dépôts/relèves révèle le nombre de contacts, déjà visible aujourd'hui par le débit total. **RT-18 fermé.** |
| Observateur réseau (Rapide) | Un vrai dépôt est un échange en plus, repérable statistiquement | Un vrai dépôt est **visible individuellement** (gros vers le haut) : l'observateur apprend quand l'utilisateur envoie, pas à qui (la relève de B garde sa forme fixe). |

Pourquoi `EMPTY` doit rester à 16 Kio : sinon une grosse réponse = « il y avait un blob », et RT-18
revient sous une autre forme (le gain supplémentaire, 14,2 → 9,6 Mio, ne vaut pas cette fuite).

## 6. Décisions demandées

1. P1 + P2 tels que décrits (recommandé), ou P1 seul.
2. Forme fixe à **un** échange par relève (14,2 Mio, +21 % de latence, recommandé) ou à **deux** (≈ 24 Mio,
   latence inchangée).
3. Mode Rapide : accepter que les vrais dépôts deviennent visibles un par un pour un observateur réseau
   (47 Mio, recommandé, texte d'avertissement complété) ou garder les commandes de relève à 16 Kio en
   Rapide (≈ 92 Mio).
4. Hors demande, à titre d'information : réduire le bloc de données de 16 Kio à 12,5 Kio (le blob fait
   12 328 octets) gagnerait encore ≈ 22 %, sans effet sur la discrétion ; pas proposé, puisque les dépôts
   doivent rester à 16 Kio.
