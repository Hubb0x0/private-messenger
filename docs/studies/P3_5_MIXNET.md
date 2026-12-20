# Étude partie 3, point 5 — Mixnet et observateur global (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit.

## Ce que voit déjà un observateur global aujourd'hui

L'application n'envoie pas un message « de A vers B » à travers le réseau : A **dépose** dans une file
sur un relais, B **relève** cette file plus tard. Depuis le facteur (RT-15) et le protocole v2 (RT-18) :

- en Discret et Équilibré, chaque appareil dépose à un rythme régulier, vrai message ou leurre
  indistinguable, et relève à un rythme régulier, toujours deux échanges de même taille ;
- l'heure d'un vrai envoi n'apparaît donc ni chez l'expéditeur, ni chez le destinataire, ni entre les deux.

Mesures existantes (`redteam/tests/`) : la corrélation par l'heure des dépôts, qui reliait une
conversation en une semaine, tombe au niveau du hasard avec le rythme du facteur
(`rt15_the_courier_rhythm_defeats_deposit_timing_correlation`) ; la forme des relèves ne distingue plus
une file pleine d'une file vide (`rt18_…`). Ce qui **reste** visible d'un observateur global :

1. **Présence** : quand un appareil est en ligne ou non (RT-17, atténué) ;
2. le **mode Rapide** (chaque envoi est visible) et les groupes (envoi immédiat) ;
3. le **volume** : le nombre de files d'un appareil se devine au trafic ;
4. le fait même d'utiliser Tor, et vers quels relais si l'observateur corrèle les circuits onion (attaques
   publiées : SUMo, NDSS 2024 ; DeepCoFFEA, 2022). Tor exclut l'adversaire global de son modèle.

## Les trois options

| | 1. Tor seul (aujourd'hui) | 2. Tor + mélange et délais à nos relais | 3. Nym |
|---|---|---|---|
| Contre l'observateur global | rythme constant : heures d'envoi cachées ; présence et volume visibles | **gain presque nul** (voir ci-dessous) | meilleur en théorie : mélange et trafic de couverture sur tout le trajet |
| Latence | celle du rythme (7,5 min / 1,5 min) | + le délai ajouté | secondes par message, mais connexion permanente |
| Batterie, données | mesurées (23 à 117 Mio/jour/conversation) | identiques | trafic de couverture continu, connexion WebSocket permanente : mal adapté au mode veille d'Android (non chiffré) |
| Maturité | Arti stable, audité | à écrire et à auditer | SDK Rust publié en janvier 2026, déjà en version 4 (13 versions) : interface instable |
| Qui contrôle le réseau | bénévoles Tor ; nos relais | idem | Nym Technologies SA (Suisse) ; nœuds indépendants ; annuaire sur leur chaîne ; usage « gratuit pour le développement », accès payant par jetons prévu, sans garantie de gratuité |
| Dépendances | en place | aucune (Sphinx inutile : pas de transfert entre relais) | lourdes ; un **second transport hors de Tor**, qui contacte directement les passerelles Nym |
| Effet sur RT-17 (présence) | inchangé | inchangé | inchangé : un appareil éteint reste éteint |

**Pourquoi l'option 2 n'apporte presque rien ici.** Le mélange de type Loopix retarde les messages à
chaque saut pour casser le lien entre entrée et sortie d'un nœud. Chez nous il n'y a pas de sortie : le
blob attend dans la file jusqu'à la relève, dont l'heure est tirée au hasard par le destinataire et ne
dépend pas du dépôt. Le « délai aléatoire au relais » existe déjà, c'est le rythme de relève. Ajouter un
délai côté relais n'ajouterait que de la latence. Aucun format Sphinx n'est nécessaire (règle 1 non
concernée).

**Pourquoi pas Nym maintenant.** Il faudrait sortir de Tor (contraire à « tout le trafic passe par
Tor »), dépendre d'un réseau dont l'accès peut devenir payant et nominatif par jetons, embarquer une pile
jeune et lourde, et maintenir une connexion permanente sur mobile. Katzenpost (l'autre mixnet libre) se
déclare « pré-alpha, non audité » et tourne en Go.

## Recommandation

Rester sur **Tor seul**, et traiter directement les quatre fuites restantes, qui ne dépendent pas d'un
mixnet :

- présence : pauses leurres déjà en option (RT-17) — à proposer plus visiblement ;
- volume : c'est la « capacité fixe du facteur » discutée dans l'étude du coffre leurre (même mécanisme) ;
- mode Rapide et groupes : avertissements déjà en place ; écran des groupes en partie 4 ;
- noter Nym comme piste à réévaluer quand son SDK sera stable et son modèle d'accès connu, et poser la
  question à l'audit externe.

**Mesure avant/après** : l'« avant » est donné par les tests ci-dessus. Si vous retenez malgré tout
l'option 2 ou 3, j'ajouterai à la simulation un observateur global (heures de tous les paquets de tous
les appareils) et je donnerai le taux de conversations reliées avant et après, avant toute fusion.

## Décisions demandées

1. Tor seul + traitement direct des fuites restantes (recommandé) ?
2. Ou prototype de l'option 2 pour mesure, en sachant que j'attends un gain nul ?
3. Ou étude approfondie de Nym (prototype hors de l'application, mesures de latence et de batterie) ?
