# Étude — RT-21 : connexions muettes sur le relais (disponibilité)

Statut : **étude, rien n'est codé**. Le test d'attaque existe et affirme que l'attaque réussit
(`redteam/tests/relay_attacks.rs::rt21_open_finding_silent_connections_lock_out_legitimate_clients`).

## Le défaut

- Le relais accepte `max_connections` connexions à la fois (1 024 par défaut, `relay/src/config.rs`).
- À chaque connexion il envoie `Hello` (nonce de session, difficulté), puis attend une commande pendant
  `idle_timeout_secs` (120 s par défaut). Rien n'est demandé au client avant : ni octet, ni preuve de
  travail (`relay/src/server.rs::handle_connection`).
- Tant que les 1 024 places sont prises, le relais n'accepte plus personne (`serve` attend une place
  avant `accept`).

Attaque : ouvrir 1 024 connexions et se taire ; rouvrir chacune toutes les deux minutes. Coût : aucun
calcul, environ 500 octets reçus par connexion. Effet : plus aucun dépôt ni relève sur ce relais tant
que l'attaque dure. Aucun message n'est lu ni perdu (les blobs restent, dans la limite de leur durée de
vie de 14 jours) ; c'est une panne de service, pas une fuite.

Ce que Tor change : le relais n'est joignable que par son service onion. Le `torrc` fourni ferme un
circuit qui ouvre plus de 8 flux (`HiddenServiceMaxStreams 8`, `…CloseCircuit 1`) : l'attaquant doit
donc tenir 128 circuits de rendez-vous, ce qui reste à la portée d'un seul ordinateur. Les défenses
anti-déni de service de Tor déjà activées (`HiddenServiceEnableIntroDoSDefense`,
`HiddenServicePoWDefensesEnabled`) limitent le **rythme des nouvelles** connexions quand le service est
saturé de demandes ; elles ne voient pas des connexions lentes et peu nombreuses.

## Constat annexe (capacité, sans attaquant)

Le client garde une connexion par file et la réutilise (`transport/src/lib.rs`, sessions par clé
d'isolation). En mode Discret une file est relevée toutes les 2 min 30 en moyenne, et le relais ne
ferme une connexion qu'après 120 s de silence : une file active occupe donc une place presque en
permanence. **1 024 places, c'est environ 1 024 files actives**, soit quelques centaines d'utilisateurs,
pas davantage. La limite doit être revue même sans attaque (voir aussi `docs/RELAY_DEPLOY.md`,
estimation pour 10, 100 et 1 000 utilisateurs).

## Parades étudiées

| | Parade | Ce que ça coûte à l'attaquant | Ce que ça coûte à l'utilisateur | Limites |
|---|---|---|---|---|
| A | **Délai court avant la première commande complète** (par exemple 20 à 30 s au lieu de 120), puis délai d'inactivité ordinaire | Rouvrir 4 à 6 fois plus souvent ; toujours aucun calcul | Rien si la preuve de travail tient dans le délai. À 22 bits sur un téléphone lent, le calcul peut dépasser 20 s : **à mesurer sur appareil** (`docs/DEVICE_TESTING.md` §2) avant de fixer la valeur | Ralentit l'attaque, ne l'arrête pas |
| B | **Éviction quand c'est plein** : la connexion la plus ancienne qui n'a encore envoyé aucune commande valide cède sa place au nouveau venu | Les connexions muettes ne bloquent plus personne. Pour tenir une place, il faut envoyer une commande **acceptée** : donc avoir créé une file (preuve de travail) | Rien | Un attaquant dont une commande est acceptée tient encore la place 120 s : il faut B avec C ou D. (Texte d'origine : « qui paie une preuve de travail par connexion » ; c'est faux, voir « Réouverture » plus bas) |
| C | **Plus de places** (par exemple 16 384) et tampon de lecture alloué seulement à la première commande | Multiplie le nombre de circuits Tor à tenir (2 048 à 8 flux par circuit) | Rien. Mémoire du relais : à mesurer ; ordre de grandeur quelques kilo-octets par connexion muette si le tampon de 16 Kio n'est plus alloué d'avance | Nécessaire de toute façon (constat annexe). Repousse l'attaque sans l'empêcher |
| D | **Côté Tor** : `HiddenServiceMaxStreams` abaissé à 2 (le client ouvre un flux par circuit) ; garder les défenses déjà actives | Un circuit de rendez-vous par deux connexions : l'attaque devient un travail réseau réel, et c'est alors la preuve de travail de Tor qui s'applique | Rien si le client n'ouvre jamais plus de deux flux par circuit : **à vérifier** dans Arti avant de changer la valeur | Dépend du comportement d'Arti, hors de notre code |
| E | **Preuve de travail dès la connexion** (avant `Hello` utile) | Un calcul par connexion | Un calcul de plus à **chaque** connexion : en Discret, une connexion par file toutes les quelques minutes, donc de la batterie en continu. Change le protocole (version 3) | Prix faible = sans effet sur un attaquant ; prix fort = batterie des utilisateurs. Un attaquant avec une carte graphique paie mille fois moins qu'un téléphone |

## Recommandation

**B + C, puis A après mesure sur téléphone ; D si Arti le permet ; pas E.**

- B rend l'attaque décrite sans effet et ne coûte rien aux utilisateurs. C est nécessaire de toute
  façon pour dépasser quelques centaines d'utilisateurs.
- A est simple mais sa valeur dépend du temps de calcul réel de la preuve de travail sur un téléphone,
  que personne n'a encore mesuré.
- E déplace le coût sur tous les utilisateurs honnêtes pour un gain faible ; il reste possible plus
  tard si B + C + D ne suffisent pas.
- Ce qui reste après B + C : un attaquant qui crée de vraies files (une preuve de travail chacune, 20 à
  22 bits) et garde une connexion ouverte par file. C'est le même attaquant que RT-06 (remplissage du
  relais), avec le même prix ; les jetons anonymes étudiés pour RT-06 répondraient aux deux.

Aucun changement de protocole pour A, B, C et D : seuls le relais et son `torrc` changent ; les
applications déjà installées continuent de fonctionner.

## Questions pour le propriétaire

1. D'accord pour coder B + C maintenant (relais seul, aucun changement de protocole), avec le test
   d'attaque inversé ?
2. A : d'accord pour attendre la mesure de la preuve de travail sur téléphone avant de fixer le délai ?
3. D : d'accord pour que je vérifie le nombre de flux par circuit d'Arti et, si c'est sûr, que
   j'abaisse `HiddenServiceMaxStreams` ?

## Réouverture (signalée par le propriétaire)

**Choix du propriétaire : P1 + P2, K = 2, pas de P3 ; même protection pour `pm-wake`. Codé** (crate
`admission/`), avec une précision : les connexions protégées ne gardent que la moitié des places. Avec
l'ordre d'éviction écrit plus bas, un attaquant qui a payé pour toutes les places aurait chassé à chaque
arrivée le client en train de calculer sa preuve. Mesures : `docs/REDTEAM.md`, RT-21. La suite est
l'étude d'origine.

### Ce qui ne tenait pas

La parade B ci-dessus protège de l'éviction toute connexion dont **une commande quelconque** a réussi.
J'avais écrit qu'il fallait pour cela « une preuve de travail par connexion ». C'est faux : `RECV`,
`KEY`, `DEL` et le `SEND` signé ne demandent aucune preuve. Un attaquant crée **une** file (une preuve),
puis fait un `RECV` signé de cette file sur chaque connexion. Mesuré (`rt21_open_finding_one_proof_…`) :
500 places, 1 preuve, 0 client légitime servi sur 20. Avec 16 384 places : 16 384 signatures et autant
de flux Tor, à rafraîchir toutes les 120 s — toujours aucun calcul sérieux.

Fait utile pour juger les parades : **le client survit à une fermeture**. `pm_transport::Link` garde ses
connexions en cache et, si le relais en a fermé une, en rouvre une et rejoue la commande. Un client
honnête n'a besoin que d'un aller-retour après `Hello` (sauf pendant le calcul d'une preuve de travail
pour `NEW`, liée au nonce de la connexion).

### Les trois parades demandées

| | Parade | Ce que doit faire l'attaquant ensuite | Coût pour les utilisateurs honnêtes | Protocole | Limites |
|---|---|---|---|---|---|
| **P1** | **Plafond de connexions protégées par file.** La protection contre l'éviction est accordée *à une file*, pas à une connexion : au plus K connexions protégées par file (K = 2). Les autres connexions authentifiées pour la même file restent évinçables comme des muettes. Un `NEW` ou un dépôt non signé (qui paient chacun une preuve) protège sa propre connexion. | Une file — donc une preuve de travail — pour K places. Tout occuper = `places / K` preuves, bornées par `max_queues` et le quota horaire : c'est exactement l'attaque payante de RT-06, plus rien de gratuit. | Aucun : le facteur ouvre une connexion par file. | Inchangé (relais seul). | Le relais tient un compteur par file pendant la vie des connexions (aucune donnée nouvelle : il connaît déjà ses files). L'attaquant riche (RT-06) tient encore ses places **si l'on ne fait que P1**. |
| **P2** | **Éviction de la plus ancienne inactive, même prouvée.** Relais plein et plus aucune muette : la connexion protégée restée le plus longtemps sans commande acceptée cède sa place. Le nouveau venu est **toujours** admis. | Pour ne pas être évincé, garder chaque connexion plus « fraîche » que celles des autres (un `RECV` gratuit suffit). Mais il ne peut plus **refuser** personne : au pire il fait fermer les connexions honnêtes au repos. | Sous attaque seulement : les connexions gardées en cache par les clients sont fermées plus souvent ; chaque commande rouvre alors une connexion (un flux Tor et un `Hello` de plus, donc de la latence et un peu de batterie). Aucune perte de message : le client rejoue. | Inchangé. | Seule, elle laisse l'attaquant gratuit dégrader le service (fermetures en série) sans jamais le couper. Un client en plein calcul de preuve pour `NEW` peut perdre sa connexion — c'est déjà vrai aujourd'hui (il est « muet »). |
| **P3** | **Preuve de travail par connexion quand le relais est presque plein** (par exemple au-delà de 90 % des places) : `Hello` l'annonce, et la première commande, même un `RECV`, doit porter une preuve. | Un calcul par connexion, seulement quand il a déjà presque rempli le relais. | **Ce sont les téléphones honnêtes qui paient pendant l'attaque** : en Discret, une preuve par file toutes les quelques minutes tant que le relais est sous pression. Un attaquant avec une carte graphique paie environ mille fois moins qu'un téléphone. | **Change le protocole** (`RECV`, `KEY`, `DEL` et `SEND` signé avec preuve ; nouveau champ ou nouvelle version) : les applications installées doivent être mises à jour. | Un attaquant peut maintenir le relais juste au-dessus du seuil pour faire payer tout le monde en continu. |

### Avis

**P1 + P2 ensemble, pas P3.**

- **P2 est ce qui ferme réellement la faille** : après elle, aucun attaquant — gratuit ou payant — ne
  peut faire *refuser* un nouveau venu. L'attaque « fermer le relais » devient « faire rouvrir des
  connexions », que les clients supportent déjà. Elle règle du même coup la limite payante laissée
  ouverte (RT-06 côté connexions).
- **P1 limite la dégradation** que P2 laisse possible : les connexions en surnombre de l'attaquant sur
  une même file sont évincées **avant** toute connexion honnête. Pour faire fermer des connexions
  honnêtes, il lui faut de nouveau une preuve de travail par K places.
- Ordre d'éviction proposé quand le relais est plein : (1) la plus ancienne connexion non protégée
  (muette, ou en surnombre sur sa file) ; (2) sinon la connexion protégée inactive depuis le plus
  longtemps. Jamais de refus.
- **P3** : je la déconseille. C'est la parade E déjà écartée, en version conditionnelle : changement de
  protocole, coût porté par les téléphones honnêtes au pire moment, avantage énorme à l'attaquant
  équipé. À garder en réserve si P1 + P2 ne suffisaient pas à l'usage.
- Taille : relais seul (`relay/src/server.rs`, `Registry`), environ 150 lignes avec les tests ; le test
  d'attaque est retourné (« 20 servis sur 20 »), `rt21_proven_connections_are_never_evicted` est
  remplacé par « un relais plein de connexions payées sert quand même le nouveau venu » (changement de
  test à noter, règle 6). Le relais de réveil (`pm-wake`) n'est **pas** protégé du
  tout : il a 1 024 places et fait attendre le nouveau venu tant qu'aucune ne se libère, sans éviction. Des
  connexions muettes suffisent donc à le bloquer (constat de lecture, pas encore de test). Conséquence
  moindre : seuls les réveils (option) s'arrêtent, les messages passent.

### Questions

1. P1 + P2, sans P3 : d'accord ?
2. K = 2 connexions protégées par file (une de marge pour une reconnexion en cours) : d'accord ?
3. Appliquer la même protection au relais de réveil, dans le même commit (avec son propre test d'attaque) :
   d'accord ?
