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
| B | **Éviction quand c'est plein** : la connexion la plus ancienne qui n'a encore envoyé aucune commande valide cède sa place au nouveau venu | Les connexions muettes ne bloquent plus personne. Pour tenir une place, il faut envoyer une commande **acceptée** : donc avoir créé une file (preuve de travail) | Rien | Un attaquant qui paie une preuve de travail par connexion tient encore la place 120 s : il faut B avec C ou D |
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
