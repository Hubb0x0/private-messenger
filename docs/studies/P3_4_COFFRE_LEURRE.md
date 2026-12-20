# Étude partie 3, point 4 — Phrase de passe de contrainte et coffre leurre (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit.

## Ce qui existe aujourd'hui sur le téléphone

| Fichier | Contenu | Ce qu'il trahirait |
|---|---|---|
| `vault/vault.params` | 32 octets en clair : paramètres Argon2id et sel | un seul sel = un seul coffre |
| `vault/vault.db` | base SQLCipher | sa taille grandit avec l'usage |
| `device_secret` | secret d'appareil, enveloppé par le keystore | — |
| `facteur/state`, `facteur/wake` | table des files, blobs chiffrés, scellés par le keystore, **lisibles téléphone verrouillé** | le **nombre de files** relevées |
| `tor/` | état d'Arti | — |

Le facteur est le point dur : il doit continuer à relever les files du vrai coffre quand celui-ci est
fermé, et son état est déchiffrable par qui tient le téléphone et son keystore, sans phrase de passe.

## Conception proposée (inspirée des volumes cachés de VeraCrypt)

**Principe : toutes les installations ont la même forme, qu'un second coffre existe ou non.**

1. **Deux emplacements toujours présents.** `vault.params` contient toujours deux sels ; deux bases
   `a.db` et `b.db` existent toujours, de **même taille** (taille arrondie à des paliers, la plus petite
   étant complétée). Sans second coffre, l'emplacement vide contient des octets aléatoires, que rien ne
   distingue d'une base SQLCipher (chiffrée de bout en bout, sans en-tête lisible).
2. **Même temps d'ouverture.** Chaque essai de phrase de passe dérive toujours les **deux** clés (deux
   Argon2id) puis essaie les deux emplacements : durée identique, coffre unique ou double, bonne ou
   mauvaise phrase. Coût : ouverture environ deux fois plus longue pour tout le monde.
3. **Même activité visible.** À chaque ouverture, l'autre emplacement est partiellement réécrit
   (aléatoire) et les dates de modification des deux fichiers sont remises à zéro, comme le fait déjà le
   facteur pour son état.
4. **Facteur à capacité fixe.** Son état a toujours le même nombre de cases (par exemple 32 files), les
   cases libres étant des **files leurres réellement relevées**. Le coffre leurre n'en « reconnaît » que
   quelques-unes ; les files du vrai coffre passent pour des leurres. Conséquences : nombre de
   conversations du vrai coffre plafonné, et coût en données constant pour tous (32 files en Discret :
   environ 750 Mio par jour — à discuter : c'est beaucoup).
5. **Coffre leurre crédible** : un vrai coffre complet, avec sa propre identité et ses propres contacts,
   que l'utilisateur doit **faire vivre** (un leurre vide ou jamais utilisé ne trompe personne).
6. **Aucun effacement automatique** du vrai coffre (exigence du propriétaire) : la phrase de contrainte
   ouvre le leurre, rien d'autre ne se passe.

## Limites à documenter honnêtement

- **Le code est public** : un adversaire sait que l'application permet un second coffre. Il peut exiger
  « l'autre phrase » même de quelqu'un qui n'en a pas — et cette personne **ne peut pas prouver** qu'elle
  n'en a pas. La fonction protège celui qui a un leurre crédible ; elle peut desservir les autres.
- **Deux copies du stockage à deux dates** (saisie, restitution, nouvelle saisie) : la comparaison montre
  quel emplacement change. Même limite que VeraCrypt.
- **Téléphone saisi allumé, coffre ouvert** : tout est en mémoire. Aucune protection.
- **Traces hors de l'application** : statistiques de données et de batterie d'Android (un trafic Tor
  soutenu colle mal avec un leurre à un contact), notifications passées, mémoire du clavier.
- **Les correspondants** : quelqu'un qui écrit au vrai coffre pendant que le leurre est montré reçoit
  le silence, pas une erreur ; mais un correspondant complice de l'adversaire sait qu'un compte existe.
- **Complexité** : touche le coffre, les instantanés (RT-14), le facteur et tous les écrans d'ouverture.
  C'est le chantier le plus risqué de la partie 3 ; il devra être désigné à l'audit externe.

## Tests prévus

- Fichiers : mêmes noms, mêmes tailles, mêmes dates, avec et sans second coffre (comparaison octet par
  octet de la forme ; test statistique d'uniformité sur l'emplacement vide et sur une vraie base).
- Temps d'ouverture : même nombre de dérivations dans tous les cas (compteur, pas chronomètre).
- État du facteur : même taille et même nombre de cases, avec et sans second coffre.
- La phrase de contrainte n'efface et ne modifie rien dans le vrai coffre.
- Test d'attaque « deux copies » conservé comme **limite ouverte** (il réussit, c'est documenté).

## Avis

Faisable, mais le coût est payé par **tous** les utilisateurs (ouverture deux fois plus lente, données du
facteur à capacité fixe) et la protection n'existe que contre une inspection unique du téléphone éteint.
Je recommande de ne la construire que si ce scénario précis (fouille ponctuelle, contrainte de montrer
le téléphone) est central pour vous, et de la présenter dans l'application sans jamais dire
« indétectable ».

## Décisions demandées

1. Construire selon cette conception, ou renoncer et le documenter comme hors périmètre ?
2. Si oui : capacité fixe du facteur (8, 16 ou 32 files) et coût en données accepté pour tous ?
3. Ouverture deux fois plus lente pour tous : acceptée ?
4. Création du second coffre : au premier lancement seulement, ou plus tard depuis les réglages ?
