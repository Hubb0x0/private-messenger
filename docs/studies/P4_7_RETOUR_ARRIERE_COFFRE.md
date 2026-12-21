# Étude partie 4, point 7 — RT-14 : détecter le retour à une ancienne copie du coffre (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit.

## Rappel de RT-14 (gravité basse, ouvert)

Quelqu'un qui a copié le fichier du coffre le remet plus tard à la place du fichier courant. Le coffre
s'ouvre : c'est un état légitime, simplement ancien. Un contact supprimé réapparaît avec son historique.
Il faut déjà le fichier, la phrase de passe et le keystore de l'appareil : c'est pourquoi la gravité est
basse. Modifier ou tronquer le fichier, en revanche, est déjà détecté.

## Ce qu'Android offre

Les applications n'ont pas de compteur matériel qui ne recule jamais. Mais le keystore matériel sait
**détruire une clé** : une fois détruite, ce qu'elle protégeait est perdu pour de bon (garantie la plus
forte avec StrongBox ; à vérifier appareil par appareil).

## Conception proposée : une « époque » liée à une clé du keystore

Aujourd'hui, le secret d'appareil est gardé dans un fichier, enveloppé par **une** clé du keystore.

1. Le fichier du secret d'appareil porte un **numéro d'époque** n et est enveloppé par une clé du
   keystore **propre à cette époque**.
2. Le coffre garde le même numéro n à l'intérieur (table des réglages).
3. **Changer d'époque** : créer la clé n+1, réenvelopper le secret d'appareil, écrire n+1 dans le
   coffre, puis **détruire la clé n**. Le secret d'appareil lui-même ne change pas : le coffre n'est pas
   rechiffré, l'opération est rapide.
4. **À l'ouverture** : si le numéro lu dans le coffre est plus ancien que celui du fichier du secret
   d'appareil, le coffre est une ancienne copie.

Ce que cela donne :

| L'attaquant remet… | Résultat |
|---|---|
| l'ancien coffre seul | **détecté** : époque du coffre plus ancienne que celle de l'appareil |
| l'ancien coffre **et** l'ancien fichier du secret d'appareil | **échec** : la clé du keystore de cette époque a été détruite, le secret ne se déchiffre plus, le coffre ne s'ouvre pas |
| l'ancien coffre, l'ancien fichier **et** l'ancien contenu du keystore | **non couvert** : demande d'écrire dans le stockage du keystore (accès système complet ou matériel) ; avec StrongBox, la destruction est matérielle |

Quand change-t-on d'époque ? Aux moments où un retour en arrière ferait revenir quelque chose que
l'utilisateur a voulu faire disparaître : **suppression d'un contact**, départ d'un groupe, « renouveler
toutes mes files », expiration d'un contact inactif. Et au plus une fois par jour à l'ouverture, pour
borner l'âge d'une copie acceptée. (Pas à chaque message : cela userait le keystore et ralentirait.)

Sûreté en cas d'arrêt brutal au milieu d'un changement : l'ordre « nouvelle clé, nouveau fichier,
coffre, destruction de l'ancienne clé » laisse toujours un état ouvrable ; l'ouverture accepte l'époque
n ou n+1 tant que les deux clés existent, puis termine le changement.

## Que faire quand une ancienne copie est détectée ?

| Option | Effet | Avis |
|---|---|---|
| Avertir | écran « Ce coffre est une ancienne copie », puis l'utilisateur choisit | **recommandé** |
| Refuser d'ouvrir | plus sûr, mais un défaut de l'application ou du keystore pourrait enfermer l'utilisateur dehors | à éviter |
| Ne rien dire | aucun intérêt | non |

Proposition : avertir, expliquer, et proposer « continuer quand même » ou « effacer ce coffre ».

## Ce que cela ne fait pas

- Ne protège pas contre quelqu'un qui peut aussi remettre l'ancien contenu du keystore.
- Ne dit pas **ce qui** a changé entre la copie et l'état courant.
- La détection entre deux changements d'époque est impossible : une copie faite après la dernière
  suppression et remise avant la suivante est acceptée (elle ne fait rien réapparaître d'effacé depuis).

## Coût

Côté Android surtout (gestion des clés du keystore par époque, écran d'avertissement) ; côté cœur, un
réglage dans le coffre et un appel « changer d'époque ». Tests : les trois lignes du tableau, l'arrêt
brutal à chaque étape du changement, et le test `rt14_*` actuel, qui affirme que l'attaque réussit,
devient un test qui affirme qu'elle est détectée (changement de test à noter dans DECISIONS.md, règle 6).
À vérifier sur appareil réel (StrongBox, comportement après mise à jour du système).

## Ce qui dépend du propriétaire

1. Faire cette détection maintenant, ou laisser RT-14 ouvert et documenté (gravité basse) ?
2. En cas de détection : avertir (recommandé) ou refuser d'ouvrir ?
3. Changement d'époque aussi une fois par jour (recommandé) ou seulement aux suppressions ?

## Suite : codé (B6, « tout coder en local »)

Réponses du propriétaire : faire la détection (ce qui est faisable sans téléphone), avertir, avance
quotidienne. Codé : époque dans le coffre (`vault_epoch`, `touch_vault_epoch`, `advance_vault_epoch`),
`EpochGuard` côté Android, fenêtre d'avertissement. Écarts par rapport à la conception ci-dessus :

| Étude | Codé | Pourquoi |
|---|---|---|
| le **secret d'appareil** est réenveloppé par une clé propre à l'époque | le secret d'appareil ne bouge pas ; un **fichier d'époque séparé** est scellé par la clé de l'époque | un défaut du keystore pendant le changement de clé aurait rendu le coffre illisible ; non vérifiable sans téléphone |
| ancien coffre + ancien fichier : le coffre **ne s'ouvre pas** | **avertissement** (« ne retrouve plus la trace ») | conséquence de la ligne précédente |
| choix « continuer » ou « effacer ce coffre » | « continuer » ou « verrouiller » | pas de nouveau bouton d'effacement sans demande |
| changement d'époque à l'expiration d'un contact inactif | fait dans le coffre ; l'appareil le retient au rafraîchissement suivant | — |

Reste pour les tests sur appareil : `docs/DEVICE_TESTING.md` §15 (destruction réelle des clés, durée,
mises à jour du système).
