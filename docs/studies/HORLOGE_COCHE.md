# Étude — Horloge et coche sur les messages envoyés (avant tout code)

Statut : **méthode A acceptée par le propriétaire (2026-12-23)**. À coder seulement après ses essais et la fusion du design et de
RT-38. Aucun code écrit.

## En bref

- C'est faisable **sans un octet, un délai ni un échange réseau de plus**.
- Un téléphone saisi verrouillé n'en dirait pas plus qu'aujourd'hui, à deux détails près, donnés plus bas.
- C'est compatible avec le coffre leurre.
- L'erreur possible va toujours dans le même sens : une horloge qui reste trop longtemps, jamais une coche
  fausse. Une exception : un relais qui ment.
- Je recommande de le faire, avec la méthode A.

## Les deux états

| Signe | Sens exact | Ce que ça ne dit pas |
|---|---|---|
| Horloge | Le message attend encore sur ce téléphone, en tout ou en partie. | Pourquoi, ni pour combien de temps. |
| Une coche | Le relais a répondu « pris » pour tout le message. | Que le contact l'a reçu, ouvert ou lu. |

Lu par TalkBack et affiché en touchant le signe : « Attend de partir » ; « Déposé sur le relais. Cela ne dit pas si
votre contact l'a reçu. » Aucune heure de dépôt n'est affichée ni enregistrée.

La coche reste même si le relais efface ensuite le message, à la fin de sa durée de garde.

## Ce que le téléphone sait déjà

1. L'application chiffre le message et le garde dans le coffre jusqu'à ce que le facteur l'ait écrit sur le stockage
   (correction RT-38, branche `claude/corrections-envoi`).
2. Le facteur garde le bloc chiffré dans sa file, puis le dépose à un de ses créneaux. Si le relais répond « pris »,
   il retire le bloc.

L'information existe donc : **un bloc est dans la file, ou n'y est plus**. Il ne manque que la question.

## Méthode A, recommandée : l'application demande ce qui attend encore

- Chaque bloc chiffré commence par 24 octets tirés au hasard. L'application en note 16 dans le coffre, à côté du
  message : une étiquette par bloc.
- Quand l'application est ouverte, à chaque relève déjà prévue, elle demande au facteur : « quelles étiquettes
  attendent encore ? » La demande reste entre les deux processus du téléphone.
- Étiquette absente de la réponse : le bloc est déposé. Quand tous les blocs du message le sont, la coche remplace
  l'horloge et les étiquettes sont effacées.
- Une coche ne redevient jamais une horloge.

**Le facteur n'enregistre rien de nouveau sur les dépôts.** Il lit dans sa file des octets qui y sont déjà.

Un bloc peut disparaître de la file sans avoir été déposé. Il faut distinguer ces cas, sinon la coche mentirait :

| Cas | Ce que fait l'application |
|---|---|
| Elle a repris les blocs (le contact a changé de file) | Elle le sait : horloge, puis nouvelle étiquette. |
| L'état du facteur est perdu ou illisible | Le facteur tire un numéro au hasard à chaque départ à vide. Numéro changé : l'horloge reste. |
| La limite de départ est passée : le facteur l'efface ([RT-41](MESSAGE_FINI_EN_ATTENTE.md)) | Il garde l'étiquette jusqu'à la prochaine question : pas de coche ; le message est confié de nouveau, ou abandonné et signalé. |
| Boîte de groupe qui refuse pendant environ une journée : le facteur abandonne | Il le note pour cette boîte jusqu'à la prochaine question : l'horloge reste. |

## Méthode B, écartée : le facteur note chaque dépôt réussi

Plus simple, mais le facteur garderait, téléphone verrouillé, la liste des **vrais** messages partis depuis le dernier
déverrouillage, file par file. Or les envois factices existent pour cacher ce nombre. À éviter.

## Réseau

- Aucune commande nouvelle, aucun accusé, aucun octet. Le relais et le contact ne voient aucune différence.
- Les créneaux du facteur ne bougent pas : la question ne lit que sa mémoire.
- Aucune écriture de plus à un moment parlant : chaque relève écrit déjà le coffre et l'état du facteur.
- Le protocole réseau ne change pas. Seul le format local entre l'application et le facteur gagne une question et
  une réponse ; ce format est contrôlé strictement et serait de nouveau soumis au fuzzing.

## Téléphone saisi verrouillé

| Où | Aujourd'hui | Avec la méthode A |
|---|---|---|
| Coffre (chiffré, fermé) | illisible | Illisible. 16 octets de plus par bloc en attente, effacés après le dépôt. |
| État du facteur, si la clé matérielle est utilisable | Les files et les blocs chiffrés **encore en attente**, par file. | Pareil, plus un numéro au hasard et la note d'abandon d'une boîte de groupe. |
| Écran verrouillé, notifications | rien | rien |

- Les deux ajouts du facteur : le **numéro** ne dit rien, sauf à comparer deux copies, où il montrerait que l'état a été
  perdu entre-temps. La **note d'abandon** dit qu'une boîte de groupe a refusé longtemps ; elle disparaît à l'ouverture suivante.
- Déjà vrai aujourd'hui, et inchangé : la file du facteur montre combien de vrais blocs attendent.
- Téléphone saisi **ouvert** : la conversation est à l'écran, et la coche y ajoute « ce message est parti ». C'est nouveau, mais
  secondaire à côté du texte lui-même.

## Coffre leurre

Compatible, sur ce que prévoit la branche `claude/mod-coffre-leurre` :

- Le facteur ne sert qu'un coffre à la fois et met de côté, chiffré, l'état de l'autre. La question ne porte que sur
  le coffre ouvert : rien de l'autre ne peut apparaître.
- Pendant que le leurre est ouvert, les messages du vrai coffre ne partent pas. Au retour, leur horloge est donc vraie.
- À respecter au moment de coder :
  - étiquettes et état dans une colonne de la table des messages, identique et présente dans les deux coffres ; pas de
    nouveau réglage, dont l'ordre d'écriture pourrait trahir (RT-36, n° 2) ;
  - le numéro au hasard fait partie de l'état mis de côté, pas d'un fichier commun ;
  - les étiquettes comptent dans la taille fixe du coffre ; au plus 512 blocs en attente par contact, soit 8 Kio ;
  - la copie chiffrée gardée jusqu'à la coche y compte aussi : 12 Kio par bloc, soit 6 Mio au plus par contact.
- Le programme d'attaque RT-25 devrait être rejoué avec cette colonne avant toute fusion.

## Si un processus est tué

| Moment | Ce qu'on voit ensuite |
|---|---|
| Application tuée avant l'enregistrement | Le message n'existe pas, ni à l'écran ni ailleurs. |
| Application tuée après l'enregistrement, avant de le confier | Horloge. Il repart à l'ouverture suivante. |
| Application tuée ou verrouillée, facteur vivant | Le facteur continue. À l'ouverture, une seule question remet tout à jour. |
| Facteur tué avant d'avoir écrit | L'application a gardé le message : horloge, puis nouvel essai (RT-38). |
| Facteur tué après le dépôt, avant de l'avoir noté | Il dépose le même bloc une seconde fois, le contact l'écarte. L'horloge dure un peu plus. |
| État du facteur perdu | Horloge ; l'application a gardé la copie chiffrée et la confie de nouveau (décision 3). |

## Groupes

- **Textes** : ils ne passent pas par la file du facteur. L'application les dépose elle-même, une boîte par membre, et garde
  ceux qui n'ont pas pu partir. Elle connaît donc déjà la réponse.
- **Photos et vocaux** : par la file du facteur, avec la méthode A.
- **Coche seulement quand toutes les boîtes ont accepté.** Un seul membre en retard : horloge. Ni compte (« 3 sur 5 »), ni
  nom : ce serait un début d'accusé de réception par personne.
- Membre parti du groupe : sa boîte ne compte plus.
- Boîte d'un membre présent qui refuse jusqu'à l'abandon : l'horloge reste (décision 2).

## Photos, vocaux et fichiers en plusieurs morceaux

- Un seul signe par message : la coche vient avec le **dernier** morceau, les morceaux factices de remplissage compris.
- À deux, en Discret, un créneau dépose un bloc toutes les cinq minutes en moyenne. Une photo de 16 blocs garde donc
  l'horloge plus d'une heure. Dans un groupe, compter une heure environ, parfois plus.
- Aucune barre de progression : elle ferait croire à une panne, et n'aiderait pas.

## Limites

- **Un relais peut mentir** : répondre « pris » et jeter. La coche dit ce que le relais a répondu. Rien ne peut le vérifier
  sans accusé de réception, ce que vous refusez.
- La coche peut paraître en retard : elle ne change que lorsque l'application est ouverte.
- Le vocabulaire est risqué : ailleurs, une coche veut souvent dire « envoyé », et deux « reçu ». D'où le texte au toucher et une
  ligne dans l'aide.

## Ce qu'il faudrait écrire

- Facteur : une question et une réponse locales, le numéro au hasard, la note d'abandon.
- Cœur et coffre : la colonne des étiquettes ; la mise à jour pendant la relève.
- Interface : deux icônes dans la bulle, leur texte pour TalkBack, l'aide, les deux langues.
- Essais, écrits d'abord : chaque ligne des tableaux « Si un processus est tué » et « Un bloc peut disparaître » ; comparaison
  du trafic avec et sans la fonction, qui doit être identique ; comparaison de l'état du facteur ; jamais de coche sans
  réponse du relais ; fuzzing du format local ; attaque RT-25 rejouée.
- Aucune dépendance ni permission.

## Copie chiffrée gardée jusqu'à la coche

L'application garde le bloc chiffré jusqu'à ce que le relais ait répondu « pris », pour pouvoir le confier de nouveau si le facteur
perd son état. Le confier deux fois est sans danger : c'est le même message chiffré, le contact ne peut le lire qu'une fois.

**Condition du propriétaire** : la copie disparaît dès que le message n'a plus à exister. Un essai par cas :

| Cas | Essai |
|---|---|
| Le message arrive à échéance | plus de copie dans le coffre si le facteur l'a prise ; sinon, l'exception proposée dans RT-41 attend une décision |
| Le message est supprimé | plus aucune copie, prise par le facteur ou non, et elle n'est jamais confiée de nouveau |
| Le contact est supprimé | pareil, pour tous ses messages |
| Le groupe est quitté ou supprimé | pareil, pour tous ses messages |
| La coche arrive | la copie est effacée dans la même écriture |

Aujourd'hui, l'échéance et la suppression ne sont pas respectées pour un message qui attend déjà : voir
[la proposition RT-41](MESSAGE_FINI_EN_ATTENTE.md). Elle est à coder en même temps.

## Décisions du propriétaire (2026-12-23)

1. Méthode A acceptée ; à coder après ses essais et la fusion du design et de RT-38.
2. Boîte de groupe qui refuse jusqu'à l'abandon : l'horloge reste.
3. Copie chiffrée gardée jusqu'à la coche : oui, à la condition ci-dessus.
