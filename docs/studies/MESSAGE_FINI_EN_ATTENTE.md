# Étude — Message expiré ou supprimé avant d'être parti (RT-41)

Statut : **à valider par le propriétaire**. Version 2 (2026-12-23). Aucun code écrit. À coder avec l'horloge et la coche, après les essais.

La version 1 proposait d'abandonner un message à la fin de sa durée éphémère. **C'était une erreur, signalée par le
propriétaire** : en Discret, plus d'un texte de 5 minutes sur trois aurait été perdu, et toutes les photos.

## Constat (18 cas essayés, à deux et en groupe, texte et photo)

| Ce qui arrive | Ligne à l'écran | Copie chiffrée en attente | Chez le contact |
|---|---|---|---|
| Durée éphémère écoulée | effacée | reste, sans aucune limite de temps | reçoit le message ; sa durée commence à la réception |
| Supprimé pour tous (à deux) | effacée | reste, et part quand même | reçoit le message, puis la demande de l'effacer |
| Contact supprimé, groupe quitté | effacée | effacée ; chez le facteur, dès la table suivante | rien |

D'après le code, ce qui reste est le message **chiffré**, que ce téléphone ne sait pas relire. Un texte de groupe ne passe pas par le
facteur : l'application le dépose elle-même. Un message de groupe ne peut pas être supprimé un par un.

## 1. Deux notions séparées

| | Durée éphémère | Limite de départ |
|---|---|---|
| Ce qu'elle fait | efface la ligne à l'écran | arrête les essais d'envoi |
| Qui la choisit | l'utilisateur | l'application, selon le rythme et le nombre de blocs |
| Commence | à l'envoi ; chez le contact, à la réception | à l'envoi |

- **Limite de départ d'un message éphémère** : la plus longue des deux, entre sa durée et le temps normal d'envoi (tableau du § 2).
- **Message permanent** : jamais abandonné.
- Un message de 5 minutes peut donc quitter l'écran alors qu'il attend encore. Une ligne **sans contenu** le remplace : « Un message
  éphémère attend de partir », avec l'horloge. Elle disparaît au dépôt.

## 2. Pertes et limites

**Si la limite était la durée éphémère**, envois abandonnés, téléphone allumé et réseau présent, rien d'autre en attente :

| Envoi | Mode | 5 min | 1 h | 1 jour |
|---|---|---|---|---|
| Texte à deux | Discret | **36,8 %** | 0,0006 % | 0 |
| | Équilibré | **0,67 %** | 0 | 0 |
| Photo, 16 blocs, à deux | Discret | **100 %** | **84,4 %** | 0 |
| | Équilibré | **99,99 %** | 0 | 0 |
| Fichier le plus gros, 130 blocs | Discret | **100 %** | **100 %** | 0 |
| | Équilibré | **100 %** | **100 %** | 0 |
| Texte ou fichier à deux | Rapide | ≈ 0 | ≈ 0 | ≈ 0 |
| Photo de groupe (32 blocs), 1 destinataire | **tous** | **100 %** | **61,9 %** | 0 |
| Photo de groupe, 7 destinataires | **tous** | **100 %** | **99,9 %** | 0 |
| Texte de groupe | tous | ≈ 0 | ≈ 0 | ≈ 0 |

« 0 » : moins d'un sur un million. Une photo de groupe s'étale toujours sur une heure environ, même en Rapide : un bloc toutes les
2 minutes par membre (RT-24). Elle compte comme abandonnée dès qu'un seul destinataire ne l'a pas en entier.

**Limites proposées**, pour moins d'un abandon sur 1 000. On compte les blocs du message **et ceux qui attendent devant lui** dans
la même file, car ils partent un par un : dix textes écrits à la suite en Discret mettent 50 minutes en moyenne.

| À deux, blocs jusqu'au dernier du message | Discret | Équilibré | Rapide |
|---|---|---|---|
| 1 à 3 | 1 h | 1 h | 1 h |
| 4 à 10 | 2 h | 1 h | 1 h |
| 11 à 16 | 3 h | 1 h | 1 h |
| 17 à 32 | 5 h | 1 h | 1 h |
| 33 à 64 | 8 h | 2 h | 1 h |
| 65 à 130 | 15 h | 3 h | 1 h |
| 131 à 256 | 26 h | 6 h | 1 h |
| 257 à 512 (maximum) | 49 h | 10 h | 1 h |

| Photo ou vocal de groupe, tous modes, jusqu'à 31 destinataires | Limite |
|---|---|
| Rien devant | 2 h |
| Deuxième | 4 h |
| Jusqu'au quatrième | 6 h |
| Jusqu'au seizième (maximum) | 21 h |

- Pire case : 0,9 abandon sur 1 000 (photo de groupe à 31 destinataires). Texte seul en Discret : 6 sur un million.
- L'arrondi à l'heure suivante (§ 3) ajoute de 0 à 60 minutes, donc encore de la marge.
- **Texte de groupe** : 1 h ; seul le réseau peut le retenir.
- **Changement de rythme** pendant l'attente : l'application, forcément ouverte, redonne une limite à tout ce qui attend.
- **Pauses factices** (option, désactivée par défaut) : elles coupent une file de 1 à 8 h. Mesuré en Discret, 999 envois sur 1 000 partent en
  5,0 h pour un texte et 9,8 h pour 16 blocs avec une pause par jour ; 6,5 h et 14,7 h avec trois. Proposition : ajouter 8 h pour une pause, 16 h
  pour deux ou trois. Les gros fichiers avec pauses restent à mesurer avant de coder.

**Comment c'est calculé.** Les délais du facteur sont exponentiels ; n blocs suivent une loi d'Erlang. Vérifié sur le vrai code du facteur avec
une horloge simulée (essai temporaire) : 36,3 % et 0,69 % pour un texte à 5 min ; 84,8 % pour 16 blocs à 1 h ; 60,7 % pour une photo de groupe à 1 h.
Les pauses viennent seulement de cette simulation, sur 2 000 à 3 000 envois : leurs chiffres sont approximatifs.

**Hors du « fonctionnement normal »** : téléphone éteint, sans réseau, relais en panne, ou Android qui endort l'application si l'exemption
de batterie est refusée. Un message éphémère écrit au début d'une coupure plus longue que sa limite est abandonné, et signalé. Le retard
réel d'un vrai téléphone est à mesurer pendant vos essais ; s'il est important, il faudra allonger ces limites.

## 3. Ce que reçoit le facteur

Avec chaque bloc, une **heure limite arrondie vers le haut** : « pas après 16 h ». Jamais la durée éphémère, ni l'échéance, ni la minute.
Il la vérifie avant chaque dépôt, au démarrage aussi. Après l'heure, il efface le bloc et ne garde que son étiquette de 16 octets, jusqu'à
ce que l'application l'ait lue. Sans cette étiquette, un bloc absent de la file passerait pour déposé, et **la coche mentirait**.

### Une limite pour tous les messages ?

**Oui, et avec la même règle pour tous**, messages permanents et messages de service compris. Le facteur reçoit toujours la limite du
tableau du § 2, qui ne dépend que du rythme et du nombre de blocs. Rien n'y distingue un éphémère.

Deux autres façons le trahiraient : donner une limite aux seuls éphémères, ou donner à tous une limite qui dépend de leur durée.

Un message permanent ne doit pas être perdu pour autant. Quand sa limite passe, l'application le confie de nouveau à
l'ouverture suivante, avec une nouvelle limite. Même chose pour un éphémère d'un jour, tant que sa limite de départ n'est pas passée.
**Seule l'application sait lesquels abandonner.**

**Le prix** : aujourd'hui, un message permanent écrit hors réseau part tout seul au retour du réseau, même des jours après et application
fermée. Avec cette règle, si la coupure dépasse la limite (1 à 2 h pour un texte), il attend que vous rouvriez l'application. Il peut alors
arriver après des messages plus récents.

### Téléphone saisi verrouillé, si la clé matérielle est utilisable

| | Aujourd'hui | Avec une limite pour tous |
|---|---|---|
| Combien de blocs attendent, dans quelles files | oui | oui |
| Quels messages sont éphémères, et leur durée | non | **non** |
| Quand un message en attente a été écrit | non | **oui, à une heure près** : la règle est connue, on peut la remonter |
| Téléphone éteint depuis longtemps | file sans date | l'heure et le jour restent dans l'état tant que le facteur n'a pas redémarré |
| Messages dont la limite est passée | sans objet | leur nombre, jusqu'à la prochaine ouverture |

La limite pour tous cache donc bien **lesquels** sont éphémères. En échange, elle date à une heure près tous les messages en attente. C'est
limité à ce qui n'est pas encore parti : en Discret, un texte attend 5 minutes en moyenne. L'arrondi cache la minute, pas l'heure.

**Horloge du téléphone** : le facteur compte aujourd'hui le temps depuis le démarrage. Il lui faudra l'heure réelle, seulement pour cette
limite. Horloge avancée : limite trop tôt, donc signalée ou confiée de nouveau. Reculée : départ plus tardif. Jamais de disparition muette.

## 4. Message abandonné : toujours signalé

- Dans la conversation et dans la liste : « Un message éphémère n'est pas parti à temps. Il a été effacé de ce téléphone. »
- Si un bloc a pu partir : « … n'est peut-être pas arrivé en entier. » L'application ne prétend pas savoir.
- Dans un groupe : « … n'est pas parti pour tous les membres », sans nom ni nombre.
- Ni contenu, ni type (texte, photo), ni heure. Rien dans les notifications ni sur l'écran verrouillé.
- L'avis reste jusqu'à ce que vous le fermiez, puis il est effacé. Supprimer le contact ou le groupe l'efface aussi.
- Coût : dans le coffre, une trace dit qu'un message éphémère a existé, jusqu'à la fermeture de l'avis.
- Pas de bouton « renvoyer » : le texte n'existe plus sur ce téléphone.
- Si le facteur perd son état alors que la copie de l'application est déjà effacée, le même avis s'affiche, avec « peut-être ».

## 5. Supprimé pour tous

1. **Dans la même écriture du coffre** : la ligne, la copie chiffrée et la limite sont effacées ; une demande « oublie ces étiquettes » et une
   demande d'effacement en réserve sont notées.
2. **Le facteur oublie tout de suite** les blocs encore en file, écrit son état, puis répond pour chaque étiquette : « retiré, jamais essayé », ou « autre ».
3. **Tous « jamais essayé », ou jamais confiés au facteur** : rien n'est parti. La demande d'effacement est inutile ; elle est jetée.
4. **Dans tous les autres cas, elle part** : bloc déjà déposé, essai sans réponse, photo partie en partie, réponse perdue, état perdu.
   Après un redémarrage, le facteur répond « autre » pour tout ce qu'il a relu : il a pu déposer un bloc juste avant de s'arrêter, sans le noter.
5. **Facteur muet** : la demande reste dans le coffre et recommence. Pendant ce temps il peut encore déposer ; la demande d'effacement suivra donc.
6. La demande d'effacement ne contient que le numéro du message. Elle est confiée de nouveau jusqu'à son départ.

**À corriger aussi chez celui qui reçoit** (vu en lisant le code) : une photo reçue en partie n'est oubliée que si deux autres pièces
jointes arrivent. Une demande d'effacement ne la retire pas. Elle n'est jamais affichée, mais ses morceaux restent dans le coffre. Proposition,
sans changer le protocole : l'effacer à la demande d'effacement, et au plus tard après 3 jours, comme dans les groupes.

## La copie gardée jusqu'à la coche

Votre condition disait : effacée dès que le message expire. Avec deux notions séparées, elle devient :

| Situation à l'expiration de l'écran | Copie chiffrée dans le coffre |
|---|---|
| Déjà prise par le facteur | effacée tout de suite, comme demandé |
| Pas encore prise (facteur arrêté, stockage plein, texte de groupe hors ligne) | gardée jusqu'au départ, ou à la limite de départ |
| Message, contact ou groupe supprimé | effacée tout de suite |

La deuxième ligne est la seule exception. Sans elle, le message serait perdu avant d'avoir eu sa chance.

## 6. Autre option : la durée de l'expéditeur ne commence qu'au dépôt

| | Deux notions (proposé) | Durée à partir du dépôt |
|---|---|---|
| Message de 5 min chez l'expéditeur | 5 min, toujours | 5 min **plus l'attente** : 40 min possibles pour un texte en Discret, 2 h 40 pour 16 blocs |
| Coupure de réseau | le contenu disparaît à l'heure | le contenu reste lisible pendant toute la coupure |
| Application fermée au moment du dépôt | sans effet | elle ne l'apprend qu'à l'ouverture ; pour connaître l'heure, le facteur devrait noter celle de chaque dépôt, ce que l'étude de l'horloge refuse |
| Limite de départ et avis d'abandon | nécessaires | **nécessaires aussi**, sinon le message attend sans fin |
| À l'écran | une ligne sans contenu | plus naturel : le message reste visible jusqu'au départ, et peut être renvoyé |

**Mon avis : non.** Quand vous choisissez 5 minutes, le contenu doit disparaître de votre téléphone en 5 minutes. Cette option rend cette
durée imprévisible, au pire moment : hors réseau. Elle ne supprime aucune des pièces à construire. Son seul vrai avantage est le confort.

À la place, une phrase dans le choix de la durée, quand elle est plus courte que le temps normal d'envoi : « Avec ce rythme, un message peut quitter votre écran avant d'être parti. »

## Décisions demandées

1. **Les limites du § 2.** *Recommandé : oui*, à confirmer avec le retard mesuré sur votre téléphone.
2. **La même règle pour tous les messages.** *Recommandé : oui.* Un permanent resté bloqué au-delà attend la réouverture de l'application, et l'état
   du facteur date à une heure près ce qui attend.
3. **L'exception pour la copie pas encore prise par le facteur.** *Recommandé : oui.*

## Essais prévus, écrits d'abord

- Expiré, supprimé, contact supprimé, groupe quitté × texte, photo, vocal × à deux, en groupe × gardé dans le coffre, confié, copie gardée.
- Abandons mesurés pour chaque ligne du § 2, sur le vrai facteur et une horloge simulée : moins d'un sur 1 000.
- L'état du facteur est le même pour un éphémère et un permanent envoyés à la même heure.
- Aucun abandon sans avis ; aucune coche pour un bloc abandonné.
- Suppression pendant un dépôt sans réponse, facteur tué avant et après le dépôt : la demande d'effacement part toujours.
- Limite passée application fermée, téléphone redémarré, horloge avancée ou reculée, rythme changé.
- Suite de messages avec des trous, au maximum des files, pour libsignal et MLS.
- Fuzzing des formats du coffre et du facteur ; attaque RT-25 rejouée si le coffre leurre est fusionné.
