# Présentations de contacts : conception et analyse (avant le code)

Fonction retenue par le propriétaire (inspiration : Briar). A connaît B et C ; A les présente l'un à
l'autre ; B et C acceptent chacun ; une conversation directe B–C naît, marquée « présenté par A, non
vérifié en personne » jusqu'à une vérification par QR.

Le code attend des émulateurs verts (règle de départ du plan). Cette note fixe la conception et dit
franchement ce qu'elle garantit, parce qu'une des exigences du plan ne peut être tenue qu'en partie.

## Déroulé proposé

Il réutilise l'invitation à usage unique existante : aucun échange de clés nouveau.

1. **A propose.** A envoie à B et à C, par ses sessions existantes, une « proposition de
   présentation » (identifiant aléatoire, nom que A donne à l'autre personne). A désigne qui créera
   l'invitation (disons B).
2. **Chacun décide.** B et C voient « A vous propose de rencontrer … ». Rien ne se passe sans un geste
   de l'utilisateur. Un refus ou l'absence de réponse n'envoie rien de distinctif à l'autre personne.
3. **B accepte** : son application crée une invitation ordinaire (file à usage unique sur son relais,
   empreinte de sa clé d'identité, lot de clés publiques) et l'envoie à A dans sa session.
4. **C accepte** : son application le dit à A.
5. **A transmet** à C l'invitation de B.
6. **C l'utilise** comme un lien d'invitation collé à la main. La poignée de main habituelle se fait
   directement entre B et C, par les relais. A n'y participe plus.
7. Chez B et chez C, le nouveau contact porte la mention **« présenté par A, non vérifié en
   personne »**. Elle disparaît quand ils comparent leur numéro de sécurité par QR, comme pour tout
   contact.

Côté protocole : trois nouveaux types dans la liste fermée des messages (proposition, réponse avec ou
sans invitation, transmission). Une proposition expire avec l'invitation (durée de vie existante).

## Ce que A peut faire, et ce qu'il ne peut pas faire

| Tentative de A | Résultat |
|---|---|
| Lire la conversation B–C après une présentation honnête | **Impossible.** La session B–C est une session Signal ordinaire, établie directement ; A n'en a aucune clé. |
| Faire apparaître B comme « vérifié » chez C | **Impossible.** Seul le scan du QR entre B et C marque un contact vérifié. |
| Forcer la mise en relation sans l'accord de B ou de C | **Impossible.** Chaque côté doit accepter ; un message réseau ne déclenche rien seul (règle A4). |
| Présenter à C quelqu'un d'autre sous le nom de B | **Possible.** C ne connaît de B que ce que A lui en dit. C'est le propre d'une présentation. |
| **Se placer entre B et C dès la présentation** : garder l'invitation de B pour lui, en envoyer une à lui à C, et relayer les messages | **Possible, et non empêchable.** B et C n'ont, avant la présentation, aucun secret commun ni aucune clé authentifiée l'un de l'autre : A est leur seul canal. Aucune cryptographie ne peut l'empêcher sans un second canal. |
| … sans que cela se voie jamais | **Impossible si B et C vérifient.** Les numéros de sécurité de B et de C ne correspondent alors pas : le scan du QR échoue. Tant qu'ils ne vérifient pas, rien ne le révèle. |
| Rejouer une ancienne invitation de B | **Sans effet.** Invitation à usage unique, expirée ou déjà consommée : le relais la refuse. |

**Conséquence, à dire clairement.** L'exigence du plan, « A ne doit pas pouvoir se faire passer pour B
ou C », est tenue dans ce sens : A ne peut pas le faire **sans que la vérification par QR le
révèle**, et jamais en donnant l'apparence d'un contact vérifié. Elle ne peut pas être tenue dans le
sens fort (« A ne peut pas s'interposer du tout ») : c'est impossible par principe, dans Briar comme
ici. C'est exactement pourquoi la mention « non vérifié en personne » doit rester visible et pourquoi
elle ne doit pas ressembler à un état rassurant.

## Ce que la présentation révèle

- À A : que B et C ont accepté (ou non) d'entrer en contact. Inévitable : c'est lui qui présente.
- Aux relais : rien de plus qu'une invitation ordinaire (une file à usage unique, puis deux files).
  Les messages de présentation sont des messages chiffrés de taille fixe, comme les autres.
- À B et C : le nom que A donne à chacun. Chacun peut ensuite renommer le contact localement.

## Tests prévus

1. Parcours complet à trois clients : B et C finissent avec une session directe, non vérifiée,
   marquée « présenté par A ».
2. **Attaque** : A substitue sa propre invitation et relaie. Le test vérifie que la comparaison des
   numéros de sécurité entre B et C échoue, et qu'aucun des deux contacts n'est jamais « vérifié ».
3. Une transmission d'invitation qui ne correspond à aucune proposition acceptée est ignorée.
4. Une proposition reçue ne crée ni file, ni contact, ni réponse tant que l'utilisateur n'a pas accepté.
5. Refus et silence : rien d'observable pour l'autre personne ni pour un relais.
6. Fuzzing des trois nouveaux formats.

## Coût

Données, batterie : quatre à cinq messages ordinaires par présentation. Aucune dépendance. Trois types
de messages de plus à auditer ; un écran de proposition ; une mention sur le contact.

## Questions pour le propriétaire

1. Acceptez-vous la limite décrite : A peut s'interposer au moment de la présentation, ce que seule la
   vérification par QR révèle ? (Ma recommandation : oui, c'est la limite de toute présentation ;
   sinon il faut renoncer à la fonction.)
2. Pour un contact présenté et non vérifié, faut-il un rappel plus insistant que la simple mention
   (par exemple un bandeau dans la conversation tant que le QR n'a pas été scanné) ? (Recommandation :
   oui, un bandeau.)

## Suite : codé (tout coder en local, B1)

Réponses du propriétaire : limite acceptée ; bandeau dans la conversation jusqu'au QR. Codé comme
décrit, avec une différence assumée : **la transmission par A et l'utilisation de l'invitation par C
sont des gestes explicites** (un bouton chacun), au lieu de s'enchaîner seules à la réception d'un
message. Raison : la règle A4 (aucun message réseau ne déclenche d'action). C'est un geste de plus pour
A et pour C ; l'automatiser est possible si le propriétaire le décide. Le test d'attaque réalise
l'interposition avec deux identités de paille et vérifie ce qui la borne. Vérifié en local seulement.
