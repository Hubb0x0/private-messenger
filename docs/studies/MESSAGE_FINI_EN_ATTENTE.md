# Proposition — Message expiré ou supprimé avant d'être parti (RT-41)

Statut : **à valider par le propriétaire**. Constat fait, aucun code écrit.

## Constat

Règle voulue : un message arrivé à échéance, ou supprimé, alors qu'il attend encore, ne doit ni partir, ni rester dans le coffre
ou chez le facteur. **Ce n'est pas le cas aujourd'hui.** Essayé avec la messagerie et le facteur réels, un relais en mémoire, et
l'horloge avancée au-delà de la durée :

| Ce qui arrive | La ligne à l'écran | La copie chiffrée en attente | Chez le contact |
|---|---|---|---|
| **Durée éphémère écoulée** (à deux et en groupe, texte et photo) | effacée | reste, dans le coffre ou chez le facteur | **il reçoit le message**, et sa durée ne commence qu'à ce moment |
| **Supprimé pour tous** (à deux, texte et photo) | effacée | reste, et **part quand même** | il reçoit le message, puis la demande de l'effacer |
| **Contact supprimé** | effacée | effacée du coffre aussitôt, et du facteur dès la table suivante | rien |
| **Groupe quitté** | effacée | pareil | rien |

- 18 cas essayés. D'après le code, il ne reste que le message **chiffré**, que ce téléphone ne sait pas relire ; pas le texte en clair.
- « Table suivante » : l'application la donne au facteur juste après la suppression. Si le facteur ne répond pas à ce moment, il
  peut encore déposer jusqu'à ce qu'il réponde.
- Les messages de groupe ne peuvent pas être supprimés un par un dans l'application.
- Dans le cas « supprimé », si le contact relève sa file entre les deux, il voit le message jusqu'à l'arrivée de la demande.

## Correction proposée

1. **Une étiquette par message en attente.** Dans le coffre, l'application note à côté de chaque bloc chiffré le numéro du message et
   son échéance. À l'échéance ou à la suppression, elle efface les blocs en même temps que la ligne, en une seule écriture.
2. **Une demande locale au facteur : « oublie ces blocs ».** Elle utilise les étiquettes de 16 octets déjà prévues pour l'horloge et la
   coche. Le facteur les efface de sa file et de son état. S'il ne répond pas, la demande reste notée dans le coffre et recommence.
3. **Une échéance que le facteur applique seul**, pour l'application fermée ou le téléphone verrouillé : voir la question 1. Il la
   vérifie avant chaque dépôt, au démarrage aussi.

Points réglés d'avance :

- **Photo ou vocal déjà parti en partie** : le reste est effacé. Le contact ne voit rien ; les morceaux reçus sont jetés par les
  limites qui existent déjà.
- **Supprimé pour tous** : la demande d'effacement part toujours, sauf si aucun bloc n'a jamais quitté le coffre. Un dépôt dont la réponse
  s'est perdue a pu réussir ; il ne faut pas parier.
- **Modification** d'un message en attente : elle prend l'étiquette du message d'origine et disparaît avec lui.
- **Trous dans la suite des messages** : libsignal et MLS les acceptent, dans leurs limites actuelles. À vérifier par un essai au maximum
  des files.
- **Réseau** : aucune commande ni octet de plus. En Discret et en Équilibré, le créneau libéré porte un envoi factice, comme d'habitude.
- **Horloge du téléphone reculée** : l'échéance attend d'autant, comme pour les messages déjà affichés.

## Question 1 : que sait le facteur ?

Quand l'application est fermée, seul le facteur peut empêcher un départ.

| Choix | Effet | Ce que ça coûte |
|---|---|---|
| **A. Le facteur reçoit l'échéance** *(recommandé)* | Rien ne part après l'heure, même application fermée. | Sur un téléphone saisi **verrouillé**, si la clé matérielle est utilisable, son état montre l'échéance des messages éphémères encore en attente. On en déduit qu'ils sont éphémères et, à peu près, quand ils ont été écrits. Effacé au départ ou à l'échéance. |
| B. Le facteur ne sait rien | Son état ne dit rien de plus qu'aujourd'hui. | Un message expiré part encore si l'application reste fermée. La règle n'est donc pas tenue. |

Je recommande A : c'est le seul choix qui tient votre règle. L'état montre déjà combien de messages attendent et dans quelles files ;
l'échéance s'y ajoute, seulement pour les messages éphémères, seulement tant qu'ils attendent. L'arrondir n'aide pas : vers le haut le message part trop tard,
vers le bas une durée de 5 minutes l'empêcherait de partir.

## Question 2 : quand le coder ?

*Recommandé : en même temps que l'horloge et la coche.* Les étiquettes, la question au facteur et la copie gardée jusqu'à la coche sont le même
travail, et cette copie doit obéir à la même règle. Les faire séparément changerait deux fois les formats du coffre et du facteur.

## Essais prévus, écrits d'abord

- Expiré, supprimé, contact supprimé, groupe quitté × texte, photo, vocal × à deux, en groupe × gardé dans le coffre, confié au
  facteur, copie gardée jusqu'à la coche. À chaque fois : rien ne part, rien ne reste dans le coffre ni chez le facteur.
- Échéance pendant que l'application est fermée, que le facteur est arrêté, ou que le téléphone redémarre.
- Facteur ou application tués entre l'effacement et la demande « oublie ».
- Fuzzing des formats du coffre et du facteur ; attaque RT-25 rejouée si le coffre leurre est fusionné.
