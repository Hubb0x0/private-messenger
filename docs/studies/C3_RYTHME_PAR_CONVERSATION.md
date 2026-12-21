# Étude — Rythme par conversation (avant tout code)

Demande : pouvoir mettre certaines conversations en Rapide et laisser les autres en Discret. Aujourd'hui
le rythme est un réglage unique pour tout l'appareil. Cette étude dit ce qu'un mélange révélerait à un
relais et à un observateur du réseau, avec une mesure. Rien n'est codé.

## Rappel des rythmes

| | Dépôt d'un message | Messages factices | Relève de chaque file |
|---|---|---|---|
| Discret | au prochain créneau (toutes les 5 min en moyenne) | oui : un dépôt à chaque créneau, vrai ou factice | toutes les 2 min 30 en moyenne |
| Rapide | tout de suite | aucun | toutes les 30 s en moyenne |

En Discret, le relais voit un dépôt toutes les cinq minutes sur chaque file, qu'on écrive ou non. En
Rapide, il voit l'heure exacte de chaque vrai message.

## Ce que voit un relais : mesure

Simulation du dépôt (`redteam/tests/metadata_correlation.rs`, test
`c3_study_mixed_rhythms_fast_pairs_stay_linked_discreet_pairs_stay_hidden`) : 50 conversations sur un
même relais pendant 7 jours, 25 en Rapide et 25 en Discret, avec le vrai code du facteur. Le relais
malveillant tente, pour chaque file, de désigner la file de l'autre sens de la même conversation.

| Ce que le relais tente | Résultat mesuré | Au hasard |
|---|---|---|
| Relier les deux files d'une conversation **Rapide** | **100 %** (100 files sur 100) | 1 % |
| Relier les deux files d'une conversation **Discret** | **0 %** (0 file sur 100) | 1 % |
| Dire si une file est en Rapide ou en Discret | **100 %** (200 files sur 200) | 50 % |

Lecture :

1. **Une conversation en Rapide est exposée exactement comme aujourd'hui en Rapide** : le relais qui
   héberge ses deux files les relie et voit les heures des messages. Le mélange n'aggrave ni
   n'améliore rien pour elle.
2. **Une conversation en Discret reste cachée, même entourée de conversations Rapides.** Le mélange
   ne l'affaiblit pas dans cette mesure.
3. **Le relais sait quelle file est en Rapide** (il lui suffit de compter les dépôts). C'est déjà vrai
   aujourd'hui pour un utilisateur entièrement en Rapide. Il ne sait pas à qui la file appartient :
   chaque file a sa propre connexion Tor.

Limite de la mesure : elle porte sur les heures de dépôt, avec le modèle de conversation de la red
team (rafales de 2 à 10 messages). Elle ne couvre pas les coupures de réseau, traitées à part (RT-17) :
quand un téléphone perd le réseau, toutes ses files se taisent en même temps, Rapides et Discrètes. Si
un même relais héberge une file Rapide et une file Discrète du même téléphone, cette coïncidence peut
les rapprocher, comme elle rapproche déjà deux files Discrètes. La parade existante (répartir les
files sur plusieurs relais) vaut pour les deux.

## Ce que voit un observateur du réseau : analyse (non mesurée)

Un observateur placé près du téléphone (fournisseur d'accès, Wi-Fi) ne voit que du trafic Tor : des
paquets, leurs tailles, leurs heures. Ce qui suit est un raisonnement, pas une mesure : la simulation
du dépôt ne modélise pas le trafic Tor d'un appareil.

- **Tout en Discret** : le trafic est régulier et ne dépend pas de ce que fait l'utilisateur.
- **Une conversation en Rapide parmi des Discrètes** : s'ajoutent une relève toutes les 30 s et, à
  chaque message écrit ou reçu dans cette conversation, un échange de plus. Les messages **reçus** se
  voient le mieux : une relève qui rapporte un message pèse plus qu'une relève vide, et une file
  Rapide n'a pas de messages factices pour le masquer. L'observateur apprend donc **à quels moments
  cette conversation est active**, noyé en partie dans le trafic régulier des autres.
- **Observateur présent aux deux bouts** (les deux fournisseurs d'accès, ou un adversaire global) : il
  peut rapprocher les heures d'activité des deux téléphones et conclure qu'ils se parlent. C'est
  l'avertissement déjà affiché pour le mode Rapide ; il s'appliquerait à chaque conversation mise en
  Rapide, et à elle seule.
- Les conversations restées en Discret gardent leur protection : leurs dépôts ne dépendent toujours
  pas de l'activité. Seule nuance : le volume total du téléphone change un peu, ce qui est déjà une
  fuite connue (le volume révèle à peu près le nombre de conversations).

## Deux effets qui ne sont pas techniques

1. **Le choix désigne ce qui compte.** On mettra en Rapide les conversations qu'on juge urgentes. Ce
   sont souvent les plus sensibles. Le relais ne sait pas à qui est une file Rapide, mais
   l'observateur aux deux bouts obtient justement le lien le plus intéressant.
2. **Le rythme d'une conversation se décide à deux.** Si je suis en Rapide et mon contact en Discret,
   mes messages partent à l'heure où je les écris : le relais voit mes heures d'écriture, quel que
   soit le choix de mon contact. C'est déjà vrai aujourd'hui entre deux utilisateurs aux réglages
   différents. L'application ne peut pas le signaler à l'autre sans lui envoyer un message de plus,
   donc une métadonnée de plus : je propose de ne pas le faire et de l'écrire dans l'aide.

## Pourquoi je le recommande quand même

Aujourd'hui, celui qui trouve Discret trop lent pour **une** conversation n'a qu'un choix : passer
**tout** l'appareil en Rapide. Toutes ses conversations perdent alors leur protection. Un réglage par
conversation limite la perte à celle qu'il a choisie. Comparé à ce que les gens feront réellement, le
mélange protège mieux, pas moins.

## Ce qu'il faudrait construire

- Facteur : le rythme passe de la table entière à chaque file (format de la table, version suivante ;
  fuzzing de l'analyseur). Les créneaux Discrets ne doivent pas bouger quand une file Rapide dépose :
  test dédié, sur le modèle de `enqueueing_never_moves_a_slot_in_discreet_or_balanced_mode`.
- Cœur : un rythme par contact dans le coffre (version suivante de l'instantané), exporté dans la table.
- Application : réglage dans la conversation, avec le même avertissement que le mode Rapide global ;
  marque visible dans l'en-tête de la conversation et dans la liste des contacts.
- Le test de cette étude devient un test permanent, avec le vrai mélange dans un seul facteur.

## Coût

| | |
|---|---|
| Données | En baisse pour les conversations passées en Rapide (pas de messages factices), mais une relève toutes les 30 s au lieu de 2 min 30 |
| Batterie | Un peu plus de réveils réseau par conversation Rapide (relève cinq fois plus fréquente) ; non mesuré sur téléphone |
| Vitesse | Conversation Rapide : envoi immédiat, réception sous 30 s en moyenne, contre 7 min 30 de bout en bout en Discret |
| Dépendances | Aucune |
| Code | Format de la table du facteur et instantané du coffre à faire évoluer ; un réglage et un avertissement |

## Ce que ça change pour un attaquant

- Relais : rien de plus que ce qu'il voit déjà d'un utilisateur en Rapide, limité aux conversations
  choisies. Les conversations Discrètes restent non reliées (mesuré).
- Observateur près d'un téléphone : apprend les moments d'activité des conversations Rapides.
- Observateur aux deux bouts : peut relier les deux personnes d'une conversation Rapide. Pas celles
  d'une conversation Discrète.

## Questions pour le propriétaire

1. Construire le rythme par conversation (après des émulateurs verts) ? Ma recommandation : oui, avec
   Discret comme réglage par défaut et Rapide comme exception choisie conversation par conversation.
2. L'avertissement : une confirmation à chaque passage en Rapide, plus une marque permanente dans la
   conversation (recommandé) ; ou une simple marque ?
3. Faut-il garder le réglage global « tout en Rapide » ? Ma recommandation : oui, pour ne rien retirer
   à ceux qui l'utilisent, mais présenté après le réglage par conversation.

## Suite : codé (tout coder en local, B3)

Le réglage est codé comme décrit ci-dessus : un octet par file dans la table du facteur, un réglage par
contact dans le coffre, une confirmation et une marque permanente dans l'application. Le test de
l'étude est devenu permanent avec le vrai mélange dans un seul facteur
(`b3_a_fast_conversation_does_not_expose_the_discreet_ones_of_the_same_courier`) : sur 7 jours,
conversations Rapides reliées à 100 %, conversations Discrètes à 0 à 2 % (hasard), file Discrète
voisine rapprochée de la file Rapide du même téléphone : 0 %. Vérifié en local ; non vérifié sur
appareil (batterie, réveils). La notification sur écran verrouillé n'a pas été étendue aux
conversations Rapides : décision à prendre.
