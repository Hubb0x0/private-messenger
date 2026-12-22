# Vérification formelle — premier modèle, 1-à-1

Tâche B7. Périmètre : point 1 de la section 4 de
[`docs/studies/P5_2_VERIFICATION_FORMELLE.md`](../docs/studies/P5_2_VERIFICATION_FORMELLE.md)
(Tamarin, secret et authentification, conversations à deux). Hors périmètre : l'absence de lien
(ProVerif) et les groupes.

Fichier : [`one_to_one.spthy`](one_to_one.spthy). Le modèle est écrit à la main à partir de
[`docs/PROTOCOL.md`](../docs/PROTOCOL.md) ; le code (`core/src/messenger/*.rs`, `core/src/session.rs`)
a été lu là où le texte ne suffisait pas.

## 1. Outil et commande

| | |
|---|---|
| Tamarin | 1.10.0 (révision git `cb62c305f8c8b8c1e664152aa33c95b7b8d5ef32`, compilé le 2024-10-30), binaire `tamarin-prover-1.10.0-linux64-ubuntu.tar.gz` des publications GitHub du projet |
| Maude | 3.5, binaire `Maude-3.5-linux-x86_64.zip` des publications GitHub de Maude |
| Machine | Linux x86_64, 4 cœurs partagés avec d'autres travaux |

Les deux binaires ont été installés hors du dépôt. Graphviz (`dot`) n'était pas installé :
`tamarin-prover test` le signale (« Some tests failed ») ; il ne sert qu'à dessiner les traces,
pas aux preuves. Tamarin a reconnu Maude (« checking version: 3.5. OK. checking installation: OK. »).

Commande exécutée, depuis `formal/` (les commentaires du modèle sont en UTF-8, d'où `LC_ALL`) :

```
LC_ALL=C.UTF-8 timeout 1800 tamarin-prover --derivcheck-timeout=300 --prove one_to_one.spthy +RTS -N2 -RTS
```

`+RTS -N2 -RTS` limite l'outil à deux cœurs ; il peut être retiré.

## 2. Correspondance entre les règles et PROTOCOL.md

| Règle du modèle | Section de PROTOCOL.md |
|---|---|
| `Identite` | §2, paire d'identité |
| `Compromission` | hors protocole : vol de la clé d'identité privée, pour borner les lemmes |
| `Relais_Depot_Non_Signe` | §3.1 et §3.2 (`SEND`) : un seul dépôt non signé tant qu'aucune clé d'envoi n'est enregistrée |
| `Relais_Depot_Signe` | §3.1 et §3.2 (`SEND` après `KEY`) : seuls les dépôts signés par `sender_auth` |
| `Invitant_Cree_Invitation` | §4.1 (invitation v2 : `send_id`, clé de file, empreinte, bundle) ; §3.2 `NEW` |
| `Invitation_Par_Canal_Sur` | §4.1, QR code en personne |
| `Invitation_Interceptee` | §4.1, lien lu par un tiers (« quiconque intercepte le lien… ») |
| `Invite_Envoie_Demande`, `Invite_Envoie_Demande_Invitation_Attaquant` | §4.2 étapes 1 et 2 (demande, type 8) ; §4.1 empreinte (règle C11) |
| `Invitant_Recoit_Demande` | §4.2 étape 3 (`KEY` sur `Q_BA`, acceptation, type 9) ; §2 effacement des pré-clés (B6) |
| `Invite_Recoit_Acceptation` | §4.2 étape 4 (`KEY` sur `Q_AB`, « prêt » signé, type 10) |
| `Invitant_Recoit_Pret` | §4.2 étape 5 |
| `Invitant_Connecte_Par_Message` | absent de PROTOCOL.md ; code `core/src/messenger/inbox.rs` (commentaire « M5 ») |
| (pas de règle : voir §3 ci-dessous) | §4.2 « Reprise après coupure » |
| `Envoi_Message_*`, `Reception_Message_*` | §6, message applicatif |
| `Envoi_File_Deplacee_*`, `Reception_File_Deplacee_*` | §4.2 « File déplacée » (type 15) |
| `Envoi_Renouvellement_*`, `Reception_Renouvellement_*` | §4.2 « Renouvellement » (type 16) |

`*` vaut `Invite` ou `Invitant` : ces règles existent une fois par rôle.

## 3. Abstractions

1. **Session libsignal.** PQXDH et le Double Ratchet ne sont pas redémontrés. L'invité tire un
   secret `k`, le chiffre pour la pré-clé du bundle (elle-même signée par l'identité de
   l'invitant) et signe ce chiffré avec sa propre identité ; la clé de session est
   `kdf(k, identité de l'invité, identité de l'invitant)`. C'est un échange de clés authentifié
   idéal lié aux deux identités. Il n'y a ni ratchet, ni confidentialité persistante, ni réparation
   après compromission : voler une clé d'identité permet d'usurper cette identité dans de
   nouvelles poignées de main, rien d'autre. Le vol de l'état d'un appareil (sessions, clés de
   file) n'est pas représenté.
2. **Relais et réseau.** L'attaquant tient le réseau et le relais : un client accepte tout blob
   que l'attaquant lui présente. Les lemmes (b) à (f) sont donc établis **face à un relais
   entièrement malveillant**. Le relais honnête est un automate à part, qui dit quels dépôts il
   aurait acceptés ; les lemmes (g) portent sur lui. Aucun lemme de secret ou d'authentification
   n'a eu besoin de supposer le relais honnête.
3. **Commandes du relais.** `NEW`, `KEY`, `RECV` et `DEL` sont atomiques et sans réseau. La
   signature des commandes du destinataire, le nonce de connexion et la preuve de travail ne sont
   pas représentés. Les `send_id` sont publics. Dans le 1-à-1 chaque file ne reçoit qu'un `KEY` :
   le remplacement de clé d'envoi n'est pas représenté.
4. **Couche de file (§3.3).** Pendant la poignée de main, le blob est `senc(message, clé de
   file)` ; les données associées (`send_id`) ne sont pas représentées (chaque file a sa propre
   clé). Une fois la conversation établie, la couche de file n'est plus représentée du tout :
   l'attaquant reçoit directement le chiffré de session et peut présenter n'importe quel chiffré
   de session au destinataire (il a plus de pouvoir qu'en réalité). Conséquence : pour une
   « file déplacée », le modèle dit qui l'a émise et que son contenu reste secret, pas ce que
   deviennent ensuite les dépôts.
5. **Reprise après coupure.** Elle redépose le même chiffré. L'attaquant possède déjà ce chiffré
   et peut le livrer zéro, une ou plusieurs fois : toute trace de reprise est déjà une trace du
   modèle, sans règle dédiée. Les lemmes (f) disent ce que ces redépôts ne peuvent pas provoquer.
6. **Rejet des doublons par libsignal.** Non représenté : dans le modèle un même chiffré de
   session peut être accepté plusieurs fois après la poignée de main. Les lemmes (c3), (d1) et
   (d2) sont donc des accords non injectifs (« ce message a bien été émis par le contact »), et
   non « accepté une seule fois ».
7. **Magasin de pré-clés.** Commun à toutes les invitations en attente d'un appareil, comme dans
   le code. Une demande n'est acceptée que si elle vise la pré-clé du bundle de l'invitation dont la
   file est relevée (RT-22, `Client::targets_foreign_prekeys`) ; sinon elle est ignorée, ce qui ne
   demande aucune règle. Le modèle compare la clé publique, le code compare les identifiants des
   pré-clés signée et Kyber : que deux pré-clés détenues n'aient jamais le même identifiant est donc
   une hypothèse du modèle, pas un résultat.
8. **Clés d'identité publiques.** Connues de l'attaquant dès leur création (hypothèse plus forte
   que le protocole, où elles ne vont qu'aux contacts).
9. **Non représentés** : expiration de l'invitation, délai de grâce, limite d'un renouvellement
   par 24 h, rotation automatique, suppression de contact, facteur, réveils, bruit de trafic.

## 4. Ce que le modèle ne prouve pas

- **La conformité du code.** Le modèle est une lecture de PROTOCOL.md ; rien ne garantit que le
  code fait la même chose.
- **Le temps et le volume** : rythme des relèves, tailles, corrélations, coupures simultanées
  (mesurés par les simulations de la red team, pas ici).
- **La solidité des primitives** : chiffrement, signature, hachage et dérivation sont supposés
  parfaits (modèle symbolique). PQXDH et le Double Ratchet sont supposés fournir le canal décrit
  au point 1 ci-dessus.
- **L'absence de lien** entre files (modèle ProVerif prévu, non écrit).
- **Les groupes.**
- **La disponibilité** : un attaquant qui tient le relais peut tout bloquer ; aucun lemme n'en
  parle.

## 5. Résultats

Exécution du 22 décembre 2026, commande de la section 1, sur le fichier `one_to_one.spthy` de
ce dossier (SHA-256 `f01a215f83eb685509eba4e39aab6920d2625f2ada885ae1f673a7b2a5ecd568`). L'outil a
terminé en 354 s, code de retour 0, et a écrit « All wellformedness checks were successful. ».

Sortie de l'outil, recopiée telle quelle (fin de la sortie standard) :

```
==============================================================================
summary of summaries:

analyzed: one_to_one.spthy

  processing time: 354.24s
  
  aux1_secret_pre_cle (all-traces): verified (7 steps)
  aux2_secret_echange (all-traces): verified (28 steps)
  aux3_secret_echange_invite (all-traces): verified (67 steps)
  aux4_secret_echange_invitant (all-traces): verified (409 steps)
  a1_executable_poignee_de_main (exists-trace): verified (11 steps)
  a2_executable_message (exists-trace): verified (13 steps)
  a3_executable_file_deplacee (exists-trace): verified (13 steps)
  a4_executable_renouvellement (exists-trace): verified (14 steps)
  b1_secret_session_invite (all-traces): verified (63 steps)
  b2_secret_session_invitant (all-traces): verified (44 steps)
  b3_secret_cle_de_file_invite (all-traces): verified (16 steps)
  b4_secret_cle_de_file_invitation (all-traces): verified (4 steps)
  b5_secret_graines_poignee_de_main (all-traces): verified (20 steps)
  b6_secret_file_deplacee (all-traces): verified (36 steps)
  b7_secret_message (all-traces): verified (18 steps)
  c1_accord_invitant (all-traces): verified (123 steps)
  c1b_connecte_apres_acceptation (all-traces): verified (6 steps)
  c2_accord_invite (all-traces): verified (19 steps)
  c3_authenticite_message (all-traces): verified (38 steps)
  d1_file_deplacee_vient_du_contact (all-traces): verified (38 steps)
  d2_renouvellement_vient_du_contact (all-traces): verified (38 steps)
  f1_une_demande_par_invitation (all-traces): verified (10 steps)
  f2_demande_jamais_acceptee_deux_fois (all-traces): verified (114 steps)
  f3_connecte_une_seule_fois (all-traces): verified (88 steps)
  g1_relais_honnete_un_depot_non_signe (all-traces): verified (22 steps)
  g2_relais_honnete_depot_signe_vient_du_contact (all-traces): verified (266 steps)
  g3_executable_relais_honnete (exists-trace): verified (14 steps)
  e1_substitution_possible_mais_visible (exists-trace): verified (15 steps)
  e3_pas_d_intermediaire_invisible (all-traces): verified (74 steps)
  e4_demande_acceptee_sur_sa_seule_invitation (all-traces): verified (4 steps)
  e5_connectes_sur_la_meme_invitation (all-traces): verified (32 steps)
  e6_executable_deux_invitations (exists-trace): verified (16 steps)
  aux5_pre_cle_usage_unique (all-traces): verified (10 steps)
  aux6_invitant_connecte_a_consomme (all-traces): verified (6 steps)
  aux6b_origine_du_secret_recu (all-traces): verified (49 steps)
  aux7_invite_connecte_pre_cle_consommee (all-traces): verified (175 steps)
  e2_invitation_un_seul_contact (all-traces): verified (9 steps)

==============================================================================
```

Lecture, lemme par lemme. « vérifié » = l'outil a écrit `verified` ci-dessus. Aucun lemme n'est
« falsifié », « non conclu » ou « non exécuté » dans cette exécution.

| Demande | Lemme | Ce qu'il dit | Résultat |
|---|---|---|---|
| (a) exécutabilité | `a1_executable_poignee_de_main` | il existe une poignée de main complète entre deux identités honnêtes, sans vol de clé ni fuite | vérifié (trace trouvée) |
| (a) | `a2_executable_message` | il existe un message applicatif envoyé puis reçu | vérifié (trace trouvée) |
| (a) | `a3_executable_file_deplacee` | il existe une « file déplacée » envoyée puis acceptée | vérifié (trace trouvée) |
| (a) | `a4_executable_renouvellement` | il existe un « renouvellement » envoyé puis accepté | vérifié (trace trouvée) |
| (a) | `g3_executable_relais_honnete` | il existe une exécution où le relais honnête accepte le dépôt non signé puis un dépôt signé, et où l'invitant est connecté | vérifié (trace trouvée) |
| (b) secret | `b1_secret_session_invite`, `b2_secret_session_invitant` | la clé de session reste inconnue de l'attaquant si le contact est honnête et que sa clé d'identité n'est pas volée | vérifié |
| (b) | `b3_secret_cle_de_file_invite` | clé de la file `Q_AB` (transmise dans la demande) : secrète dans les mêmes conditions | vérifié |
| (b) | `b4_secret_cle_de_file_invitation` | clé de la file `Q_BA` (dans l'invitation) : secrète tant que l'invitation n'a pas fuité | vérifié |
| (b) | `b5_secret_graines_poignee_de_main` | graines d'envoi `s_A`, `s_B` : toujours secrètes | vérifié |
| (b) | `b6_secret_file_deplacee` | graine d'envoi et clé de file d'une « file déplacée » : secrètes si le contact est honnête et non compromis | vérifié |
| (b) | `b7_secret_message` | contenu d'un message applicatif : secret dans les mêmes conditions | vérifié |
| (c) accord | `c1_accord_invitant` + `c1b_connecte_apres_acceptation` | « contact connecté » chez l'invitant : le détenteur (honnête, non compromis) de l'identité affichée a bien envoyé cette demande, pour cet invitant, avec la même clé de session, la même file de retour et la même clé d'envoi | vérifié |
| (c) | `c2_accord_invite` | « contact connecté » chez l'invité : le détenteur (honnête, non compromis) de l'identité annoncée par l'invitation a bien accepté sa demande, même clé de session, même clé d'envoi | vérifié |
| (c) | `c3_authenticite_message` | un message applicatif reçu a été émis par le contact (accord non injectif) | vérifié |
| (d) file déplacée | `d1_file_deplacee_vient_du_contact` | une « file déplacée » acceptée a été émise par le contact, avec ces valeurs (accord non injectif) | vérifié |
| (d) | `d2_renouvellement_vient_du_contact` | idem pour un « renouvellement » | vérifié |
| (e) invitation interceptée | `e1_substitution_possible_mais_visible` | l'attaquant qui a lu le lien peut prendre la place de l'invité ; l'invitant voit alors une identité qui n'est celle d'aucun utilisateur honnête | vérifié (trace trouvée : l'attaque documentée A6 existe bien dans le modèle) |
| (e) | `e2_invitation_un_seul_contact` | sur une même invitation (même file, même pré-clé), si l'invitant et un invité se voient tous deux connectés, c'est l'un avec l'autre : si l'attaquant a pris la place, l'invité n'aboutit jamais | vérifié |
| (e) | `e3_pas_d_intermediaire_invisible` | si chaque côté voit l'identité honnête et non compromise de l'autre (mêmes numéros de sécurité), l'attaquant ne connaît la clé de session d'aucun des deux | vérifié |
| (e) | `e4_demande_acceptee_sur_sa_seule_invitation` | une demande n'est jamais acceptée ailleurs que sur l'invitation dont elle vise la pré-clé, même si l'attaquant tient le relais, a lu toutes les invitations et a volé des clés d'identité (RT-22) | vérifié |
| (e) | `e5_connectes_sur_la_meme_invitation` | l'invité et l'invitant connectés par la même pré-clé le sont sur la même invitation | vérifié |
| (e) | `e6_executable_deux_invitations` | non-vacuité : deux invitations en attente, lues par l'attaquant, aboutissent chacune | vérifié (trace trouvée) |
| (f) rejeu, reprise | `f1_une_demande_par_invitation` | une invitation ne fait traiter qu'une demande, quoi que rejoue le réseau ou le relais | vérifié |
| (f) | `f2_demande_jamais_acceptee_deux_fois` | la demande d'un invité honnête non compromis n'ouvre jamais deux fois la même session, même présentée à une autre invitation | vérifié |
| (f) | `f3_connecte_une_seule_fois` | « contact connecté » n'est émis qu'une fois par contact | vérifié |
| relais honnête | `g1_relais_honnete_un_depot_non_signe` | une file n'accepte qu'un dépôt non signé | vérifié |
| relais honnête | `g2_relais_honnete_depot_signe_vient_du_contact` | un dépôt signé accepté sous une clé d'envoi de la poignée de main vient du client qui détient la graine | vérifié |
| auxiliaires | `aux1` à `aux7` | lemmes intermédiaires réutilisés par les autres (secret de la pré-clé et du secret échangé, usage unique de la pré-clé) | vérifiés |

Portée exacte de ces résultats :

- Les lemmes (b) à (f) valent **avec un relais entièrement malveillant** (abstraction 2). Ce que le
  relais honnête ajoute dans le modèle se réduit à (g) : il filtre les dépôts. Il n'ajoute ni secret
  ni authentification.
- (f) ne couvre que la poignée de main. Qu'un message applicatif, une « file déplacée » ou un
  « renouvellement » ne soit accepté qu'une fois repose sur libsignal et n'est pas établi ici
  (abstraction 6).
- « Non compromis » veut dire : la clé d'identité du contact n'est jamais volée, à aucun moment de
  l'exécution. Le modèle ne dit rien de ce qui tient après un vol.
- `g2` ne concerne en pratique que « prêt » : dans le modèle, les autres dépôts signés ne passent
  pas par l'automate du relais (abstraction 4).
- `c1`, `f2`, `aux6b` et `aux7` portent l'attribut `hide_lemma` : il retire des lemmes auxiliaires de leur
  preuve pour qu'elle termine ; il n'ajoute aucune hypothèse.

Historique honnête de la mise au point (versions antérieures du même fichier, même outil) :

- Aucun lemme n'a jamais été rendu « falsifié » par l'outil.
- Plusieurs versions n'ont **pas été conclues** dans le délai fixé (300 à 1 800 s) avant
  restructuration : première version du modèle (relais honnête filtrant les lectures, file d'envoi
  dans l'état, un seul jeu de règles pour les deux rôles) ; première formulation de `c1` (accord
  énoncé directement sur « contact connecté ») ; première formulation de `f2`. Ces formulations ont
  été remplacées, pas affaiblies en silence : `c1` est maintenant en deux lemmes (`c1`, `c1b`) qui
  disent ensemble la même chose ; `f2` a reçu l'hypothèse « clé d'identité de l'invité non volée »,
  sans laquelle l'énoncé est faux pour une raison sans intérêt (un attaquant qui se fait passer
  pour l'invité peut évidemment ouvrir deux sessions avec le même secret).
- Une version intermédiaire vérifiait les signatures par filtrage de motif ; l'outil vérifiait tous
  les lemmes mais affichait un avertissement de bonne formation. La version livrée utilise
  `verify` explicitement et passe tous les contrôles.

## 6. Points relevés en modélisant

Aucun de ces points n'est une attaque contre le secret ou l'authentification.

1. **RT-22 : une demande aboutissait dans le contact d'une autre invitation. Corrigé et prouvé.** Le
   premier modèle (21 décembre) trouvait une trace où la demande faite sur l'invitation 1 aboutit dans
   le contact de l'invitation 2 du même invitant. Un test l'a confirmée sur le code
   (`core/tests/hostile_relay.rs::a_request_moved_to_another_invitation_is_ignored`, vu en échec) ; le
   code compare depuis les pré-clés visées à celles de l'invitation. Le modèle a été réécrit d'après
   le code corrigé : `e4` et `e5` prouvent maintenant l'absence de cette trace.
   Contrôle que la preuve dépend bien de la correction : l'ancien énoncé d'attaque, ajouté au
   nouveau modèle, donne « falsified - no trace found » (32 étapes) ; la seule ligne
   `Eq(spkPub, spkInv)` retirée, l'outil retrouve l'attaque (« verified », 20 étapes).
   Les points 2 et 4 ont été corrigés dans PROTOCOL.md (usage unique, M5, M2, en-tête, préfixe de
   signature du §11.1 : c'était une erreur du texte, le code n'a qu'un préfixe, `pm-relay-v2`).
2. **« Usage unique garanti par le relais » (§4.1).** Côté invitant, l'usage unique ne dépend pas
   du relais : `f1` et `f2` tiennent avec un relais malveillant (état `Invited` consommé, pré-clé
   consommée). Ce que le relais honnête ajoute, c'est que le second déposant est refusé tout de
   suite. La phrase du document attribue au relais une garantie que le client assure déjà.
3. **Empreinte de l'invitation (§4.1, règle C11).** L'empreinte et la clé d'identité voyagent dans
   la même invitation. Un attaquant qui remplace l'invitation remplace les deux : la vérification
   « l'empreinte correspond au bundle » ne l'arrête pas. Dans le modèle elle ne sert à aucune
   preuve. Elle n'a de valeur que comparée hors bande, ce que le texte dit en une phrase ; la
   règle C11 du cahier des charges (« session refusée si elle ne correspond pas ») laisse
   croire à plus.
4. **Écarts entre PROTOCOL.md et le code** (le document dit lui-même que tout écart est un défaut) :
   - le code tient un message ordinaire du contact pour un « prêt » (`inbox.rs`, commentaire M5) ;
     PROTOCOL.md §4.2 n'en parle pas (modélisé : `Invitant_Connecte_Par_Message`) ;
   - le code ignore une demande ou une « file déplacée » dont le `send_id` est déjà celui d'une
     autre file d'envoi (`send_id_taken`, commentaire M2) ; absent de §4.2 (non modélisé) ;
   - l'en-tête du document dit « v0 = conception, rien n'est encore implémenté » alors que presque
     chaque section porte « implémenté » ;
   - §3.2 signe les commandes sous le préfixe `"pm-relay-v2"`, §11.1 sous `"pm-relay-v1"` pour le
     relais de réveil « même session » : volontaire ou oubli, le texte ne le dit pas.
5. **Dépôt non signé brûlé.** Quiconque connaît le `send_id` d'une file sans clé d'envoi (le
   relais, ou celui qui a lu l'invitation) peut consommer son unique dépôt non signé. L'invité
   reçoit alors « refusé », tient sa demande pour arrivée et attend sans fin (§4.2 le dit). C'est
   une atteinte à la disponibilité seulement ; elle vaut aussi pour l'acceptation dans `Q_AB`. Le
   modèle ne prouve rien sur la disponibilité.
6. **Ce qui repose entièrement sur libsignal.** Le rejet d'une « file déplacée » ou d'un
   « renouvellement » rejoué n'est assuré que par libsignal (clé de message à usage unique) :
   l'automate maison accepte ces deux messages autant de fois qu'ils se présentent en état
   `Ready`. PROTOCOL.md le dit pour « prêt » et pour l'annonce redéposée ; cela vaut pour tous les
   messages de contrôle postérieurs à la poignée de main.

## 7. Suite possible

- Représenter la file d'envoi courante et le dépôt après une « file déplacée » (demande un
  invariant d'état écrit à la main).
- Représenter le rejet des doublons de libsignal comme hypothèse explicite et énoncer des accords
  injectifs.
- Vol de l'état d'un appareil, et ce qui tient après.
- Second modèle (ProVerif, absence de lien), point 2 de l'étude.

## 8. Historique des exécutions

- 21 décembre 2026, modèle du code d'avant RT-22 : 35 lemmes « verified » (202 s, puis 302 s dans une
  seconde exécution refaite à part), dont `e4` qui était alors une trace d'attaque.
- 22 décembre 2026, modèle réécrit d'après le code corrigé : 37 lemmes « verified », aucun
  « falsified », 354 s, `+RTS -N2 -RTS`. Une seule exécution complète.

## 9. Écart connu avec le code du jour

Les annonces « file déplacée » portent depuis un numéro croissant (relecture indépendante, G6) : un
rejeu ou une annonce livrée en retard est ignoré par l'automate maison. Le modèle ne le représente pas ;
le point 6 du §6 (rejeu arrêté par libsignal seul) reste donc exact pour « renouvellement », et trop
pessimiste pour « file déplacée ». C'est testé, pas prouvé (`g6_an_older_move_delivered_late_*`).
