# Décisions à prendre : toutes les études en un seul document

Chaque fiche résume une étude en attente : ma recommandation, ce que ça coûte, ce que ça change pour
un attaquant, et **la question à laquelle vous devez répondre**. L'étude complète est citée à chaque
fois. Aucune de ces fonctions n'est codée ; je ne code qu'après votre réponse.

Pour répondre vite : la dernière section donne la liste des questions avec ma réponse proposée. « Oui
à tout ce qui est recommandé » est une réponse valable, sauf pour les questions marquées **(à vous
seul)**, où je n'ai pas de recommandation à faire à votre place.

Les coûts « mesurés » sortent des simulations et des tests du dépôt. Rien n'a été mesuré sur un vrai
téléphone : les chiffres de batterie sont donc des ordres de grandeur.

---

## A. Sécurité à traiter en premier

### A1. Connexions muettes sur le relais (RT-21, gravité haute, disponibilité)

Étude : `RT21_CONNEXIONS_MUETTES.md`. Le relais accepte 1 024 connexions et garde 120 s une connexion
qui ne dit rien. Un attaquant qui en ouvre 1 024 empêche tout le monde de se connecter, sans aucun
calcul. Le test d'attaque existe et réussit aujourd'hui.

- **Recommandation** : coder tout de suite l'éviction des connexions muettes quand le relais est plein
  et l'augmentation du nombre de places (parades B et C). Le délai court (A) après mesure sur téléphone.
- **Coût** : données, batterie, vitesse : rien pour l'utilisateur. Dépendances : aucune. Protocole
  inchangé, seul le relais change.
- **Pour un attaquant** : les connexions muettes ne bloquent plus personne. Pour tenir une place, il
  doit faire accepter une commande. **Erreur corrigée le 2026-12-22** : j'avais écrit ici que cela
  coûtait une preuve de travail à chaque connexion ; `RECV` n'en demande pas, donc une seule preuve
  suffit pour toutes les places. RT-21, rouvert puis **corrigé** (P1 + P2, choix du propriétaire ; `RT21_CONNEXIONS_MUETTES.md`, « Réouverture »).
- **Question 1** : d'accord pour coder B + C maintenant ?
- **Question 2** : d'accord pour attendre la mesure sur téléphone avant de raccourcir le délai (A), et
  pour que je vérifie le comportement d'Arti avant d'abaisser la limite côté Tor (D) ?

### A2. Décodeur des messages vocaux (RT-20, gravité basse)

**Décidé et fait** : essai mené, `opus-decoder` remplacé par `ruopus` (voir l'étude, §9). Le rapport à
l'auteur de `opus-decoder` sera publié par le propriétaire.

Étude : `RT20_DECODEUR_OPUS.md`. Le décodeur Rust `opus-decoder` 0.1.1 s'arrête sur certains messages
fabriqués. Il tourne dans le processus isolé : la conséquence est un message vocal illisible, rien de
plus. Mais le crate n'est plus entretenu et le défaut y a déjà été signalé trois fois sans réponse.

- **Recommandation** : ne pas passer à la bibliothèque C (libopus). Garder le décodeur actuel confiné,
  et essayer deux autres décodeurs Rust (`ruopus`, `opus-rs`) une heure chacun sous notre fuzzing ;
  remplacer si l'un tient.
- **Coût** : aucun pour l'utilisateur. Une dépendance remplacée par une autre, tout aussi jeune.
- **Pour un attaquant** : aujourd'hui, un contact peut rendre un de ses propres messages vocaux
  illisible. Après remplacement réussi : plus rien. Avec libopus : un défaut deviendrait une
  corruption de mémoire, confinée mais plus grave.
- **Question 3** : d'accord pour l'essai des deux décodeurs et le remplacement si l'un tient ?
- **Question 4 (à vous seul)** : le rapport de bug est prêt (`RT20_RAPPORT_BUG_OPUS.md`), non envoyé.
  Voulez-vous qu'il soit publié sur le dépôt de l'auteur, depuis un compte sans lien avec le projet ?
  Il ne cite ni le projet ni vous.

### A3. Retour à une ancienne copie du coffre (RT-14, gravité basse)

Étude : `P4_7_RETOUR_ARRIERE_COFFRE.md`. Quelqu'un qui a copié le fichier du coffre peut le remettre
en place plus tard : des messages supprimés ou expirés réapparaissent. Il lui faut un accès au
stockage du téléphone, puis le téléphone déverrouillé.

- **Recommandation** : le faire, mais après les tests sur téléphone (cela dépend du composant de
  sécurité matériel). Avertir l'utilisateur plutôt que refuser d'ouvrir.
- **Coût** : données, batterie : rien. Ouverture : quelques millisecondes. Dépendances : aucune.
- **Pour un attaquant** : la remise en place d'une vieille copie est détectée et signalée.
- **Question 5** : maintenant, après les tests sur téléphone (recommandé), ou laisser ouvert ?

### A4. Ce que la relecture indépendante laisse ouvert

Détail : `docs/REDTEAM.md`, « Relecture indépendante ». Huit défauts corrigés, trois atténués. Reste :

- un message ordinaire reçu peut être perdu si l'application est tuée dans les secondes qui suivent sa
  réception (M1) ; la correction propre touche le cœur de la relève ;
- des remarques mineures (M6, M7, G6, L1 à L8), sans gain pour un attaquant.

- **Recommandation** : corriger M1 juste après le découpage des fichiers, avant l'audit ; traiter le
  reste au fil de l'eau.
- **Coût** : rien pour l'utilisateur.
- **Question 6** : d'accord pour corriger M1 maintenant (changement dans la relève des messages) ?

---

## B. Fonctions de protection supplémentaires

### B1. Phrase de passe sous contrainte et coffre leurre

Étude : `P3_4_COFFRE_LEURRE.md`. Une seconde phrase de passe ouvrirait un second coffre, anodin.

- **Recommandation** : ne le construire que si le scénario « on me force à montrer mon téléphone, une
  seule fois » est central pour vous. Jamais présenté comme « indétectable ».
- **Coût** : ouverture environ deux fois plus lente **pour tous** ; trafic du facteur à capacité fixe
  pour tous (plus de données, même pour qui n'a qu'un contact) ; aucune dépendance.
- **Pour un attaquant** : celui qui examine le téléphone une fois ne peut pas prouver qu'un second
  coffre existe. Celui qui observe le téléphone dans la durée, ou son trafic, garde des indices.
- **Question 7 (à vous seul)** : construire, ou écrire « hors périmètre » ? Si oui : capacité du
  facteur (8, 16 ou 32 files) et création du second coffre au premier lancement seulement, ou plus tard ?

### B2. Voix anonymisée

Étude : `P3_3_VOIX_ANONYMISEE.md`. Le message vocal serait transcrit puis relu par une voix de
synthèse, la même pour tous : la voix de l'utilisateur ne quitte pas le téléphone.

- **Recommandation** : faisable, dans le processus isolé, en variante d'APK séparée. Sinon, renoncer
  et conseiller le texte.
- **Coût** : APK de 125 à 300 Mo dans la variante concernée ; conversion lente (plusieurs secondes à
  dizaines de secondes par message, non mesuré sur téléphone) ; batterie sensible pendant la
  conversion ; **dépendances C++ lourdes** (whisper.cpp, moteur de synthèse, espeak-ng sous GPL-3).
- **Pour un attaquant** : un contact malveillant ou un téléphone saisi n'obtient plus d'empreinte
  vocale. Le style de parole (vocabulaire, rythme des phrases) reste.
- **Question 8 (à vous seul)** : construire ou renoncer ? Si oui : modèle de 56 Mo (français moyen) ou
  de 181 Mo (bon français, lent) ; accord pour les dépendances C++ ?

### B3. Export manuel de sauvegarde chiffrée

Étude : `P4_4_SAUVEGARDE.md`. Demandé par CLAUDE.md (§5.6), désactivé par défaut.

- **Recommandation** : option A d'abord (historique et carnet, aucune clé : après restauration, il
  faut réinviter chaque contact). L'option B (les conversations reprennent seules) ensuite, seulement
  si vous acceptez son risque.
- **Coût** : rien en usage courant. Aucune dépendance. Option B : un nouveau message de protocole, à
  faire relire par l'audit.
- **Pour un attaquant** qui vole la sauvegarde et sa phrase : option A, il lit l'historique ; option B,
  il peut en plus se faire passer pour vous auprès de vos contacts, sans alerte.
- **Question 9** : A seule (recommandé), A puis B, ou rien pour l'instant ? Phrase de sauvegarde
  générée par l'application (recommandé) ou choisie ?

### B4. Ponts Tor

Étude : `P4_6_PONTS_TOR.md`. Pour les pays ou réseaux qui bloquent Tor.

- **Recommandation** : étape 1 seule maintenant (ponts simples, aucun programme en plus). obfs4
  ensuite si vous acceptez un second exécutable dans l'APK. Pas Snowflake (il repose sur WebRTC, que la
  règle 11 interdit).
- **Coût** : étape 1 : rien. obfs4 : quelques Mo dans l'APK, une exception écrite à la règle D12.
- **Pour un attaquant** : étape 1, un réseau qui bloque la liste publique des nœuds Tor ne bloque plus
  l'application ; un réseau qui inspecte le trafic la reconnaît encore. obfs4 résiste à l'inspection.
- **Question 10** : étape 1 maintenant ? obfs4 (second exécutable) : oui ou non ? Snowflake : je
  propose de confirmer le refus.

### B5. Mixnet contre l'observateur global

Étude : `P3_5_MIXNET.md`.

- **Recommandation** : rester sur Tor seul. Un mélange à nos relais n'apporterait presque rien (le
  rythme de relève joue déjà ce rôle) ; Nym obligerait à sortir de Tor et dépend d'une société.
- **Coût** de rester ainsi : aucun.
- **Pour un attaquant** capable d'observer tout Internet : il voit toujours la présence et le volume ;
  les heures d'envoi restent cachées en Discret. C'est écrit dans le modèle de menace.
- **Question 11** : d'accord pour Tor seul, et Nym noté comme piste à réévaluer ?

### B6. Cœur dans un processus isolé

Étude : `P3_7_COEUR_ISOLE.md`.

- **Recommandation** : ne pas le faire. Coût élevé, gain faible. Les analyseurs de données hostiles
  (photos, sons, et maintenant QR codes) sont déjà isolés, ce qui apporte l'essentiel.
- **Question 12** : d'accord pour ne pas le faire et poser la question à l'auditeur ?

### B7. Rythme par conversation

Étude : `C3_RYTHME_PAR_CONVERSATION.md`. Rapide pour certaines conversations, Discret pour d'autres.

- **Recommandation** : le construire, après des émulateurs verts. Discret reste le réglage par
  défaut ; Rapide devient une exception choisie conversation par conversation, avec avertissement.
  Aujourd'hui, qui trouve Discret trop lent pour une conversation doit passer tout l'appareil en Rapide.
- **Coût** : données en baisse pour les conversations Rapides (pas de messages factices) ; batterie un
  peu en hausse (relève toutes les 30 s au lieu de 2 min 30, non mesuré sur téléphone) ; envoi immédiat
  au lieu de 7 min 30 de bout en bout ; aucune dépendance.
- **Pour un attaquant** (mesuré par simulation, 25 conversations Rapides et 25 Discrètes sur un même
  relais, 7 jours) : le relais relie 100 % des conversations Rapides, comme aujourd'hui en Rapide, et
  0 % des conversations Discrètes ; il reconnaît le rythme de chaque file, pas son propriétaire. Un
  observateur présent aux deux bouts peut relier les deux personnes d'une conversation Rapide
  (analyse, non mesurée).
- **Question 13** : le construire ?
- **Question 14** : confirmation à chaque passage en Rapide plus marque permanente dans la
  conversation (recommandé), ou simple marque ?

### B8. Mode hors réseau (Bluetooth, Wi-Fi Direct)

Étude : `C4_MODE_HORS_RESEAU.md`.

- **Recommandation** : ne pas le construire avant l'audit ; et seulement en version réduite (contacts
  existants, texte seul, Bluetooth basse consommation, activation à la demande, sans relais par des
  inconnus). Sinon renvoyer vers Briar pour cet usage.
- **Coût** : données : aucune. Batterie : nulle éteint, sensible pendant les minutes d'activité.
  Dépendances : aucune, mais trois permissions de plus et un protocole de découverte à auditer. La
  règle « aucune connexion hors de Tor » doit être amendée.
- **Pour un attaquant** sur place avec un récepteur radio : il gagne la présence des téléphones qui
  émettent, la proximité de deux contacts, et un accès à la pile Bluetooth. C'est un adversaire que
  l'application n'expose pas du tout aujourd'hui.
- **Question 15 (à vous seul)** : le cas « Internet coupé, contacts à portée » justifie-t-il une
  émission radio ? Ma recommandation : non pour l'instant.

### B9. Présentations de contacts (fonction retenue ; une limite à valider)

Note de conception : `C1_PRESENTATIONS.md`. A présente B à C ; chacun accepte ; le contact est marqué
« présenté par A, non vérifié en personne ». Pas encore codé (attend des émulateurs verts).

- **Recommandation** : la construire sur l'invitation à usage unique existante, sans échange de clés
  nouveau.
- **Coût** : quatre à cinq messages ordinaires par présentation ; aucune dépendance ; trois types de
  messages de plus à auditer.
- **Pour un attaquant** : celui qui présente ne peut ni lire ensuite la conversation, ni faire
  paraître un contact « vérifié », ni forcer la mise en relation. Mais il **peut s'interposer au moment
  de la présentation** ; seule la vérification par QR le révèle. C'est impossible à empêcher par
  principe (B et C n'ont que lui comme canal), dans Briar comme ici. Votre exigence « A ne doit pas
  pouvoir se faire passer pour B ou C » n'est donc tenable que sous cette forme : pas sans être
  détecté à la vérification.
- **Question 25** : acceptez-vous cette limite ? (Sinon, il faut renoncer à la fonction.)
- **Question 26** : bandeau permanent dans la conversation tant que le contact présenté n'est pas
  vérifié par QR (recommandé), ou simple mention ?

---

## C. Confort et robustesse

### C1. Plusieurs relais par invitation

Étude : `P4_5_INVITATION_MULTI_RELAIS.md`.

- **Recommandation** : option B seulement : si le relais choisi ne répond pas au moment de créer
  l'invitation, l'application propose d'en utiliser un autre. Le format de l'invitation ne change pas.
- **Coût** : rien pour l'utilisateur ; petit changement d'écran.
- **Pour un attaquant** : rien de changé. Les options à plusieurs files (A, A′) feraient perdre
  l'alerte « invitation déjà utilisée » en cas d'interception.
- **Question 16** : option B, avec repli **proposé** à l'utilisateur (recommandé) ou automatique ?

### C2. Discret avec un seul relais

Vérifié : l'application place chaque sens d'une conversation sur un relais différent dès qu'elle en
connaît deux. Avec un seul relais, le mode Discret fonctionne quand même ; un avertissement rouge
s'affiche dans les réglages et, depuis ce lot, sur l'écran du rythme.

- **Recommandation** : garder l'avertissement, ne pas bloquer. Le premier lancement commence
  forcément avec un seul relais ; bloquer empêcherait de choisir Discret à ce moment-là.
- **Pour un attaquant** : avec un seul relais, ce relais voit les deux files de chaque conversation.
  En Discret il ne peut pas les relier par les horaires (mesuré), mais il les héberge toutes.
- **Question 17** : avertissement (recommandé) ou blocage du mode Discret tant qu'il n'y a pas deux
  relais ?

### C3. Réduction des dépendances

Étude : `docs/DEPENDENCY_REDUCTION.md`. Rien n'est retirable sans risque. Retirer le code C de
décompression de Tor rendrait l'application reconnaissable par le nœud d'entrée Tor.

- **Question 18** : d'accord pour garder zstd et lzma, et pour étudier le remplacement de CameraX
  après les tests sur téléphone ?

### C4. Vérification formelle du protocole

Étude : `P5_2_VERIFICATION_FORMELLE.md`.

- **Recommandation** : un modèle Tamarin (secret, authentification) de la partie maison du protocole,
  puis ProVerif (absence de lien). Exécuté dans un job de CI lancé à la main.
- **Coût** : aucun pour l'application. Du temps de travail, et un job de CI de plus.
- **Pour un attaquant** : rien directement ; c'est une preuve de plus pour l'auditeur, ou la découverte
  d'un défaut de conception avant lui.
- **Question 19** : le faire avant l'audit (recommandé pour le premier modèle), ou le confier à
  l'auditeur ? Inclure les groupes dès le premier modèle ?

---

## D. Relais et argent

Détail : `docs/RELAY_DEPLOY.md`, §7 et §9.

- Estimation en Discret : 10 utilisateurs, environ 40 Gio par mois, 2 relais, environ 24 € par mois ;
  100 utilisateurs, 380 Gio, 3 relais, 36 € ; 1 000 utilisateurs, 3,8 Tio, 12 relais avec le réglage
  actuel (145 €) ou 4 relais si la limite de connexions est relevée (50 €, non essayé : lié à A1).
- **Question 20 (à vous seul)** : quel budget mensuel ?
- **Question 21 (à vous seul)** : paiement en Monero, en espèces par courrier, ou par un moyen à votre
  nom ? Cela détermine les hébergeurs possibles.
- **Question 22 (à vous seul)** : y a-t-il des pays à exclure pour l'hébergement ?

---

## E. Deux points de méthode

- **Question 23** : le scénario d'émulateur « réinstallation chez B » ne peut pas reproduire à
  l'identique une vraie réinstallation (`docs/LOCAL_EMULATOR.md`, limites). Le changement de clé et le
  blocage de l'envoi sont testés au niveau du cœur. Acceptez-vous cette limite jusqu'aux tests sur
  téléphone ?
- **Question 24** : le dépôt est public. Les constats de sécurité ouverts y sont lisibles. Est-ce
  votre choix ? (Si non : le repasser en privé rend payants les essais sur émulateurs en CI.)

## F. Défaut révélé par les émulateurs : téléphone sans verrouillage d'écran

Constat (émulateur Android 14, sans code d'écran) : la création du coffre échouait avec « Erreur
interne ». Cause : le keystore d'Android 14 et antérieurs refuse de créer une clé « utilisable seulement
téléphone déverrouillé » quand aucun verrouillage d'écran n'existe. Correction faite, sans rien
affaiblir : l'application affiche « Définissez d'abord un verrouillage d'écran… » et ne crée rien.

- **Recommandation** : en rester là, et exiger un verrouillage d'écran sur toutes les versions d'Android
  (aujourd'hui Android 15 et plus laissent créer le coffre sans verrouillage). Un téléphone sans code
  d'écran n'a de toute façon aucune protection du keystore contre qui le tient en main.
- **Coût** : aucun (données, batterie, vitesse, dépendances). Une personne sans code d'écran doit en
  définir un avant d'utiliser l'application.
- **Pour un attaquant** : l'autre choix (créer une clé sans l'exigence quand il n'y a pas de code d'écran)
  laisserait cette clé utilisable téléphone verrouillé pour toujours, même si un code est défini ensuite.
- **Question 27** : exiger un verrouillage d'écran partout (recommandé), ou seulement là où Android
  l'impose (état actuel), ou accepter un coffre sans cette protection avec un avertissement ?
- **Question 28** : à vérifier sur la tablette puis le Pixel avant de répondre : que devient le coffre
  si le code d'écran est retiré après coup ? D'après la documentation du modèle de menace, le coffre peut
  devenir illisible, sans récupération. Voulez-vous un avertissement à ce sujet à la création du coffre ?

---

- **Question 29** : vous aviez demandé un émulateur API 37. L'image Android 17 de l'émulateur fait
  planter le système pendant les essais (défaut du pilote graphique de l'émulateur, détail dans
  `docs/LOCAL_EMULATOR.md` §6). Le second émulateur est passé à Android 16 (API 36). Acceptez-vous cet
  écart, Android 17 étant essayé sur le Pixel ?

- **Question 30** : la CI échoue parfois parce que Maven Central limite le débit des machines de GitHub
  (HTTP 429). Trois parades : (a) garder les relances manuelles ; (b) accepter aussi l'empreinte du
  fichier servi par le portail Gradle ; (c) un cache de dépendances en CI (écarté jusqu'ici parce qu'il
  repose sur un service de GitHub). Laquelle voulez-vous ?

## Récapitulatif des questions, avec ma réponse proposée

| N° | Question | Ma proposition |
|---|---|---|
| 1 | RT-21 : coder l'éviction et l'augmentation des places ? | Oui |
| 2 | RT-21 : attendre la mesure sur téléphone pour le délai court ? | Oui |
| 3 | Opus : essayer deux autres décodeurs Rust et remplacer si l'un tient ? | Oui |
| 4 | Opus : publier le rapport de bug depuis un compte sans lien ? | À vous seul |
| 5 | RT-14 : détection du retour en arrière | Après les tests sur téléphone |
| 6 | M1 : corriger la perte possible d'un message à la réception ? | Oui, maintenant |
| 7 | Coffre leurre | À vous seul (je penche pour « hors périmètre ») |
| 8 | Voix anonymisée | À vous seul (je penche pour renoncer, à cause des dépendances C++) |
| 9 | Sauvegarde | Option A seule, phrase générée |
| 10 | Ponts Tor | Étape 1 oui ; obfs4 à vous ; Snowflake non |
| 11 | Mixnet | Tor seul |
| 12 | Cœur isolé | Ne pas le faire |
| 13 | Rythme par conversation : le construire ? | Oui, après des émulateurs verts |
| 14 | Rythme par conversation : avertissement | Confirmation et marque permanente |
| 15 | Mode hors réseau | À vous seul (je recommande : pas maintenant) |
| 16 | Invitation multi-relais | Option B, repli proposé |
| 17 | Discret avec un seul relais | Avertissement, pas de blocage |
| 18 | Dépendances | Garder zstd et lzma ; CameraX après les tests |
| 19 | Vérification formelle | Premier modèle avant l'audit, 1-à-1 seulement |
| 20 | Budget mensuel des relais | À vous seul |
| 21 | Moyen de paiement | À vous seul |
| 22 | Pays exclus | À vous seul |
| 23 | Limite du scénario « réinstallation » sur émulateur | Accepter jusqu'aux tests sur téléphone |
| 24 | Dépôt public | À vous seul |
| 25 | Présentations : accepter que celui qui présente puisse s'interposer, détecté seulement par QR | Oui (limite de toute présentation) |
| 26 | Présentations : bandeau tant que le contact n'est pas vérifié | Oui |
| 27 | Téléphone sans verrouillage d'écran : l'exiger partout ? | Oui, partout |
| 28 | Avertir que retirer le code d'écran peut rendre le coffre illisible ? | Oui, après vérification sur appareil |
| 29 | Émulateur Android 17 inutilisable (défaut de l'image de Google) : accepter Android 16 à la place, et Android 17 sur le Pixel ? | Oui |
| 30 | Panne Gradle en CI (Maven Central limite le débit) : cache de dépendances, seconde empreinte, ou relances manuelles ? | Relances manuelles pour l'instant |

## Réponses du propriétaire (enregistrées ; « tout coder en local »)

| Questions | Réponse | Suite donnée |
|---|---|---|
| 1, 2, 3, 5, 6, 9, 13, 14, 17, 18, 19, 23, 25, 26, 27, 28, 29, 30 | D'accord avec la proposition | codé ou appliqué : voir PROGRESS.md, sections « Tout coder en local » |
| 4 | Le propriétaire publiera le rapport de bug lui-même | rien n'est envoyé par l'assistant ; le rapport reste dans `RT20_RAPPORT_BUG_OPUS.md` |
| 7 (coffre leurre), 8 (voix anonymisée) | Hors périmètre pour la première version | aucun code ; études conservées |
| 10 (ponts Tor) | Étape 1 seulement | ponts simples ; ni obfs4 ni Snowflake |
| 11 (mixnet) | Tor seul | aucun code |
| 12 (cœur isolé) | Non | aucun code |
| 15 (mode hors réseau) | Pas maintenant | aucun code |
| 24 | Le dépôt reste public | — |
| 16 (invitation multi-relais) | **Option B** (2026-12-22) : repli proposé à la création, l'invitation ne porte toujours qu'un relais | codé (PROGRESS.md) |
| Étude C5 (mode sans relais) | **On garde les relais.** Pas de mode direct dans la première version ; l'étude reste une option pour plus tard, d'où la règle « transport séparé du cœur » (DECISIONS.md) | aucun code |
| 20, 21, 22 (budget, paiement, pays des relais) | Sans réponse à ce jour | aucun code |
