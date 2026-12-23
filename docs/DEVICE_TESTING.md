# Tests sur téléphone

Tests à faire sur un vrai téléphone Android (GrapheneOS recommandé), **sans ordinateur** : tout se lance
et se lit depuis le téléphone. Ils complètent les tests automatiques (Robolectric, API 36) pour ce qui ne
se simule pas : Doze, verrous de réveil, limites des services de premier plan d'Android 15 à 17,
consommation de batterie et de données.

L'**APK de debug** ajoute un écran « Mesures (debug) » dans les réglages. Il n'existe pas dans l'APK de
release. Il montre des compteurs que le facteur garde **en mémoire uniquement** (jamais dans un fichier,
règle « aucun journal ») et qui disparaissent à l'arrêt du processus.

**Obtenir l'APK de debug depuis le téléphone** : sur GitHub (navigateur du téléphone, compte ayant accès
au dépôt), onglet Actions › dernière exécution verte de « CI » sur `main` › section Artifacts ›
`apk-debug-mesures` (archive zip, gardée 30 jours). Ouvrir l'archive avec le gestionnaire de fichiers,
toucher `app-debug.apk`, autoriser l'installation depuis cette source. L'APK de debug porte un identifiant
distinct (`app.privatemessenger.debug`) : il s'installe à côté de l'application normale, avec son propre
coffre. Chaque exécution de la CI le signe avec une clé de debug différente : pour installer une version
plus récente, désinstaller d'abord l'ancienne (son coffre de test est perdu).

## 1. Facteur : 24 h écran éteint (créneaux continus)

Objectif : vérifier que le type de service de premier plan `remoteMessaging`, l'exemption d'optimisation
de la batterie et le verrou de réveil partiel tiennent le rythme 24 h sur 24 sur Android 15, 16 et 17
(DECISIONS, « Facteur »).

Préparation :
1. Installer l'APK de debug ; créer le compte ; au premier lancement, choisir **Discret** et **accorder
   l'exemption** d'optimisation de la batterie (le bandeau rouge doit disparaître).
2. Avoir au moins un contact établi (deuxième téléphone, ou un ami).
3. Charger le téléphone à 100 %, puis le **débrancher**. Noter l'heure, le pourcentage de batterie et la
   consommation de données de l'application (Réglages Android › Réseau › Utilisation des données).
4. Ouvrir Réglages › Mesures (debug) : noter « Durée » (depuis le démarrage du facteur) et « Créneaux
   exécutés ».

Déroulement :
5. Verrouiller l'application (bouton « Verrouiller »), éteindre l'écran, ne plus toucher le téléphone
   pendant **24 h** (il peut rester sur une table, en Wi-Fi ou en données mobiles).
6. Pendant ce temps, le contact envoie quelques messages à des heures variées et note leurs heures.

Lecture, après 24 h :
7. Déverrouiller l'application : les messages du contact s'affichent tous.
8. Réglages › Mesures (debug) : relever
   - **créneaux exécutés** depuis le point 4 ;
   - **créneaux attendus** (calculés par l'écran : durée × somme des fréquences des files, affichées
     « par heure ») et le pourcentage exécuté ;
   - **écart maximal entre deux créneaux** (attente en cours comprise : un facteur arrêté se voit).
9. Relever le pourcentage de batterie et la consommation de données.

Réussite :
- créneaux exécutés ≥ 90 % des créneaux attendus ;
- plus long écart entre deux créneaux < 30 minutes (avec une conversation en Discret, un écart de
  30 minutes sans aucun créneau a une probabilité négligeable) ;
- le facteur n'a pas été redémarré (« Durée » couvre les 24 h) ;
- aucun message perdu.

À noter dans docs/AUDIT.md (et dans les textes de l'application, qui disent « estimé » jusque-là) :
modèle de téléphone, version d'Android, rythme, nombre de conversations, batterie consommée en 24 h,
données consommées en 24 h. Recommencer en **Équilibré**, et sur Android 15, 16 et 17 si possible.

Échec typique : écart de plusieurs heures → exemption de batterie absente ou retirée par le fabricant
(certaines surcouches tuent les services malgré l'exemption) ; noter le fabricant et la surcouche.

## 2. Preuve de travail : temps de calcul (red team RT-06)

L'écran « Mesures (debug) » calcule des preuves de travail de 20, 21 et 22 bits sur le téléphone et
affiche le temps moyen et maximal pour chaque difficulté (10 essais par difficulté, bouton « Mesurer 20,
21 et 22 bits » ; compter jusqu'à quelques minutes sur un téléphone lent, sans réseau). Il sert à fixer le plafond de difficulté
adaptative accepté par l'application (DECISIONS, RT-06). Lancer la mesure téléphone branché puis
débranché, écran allumé ; noter les six valeurs dans docs/AUDIT.md avec le modèle du téléphone.

## 3. Photos : le bac à sable est vraiment isolé (partie 3, point 1)

Les tests automatiques vérifient le manifeste, le refus de décoder hors d'un processus isolé et la tenue
de l'application quand le bac à sable meurt. L'isolement lui-même est fait par Android : il se constate
sur un téléphone (ou un émulateur), avec `adb`, sur une version **debug**.

1. Recevoir une photo, ouvrir la conversation **sans toucher la photo** :
   `adb shell ps -A | grep privatemessenger` ne montre aucun processus `:medias`.
2. Toucher la photo, puis relancer la commande aussitôt : un processus `app.privatemessenger:medias…`
   apparaît, sous un utilisateur `u0_i…` (identifiant isolé) et non `u0_a…` ; il disparaît après
   l'affichage.
3. Pendant qu'il existe : `adb shell run-as app.privatemessenger ls files` fonctionne (application), mais
   le processus isolé n'a aucun groupe réseau : `adb shell cat /proc/<pid>/status | grep Groups` ne
   contient pas `3003` (inet).
4. Image piégée : envoyer depuis un autre téléphone un fichier `.jpg` tronqué (premiers kilo-octets d'une
   vraie photo). Résultat attendu : « Image illisible. », l'application reste ouverte et déverrouillée.
5. Mort du décodeur : toucher une grande photo et, pendant le décodage,
   `adb shell kill <pid du processus :medias>` (root ou émulateur). Résultat attendu : « Image
   illisible. », l'application reste ouverte ; toucher de nouveau la photo l'affiche.
6. Envoi : choisir une photo prise avec la localisation activée ; sur le téléphone du destinataire,
   « Enregistrer », puis lire le fichier avec un outil EXIF : aucune métadonnée.

À noter dans docs/AUDIT.md : modèle, version d'Android, résultat des six points.

## 4. Messages vocaux (partie 3, point 2)

L'enregistrement (microphone, encodeur Opus du téléphone), la lecture (`AudioTrack`) et le chargement du
décodeur Rust dans le processus isolé ne se vérifient que sur un téléphone. Deux téléphones, Android 10
ou plus.

1. **Permission.** Après une installation neuve, ouvrir une conversation : aucune demande de
   microphone. Toucher 🎤 : la demande apparaît à ce moment seulement.
2. **Indicateur du système.** Pendant l'enregistrement, le point vert du microphone (Android 12+) est
   allumé ; il s'éteint dès « Envoyer », « Abandonner », retour, verrouillage ou passage à une autre
   application. Vérifier chacun des cinq cas.
3. **Envoi et écoute.** Enregistrer 3 s de parole, envoyer. Chez le destinataire : « Message vocal
   (≈ 5 s) » ; toucher : la parole est intelligible, la lecture s'arrête à la fin de la parole.
   **Si « Message vocal illisible » s'affiche pour un message valide**, le décodeur ne se charge pas
   dans le processus isolé sur ce téléphone : noter le modèle et la version d'Android (c'est le point
   que les tests automatiques ne peuvent pas couvrir).
4. **Durée maximale.** Laisser enregistrer plus de cinq minutes : le point vert s'éteint seul à cinq
   minutes ; « Envoyer » envoie cinq minutes.
5. **Permission rendue** (Android 13+). Enregistrer, fermer l'application (la retirer des applications
   récentes), la rouvrir, toucher 🎤 : la permission est redemandée.
6. **Message piégé.** Avec une version debug modifiée ou un second client, envoyer comme message vocal
   le fichier `core/tests/data/decoder-overflow.pmv` (il faisait paniquer l'ancien décodeur) : il est
   joué ou affiché illisible ; l'application reste ouverte dans tous les cas. C'est aussi la première
   exécution du décodeur `ruopus` en arm64 : écouter d'abord un message vocal normal en entier.
7. **Android 9.** Le bouton 🎤 est absent ; un message vocal reçu s'écoute normalement.
8. `adb shell dumpsys package app.privatemessenger | grep -i -A2 "foreground"` : aucun service de type
   microphone.

À noter dans docs/AUDIT.md : modèle, version d'Android, résultat des huit points.

## 5. Vue unique et durée par défaut (partie 3, point 6)

Avec deux téléphones A et B :

1. Sur A, Réglages → « Messages éphémères des nouvelles conversations » → 1 jour. Ajouter B comme
   nouveau contact. Attendu : des deux côtés, la conversation indique « éphémère 1 jour » et une ligne
   « Messages éphémères : 1 jour » apparaît dans l'historique.
2. Sur A, menu de la conversation → « Vue unique : non » (le libellé passe à « oui », un rappel
   s'affiche). Envoyer une photo. Attendu sur A : « Photo à vue unique — envoi sans copie ».
3. Sur B : « toucher pour ouvrir (une seule fois) ». Ouvrir, puis « Fermer (définitif) ». Attendu :
   « déjà ouvert », impossible de rouvrir, y compris après avoir verrouillé et rouvert l'application.
4. Recommencer avec un message vocal : il est joué une seule fois.
5. Envoyer un message contenant une adresse web. Attendu : texte simple, non cliquable, aucun aperçu.

## 6. Groupes (partie 4)

Avec trois téléphones A, B et C, tous contacts de A :

1. Sur A : « Groupes ». Attendu : le texte « Les groupes sont moins discrets… » est affiché. « Créer un
   groupe », donner un nom au groupe et un nom montré aux membres. Attendu : A est seul membre,
   « administrateur · vous » ; aucun bouton « Ajouter ».
2. Sur B, dans la conversation avec A : menu ⋮ → « Autoriser à m'ajouter à un groupe », choisir un nom.
   Après la relève de A : « Un contact accepte d'être ajouté à vos groupes », puis « Ajouter B » dans le
   groupe. L'ajouter. Après la relève de B : « Vous avez été ajouté à un groupe ».
3. Même chose avec C. Écrire depuis chaque téléphone. Attendu : chaque message arrive aux deux autres
   avec le nom choisi par son auteur ; B et C n'ont ni « Ajouter » ni « Retirer ».
4. Sur A : « Retirer » C. Attendu sur C après relève : « Vous ne faites plus partie d'un groupe », le
   groupe et ses messages ont disparu ; les messages suivants de A et B n'y arrivent plus.
5. Sur B : menu ⋮ → « Quitter le groupe ». Attendu : confirmation, puis le groupe et ses messages
   disparaissent de B, y compris après verrouillage et réouverture.
6. Verrouiller puis rouvrir A : l'historique du groupe est toujours là.
7. Photo de groupe : sur A, menu ⋮ → « Envoyer une photo », choisir une photo prise avec le téléphone, puis
   **verrouiller A**. Attendu : le texte « Envoi étalé sur une heure environ » sous la photo ; elle arrive
   sur B et C entre 30 minutes et 2 heures plus tard, A toujours verrouillé. Noter l'heure. Envoyer un
   texte pendant ce temps : il arrive avant la photo, et la photo arrive quand même.
8. Vocal de groupe : enregistrer. Attendu : « 90 secondes au plus » ; laissé seul, l'enregistrement
   s'arrête et l'indicateur de microphone d'Android s'éteint.
9. Vue unique puis « Mes messages ici : éphémères, 5 min » : même attendu qu'à deux (§5). Le réglage ne
   change rien pour les messages de B et C.

## 7. Clavier tiers et services d'accessibilité (partie 5)

Ces avertissements ne sont vérifiés ici que par simulation (Robolectric). Sur un téléphone :

1. Avec le clavier d'origine et aucun service d'accessibilité actif : aucun avertissement rouge sur
   l'écran verrouillé ni sur la liste des contacts.
2. Installer un clavier depuis un magasin d'applications, le choisir comme clavier actif, revenir dans
   l'application. Attendu : « Votre clavier vient d'une application installée : … » avec le nom du
   clavier, sur l'écran verrouillé (sans bouton) et sur la liste des contacts (avec « J'ai compris, ne
   plus afficher »).
3. Appuyer sur « J'ai compris ». Attendu : l'avertissement disparaît de la liste des contacts, y compris
   après verrouillage puis déverrouillage ; il reste affiché sur l'écran verrouillé.
4. Activer un service d'accessibilité (TalkBack, par exemple), revenir dans l'application. Attendu :
   « Service d'accessibilité actif : … » apparaît, et l'avertissement « clavier » revient avec lui.
5. Remettre le clavier d'origine et désactiver le service. Attendu : plus aucun avertissement.
6. À noter si le clavier d'origine du téléphone est signalé à tort, ou si un clavier installé ne l'est
   pas (avec la marque, le modèle et la version d'Android).

## 8. Lecteur d'écran, taille de police, anglais (partie 5)

Les cinq vérifications de `docs/ACCESSIBILITY.md`, « À vérifier sur un téléphone ». Résultat à noter
ici (marque, modèle, version d'Android, ce qui marche, ce qui ne marche pas).

Résultat : non fait.

## 9. Verrouillage d'écran retiré après la création du coffre (suite du plan, A5)

But : savoir ce qu'Android fait de la clé du keystore (`setUnlockedDeviceRequired`) quand le verrouillage
d'écran est retiré. À faire sur la tablette puis sur le Pixel, avec un coffre d'essai.

1. Créer un coffre (verrouillage d'écran défini), envoyer un message, verrouiller l'application.
2. Retirer le verrouillage d'écran dans les réglages du téléphone. Ouvrir l'application : attendu, le
   message « Le verrouillage d'écran du téléphone a été retiré… », rien n'est effacé.
3. Redéfinir un verrouillage d'écran. Ouvrir l'application avec la phrase de passe.
   - Le coffre s'ouvre : noter « clé conservée » avec la version d'Android.
   - « Clé de l'appareil indisponible » : noter « clé détruite » ; le coffre est perdu, comme l'écran de
     création l'annonce.
4. Reporter le résultat dans `docs/THREAT_MODEL.md` (secret d'appareil).

## 10. Verrouillage d'urgence (tout coder en local, B2)

À faire sur la tablette puis sur le Pixel, application déverrouillée avec au moins un contact.

1. **Geste.** Dans une conversation, appuyer cinq fois vite (en moins de 2,5 s) sur « volume bas ». Attendu : l'application
   se ferme et disparaît des applications récentes. `adb shell pidof app.privatemessenger` ne rend plus
   que le processus `:facteur` (vérifier avec `adb shell ps -A | grep privatemessenger`).
2. **Rien d'effacé.** Rouvrir : la phrase de passe est demandée, les contacts et messages sont là.
3. **Notification.** Application déverrouillée en arrière-plan : déplier la notification permanente,
   toucher « Verrouiller maintenant ». Même résultat. Application déjà verrouillée : rien de visible.
4. **Mémoire** (appareil de test rooté ou build debug) : avant le geste, noter le PID du processus
   principal ; après, vérifier que ce PID n'existe plus. C'est la seule preuve que les clés ont quitté
   la mémoire : un processus mort n'a plus de pages. Ne pas conclure d'un simple retour à l'écran de
   phrase de passe.
5. **Faux déclenchements.** Baisser le volume normalement (appuis espacés, appui long) pendant l'écoute
   d'un message vocal : aucun verrouillage.
6. **Facteur.** Après le geste, envoyer un message depuis l'autre téléphone, attendre un créneau,
   rouvrir : le message arrive (le facteur a continué).

## 11. Rythme par conversation (tout coder en local, B3)

Deux téléphones A et B, tous deux en Discret, application ouverte des deux côtés.

1. A met la conversation avec B en Rapide (menu ⋮, confirmation). Attendu : marque « Rapide · moins
   discret » dans l'en-tête et dans la liste ; rien ne change chez B.
2. A écrit à B. Attendu : le message part tout de suite (coche d'envoi en quelques secondes, selon Tor) ;
   B le reçoit à sa prochaine relève (2 min 30 en moyenne, B étant en Discret).
3. B met aussi la conversation en Rapide. Attendu : échange dans les deux sens en moins d'une minute.
4. A écrit à un troisième contact resté en Discret. Attendu : départ au créneau (5 min en moyenne).
5. A revient au rythme général. Attendu : la marque disparaît, les envois reprennent le rythme Discret.
6. Laisser tourner 24 h avec une conversation en Rapide : noter la batterie consommée et la comparer à
   24 h tout en Discret (aucune mesure n'existe encore).
7. Redémarrer le téléphone : la marque et le rythme de la conversation sont conservés.

## 12. Présentations de contacts (tout coder en local, B1)

Trois téléphones : A (connaît B et C, tous deux nommés), B, C.

1. A ouvre la conversation avec B, menu ⋮, « Présenter à un autre contact… », choisit C. Attendu :
   explication affichée avant le choix ; message « Présentation proposée ».
2. B et C relèvent. Attendu : chacun voit « A vous propose d'entrer en contact avec … » et
   l'avertissement rouge ; rien d'autre ne se passe tant qu'ils ne touchent rien.
3. B accepte, C accepte. A relève : « B et C ont accepté tous les deux », bouton « Transmettre ».
4. A transmet. C relève : bouton « Terminer la mise en relation ». C le touche.
5. Après deux ou trois relèves de chaque côté, B et C ont une conversation. Attendu des deux côtés :
   « présenté par A, non vérifié » dans la liste, bandeau rouge dans la conversation.
6. B et C s'écrivent ; A ne reçoit rien.
7. B et C comparent leur QR (écran du numéro de sécurité). Attendu : vérifié, le bandeau disparaît.
8. Refaire avec un refus de C : A reste sur « en attente », rien n'arrive chez B ; la présentation
   disparaît au bout de 24 h.
9. Durées à noter : en Discret, chaque étape attend un créneau (5 min en moyenne) et une relève.

## 13. Sauvegarde chiffrée manuelle (tout coder en local, B4)

Jamais exécuté sur appareil. À vérifier :

1. Réglages : la section « Sauvegarde » n'offre aucun bouton tant que l'interrupteur n'est pas actionné ;
   il revient à « désactivé » quand on quitte l'écran.
2. Export texte seul puis avec pièces jointes : durée (Argon2id 128 Mio, 3 passes) sur un téléphone
   modeste ; pas d'arrêt pour manque de mémoire ; les six mots s'affichent, capture d'écran impossible.
3. « Enregistrer le fichier… » ouvre le sélecteur du système ; le fichier écrit a la taille d'un palier ;
   annuler le sélecteur laisse la phrase affichée ; « Abandonner » l'efface.
4. Restauration sur une installation neuve : mauvais mots → message clair ; bons mots → archives
   listées, lisibles, sans champ de saisie ; effacement après confirmation.
5. Fichier de 32 Mio (beaucoup de pièces jointes) : export et restauration sans arrêt de l'application.
6. Verrouillage d'urgence ou automatique pendant l'affichage des six mots : ils disparaissent.

## 14. Ponts Tor simples (tout coder en local, B5)

Jamais exécuté sur appareil, et **jamais connecté à un vrai pont**. À vérifier, avec un pont simple
(« vanilla ») obtenu auprès du projet Tor ou tenu par vous :

1. Réglages → « Ponts Tor » : coller la ligne, « Utiliser ces ponts » ; l'écran affiche « Ponts en
   service : 1 », puis « connexion à Tor… » jusqu'au redémarrage de Tor ; un message part et arrive.
2. Capture réseau (ordinateur en point d'accès) : aucune connexion vers une adresse de la liste publique
   des relais Tor ; uniquement vers l'adresse du pont.
3. Pont inexistant (adresse injoignable) : Tor ne démarre pas, **aucune** connexion directe n'apparaît
   dans la capture ; « Retirer les ponts » rétablit la connexion ordinaire.
4. Redémarrage du téléphone avec des ponts enregistrés : la première connexion passe déjà par le pont.
5. Ligne obfs4 collée : refus avec message clair, rien ne change.

## 15. Ancienne copie du coffre (tout coder en local, B6)

Jamais exécuté sur appareil : la logique est testée avec un keystore simulé. Sur un téléphone (noter
modèle, version d'Android, StrongBox ou TEE) ; les étapes 3 à 5 demandent un accès au stockage privé de
l'application (appareil de test débogable ou rooté) :

1. Créer un compte, ouvrir, verrouiller, rouvrir plusieurs fois : aucun avertissement. Mesurer le temps
   ajouté à la première ouverture du jour (création d'une clé ; StrongBox peut prendre plusieurs
   secondes).
2. Supprimer un contact, verrouiller, rouvrir : aucun avertissement.
3. Copier `no_backup/vault/` ; supprimer un contact ; verrouiller ; remettre la copie ; rouvrir :
   la fenêtre « Ce coffre n'est pas le plus récent » (« ancienne copie ») apparaît ; « Verrouiller »
   referme ; à la réouverture, « Continuer avec ce coffre » : le contact supprimé est revenu, et
   l'avertissement ne revient pas aux ouvertures suivantes.
4. Même essai en copiant et remettant aussi `no_backup/vault_epoch` : la fenêtre apparaît avec le texte
   « ne retrouve plus la trace » (la clé de l'ancienne époque a été détruite). **Si aucune fenêtre
   n'apparaît, la clé n'a pas été détruite par ce keystore : à signaler.**
5. Supprimer seulement `no_backup/vault_epoch` : même fenêtre.
6. Mise à jour du système, redémarrage, changement de code d'écran : aucun avertissement injustifié
   (un avertissement à chaque ouverture signifierait que ce keystore refuse ou perd les clés d'époque).
7. Coffre créé par une version d'avant B6, puis mise à jour de l'application : aucune fenêtre à la
   première ouverture.

## 16. Files recréées une à une (relecture indépendante, M7)

Deux relais de test dans la liste, au moins trois contacts et un groupe.

1. Réglages, « Renouveler toutes mes files ». Attendu : le message annonce des files **à remplacer** et le
   déverrouillage suivant ; les conversations continuent normalement.
2. Verrouiller, attendre une heure, écran éteint. Sur le relais de test (journal de test activé), relever
   l'heure de chaque création de file de ce téléphone : elles sont **réparties**, jamais groupées dans la
   même minute, et sur l'autre relais que l'ancienne file.
3. Déverrouiller, attendre un créneau chez chaque contact, puis écrire dans les deux sens et dans le
   groupe : tout arrive, une seule fois.
4. File disparue : arrêter un relais de test, effacer son état, le relancer. À la relève suivante,
   l'application affiche qu'une file est en cours de création. Après un créneau de création et un
   déverrouillage, le contact peut de nouveau écrire.

## 17. Notifier les conversations en Rapide (B3, option)

1. Rythme général Discret, une conversation en Rapide, option **désactivée**, application verrouillée :
   un message de ce contact ne fait apparaître aucune notification.
2. Activer l'option, verrouiller, renvoyer un message : « Nouveau message possible » apparaît en une minute
   environ, sans nom ni contenu, y compris sur l'écran verrouillé.
3. Un message d'un contact au rythme Discret : aucune notification.
4. Redémarrer le téléphone sans ouvrir l'application : le réglage est toujours respecté.

## 18. Invitation : autre relais proposé (question 16, option B)

1. Deux relais dans la liste ; arrêter celui des invitations. « Inviter » : après l'échec, l'application
   propose le second relais. « Annuler » : rien n'est créé. Recommencer, accepter : l'invitation s'affiche.
2. Vérifier dans les réglages que le relais habituel n'a pas changé, et que le contact invité aboutit.
3. Mode avion : chaque relais de la liste est proposé une fois, puis l'erreur s'affiche.

## 21. Bluetooth sans Internet (partie 2, module 5)

Deux téléphones Android 12 ou plus, contact vérifié des deux côtés. **Jamais essayé** : à faire avant toute activation.
(Le § 20, mode direct, est sur la branche `claude/mod-direct`.)

1. Proposer sur A, accepter sur B, avec Internet. Aucune permission n'est encore demandée.
2. Mode avion sur les deux, Bluetooth rallumé à la main. Écrire un message de chaque côté, puis « Échanger maintenant »
   sur les deux. Noter la durée ; les deux messages s'affichent ; la ligne rouge disparaît.
3. Remettre Internet : aucun message en double.
4. Lancer sur A seulement : arrêt au bout de cinq minutes. Relancer, puis quitter la conversation, verrouiller, éteindre
   l'écran : `adb shell dumpsys bluetooth_manager` ne montre plus d'annonce, `adb shell ps -A | grep radio` rien.
5. Capter avec nRF Connect ou un récepteur nRF52840 (Wireshark) : l'annonce ne contient qu'un UUID de 128 bits, sans nom.
   **Noter l'adresse radio à chaque nouvelle fenêtre de deux minutes : elle doit changer en même temps que l'UUID.**
   Si elle ne change pas, le module ne doit pas être intégré tel quel.
6. Refaire la capture un autre jour : rien de commun. Vérifier la liste des appareils appairés : rien d'ajouté.
7. Heure décalée de cinq minutes sur B : échec propre, message d'explication.
8. Portée réelle, en intérieur et en extérieur.
