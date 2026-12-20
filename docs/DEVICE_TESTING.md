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
