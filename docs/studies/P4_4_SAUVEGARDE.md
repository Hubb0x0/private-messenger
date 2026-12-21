# Étude partie 4, point 4 — Export manuel de sauvegarde chiffrée (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit.

## Ce que demande CLAUDE.md (§5.6)

« Export de sauvegarde chiffrée **manuel**, désactivé par défaut. » Aucune sauvegarde automatique, aucun
nuage : c'est l'utilisateur qui déclenche l'export et choisit où va le fichier.

## Le problème de fond : restaurer une vieille copie des sessions

Le coffre contient l'état des sessions libsignal (les « cliquets »). Une sauvegarde faite lundi et
restaurée vendredi ramène les cliquets de lundi, alors que le téléphone d'origine a continué d'avancer.
Deux conséquences :

1. **Messages perdus sans le dire** : les contacts ont déjà vu les numéros de message que le téléphone
   restauré va réutiliser ; ils les rejettent comme doublons, jusqu'au prochain tour complet du cliquet.
2. **Réutilisation de clés de message** : le téléphone restauré chiffre un nouveau texte avec une clé
   qui a déjà servi pour un autre texte. C'est un mauvais usage de la cryptographie, que libsignal ne
   prévoit pas, et c'est le même défaut que RT-11 (corrigé pour les arrêts brutaux).

Une sauvegarde « copie intégrale du coffre », la plus simple à écrire, est donc à écarter telle quelle.

## Trois options

| | A. Historique et carnet seulement | B. Complète, avec nouvelles sessions à la restauration | C. Copie intégrale |
|---|---|---|---|
| Contenu | messages, noms des contacts, réglages ; **aucune clé** | tout, plus un marqueur « restauré » | tout |
| Après restauration | historique lisible ; il faut **réinviter chaque contact** | les conversations reprennent seules | reprennent, avec les deux défauts ci-dessus |
| Protocole | inchangé | **un nouveau message** : « voici un nouveau lot de pré-clés, signé par ma clé d'identité » ; le contact ouvre une session neuve | inchangé |
| Qui vole la sauvegarde et sa phrase | lit l'historique | lit l'historique **et peut se faire passer pour l'utilisateur** auprès de ses contacts, sans alerte | idem B |
| Travail | faible | élevé ; touche la poignée de main, donc à faire relire par l'audit externe | faible |
| Avis | **recommandée en premier** | possible ensuite, si le propriétaire accepte le risque d'usurpation | **écartée** |

Dans l'option B, le numéro de sécurité ne change pas (même clé d'identité) : les contacts ne voient rien.
C'est confortable, et c'est exactement ce qui la rend dangereuse si la sauvegarde fuit. Variante plus
prudente : à la restauration, une **nouvelle** clé d'identité est créée, les contacts voient l'alerte de
changement de clé et doivent revérifier. Plus sûr, moins confortable.

## Forme du fichier (commune aux options A et B)

- **Phrase de sauvegarde distincte** de la phrase du coffre, **générée par l'application** (6 mots tirés
  au hasard, environ 77 bits), affichée une fois, à recopier sur papier. Raison : le fichier quitte le
  téléphone, il n'est donc plus protégé par le keystore matériel ; une phrase choisie par un humain serait
  devinable hors ligne.
- Dérivation Argon2id avec des paramètres forts (mémoire élevée, sel neuf), puis chiffrement authentifié
  par blocs de taille fixe avec une bibliothèque RustCrypto déjà auditée (règle 1 : rien de maison).
  Choix précis de la primitive et dépendance éventuelle : à inscrire dans DECISIONS.md, avec
  `cargo deny` / `cargo audit` (règle 7).
- Taille arrondie à des paliers (le fichier ne révèle pas le volume exact).
- Le fichier ne contient ni adresses de relais en clair, ni rien de lisible sans la phrase.
- Lecture stricte et bornée à la restauration, cible de fuzzing dédiée (nouveau parseur).

## Parcours dans l'application

- Réglages → « Sauvegarde » : **désactivé par défaut**. L'activer affiche un écran d'explication : ce
  que contient le fichier, que quiconque a le fichier et les 6 mots lit tout, que le fichier ne se met
  pas à jour seul, où il vaut mieux ne pas le mettre (messagerie, nuage).
- « Exporter maintenant » : phrase du coffre redemandée, 6 mots affichés, puis le sélecteur de fichiers
  du système (l'application n'obtient aucune permission de stockage).
- Restauration : seulement au premier lancement (application vide). On choisit le fichier, on tape les
  6 mots, on choisit une nouvelle phrase de coffre.
- Les médias à vue unique non ouverts et les messages éphémères expirés ne sont pas exportés ; les
  éphémères encore en vie gardent leur échéance.
- Aucun message réseau ne peut déclencher un export (règle A4) ; aucun export programmé.

## Ce qui dépend du propriétaire

1. Option A seule, A puis B, ou rien pour l'instant ?
2. Si B : même clé d'identité (silencieux, risque d'usurpation) ou nouvelle clé (alerte chez les
   contacts) ?
3. Phrase de sauvegarde générée (recommandé) ou choisie par l'utilisateur ?
4. Les messages éphémères encore en vie entrent-ils dans la sauvegarde (proposé : oui, avec leur
   échéance) ou jamais ?

## Suite : codé (tout coder en local, B4)

Décision du propriétaire : **option A, phrase générée, désactivée par défaut**. Codé dans
`core/src/backup.rs`, les liaisons et l'application ; voir FEATURES, PROTOCOL §12 bis, THREAT_MODEL.

Écarts par rapport à cette étude, pris seul et **à confirmer** :

| Étude | Codé | Raison |
|---|---|---|
| Éphémères encore en vie exportés avec leur échéance | **jamais exportés** | un fichier hors du coffre ne se purge pas : l'échéance n'y serait pas tenue |
| Restauration seulement au premier lancement | à tout moment, en **archives en lecture seule** | rien n'est remplacé ni fusionné ; pas d'écran de premier lancement en plus |
| Phrase du coffre redemandée avant l'export | **non** | l'application n'a pas de vérification de la phrase hors ouverture du coffre ; à ajouter si souhaité |
| Réglages dans la sauvegarde | **non** | ils contiennent des adresses de relais ; l'étude dit aussi « aucune adresse de relais » |
| Groupes | **non** (non tranché par l'étude) | historique de groupe sans le groupe : à décider |
| Mise en garde « pas dans un nuage ni une messagerie » à l'écran | **pas encore** | texte à ajouter |
