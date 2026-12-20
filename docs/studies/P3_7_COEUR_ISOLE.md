# Étude partie 3, point 7 — Cœur et coffre dans un processus isolé (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit.

## Ce qu'est un processus isolé Android

Un service `android:isolatedProcess="true"` tourne sous un identifiant jetable, sans aucune permission :
pas de réseau, pas d'ouverture de fichier par son chemin, presque aucun service du système — **y compris
le keystore matériel**. Il ne communique que par Binder ; on peut lui passer des descripteurs de fichier
et de la mémoire partagée. Il peut charger une bibliothèque native de l'APK (c'est ainsi que Chrome isole
ses moteurs de rendu).

## Faisabilité pour le cœur

| Besoin du cœur | Dans un processus isolé |
|---|---|
| Base SQLCipher | SQLite travaille par **chemins** (base, journal, fichiers temporaires). Par descripteurs seuls, il faut écrire une couche de fichiers sur mesure en C ou en Rust non sûr : du code nouveau et délicat, exactement là où sont les clés |
| Secret d'appareil (keystore) | inaccessible : le processus principal devrait le déballer et le transmettre — il le voit donc toujours |
| Phrase de passe | saisie dans l'interface, donc vue par le processus principal de toute façon |
| Réseau | aucun : déjà le cas (seul le facteur parle à Tor) |
| Interface | chaque appel UniFFI deviendrait un aller-retour Binder ; messages et pièces jointes déchiffrés repassent de toute façon dans le processus principal pour être affichés |

## Gain réel

- **Protéger le reste contre le cœur** : sans intérêt, les secrets sont *dans* le cœur. Un cœur compromis
  garde un canal de sortie légitime (les blobs qu'il remet au facteur).
- **Protéger le cœur contre l'interface** : l'interface détient déjà la phrase de passe, le secret
  d'appareil et tout ce qui s'affiche. La compromettre revient à tout obtenir, cœur isolé ou non.
- Ce que l'isolement apporte vraiment — confiner l'analyse de **données hostiles** — est obtenu à bien
  moindre coût en isolant les analyseurs risqués, pas le coffre : images et son (points 1 et 2 de cette
  partie). Les données réseau, elles, sont analysées en Rust sûr, borné et fuzzé.

## Coût

Élevé : couche de fichiers sur mesure pour SQLCipher, protocole Binder pour toute l'API (une
cinquantaine de fonctions), deux processus à synchroniser au verrouillage, tests sur appareil uniquement, risque de
régression sur les effacements mémoire (règle B6).

## Avis

**Ne pas le faire.** Coût élevé, gain faible, et du code non sûr ajouté au pire endroit. À la place :

1. isoler tout analyseur de données hostiles hors du processus principal — fait pour les images et le
   son ; **je propose d'y ajouter le décodage des QR codes** (aujourd'hui dans le processus principal) ;
2. inscrire la question dans `docs/EXTERNAL_AUDIT.md` : « le découpage en processus (principal sans
   réseau, facteur sans coffre, médias isolés) est-il suffisant ; un cœur isolé vaudrait-il son coût ? » ;
3. réévaluer si Android offre un jour un accès au keystore et aux fichiers pour les services isolés
   (un service natif sans machine virtuelle, `FLAG_NATIVE_SERVICE`, arrive avec l'API 37).

## Décisions demandées

1. Accord pour ne pas isoler le cœur et poser la question à l'audit externe ?
2. Accord pour déplacer le décodage des QR codes dans le processus isolé des médias ?
