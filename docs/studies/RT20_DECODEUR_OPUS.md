# [ÉTUDE] Décodeur Opus des messages vocaux : garder, remplacer ou passer à libopus ?

Faits relevés le 20 décembre 2026 (crates.io, GitHub, base NVD). Rien n'a été modifié dans le dépôt.

## 1. En deux phrases

Notre décodeur actuel (`opus-decoder` 0.1.1) n'est plus entretenu en pratique : la panique que notre
fuzzing a trouvée (RT-20) est connue de son auteur depuis avril 2026, trois personnes ont proposé un
correctif ou un signalement, rien n'a été fusionné ni publié. Le confinement que nous avons mis en place
tient toujours ; la question est de savoir par quoi remplacer ce décodeur, et quand.

## 2. Ce que nous avons revérifié chez nous

- La panique se reproduit avec **un seul paquet de 40 octets** donné à un décodeur neuf (mono, 16 kHz ou
  48 kHz) : `celt/vq.rs`, ligne 118, « attempt to shift left with overflow ». Le paquet vient de
  `core/tests/data/decoder-overflow.pmv` (paquet n° 86 sur 116, le seul modifié par le fuzzing).
- **Nouveau constat.** Le code publié de `opus-decoder` 0.1.1 contient des restes de débogage qui
  **essaient d'ouvrir un fichier journal** à un chemin fixe de la machine de l'auteur
  (`/Users/tadeusz/…/debug-bea564.log`). Vérifié ici avec `strace` : 2 tentatives pour ce paquet, aucune
  pour un vocal normal (nos vocaux sont en mode SILK ; ce code est dans la partie CELT, qu'un paquet
  hostile peut choisir). Sur Android le chemin n'existe pas et le processus isolé ne peut rien écrire :
  aucun effet concret, mais c'est un signe net de qualité insuffisante. Déjà signalé à l'auteur (ticket
  n° 8, octobre 2026, sans correction).

## 3. Tableau comparatif

| Option | Première publication | Dernière version | Téléchargements | Auteurs | Code `unsafe` | Dépendances | Licence |
|---|---|---|---|---|---|---|---|
| `opus-decoder` (actuel) | 12 mars 2026 | 0.1.1, 12 mars 2026 (aucune depuis) | 340 000 | 1 | aucun (interdit) | `thiserror` | MIT ou Apache-2.0 |
| `ruopus` | 29 juin 2026 | 0.2.0, 15 déc. 2026 | 28 000 | 1 | quelques boucles d'accélération, côté encodeur d'après sa documentation | aucune obligatoire | MIT |
| `rusty-opus` | 29 juil. 2026 | 1.2.1, 23 nov. 2026 | 249 000 | 3 personnes, 1 organisation | 74 fonctions et 113 blocs d'accélération, y compris pour arm64 | aucune | BSD-3 |
| `opus-rs` (restsend) | 28 fév. 2026 | 0.1.42, 10 nov. 2026 | 356 000 | 10 contributeurs | aucun (interdit) d'après son README | aucune obligatoire | BSD-3 |
| `opus-native` | 2021 (GitHub seulement) | jamais publié sur crates.io | — | 1 | non vérifié | — | non vérifié |
| `unsafe-libopus` | 13 fév. 2023 | 0.1.3, 21 nov. 2024 | 259 000 | 1 | tout le code (traduction automatique du C) | 3 petites | BSD-3 |
| Symphonia | 2020 | 0.6.1, 13 août 2026 | 27,8 millions | équipe | — | — | MPL-2.0 |
| libopus (C) par `opus` → `opusic-sys` | 2016 / 2018 | `opus` 0.4.0 (août 2026), `opusic-sys` 0.7.9 (nov. 2026), libopus 1.6.1 | 5,5 et 4,1 millions | Xiph/Mozilla/Google pour le C | tout (C) | compilateur C, CMake, NDK | BSD-3 (C), MIT/Apache (liaison) |

Compléments, option par option :

- **`opus-decoder`** : annonce la réussite des 12 vecteurs d'essai de la RFC 8251 ; son README dit
  lui-même « pas encore de fuzzing ». Dépôt : dernier changement le 11 juillet 2026, 11 étoiles,
  5 tickets ouverts, aucun ticket fermé, 4 propositions de correctif en attente. La panique RT-20 y
  figure trois fois : proposition n° 1 (avril), proposition n° 6 (octobre), ticket n° 9 (décembre).
  **Il n'existe aucune version supérieure à 0.1.1.**
- **`ruopus`** : encodeur et décodeur. Annonce les 12 vecteurs RFC 8251, des vérifications Miri, et son
  journal des versions mentionne du fuzzing ; la version 0.1.2 a corrigé des paniques du décodeur sur
  paquets corrompus, qualifiées par l'auteur de « surface de déni de service » : l'auteur traite donc
  ce sujet. Aucun ticket, 4 étoiles : très peu d'utilisateurs visibles. Très actif (version il y a
  cinq jours).
- **`rusty-opus`** : dérivé de `opus-rs`. Annonce conformité bit à bit, fuzzing de toutes les entrées,
  Miri, modèle de menace, politique de sécurité, « un paquet invalide est une erreur, jamais une
  panique ». Mais le décodage sur arm64 passe par des routines `unsafe` (NEON) : contraire à notre
  priorité, sauf réglage à l'exécution. Communication très promotionnelle ; 1 ticket ouvert.
- **`opus-rs` (restsend)** : traduction de libopus 1.6.1, testée bit à bit contre lui d'après son
  README, qui porte aussi un avertissement « généré par IA ». 62 étoiles, 2 tickets ouverts, 40 versions
  en neuf mois (rythme rapide, donc mises à jour à relire souvent).
- **`opus-native`** : le nom n'existe pas sur crates.io. Le dépôt GitHub du même nom n'a pas bougé depuis
  août 2022. À écarter.
- **`unsafe-libopus`** : libopus 1.3.1 (2019) traduit mot à mot ; garde donc les faiblesses du C sans
  ses correctifs récents ni son fuzzing continu. Plus de changement depuis novembre 2024. À écarter.
- **Symphonia** : son tableau officiel marque Opus « - » (pas d'état) et le crate annoncé
  `symphonia-codec-opus` n'existe pas sur crates.io. Pas de décodeur Opus utilisable ; l'adaptateur
  proposé (`symphonia-adapter-libopus`) n'est que libopus en C.
- **libopus (C)** : le décodeur de référence, fuzzé en continu par OSS-Fuzz (trois moteurs, détecteurs
  mémoire). Dans la base NVD, deux failles lui sont attribuées en propre : CVE-2013-0899 (lecture hors
  limites, avant la version 1.0.2) et CVE-2017-0381 (fuite de données, Android). Les autres failles
  « Opus » récentes (PJSIP 2025 et 2026, FreeRDP 2026) sont dans les logiciels qui l'appellent mal, pas
  dans libopus. `audiopus_sys` n'a plus de version depuis 2021 ; `opus` 0.4.0 s'appuie sur `opusic-sys`.

## 4. Ce que chaque option change pour un attaquant

Rappel : l'attaquant est un contact accepté qui envoie un vocal piégé ; la victime le touche. Le décodeur
tourne dans un processus isolé jetable, sans réseau ni accès au coffre.

- **Rust sans `unsafe`** (`opus-decoder`, `opus-rs`, en pratique `ruopus`) : le pire cas est une panique.
  Le processus jetable s'arrête, l'application affiche « Message vocal illisible ». L'attaquant ne
  gagne rien d'autre que rendre illisible son propre message.
- **Rust avec `unsafe` d'accélération** (`rusty-opus`) : même chose tant que ces routines sont justes ;
  si l'une est fausse, on retombe dans le cas du C.
- **C** (libopus, ou sa traduction `unsafe-libopus`) : une faille de mémoire devient possible, donc de
  l'exécution de code **dans le bac à sable**. Elle n'atteint ni le coffre ni le réseau, mais l'attaquant
  y contrôlerait le son rendu et pourrait tenter d'en sortir en attaquant le système. Très peu probable
  avec libopus (deux failles en treize ans, fuzzing continu), mais c'est précisément la classe de
  risque que le projet cherche à supprimer.

Dans tous les cas le confinement reste nécessaire : aucun de ces décodeurs ne justifie de l'enlever.

## 5. Coûts

- **Licences** : toutes compatibles avec AGPL-3.0 (MIT, Apache-2.0, BSD-3, MPL-2.0).
- **Build reproductible** : les options Rust ne changent rien à la chaîne actuelle. libopus ajoute un
  compilateur C, CMake et le NDK dans le build arm64 : faisable, mais c'est une chaîne de plus à figer
  et à vérifier à chaque version.
- **Taille de l'APK** : non mesurée (interdiction de compiler pendant cette étude). Ordre de grandeur
  attendu : quelques centaines de kilo-octets dans tous les cas ; à mesurer avant décision.
- **Maintenance** : `opus-decoder` ne coûte rien mais ne sera probablement jamais corrigé. `ruopus` et
  `opus-rs` bougent vite : chaque montée de version demande une relecture et un nouveau fuzzing.
  libopus bouge lentement et ses correctifs sont suivis par toute l'industrie.
- **Fonctionnel** : nous n'avons besoin que du décodage mono voix. Toutes les options le couvrent.

## 6. Recommandation

1. **Ne pas passer à libopus (C).** Le défaut actuel est un message illisible dans un processus jetable ;
   le C échangerait ce désagrément contre un risque, faible mais plus grave, et alourdirait le build.
2. **Garder `opus-decoder` =0.1.1 confiné pour l'instant** : le confinement fait son travail, RT-20 reste
   une gêne de faible gravité. Mais ne plus compter sur une correction de l'auteur.
3. **Préparer son remplacement par un autre décodeur Rust.** Les deux candidats sérieux sont `ruopus`
   (décodeur seul, sans dépendance) et `opus-rs`. Aucun n'est mûr au sens habituel (moins d'un an,
   peu d'utilisateurs) : la seule preuve qui vaille est la nôtre. Proposition : faire tourner notre
   cible de fuzzing `voice_decode`, arithmétique vérifiée, une heure sur chacun, et vérifier le son rendu
   sur `tone-440hz.pmv`. Celui qui tient remplace `opus-decoder` ; si aucun ne tient, on reste comme
   aujourd'hui. `rusty-opus` n'est retenu qu'en dernier recours à cause de son `unsafe` sur arm64.
4. **Rapport de bug** : le défaut est déjà signalé trois fois sans réponse. Un nouveau ticket serait un
   doublon ; notre apport utile est le paquet minimal de 40 octets en mono, à ajouter en commentaire du
   ticket n° 9. Le texte est prêt (`docs/studies/RT20_RAPPORT_BUG_OPUS.md`), rien n'a été envoyé.

## 7. Questions pour le propriétaire

- **Question principale.** Autorisez-vous l'essai décrit au point 3 (ajout temporaire de `ruopus` et de
  `opus-rs` dans le seul banc de fuzzing, sans toucher à l'application), avec remplacement de
  `opus-decoder` par le gagnant s'il passe une heure de fuzzing sans panique, `cargo deny` et
  `cargo audit` ? Ou préférez-vous rester sur `opus-decoder` confiné tant qu'il n'y a pas d'incident ?
- **Question annexe.** Acceptez-vous que le rapport soit publié en commentaire du ticket n° 9 du dépôt de
  `opus-decoder`, depuis un compte sans lien avec le projet ? (Il ne cite ni le projet ni vous.)

## 8. Ce qui n'a pas pu être vérifié

- Les qualités annoncées par `ruopus`, `rusty-opus` et `opus-rs` (conformité, fuzzing, absence de
  panique) sont leurs propres déclarations ; aucun n'a encore été essayé avec notre fuzzing.
- L'absence d'`unsafe` de `opus-rs` est lue dans le README de sa branche principale, pas dans le code
  de la version 0.1.42 publiée ; pour `ruopus`, l'absence d'`unsafe` côté décodeur sur arm64 est
  déduite de sa documentation.
- Les compteurs de téléchargements de crates.io incluent les robots de build : ils ne mesurent pas le
  nombre d'utilisateurs réels.
- La liste des failles de libopus vient d'une recherche par mots-clés dans NVD ; des correctifs de
  sécurité sans numéro CVE ont pu exister. Le bilan des bogues trouvés par OSS-Fuzz n'a pas été consulté.
- Le comportement de la version livrée (sans vérification arithmétique) sur le paquet piégé est repris
  de DECISIONS.md et REDTEAM.md, non rejoué ici ; la taille d'APK n'a pas été mesurée.
- État d'achèvement du dépôt `opus-native` : non examiné au-delà de sa date d'arrêt.

## 9. Essai mené (21 décembre 2026) et décision appliquée

Le propriétaire a demandé l'essai des deux candidats et le remplacement si l'un tient.

**Ce que la lecture du code publié a corrigé dans le tableau du §3.**
- `opus-rs` 0.1.42 : **l'affirmation « aucun `unsafe` » de son README est fausse pour le code publié.**
  Environ 286 occurrences d'`unsafe`, dans le chemin de décodage : `pvq.rs` (71), `bands.rs` (41),
  `pitch.rs` (34), `celt.rs` (24), `silk/sigproc_fix.rs` (21), `kiss_fft.rs` (21), `mdct.rs` (18),
  `range_coder.rs` (9), et `MaybeUninit::assume_init` dans le constructeur du décodeur. Écarté pour
  cette raison, bien qu'il ait tenu le fuzzing.
- `ruopus` 0.2.0 : `unsafe_code = "deny"` pour tout le crate, levé seulement dans trois fichiers de
  noyaux SIMD, tous compilés uniquement pour x86-64 (`cfg(target_arch = "x86_64")`). Pour arm64 : aucun
  `unsafe` compilé. Sur x86-64, certains noyaux sont atteignables depuis le décodeur (masquage d'une
  trame perdue), contrairement à ce que laisse entendre sa documentation (« côté encodeur »). Ses
  options par défaut tirent une dépendance (`spectrograms`) : coupée chez nous, il n'en reste aucune.

**Fuzzing** (même conteneur `PMV1`, mono 16 kHz, arithmétique vérifiée, corpus de départ : le nôtre,
1 309 entrées, plus les deux fichiers d'essai dont le paquet piégé) :

| Décodeur | Durée | Essais | Résultat |
|---|---|---|---|
| `opus-decoder` 0.1.1 (rappel) | < 3 min | — | panique (`celt/vq.rs:118`) |
| `ruopus` 0.2.0 | 601 s | 2 878 877 | aucun arrêt |
| `opus-rs` 0.1.42 | 601 s | 8 106 147 | aucun arrêt |
| `ruopus` 0.2.0, cible `voice_decode` du dépôt après remplacement | 901 s | 1 638 130 | aucun arrêt |
| `ruopus` 0.2.0, même cible, **une heure** (demandée par le propriétaire, 2026-12-22) | 3 601 s | 2 824 821 | aucun arrêt |

**Son rendu** : `tone-440hz.pmv` donne 37 120 échantillons et la même énergie (valeur efficace
0,0877) avec `ruopus` et `opus-rs` ; le test du dépôt (fréquence attendue) passe avec `ruopus`. Le paquet
piégé de RT-20 est décodé sans panique par les deux.

**Décision appliquée** : `ruopus` =0.2.0 remplace `opus-decoder` dans `pm-core`. Le décodage reste dans
le processus isolé jetable.

**Ce qui n'est pas prouvé.** L'essai a duré dix minutes par candidat (plus la passe du dépôt), pas
l'heure proposée au §6 ; la configuration fuzzée est x86-64 (avec les noyaux SIMD), pas le code arm64
des téléphones ; l'absence d'`unsafe` pour arm64 vient de la lecture des `cfg`, pas d'une compilation
contrôlée ; la conformité à la RFC 8251 reste la déclaration de l'auteur.
