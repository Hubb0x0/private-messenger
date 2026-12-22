# Étude partie 3, point 3 — Voix anonymisée (avant tout code)

Statut : codé le 2026-12-22 sur la branche `claude/mod-voix` (application compagnon, DECISIONS et RT-29) ; le texte qui
suit est celui de l'étude, écrite avant. Faits vérifiés le 20 décembre 2026 sauf
mention « non vérifié » ; aucune mesure de vitesse n'a pu être faite sur un vrai téléphone.

## Ce que dit la recherche

Le défi international VoicePrivacy mesure la résistance d'une voix transformée face à un attaquant qui
connaît la méthode (taux d'erreur de l'attaquant : 50 % = il ne fait pas mieux que le hasard ; voix
d'origine : 4,6 %).

| Méthode | Erreur de l'attaquant | Lecture |
|---|---|---|
| Déformation simple (formants, type « McAdams ») | 4,5 % | **aucune protection** : confirme l'interdiction du propriétaire |
| Conversion de voix vers une cible (meilleures bases 2024) | 21 à 34 % | protection partielle ; des attaquants améliorés la réduisent encore de 25 à 44 % |
| **Transcription puis synthèse** (meilleur système 2024) | 49,5 % | « anonymisation quasi parfaite, au prix de l'émotion » |

Sources : arXiv 2404.02677 (bases 2024), arXiv 2601.11846 (résultats 2024), arXiv 2504.14183 (défi des
attaquants). La recommandation du propriétaire (transcription puis synthèse) est donc la bonne.

## Candidats

**Transcription (parole → texte)**

| Modèle | Taille | Licence (code / poids) | Français | Remarque |
|---|---|---|---|---|
| whisper.cpp « base » quantifié | 56 Mo | MIT / MIT | utilisable | environ 0,4 Go de mémoire (non vérifié) |
| whisper.cpp « small » quantifié | 181 Mo | MIT / MIT | bon | environ 0,9 Go, 2 à 3 fois plus lent que le temps réel sur milieu de gamme (non vérifié) |
| Vosk petit modèle français | 41 Mo | Apache-2.0 | médiocre, sans ponctuation | peu maintenu |
| Moonshine | 60 Mo | MIT (certains modèles non commerciaux) | modèle français non trouvé | écarté |

**Synthèse (texte → voix unique)**

| Modèle | Taille | Licence | Français | Remarque |
|---|---|---|---|---|
| Piper, voix française | 20 à 70 Mo | code GPL-3 (successeur du projet MIT archivé en 2025) ; licence de **chaque voix** à vérifier | oui | rapide ; phonétisation par espeak-ng (GPL-3, compatible AGPL) |
| Kokoro-82M (8 bits) | 85 Mo | Apache-2.0 | une voix | meilleure qualité, 3 à 10 fois plus lent |
| KittenTTS | 22 Mo | Apache-2.0 | non | écarté |

**Conversion de voix (alternative)** : kNN-VC et FreeVC exigent un modèle de 1,2 Go et plus d'1 Go de
mémoire ; RVC conserve la mélodie de la voix et ses poids sont d'origine floue ; OpenVoice ne change que
le timbre ; Seed-VC est irréaliste sur téléphone. **Écartée** : plus lourde et mesurablement plus faible.

## Proposition

1. **Chaîne** : whisper.cpp (modèle « base » par défaut, « small » en option) puis Piper avec **une seule
   voix française, la même pour tous les utilisateurs** ; une voix par langue prise en charge. Langue
   choisie par l'utilisateur (pas de détection automatique qui pourrait se tromper).
2. **Où** : dans le processus isolé des médias (point 1) — sans permission, sans réseau, sans accès au
   stockage. Le test « aucun réseau pendant la conversion » devient structurel.
3. **Déroulé** : enregistrement en mémoire → transcription → **le texte est montré à l'utilisateur, qui
   peut le corriger** → synthèse → message vocal ordinaire (Opus, point 2). L'enregistrement d'origine
   vit dans une mémoire partagée anonyme, effacée dès la transcription ; il n'est jamais écrit.
4. **Désactivé par défaut**, réglage par conversation.
5. **Modèles** : ce sont des données, pas du code (règle D12 respectée), mais ils pèsent 80 à 250 Mo. Trois
   façons de les livrer : (a) dans l'APK — simple, mais l'application passe d'environ 46 Mo à 125-300 Mo
   pour tout le monde ; (b) **variante d'APK « avec voix anonymisée »**, reproductible comme l'autre ;
   (c) fichier importé à la main, vérifié par empreinte SHA-256 inscrite dans le code. Je recommande (b).

## Limites que l'application devra afficher

- Le **contenu** reste identifiant : vocabulaire, tournures, langue, sujets, heure d'envoi. Des attaques
  par le seul contenu sont publiées (arXiv 2510.12780).
- L'émotion, l'intonation et les hésitations disparaissent ; les bruits de fond aussi (c'est voulu).
- La transcription se trompe (noms propres, mélange de langues, bruit) : d'où l'étape de relecture.
- Une fois relu, le texte est déjà là : **envoyer le texte reste plus sûr et plus léger**. La voix
  synthétique n'apporte que le confort d'écoute du destinataire.
- Coût : 30 secondes de parole demanderaient 20 à 90 secondes de calcul selon le téléphone (à mesurer).

## Risques pour le projet

- Deux grosses bibliothèques C++ (whisper.cpp, moteur ONNX ou équivalent) et espeak-ng (C) entrent dans
  l'APK : surface d'attaque et temps de compilation en hausse, builds reproductibles à revalider. Elles
  ne traitent que la voix de l'utilisateur lui-même, dans le processus isolé.
- Licence de chaque voix Piper à vérifier une par une avant de l'embarquer.

## Tests prévus

- Aucun fichier audio d'origine sur le stockage (inventaire du dossier de l'application avant/après).
- Aucun réseau pendant la conversion (processus isolé, vérifié par l'audit de l'APK et sur appareil).
- La sortie ne dépend que du texte : deux voix différentes disant la même phrase produisent, après
  correction du texte, **le même fichier**.
- Tampon d'origine remis à zéro après usage.

## Décisions demandées

1. Chaîne transcription + synthèse (recommandé), ou abandon de la fonction au profit du texte ?
2. Modèle « base » (56 Mo, français moyen) ou « small » (181 Mo, bon français, lent) ?
3. Livraison : variante d'APK (recommandé), tout dans l'APK, ou import manuel ?
4. Accord pour les dépendances C++ (whisper.cpp, moteur d'inférence, espeak-ng GPL-3) ?
