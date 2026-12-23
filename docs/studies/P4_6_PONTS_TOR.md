# Étude partie 4, point 6 — Ponts Tor (obfs4, Snowflake) et règle D12 (avant tout code)

Statut : **à valider par le propriétaire**. Aucun code écrit. Les points marqués « à vérifier » doivent
être confirmés sur la documentation à jour d'Arti et des transports avant de coder.

## Pourquoi des ponts

Aujourd'hui, un observateur du réseau (opérateur, Wi-Fi, pays) voit que le téléphone parle à Tor, et peut
le bloquer. Les ponts sont des entrées de Tor qui ne figurent pas dans la liste publique ; les
« transports enfichables » déguisent en plus le trafic.

## Comment Arti s'y prend, et où est le conflit

Le dépôt utilise Arti 0.49 sans les options de ponts. Arti sait utiliser (à vérifier sur cette version) :

- des **ponts simples** (sans déguisement) : entièrement dans Arti, en Rust, **aucun programme en plus** ;
- des **transports enfichables** (obfs4, Snowflake…) : Arti **lance un programme séparé** (aujourd'hui
  écrit en Go : `lyrebird` pour obfs4, `snowflake-client` pour Snowflake) et lui parle en local.

Trois règles du projet sont touchées :

| Règle | Ponts simples | obfs4 (programme `lyrebird`) | Snowflake |
|---|---|---|---|
| **D12** pas de code chargé dynamiquement | rien à signaler | le programme est **dans l'APK signé**, construit depuis ses sources par la construction reproductible, jamais téléchargé : conforme à l'esprit de D12 (aucun code poussé par un serveur), mais c'est un **second exécutable** lancé par l'application ; la règle semgrep D12 et l'audit de l'APK devront l'autoriser nommément, et lui seul | idem |
| **11** aucune bibliothèque d'appel (WebRTC) | — | — | **Snowflake repose sur WebRTC.** Conflit direct avec la règle 11 et avec le test d'audit de l'APK. |
| **7** dépendances inscrites et auditées | options d'Arti en plus | une chaîne Go entière (compilateur, modules) hors de `cargo audit` / `cargo deny` : il faut un contrôle équivalent (`govulncheck`, versions figées, licences BSD à inscrire) et l'intégrer à la construction reproductible | idem, en plus gros |

Autres points :

- **Android** n'autorise l'exécution que de fichiers livrés dans le dossier des bibliothèques natives de
  l'APK ; c'est ce que font les applications Tor existantes. Le programme tournerait dans le processus
  du facteur (le seul à avoir le réseau), sans accès au coffre.
- **Obtenir des adresses de ponts** : l'utilisateur les colle (ou scanne un QR) après les avoir obtenues
  lui-même. La demande automatique de ponts passe par un service tiers joint **hors de Tor** par
  « domain fronting » : à ne pas intégrer (règle 3, et nouvelle connexion hors Tor).
- **Une réécriture d'obfs4 en Rust** existe, mais elle est jeune et non auditée : à écarter pour
  l'instant (ce serait proche d'une cryptographie maison par procuration).
- Snowflake contacte en plus un « courtier » par domain fronting (grands hébergeurs) : connexion visible
  vers un tiers, hors Tor par nature.

## Proposition par étapes

1. **Étape 1 — ponts simples** (recommandée, peu risquée) : champ « Ponts » dans les réglages (lignes
   collées ou QR), activation des options de ponts d'Arti. Aucun exécutable en plus, D12 et règle 11
   intactes. Cache l'usage de Tor à qui se contente de comparer avec la liste publique des relais ; ne
   résiste pas à une inspection du trafic.
2. **Étape 2 — obfs4** : embarquer `lyrebird`, construit depuis ses sources dans la construction
   reproductible ; exception **nommée** dans la règle semgrep D12 et dans l'audit de l'APK (« un seul
   exécutable auxiliaire, celui-ci, de hachage connu ») ; test qui vérifie qu'aucun autre exécutable
   n'est présent ni lancé. Demande l'accord explicite du propriétaire sur cette lecture de D12.
3. **Snowflake : non**, tant que la règle 11 interdit WebRTC. Si le propriétaire le veut, il faut
   amender la règle 11 (« WebRTC interdit, sauf le canal de données de Snowflake, sans audio ni vidéo »)
   et le test de l'APK ; je ne le recommande pas : c'est précisément la bibliothèque que la règle veut
   tenir dehors.

À regarder aussi à l'étape 2 : le transport « webtunnel » (trafic qui ressemble à du HTTPS ordinaire),
s'il est fourni par le même programme que obfs4 (à vérifier) : même coût, meilleure discrétion.

## Limites à écrire dans THREAT_MODEL.md

- Un pont connaît l'adresse IP de l'utilisateur (comme un garde Tor).
- obfs4 résiste à l'inspection passive, moins au sondage actif d'un censeur bien équipé.
- Les ponts ne changent rien à ce que voient les relais de messagerie.

## Ce qui dépend du propriétaire

1. Étape 1 seule maintenant ? (recommandé)
2. Étape 2 : acceptez-vous un second exécutable dans l'APK, construit depuis les sources, comme conforme
   à D12 ?
3. Snowflake : confirmer le refus, ou amender la règle 11 ?

## Suite : étape 1 codée (tout coder en local, B5)

Décision du propriétaire : **étape 1 seulement**. Codé : `pm_transport::tor::Bridges`, option
`bridge-client` d'Arti (sans `pt-client`), réglage dans le facteur, section des réglages. Vérifié dans
les sources d'Arti 0.49 : sans `pt-client`, l'analyseur de lignes refuse lui-même tout transport
enfichable ; notre code les refuse en plus avant de l'appeler. Aucune connexion réelle par un pont n'a
été faite : voir DEVICE_TESTING §14. Étape 2 (obfs4) : codée le 2026-12-22 avec un programme réduit, sans `lyrebird` complet (DECISIONS). Snowflake : non codé.
