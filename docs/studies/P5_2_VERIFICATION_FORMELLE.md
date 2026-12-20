# Partie 5, point 2 — Vérification formelle de la partie maison du protocole : étude

Statut : **étude, aucun modèle écrit**. À valider par le propriétaire avant de commencer.

## 1. De quoi il s'agit

La cryptographie des messages vient de bibliothèques éprouvées (libsignal, OpenMLS). Ce qui est propre
à ce projet, donc jamais examiné ailleurs, c'est l'enchaînement autour d'elles : files par contact,
invitation, poignée de main en trois messages, reprise après coupure, déplacement de file (`Move`),
demande de renouvellement (`Renew`), rotation automatique, boîte de groupe déplacée. Une erreur de
logique à cet endroit ne serait trouvée ni par le fuzzing ni par les tests, qui ne vérifient que les
scénarios auxquels on a pensé.

Un outil de vérification formelle explore **tous** les enchaînements possibles d'un modèle du protocole
face à un attaquant qui contrôle le réseau et les relais, et répond : la propriété tient, ou voici
l'attaque.

## 2. Ce qu'un modèle peut et ne peut pas prouver

Peut prouver (dans le modèle) :
- **Secret** : les clés de file, les graines d'envoi et le contenu des messages restent inconnus d'un
  attaquant qui tient les relais et le réseau.
- **Authentification** : quand Alice voit « contact connecté », c'est bien avec le détenteur de
  l'identité annoncée par l'invitation ; un `Move` ou un `Renew` accepté vient bien du contact.
- **Absence de lien** : un relais ne distingue pas « deux files du même utilisateur » de « deux files
  de deux utilisateurs » à partir de ce qu'il reçoit.

Ne peut pas prouver :
- Que le **code** fait ce que dit le modèle. Le modèle est écrit à la main à partir de PROTOCOL.md.
- Ce qui relève du **temps et du volume** : rythme des relèves, coupures simultanées, tailles. Ces
  fuites sont mesurées par les simulations de la red team (RT-15, RT-17), pas par ces outils.
- La solidité des primitives : elles sont supposées parfaites (modèle symbolique).

## 3. Outils

| | Tamarin | ProVerif |
|---|---|---|
| Point fort | Protocoles **à état** (une file n'accepte qu'un dépôt non signé, une clé se remplace) ; preuves de secret et d'authentification lisibles. | **Équivalences** (absence de lien) plus automatiques. |
| Point faible | Les équivalences demandent souvent un guidage manuel. | L'état global (usage unique, remplacement de clé) est approximé, ce qui produit de fausses attaques. |
| Précédents | Modèles publiés de WireGuard, de l'authentification 5G, de la gestion multi-appareils de Signal. | Analyse de PQXDH par Bhargavan et al. (avec CryptoVerif), TLS 1.3. (Références citées de mémoire : à vérifier avant de s'y appuyer.) |

Aucun des deux n'est installé dans cet environnement ; je n'ai donc rien exécuté. Les deux sont libres
et s'installent sur une machine Linux ou macOS ordinaire.

## 4. Proposition

**Deux modèles, dans l'ordre :**

1. **Tamarin, secret et authentification.** Relais modélisé comme un automate contrôlé par
   l'attaquant, sauf la règle « un seul dépôt non signé par file » (variante : relais entièrement
   malveillant, pour voir ce qui tient encore). La session libsignal est modélisée comme un canal
   chiffré et authentifié établi par l'échange de clés, sans redémontrer PQXDH ni le Double Ratchet.
   Lemmes : secret des clés de file et des graines ; accord entre les deux côtés à la fin de la poignée
   de main ; un `Move` n'est accepté que du contact ; la reprise après coupure ne fait accepter aucun
   message deux fois ; l'invitation interceptée conduit soit au refus de l'un, soit à un numéro de
   sécurité différent (jamais à un homme du milieu invisible).
2. **ProVerif, absence de lien.** Deux mondes : un utilisateur avec deux files, ou deux utilisateurs
   avec une file chacun ; le relais ne doit pas les distinguer. Même question après un `Move`.

Les modèles iraient dans un dossier `formal/` du dépôt, avec un fichier qui dit quelle section de
PROTOCOL.md chaque règle représente, et la version exacte de l'outil.

**Effort.** Le premier modèle est le plus utile et le plus sûr d'aboutir. Le second est plus incertain :
si l'outil ne conclut pas, je le dirai et je décrirai ce qui a été tenté.

**Limite que je tiens à dire d'avance.** Je peux écrire les modèles ici, mais je ne peux pas les
exécuter dans cet environnement tant que les outils n'y sont pas. Deux voies : les ajouter à
l'environnement de la session (Tamarin demande Haskell et Maude, plusieurs centaines de Mo), ou un job
de CI qui les installe et lance les preuves. Un modèle qui n'a jamais tourné ne prouve rien : je ne
présenterai aucun résultat de preuve que je n'aurai pas vu sortir de l'outil.

## 5. Questions pour le propriétaire

1. D'accord pour commencer par le modèle Tamarin (secret, authentification), puis ProVerif (absence de
   lien) ?
2. Où faire tourner les preuves : dans cette session (outils à installer), ou dans un job de CI
   déclenché à la main ?
3. Faut-il inclure la boîte de groupe déplacée (point 4.8) dans le premier modèle, ou seulement le 1-à-1 ?
4. Ce travail peut aussi être confié à l'auditeur externe (partie 6). Préférez-vous le faire avant
   l'audit, ou l'inscrire dans son périmètre ?
