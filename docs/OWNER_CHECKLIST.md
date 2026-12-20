# Ce que le propriétaire doit faire lui-même

Cette liste ne contient que ce qui ne peut pas être fait depuis une session de développement : ce qui
demande votre identité, votre argent, un objet physique ou un vrai téléphone. Dans l'ordre conseillé.

Statut des cases : aucune n'est cochée par moi. Cochez-les vous-même.

## 1. Sécuriser le compte GitHub (avant tout le reste)

Celui qui prend ce compte peut modifier le code que tout le monde installera.

- [ ] Acheter **deux clés de sécurité physiques** (FIDO2 ; une en service, une de secours rangée
      ailleurs).
- [ ] GitHub → *Settings* → *Password and authentication* : activer l'authentification à deux
      facteurs, enregistrer les **deux** clés, puis **retirer le SMS** s'il est proposé comme secours.
- [ ] Imprimer les codes de récupération et les ranger hors ligne (pas dans un gestionnaire en ligne).
- [ ] *Settings* → *Sessions*, *Applications*, *Personal access tokens*, *SSH and GPG keys* : supprimer
      tout ce que vous ne reconnaissez pas ou n'utilisez plus.
- [ ] **Commits signés** : créer une clé de signature (SSH ou GPG) gardée sur la clé physique, la
      déclarer dans *SSH and GPG keys* comme clé de signature, activer *Vigilant mode* (GitHub marque
      alors « non vérifié » tout commit non signé à votre nom).
- [ ] Adresse e-mail du compte : elle aussi protégée par une clé physique, sinon elle devient le maillon
      faible (réinitialisation du mot de passe).

À savoir : les commits faits par les sessions de développement ne sont pas signés par votre clé. La
règle ci-dessous (§2) les fait passer par une demande de fusion que vous approuvez.

## 2. Régler le dépôt

Dépôt → *Settings* :

- [ ] *Rules* → règle sur `main` : interdire la poussée forcée et la suppression ; exiger une demande
      de fusion ; exiger que la CI soit verte (les sept jobs) ; exiger des commits signés **lorsque vous
      aurez décidé comment les sessions de développement livrent leur travail** (aujourd'hui elles
      fusionnent directement dans `main` : cette règle les en empêchera, c'est voulu, mais il faut alors
      me demander de passer par des demandes de fusion).
- [ ] *Actions* → *General* : « Read repository contents permission » par défaut pour le jeton des
      workflows ; n'autoriser que les actions épinglées par empreinte (c'est déjà le cas dans
      `.github/workflows/`).
- [ ] *Code security* : activer le **signalement privé de vulnérabilités** (c'est le canal annoncé dans
      `docs/SECURITY.md` ; tant qu'il n'est pas activé, cette page promet un canal qui n'existe pas),
      les alertes Dependabot et la détection de secrets.
- [ ] Vérifier la liste des collaborateurs et des applications installées sur le dépôt.
- [ ] Le dépôt est aujourd'hui **public** (c'est ce qui rend gratuits les essais sur émulateurs en
      CI). Conséquence : tout ce qui y est poussé est lisible par tous, y compris les constats de
      sécurité encore ouverts (`docs/REDTEAM.md`). Vérifier que c'est bien votre choix ; sinon le
      repasser en privé (les essais sur émulateurs consommeront alors des minutes payantes).
- [ ] *Actions* → *General* → « Fork pull request workflows » : exiger une approbation pour **tous** les
      contributeurs extérieurs (dépôt public : sans cela, une demande de fusion d'un inconnu peut lancer
      les workflows).

## 3. Créer les clés hors ligne

Sur un ordinateur **sans réseau** (idéalement démarré sur une clé USB Tails, réseau désactivé), jamais
sur un téléphone ni sur une machine de tous les jours.

- [ ] **Clé de release** (journal de transparence) :
      `pm-release keygen release.key transparency/release-key.pub`. Copier `release-key.pub` dans le
      dépôt ; `release.key` ne quitte jamais le support hors ligne.
- [ ] **Clé de signature de l'APK** : `keytool -genkeypair` (RSA 4096 ou EC P-256, validité 25 ans ou
      plus) dans un magasin de clés protégé par une phrase de passe longue. Noter l'empreinte SHA-256 du
      certificat : elle ira dans la recette F-Droid (`AllowedAPKSigningKeys`) et dans le README.
      Perdre cette clé = ne plus pouvoir publier de mise à jour installable par-dessus l'ancienne.
- [ ] **Deux copies** de chaque clé sur deux supports chiffrés, rangés à deux endroits différents. Les
      phrases de passe ailleurs que les supports.
- [ ] Écrire sur papier la marche à suivre si une clé est volée ou perdue (qui prévenir, quoi publier).
      Le format actuel du journal ne prévoit pas de rotation de la clé de release (`docs/RELEASE.md`,
      « Limites ») : en cas de vol, il faudra un nouveau journal et l'annoncer.

## 4. Tester sur de vrais téléphones

Rien n'a tourné sur un vrai appareil : tout a été vérifié par simulation. C'est le plus gros risque
restant avant un audit. Protocoles détaillés dans `docs/DEVICE_TESTING.md`.

- [ ] **D'abord sur ordinateur, sans téléphone** : suivre `docs/LOCAL_EMULATOR.md` (deux émulateurs,
      deux relais locaux, une commande). Si un scénario échoue, m'envoyer le dossier produit par le
      script de diagnostic (il ne contient ni message ni clé).
- [ ] **Ensuite sur la tablette** : premier appareil réel. Installer l'APK de debug, refaire le parcours
      complet ci-dessous avec un émulateur ou un second appareil en face, et noter marque, modèle et
      version d'Android. C'est là qu'on verra pour la première fois la caméra (scan de QR), le
      microphone, le bac à sable des médias et le facteur sur un vrai système.
- [ ] **Enfin sur le Pixel sous GrapheneOS** (système recommandé) : mêmes essais, plus ceux qui
      dépendent du matériel (StrongBox, 24 h écran éteint). Si possible, un troisième téléphone d'un
      autre constructeur sous Android d'origine (c'est là que les économiseurs de batterie tuent les
      services).
- [ ] Installer l'APK de debug et l'APK de release (construits par `scripts/android-build.sh`).
- [ ] §1 Facteur : 24 h écran éteint, les messages arrivent au rythme prévu.
- [ ] §2 Preuve de travail : temps de calcul réel.
- [ ] §3 Photos : le bac à sable est vraiment isolé.
- [ ] §4 Messages vocaux : enregistrement, écoute, microphone relâché.
- [ ] §5 Vue unique et durée par défaut.
- [ ] §6 Groupes à trois téléphones.
- [ ] §7 Clavier tiers et services d'accessibilité.
- [ ] Parcours complet : création du compte, invitation par QR en personne, vérification du numéro de
      sécurité, messages, verrouillage, redémarrage du téléphone (le facteur doit repartir seul).
- [ ] TalkBack, grande taille de police et anglais : les cinq vérifications de `docs/ACCESSIBILITY.md`
      (« À vérifier sur un téléphone »).
- [ ] Me transmettre les résultats (ce qui marche, ce qui ne marche pas, marque, modèle, version
      d'Android) : ils iront dans `docs/EXTERNAL_AUDIT.md`.

## 5. Louer les serveurs (relais)

Guide pas à pas : `docs/RELAY_DEPLOY.md`.

- [ ] Louer **deux petits serveurs chez deux hébergeurs différents, dans deux pays différents** (un
      relais par sens de conversation : aucun des deux ne peut relier les deux côtés). **Aucun relais
      chez vous** ni sur une connexion à votre nom. Comparatif d'hébergeurs, moyens de paiement,
      exemples de répartition et vérifications avant de payer : `docs/RELAY_DEPLOY.md`, §9. Budget
      estimé : `docs/RELAY_DEPLOY.md`, §7 (environ 24 € par mois pour deux relais).
- [ ] Payer d'une façon qui ne relie pas le serveur à votre identité si c'est votre besoin (Monero ou
      espèces par courrier selon l'hébergeur) ; sinon, d'une façon qui ne vous gêne pas d'associer à ce
      projet.
- [ ] Premier démarrage d'un relais chez un hébergeur : jamais essayé. Suivre le guide et noter tout
      écart.
- [ ] Ajouter les deux adresses `.onion` dans l'application (Réglages → « Vos relais »).
- [ ] Facultatif : un relais de réveil (UnifiedPush) sur un troisième serveur.
- [ ] Mettre un rappel mensuel pour le contrôle de `docs/MAINTENANCE.md`, §3.

## 6. Décisions que j'attends de vous

Aucun code n'est écrit sur ces points tant que vous n'avez pas répondu. Chaque étude se termine par ses
questions.

**Toutes les études sont résumées dans un seul document : `docs/studies/DECISIONS_A_PRENDRE.md`**
(recommandation, coût, effet sur un attaquant, question précise). Le tableau ci-dessous renvoie aux
études complètes.

| Sujet | Document |
|---|---|
| Voix anonymisée | `docs/studies/P3_3_VOIX_ANONYMISEE.md` |
| Phrase de passe sous contrainte, coffre leurre | `docs/studies/P3_4_COFFRE_LEURRE.md` |
| Mixnet | `docs/studies/P3_5_MIXNET.md` |
| Cœur isolé | `docs/studies/P3_7_COEUR_ISOLE.md` |
| Décodeur Opus : garder, remplacer, ou passer à libopus | `docs/studies/RT20_DECODEUR_OPUS.md` |
| Connexions muettes sur le relais (RT-21) | `docs/studies/RT21_CONNEXIONS_MUETTES.md` |
| Présentations de contacts : limite à valider | `docs/studies/C1_PRESENTATIONS.md` |
| Rythme par conversation | `docs/studies/C3_RYTHME_PAR_CONVERSATION.md` |
| Mode hors réseau (Bluetooth, Wi-Fi Direct) | `docs/studies/C4_MODE_HORS_RESEAU.md` |
| Réduction des dépendances | `docs/DEPENDENCY_REDUCTION.md` |
| Hébergeurs des relais (budget, paiement, pays exclus) | `docs/RELAY_DEPLOY.md`, §9 |
| Export de sauvegarde chiffrée | `docs/studies/P4_4_SAUVEGARDE.md` |
| Plusieurs relais par invitation | `docs/studies/P4_5_INVITATION_MULTI_RELAIS.md` |
| Ponts Tor (obfs4, Snowflake) et règle D12 | `docs/studies/P4_6_PONTS_TOR.md` |
| Retour en arrière du coffre (RT-14) | `docs/studies/P4_7_RETOUR_ARRIERE_COFFRE.md` |
| Vérification formelle | `docs/studies/P5_2_VERIFICATION_FORMELLE.md` |
| Signaler à l'auteur du décodeur Opus le défaut trouvé par le fuzzing (envoi extérieur : votre accord ; rapport prêt, non envoyé) | `docs/studies/RT20_RAPPORT_BUG_OPUS.md` |

## 7. Avant toute diffusion

- [ ] **Audit de sécurité externe** : choisir le prestataire, lui donner `docs/EXTERNAL_AUDIT.md` et
      l'étiquette de la version candidate. Obligatoire (CLAUDE.md §10).
- [ ] Faire suivre `docs/REBUILD.md` par quelqu'un d'extérieur, sur une autre machine : c'est le seul
      vrai test d'un build reproductible.
- [ ] Choisir le nom public, l'icône et l'adresse du projet (la fiche F-Droid et la recette ont des
      champs vides).
- [ ] Ouvrir un compte développeur chez Accrescent si vous voulez y être (`docs/DISTRIBUTION.md`, §4).
- [ ] Donner votre accord explicite pour chaque publication : dépôt public, release, demande F-Droid.
