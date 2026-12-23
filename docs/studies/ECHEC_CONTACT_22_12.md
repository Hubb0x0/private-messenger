# Échec de « contact » du 22/12 à 18:27 : l'invitation n'est jamais apparue

Conditions : application neuve, relais tout juste créés, deux émulateurs. Analyse faite par lecture du code seulement ;
le journal de cette étape est resté sur l'ordinateur du propriétaire. **Rien n'est corrigé dans l'application.**

## Ce qui est établi par la lecture

1. À 18:27, l'étape `invite` n'attendait que deux issues : l'invitation ou une erreur. Or, avec deux relais, un échec du
   premier n'affiche pas d'erreur : l'application propose « Ce relais ne répond pas » / « Utiliser ce relais »
   (`AppModel.inviteOn`). L'étape a donc pu attendre ses 20 minutes devant cette proposition.
2. Le chemin de l'application est borné : 3 min pour démarrer Tor, 1 min pour joindre le relais, 1 min pour l'accueil,
   2 min pour la demande, soit 7 min au plus. Vingt minutes de silence s'expliquent donc par une proposition non vue,
   pas par une application bloquée.
3. L'étape voit la proposition depuis `df9a5ed` (22/12, 21:15). Cela corrige l'essai, **pas la cause** : le premier
   relais a bien échoué une fois.

L'application ne réessaie pas seule après cet échec : **une seule** connexion ratée suffit.

## Pourquoi le premier relais a échoué : hypothèses, de la plus à la moins probable

| N° | Hypothèse | Pourquoi au premier démarrage et pas ensuite | Ce qui la confirmerait |
|---|---|---|---|
| H1 | Un circuit Tor lent mange toute la minute accordée à la connexion (`OPERATION_TIMEOUT`, 60 s). | Sans historique, Arti laisse 60 s à chaque circuit, autant que notre délai total : pas de deuxième essai. Il lui faut une centaine de circuits pour apprendre un délai plus court. | Tor prêt normalement, puis repli environ 60 s après ; le relais 2 ou le second essai réussit. |
| H2 | Tor n'est pas prêt en 3 minutes (`STARTUP_TIMEOUT`). | Annuaire à télécharger en entier, par deux émulateurs à la fois ; chaque étape d'essai arrête l'application, donc le téléchargement. | « Tor prêt » absent ou proche de 180 000 ms ; normal une fois l'annuaire gardé. |
| H3 | L'adresse du relais n'est pas encore lisible partout. | Le contrôle avant l'essai prouve qu'**un** client l'a lue, à **un** endroit de l'annuaire. | Échec surtout dans les minutes suivant la création des relais, même application gardée ; disparaît après 10 minutes. |
| H4 | Horloge de l'émulateur fausse après une veille. | Tor refuse un annuaire hors de sa période de validité. | Colonne « écart horloge » de plus de quelques minutes. |
| H5 | L'ancien facteur tient encore les fichiers de Tor quand le nouveau démarre. | Les étapes s'enchaînent en tuant l'application. | Échec rapide ou Tor jamais prêt, sans lien avec l'âge des relais. |

H1 et H3 donnent le même délai : c'est l'âge des relais qui les sépare.

## Vérifier ce soir

1. **Avant tout nouvel essai**, copier le dossier `e2e-out/etapes` du 22/12 et lire l'étape `invite` : l'heure de
   début, la dernière ligne « Error » et ses mots `repli=` ou `écran=`. S'ils manquent, le journal précède `df9a5ed`.
2. Relais neufs, puis cinq mesures. Compter jusqu'à une heure :

   ```bash
   scripts/emulator-relays.sh down        # ATTENTION : efface aussi les relais utilisés par les téléphones
   PM_E2E_KEEP=1 scripts/emulator-run.sh --mesure-invitation 5
   ```

3. Dix minutes plus tard, les mêmes relais, sans reconstruire :

   ```bash
   PM_E2E_KEEP=1 PM_E2E_SKIP_BUILD=1 scripts/emulator-run.sh --mesure-invitation 5
   ```

4. Lire `e2e-out/mesures-invitation.tsv` (ni lien ni adresse dedans ; une ligne « neuf », une ligne « gardé » par tour) :

| Ce qu'on voit | Conclusion |
|---|---|
| « Tor prêt » jamais, ou près de 180 000 ms, sur « neuf » seulement | H2 |
| Repli environ 60 s après « Tor prêt », dans la série 2 comme dans la série 3 | H1 |
| Repli dans la série 2 seulement | H3 |
| Écart d'horloge important | H4 |
| Aucun repli en dix mesures sur « neuf » | cause rare : non reproduite, à garder ouverte |

Cinq mesures ne prouvent pas une panne rare : un échec qui arrive une fois sur cinq passe inaperçu une fois sur trois en
cinq essais, une fois sur dix en dix.

## Corrections possibles, seulement si la mesure les justifie

- H1 ou H3 : un second essai automatique sur le même relais, sur un circuit neuf, avant de proposer l'autre.
- H2 : attendre Tor plus longtemps au tout premier démarrage, en l'expliquant à l'écran.
- H4 : dire que l'heure du téléphone est fausse.
- Dans tous les cas, la proposition de l'autre relais reste une décision de l'utilisateur.
