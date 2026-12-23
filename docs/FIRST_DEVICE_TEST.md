# Premier essai : tablette et téléphone

Version de **test**, jamais essayée sur un vrai appareil : n'y mettez aucune conversation réelle.
Comptez une heure, plus une heure écran éteint. Faites les étapes dans l'ordre ; à chacune, notez « oui » ou « non ».

**Si une étape échoue**, envoyez-moi : son numéro, l'appareil et sa version d'Android, l'heure, et le texte exact
affiché. Les captures d'écran sont bloquées : photographiez l'écran avec l'autre appareil. **N'envoyez jamais** une
phrase de passe, un QR code, un lien d'invitation ou une adresse de relais.

## Avant de commencer, sur l'ordinateur

Ordinateur branché, Docker Desktop ouvert. Dans Ubuntu (WSL) :

```bash
sudo apt-get install -y qrencode      # une seule fois
cd ~/private-messenger && git fetch && git switch claude/essais-reprise && git pull
scripts/test-relays.sh
```

La commande affiche l'adresse de chaque relais et son QR code. Laissez l'ordinateur allumé jusqu'à la fin : **s'il
s'éteint, les relais oublient les messages en attente** et il faut refaire les étapes 4 et 5. En cas de doute :
`scripts/test-relays.sh etat`.

Vérifiez aussi l'APK reçu, dans PowerShell : `Get-FileHash messagerie-essai.apk`. Le résultat doit être le SHA-256 donné
avec le fichier. Sinon, ne l'installez pas.

## Les étapes

| N° | À faire | Ce que vous devez voir |
|---|---|---|
| 1. Installer | Sur les deux appareils : vérifier qu'un code d'écran existe. Copier l'APK, l'ouvrir, accepter l'installation. | L'application « Messagerie privée » s'ouvre. Si Android répond « Application non installée » : l'appareil est peut-être en 32 bits, envoyez-moi son modèle. |
| 2. Relais | Avec l'appareil photo, lire les deux QR codes de l'ordinateur ; coller les deux adresses dans une note. | Deux adresses finissant par `.onion:5223`. |
| 3. Coffre | Deux écrans d'accueil, « Continuer ». Phrase de passe (12 caractères au moins), la même en dessous, « Continuer ». L'adresse du relais 1 (collée, ou « Scanner le QR du relais »), « Créer mon identité ». Choisir **Équilibré**, « Continuer », « Accorder l'exemption », « Continuer », « Passer ». Puis Réglages → « Vos relais », « Autre relais » : l'adresse du relais 2, « Ajouter le relais ». | L'écran « Discussions », la notification permanente « Facteur actif » et, dans les Réglages, deux relais. |
| 4. Contact | Onglet « Contacts ». Tablette : « Inviter ». Téléphone : « Accepter une invitation », un nom, « Scanner le QR code », comparer l'empreinte avec celle de la tablette, « Accepter ». Garder les deux applications ouvertes. | « Connexion à Tor… » jusqu'à 3 minutes, puis le QR code. Le contact quitte « en attente » en 2 à 10 minutes. **Si « Ce relais ne répond pas » s'affiche, notez l'heure et depuis combien de temps vous attendiez, puis touchez « Utiliser ce relais »** : c'est la panne que nous cherchons. |
| 5. Vérifier | Dans la conversation : le bouclier en haut, « Scanner le QR du contact », lire le QR de l'autre appareil. | « Vérifié. » des deux côtés. |
| 6. Message | Envoyer un texte dans chaque sens. | Il arrive en 1 à 5 minutes : cette attente est voulue. Au-delà de 15 minutes, c'est un échec. |
| 7. Répondre | Appui long sur un message reçu, « Répondre », envoyer. | La citation au-dessus de la réponse, sur les deux appareils. |
| 8. Photo | Le trombone, « Joindre un fichier », choisir une photo. | Chez l'autre : « Photo — toucher pour afficher », puis la photo après l'avoir touchée. |
| 9. Vocal | Bouton du micro, parler 5 secondes, « Envoyer ». | Le micro est demandé à ce moment seulement ; le point vert d'Android s'éteint à l'envoi. L'autre appareil entend la voix. |
| 10. Verrouillage | Tablette : le cadenas en haut. Téléphone : envoyer un texte. Attendre 10 minutes, déverrouiller la tablette. | La mauvaise phrase de passe est refusée ; avec la bonne, le message est là en moins d'une minute. |
| 11. Écran éteint, 1 h | Tablette débranchée, application verrouillée, écran éteint, sans y toucher. Après 30 minutes, envoyer un texte du téléphone. Au bout d'une heure, rouvrir. | Le message est là en moins d'une minute, « Facteur actif » est toujours affiché. Notez aussi : Réglages → « Mesures (debug) », les lignes du facteur. |

## Ce qui n'est pas un défaut

- L'application se verrouille une minute après l'avoir quittée, ou après 5 minutes sans y toucher : retapez la phrase
  de passe. Pendant l'étape 4, touchez l'écran de temps en temps.
- Le premier démarrage de Tor est lent. Les messages ne sont jamais instantanés en Équilibré.
- Le relais 1 et le relais 2 sont sur le même ordinateur : c'est bien pour un essai, pas pour un vrai usage.

## Après l'essai

`scripts/test-relays.sh arreter` efface les relais. Désinstaller l'application efface le coffre. Une prochaine version
de test peut refuser de s'installer par-dessus celle-ci : désinstallez alors d'abord.
