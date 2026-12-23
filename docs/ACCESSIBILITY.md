# Accessibilité et langues

Ce qui est fait dans le code, ce qui est vérifié par un test, et ce qui ne peut être vérifié que sur un
vrai téléphone. Rien ici n'a encore été essayé avec TalkBack sur un appareil : les tests automatiques
vérifient ce que l'application **déclare** au lecteur d'écran, pas ce qu'on entend réellement.

## Langues

- Français et anglais. L'anglais est la langue par défaut des ressources (`res/values/strings.xml`) :
  un téléphone réglé dans une autre langue que le français affiche l'anglais. Le français est dans
  `res/values-fr/strings.xml`.
- Android 13 et plus : la langue de l'application se choisit dans les réglages du téléphone
  (Applications → Messagerie privée → Langue), grâce à `res/xml/locales_config.xml`. L'application n'a
  pas de sélecteur de langue à elle.
- Une traduction manquante ou en trop fait échouer la construction (`lint` : `MissingTranslation`,
  `ExtraTranslation` en erreur). Tests : `AppTest` (français), `EnglishTest` (anglais), `StringsFileTest`
  (mêmes clés et mêmes paramètres dans les deux fichiers).
- La traduction anglaise n'a pas été relue par une personne de langue maternelle anglaise.
- Les messages d'erreur ne contiennent jamais de détail technique, dans aucune langue (règle 5).

## Lecteur d'écran (TalkBack)

| Élément | Ce que l'application déclare | Test |
|---|---|---|
| Boutons réduits à une icône (retour, menu, micro, trombone…) | une description (« Menu de la conversation », « Menu du groupe », « Enregistrer un message vocal ») ; le symbole n'est pas lu | `AccessibilityTest::symbol_buttons_are_read_by_their_meaning_not_by_their_symbol` |
| Titres d'écran | marqués comme titres (navigation par titres) | `AccessibilityTest::screen_titles_are_headings_and_messages_are_announced` |
| Erreurs et informations | zone « vivante » : lues dès qu'elles apparaissent | idem |
| Choix exclusifs (rythme, durées…) | boutons radio, avec l'état « sélectionné » | idem |
| QR codes | description « QR code » ; le lien et l'empreinte sont aussi affichés en texte | — |

Limites connues :

- **L'application signale tout service d'accessibilité actif, TalkBack compris** (avertissement de la
  partie 5 : un tel service peut lire l'écran). Pour un utilisateur de TalkBack, l'avertissement est
  attendu ; une fois l'application déverrouillée, il se ferme avec « J'ai compris, ne plus afficher » et
  ne revient que si le clavier ou la liste des services change. Sur l'écran de déverrouillage, il reste
  toujours affiché (la phrase de passe va être tapée, et le choix « J'ai compris » est rangé dans le
  coffre, encore fermé à ce moment).
- Les champs de saisie sont des champs Android classiques en mode incognito ; leur libellé est leur
  texte d'aide (`hint`). À vérifier sur appareil : lecture du libellé une fois le champ rempli.
- Les contenus reçus (photos, messages vocaux) n'ont pas de description : l'application ne sait pas ce
  qu'ils montrent, et ne les décode qu'à la demande.
- `FLAG_SECURE` bloque les captures d'écran ; il ne gêne pas TalkBack.

## Taille de police

- Toutes les tailles suivent le réglage du système (unités `sp`, styles Material).
- Chaque écran défile verticalement. Le titre rétrécit plutôt que de couper un mot ; à partir de 150 %, le sous-titre et
  l'indication des champs prennent toute la largeur. Les trois libellés des onglets ne grossissent que jusqu'à tenir en
  entier. Dans une conversation, les avertissements défilent dans une partie de l'écran : la saisie reste visible (test
  `DesignTest::the_input_stays_on_screen_on_a_small_phone_with_a_large_font`). Avec une police deux fois plus grande,
  tous les boutons de l'écran principal restent atteignables (test
  `AccessibilityTest::with_a_font_twice_as_large_every_button_of_the_main_screen_stays_reachable`).
- `ScreensTest` parcourt tous les écrans en clair, en sombre, en anglais, sur un petit téléphone (320 × 568 dp) à 200 % et
  sur une tablette (800 × 1280 dp) : chaque commande mesure 48 dp au moins et porte un nom.
- Contraste : 4,5:1 au moins pour chaque couple texte et fond (`DesignTest`).
- Non vérifié automatiquement : la « taille d'affichage » maximale combinée à la police maximale.

## À vérifier sur un téléphone (propriétaire)

1. Activer TalkBack, parcourir : premier lancement, création du compte, invitation, conversation,
   réglages. Chaque bouton doit être annoncé par un nom compréhensible ; l'ordre de lecture doit suivre
   l'écran de haut en bas.
2. Provoquer une erreur (phrase de passe trop courte) : elle doit être lue sans avoir à la chercher.
3. Enregistrer un message vocal avec TalkBack actif : la voix de TalkBack ne doit pas empêcher de
   démarrer ni d'arrêter l'enregistrement.
4. Régler la police au maximum et la taille d'affichage au maximum : aucun texte coupé, aucun bouton
   hors d'atteinte, sur chaque écran.
5. Passer le téléphone en anglais (ou la langue de l'application, Android 13+) : aucun texte français
   ne doit rester.

Noter le résultat dans `docs/DEVICE_TESTING.md`.
