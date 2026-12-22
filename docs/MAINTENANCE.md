# Maintenance : failles signalées, dépendances, contrôle mensuel

## 1. Quand une faille est signalée

Les délais visés sont ceux de `docs/SECURITY.md`. Déroulé :

1. **Accuser réception** (7 jours au plus), par le signalement privé GitHub. Ne rien dire en public.
2. **Reproduire** sur le commit indiqué. Écrire un test qui échoue à cause de la faille : il restera
   dans le dépôt (même règle que pour la red team, `docs/REDTEAM.md`).
3. **Classer** :
   - *critique* : lecture d'un message ou d'une clé, lien entre deux utilisateurs, exécution de code,
     contournement du verrouillage ;
   - *importante* : fuite de métadonnées nouvelle, déni de service durable d'un relais ou d'un compte ;
   - *mineure* : le reste.
4. **Corriger dans une branche privée** (avis de sécurité GitHub, qui fournit une copie privée du
   dépôt). Boucle de vérification complète (CLAUDE.md §6). Pas de message de commit qui décrit
   l'attaque avant la publication.
5. **Publier** : nouvelle version (`docs/DISTRIBUTION.md`), puis avis de sécurité public avec la cause,
   les versions touchées, le correctif, ce que les utilisateurs doivent faire, et le nom de la personne
   qui a signalé si elle le souhaite.
6. **Consigner** dans `docs/AUDIT.md` : cause, correctif, test de non-régression.

Si la faille est dans une dépendance (libsignal, OpenMLS, Arti, SQLCipher…) : prévenir aussi le projet
amont par son canal privé, **avec l'accord du propriétaire** pour tout envoi extérieur.

Si la faille est exploitée activement et qu'aucun correctif n'est prêt : le dire aux utilisateurs
(README, notes de version) avec une mesure d'attente, plutôt que de se taire.

## 2. Politique de mise à jour des dépendances

- **Toute dépendance nouvelle** est inscrite dans `DECISIONS.md` (nom, version, licence, raison,
  alternatives) et passe `cargo audit` et `cargo deny` (CLAUDE.md, règle 7).
- **Compagnon « voix anonymisée »** : whisper.cpp et espeak-ng sont suivis à la main (pas de `cargo audit`) ;
  versions et empreintes en tête de `scripts/voix-build.sh`.
- **Versions figées** : `Cargo.lock`, `rust-toolchain.toml`, `android/gradle/verification-metadata.xml`
  (empreinte de chaque dépendance Gradle), versions du SDK et du NDK dans `docs/BUILD.md`. Une mise à
  jour est toujours un commit explicite, jamais un effet de bord.
- **Correctifs de sécurité** (alerte `cargo audit`, OSV ou annonce amont) : mise à jour sous 7 jours si
  le code touché est utilisé, puis nouvelle version.
- **Dépendances de cryptographie et de transport** (libsignal, OpenMLS, Arti, SQLCipher, ring) : lire le
  journal des changements avant de monter de version ; relancer les tests de la red team et le fuzzing
  des formats concernés ; noter dans `DECISIONS.md` ce qui change pour le protocole.
- **Autres dépendances** : montée de version groupée une fois par mois, CI entièrement verte.
- **Exceptions de `cargo deny` et `cargo audit`** (`deny.toml`) : chacune porte sa justification ; elles
  sont relues chaque mois et retirées dès qu'elles ne sont plus nécessaires.
- **Chaîne Rust** : suivre la version stable, au plus tard une version de retard ; un changement de
  compilateur change les empreintes des builds, donc jamais entre une étiquette et sa release.
- **Android** : relever `targetSdk` chaque année (exigence d'Accrescent et bonne pratique) ; Robolectric
  dès qu'il prend en charge la nouvelle API.

## 3. À vérifier chaque mois

Environ une heure. Cocher dans un ticket ou un fichier daté.

- [ ] `cargo audit` et `cargo deny check` sur `main` : aucune alerte nouvelle.
- [ ] `python3 scripts/osv-gradle.py` (dépendances Android contre la base OSV) : aucune alerte.
- [ ] Annonces de sécurité de : libsignal, OpenMLS, Arti / Tor, SQLCipher, Android (bulletin mensuel).
- [ ] CI de `main` verte sur le dernier commit, y compris « Tor réel » et « Builds reproductibles ».
- [ ] Exceptions de `deny.toml` : toujours justifiées ?
- [ ] Signalements privés GitHub : aucun sans réponse depuis plus de 7 jours.
- [ ] Journal de transparence : `pm-release check` ; la copie gardée ailleurs concorde
      (`pm-release witness`).
- [ ] Relais exploités par le projet, s'il y en a : système à jour, service onion joignable
      (`scripts/check-onion-relay.sh`), disque et mémoire normaux.
- [ ] Compte GitHub : clé physique toujours exigée, aucun jeton ou application inconnus, protection de
      `main` intacte.
- [ ] Une fois par trimestre : campagne de fuzzing longue (toutes les cibles, une heure chacune) et
      relecture de `docs/THREAT_MODEL.md`.
