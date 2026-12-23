# Partie 2 — bilan des modules (2026-12-23)

Statut : **décidé par le propriétaire le 2026-12-23** (`DECISIONS.md`) : obfs4 gardé et fusionné en premier ; coffre leurre
gardé après mesure sur un vrai téléphone ; voix et Bluetooth sur leurs branches jusqu'aux essais réels ; mode direct et
mixnet abandonnés pour la première version. Aucun nouveau module. Rien de la partie 2 n'est dans `main` ni dans `claude/redteam`. Chaque module
est sur sa branche, désactivé par défaut. Aucun n'a tourné sur un émulateur ni sur un vrai téléphone.

## Garder, améliorer ou abandonner

| Module | Branche | Taille de l'APK | Nouvelles dépendances | Recommandation | Raison |
|---|---|---|---|---|---|
| Réponses, réglage des vocaux, médias de groupe (partie 1) | `claude/redteam` | +84 Kio pour les médias de groupe | aucune | **garder** | le relais ne voit rien de plus, sauf un média de groupe, repéré 3 fois sur 4 (RT-24) |
| 2. Ponts obfs4 | `claude/mod-obfs4` | environ +3,7 Mo de contenu ; fichier plus petit (43,3 Mo), car compressé | petit programme Go sur les paquets obfs4 de `lyrebird`, compilé depuis les sources | **garder, à fusionner en premier** | utile dès que Tor est bloqué, sans accès au coffre, jamais de repli direct |
| 1. Coffre leurre | `claude/mod-coffre-leurre` | +108 Ko | aucune | **garder, après mesure sur un vrai téléphone** | tient face à une copie des fichiers ; coûte à tous environ 280 Mio et une ouverture deux fois plus longue |
| 3. Voix anonymisée | `claude/mod-voix` | +42 Ko, et une application séparée de 64,9 Mo | dans le compagnon seulement | **améliorer** | la vraie voix ne part jamais, mais vitesse et qualité inconnues sur un téléphone |
| 5. Bluetooth sans Internet | `claude/mod-bluetooth` | +225 Ko | `snow` | **améliorer** | nos données ne trahissent rien ; l'adresse radio choisie par Android reste à vérifier |
| 4. Mode direct | `claude/mod-direct` | +1,35 Mo | service onion d'Arti et trois petits paquets | **abandonner pour la première version** | qui observe les deux connexions relie 92 % des téléphones en une heure en Discret (5 % par relais) |
| 6. Mixnet | `claude/mod-mixnet` | aucune | aucune | **abandonner** | aucun gain contre le relais, presque aucun dès qu'un téléphone a une coupure par jour |

## Le coffre leurre : à fusionner avant la première version

Il change le format du coffre pour tous et ne convertit pas les anciens. S'il est retenu, il doit entrer **avant la
première version publique**. Ensuite, chaque utilisateur devrait recréer son coffre.

À mesurer avant de le retenir : les traces laissées par le système de fichiers (F2FS) d'un vrai téléphone, le temps
d'ouverture sur un appareil modeste.

## Bluetooth : condition bloquante

Si l'adresse radio ne change pas à chaque fenêtre sur de vrais téléphones, le module permet de suivre un appareil et ne
doit pas être intégré en l'état. Il faut deux téléphones et un récepteur (`docs/DEVICE_TESTING.md` de la branche).

## Fusionner les modules entre eux

Les branches ont été écrites séparément. Fusion simulée deux à deux, documentation mise à part :

- **coffre leurre et mode direct** : les deux passent les formats du facteur en version 7, avec un sens différent pour la
  demande 11. Il faudra une version 8 et renuméroter ;
- **Bluetooth et mode direct** : types de message différents (24 et 25, 22 et 23), mais mêmes fichiers du cœur ;
- **ponts obfs4** : conflits limités avec le coffre leurre (service du facteur) et le mode direct (transport) ;
- **voix** : textes de l'application et contrôle de l'APK seulement.

Ordre conseillé : ponts obfs4, coffre leurre, puis voix et Bluetooth après leurs essais. Boucle complète après chaque
fusion : une branche verte seule ne prouve rien sur le mélange.

## Vérifications faites

- **Coffre leurre, mode direct, Bluetooth** : boucle complète verte sur le code final, nouveaux formats fuzzés sans
  plantage, mutants examinés, APK conforme.
- **Ponts obfs4** : de même, mais après la dernière boucle complète, un test et une cible de fuzzing ont changé ; seules les
  vérifications du paquet concerné ont été refaites.
- **Voix** : le code Rust est identique à la base déjà vérifiée, sa boucle n'a pas été relancée. Le C++ du compagnon est
  testé et fuzzé (peu : 9 341 essais), mais sans mutants, l'outil ne lisant pas ce langage.
- **Mixnet** : simulation seulement, aucun code dans l'application.

Le détail est dans le `PROGRESS.md` de chaque branche. En chemin, un défaut de l'application de base a été trouvé et
corrigé (RT-34, ouvertures de coffre simultanées) : le mode direct et le Bluetooth ont la correction, les quatre autres
branches la recevront à la fusion.

## Ce qui manque à tous

- Émulateurs et vrais téléphones : aucun essai.
- CI : les branches des modules n'y sont pas passées.
- Relecture extérieure : questions ajoutées à `docs/EXTERNAL_AUDIT.md` de chaque branche de module.
