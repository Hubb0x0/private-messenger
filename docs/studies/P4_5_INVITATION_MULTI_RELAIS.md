# Partie 4, point 5 — Plusieurs relais par invitation : note de conception (option B retenue)

Statut : **option B codée** (2026-12-22, décision du propriétaire) : repli proposé à la création, un seul
relais dans l'invitation, format et usage unique inchangés. Les autres options ne sont pas codées.

*Texte d'origine :* rien n'est codé. Ce point n'était pas marqué [ÉTUDE] dans le plan de travail, mais sa mise
en œuvre touche une garantie de sécurité documentée (l'usage unique d'une invitation). La règle 10 de
CLAUDE.md demande dans ce cas de s'arrêter et de poser la question.

## 1. Où en est l'application

- L'utilisateur peut déjà enregistrer jusqu'à 16 relais (réglages, « Vos relais ») et choisir celui des
  nouvelles invitations. Les deux sens d'une conversation sont placés sur des relais différents dès
  qu'il en a deux (RT-17).
- Une invitation ne désigne qu'**un** relais : celui où l'invitant attend la demande.
- Depuis le point 4.2 (reprise d'une poignée de main interrompue), une demande qui n'a pas pu être
  déposée parce que le relais ne répondait pas est conservée et renvoyée à la relève suivante. Une panne
  passagère du relais de l'invitation ne fait donc plus échouer l'ajout du contact.
- Cas qui reste sans solution : le relais de l'invitation disparaît pour de bon pendant les 7 jours de
  validité. Il faut alors refaire une invitation sur un autre relais.

## 2. Ce que « plusieurs relais par invitation » changerait

L'invitation (format v3) porterait deux ou trois files, sur des relais différents, avec le même lot de
clés. Celui qui accepte utiliserait la première file joignable.

**Le problème.** Aujourd'hui, c'est le relais qui garantit l'usage unique : une file d'invitation
n'accepte qu'un dépôt. Si quelqu'un intercepte le lien et l'utilise avant le vrai destinataire, celui-ci
est **refusé tout de suite** et l'application le lui dit (« invitation déjà utilisée »). C'est un signal
d'alerte utile. Avec plusieurs files, l'intercepteur peut déposer sur la file 2 pendant que le vrai
destinataire dépose sur la file 1 : les deux dépôts sont acceptés, l'invitant retient le premier qu'il
relève, et le perdant attend sans jamais recevoir de refus. Le signal d'alerte disparaît. Le numéro de
sécurité reste la vraie défense dans les deux cas, mais on perd un indice.

## 3. Options

| | Option | Sécurité | Coût |
|---|---|---|---|
| 0 | **Ne rien changer au protocole.** S'appuyer sur la reprise (4.2) ; documenter « si le relais a disparu, refaites une invitation ». | Inchangée. | Aucun. |
| B | **Repli à la création seulement** : si le relais choisi ne répond pas au moment de créer l'invitation, l'application propose d'en utiliser un autre de la liste. L'invitation ne porte toujours qu'un relais. | Inchangée. | Faible (cœur et écran, aucun format modifié). |
| A | **Invitation v3 à plusieurs files, la première joignable sert.** | Perte du refus immédiat décrit au §2. | Élevé : format, poignée de main, reprise, instantané, QR plus dense (+130 octets par relais), fuzzing, écran. |
| A′ | **Invitation v3, dépôt sur toutes les files joignables.** Un refus sur l'une d'elles redonne l'alerte « déjà utilisée ». L'invitant garde la première demande valide et détruit les autres files. | Alerte conservée, sauf si le relais où l'intercepteur a déposé est injoignable pour le vrai destinataire. | Le plus élevé (tout A, plus le tri des demandes en double), et une partie maison du protocole plus grande à auditer et à modéliser (partie 5). |

## 4. Recommandation

**Option B**, et rien d'autre pour l'instant. Depuis la reprise 4.2, le gain réel de A ou A′ se limite au
cas d'un relais disparu définitivement en moins de 7 jours, alors que leur coût porte sur la poignée de
main, la partie la plus sensible du protocole maison. A′ pourra être repris après l'audit externe si le
besoin se confirme à l'usage.

## 5. Questions pour le propriétaire

1. Option 0, B, A ou A′ ?
2. Si B : repli **proposé** à l'utilisateur (un message « ce relais ne répond pas, utiliser tel autre ? »)
   ou **automatique** ? Ma préférence : proposé, puisque le relais des invitations est un choix explicite.
