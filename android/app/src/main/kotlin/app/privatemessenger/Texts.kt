// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

/**
 * Textes affichés à l'utilisateur, lus dans les ressources Android (`strings.xml` de `res/values` et `res/values-fr`) dans la
 * langue de l'application. Injecté dans les classes sans `Context` (le modèle, les avertissements) ; les
 * écrans Compose utilisent `stringResource`, les services `getString`.
 */
fun interface Texts {
    /** Texte de la ressource [id], ses paramètres (`%1$s`, `%1$d`…) remplacés par [args]. */
    fun get(id: Int, vararg args: Any): String
}
