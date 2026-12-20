// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.accessibility.AccessibilityManager

/**
 * Une application du téléphone qui peut voir ce que l'utilisateur tape ou lit dans cette application :
 * un clavier, ou un service d'accessibilité. `system` : fournie avec le système (image d'usine).
 */
data class LocalComponent(val id: String, val label: String, val system: Boolean) {
    /** Nom montré à l'utilisateur. Le libellé vient d'une autre application : il est borné. */
    fun shown(): String {
        val name = label.filter { !it.isISOControl() }.trim().take(MAX_SHOWN)
        val pkg = id.take(MAX_SHOWN)
        return if (name.isEmpty() || name == pkg) pkg else "$name ($pkg)"
    }

    private companion object {
        const val MAX_SHOWN = 48
    }
}

/**
 * Menaces locales visibles depuis l'application (plan de travail, partie 5) : clavier actif et services
 * d'accessibilité actifs. L'application ne peut pas les empêcher d'agir ; elle avertit.
 */
data class LocalThreats(val keyboard: LocalComponent?, val accessibility: List<LocalComponent>) {
    /** Le clavier actif, s'il n'est pas fourni avec le système. */
    val thirdPartyKeyboard: LocalComponent? get() = keyboard?.takeIf { !it.system }

    /** Vrai s'il y a quelque chose à signaler. */
    val any: Boolean get() = thirdPartyKeyboard != null || accessibility.isNotEmpty()

    /**
     * Ce qui est signalé, sous une forme stable : sert à ne plus afficher un avertissement que
     * l'utilisateur a lu, et à l'afficher de nouveau dès que quelque chose change.
     */
    fun signature(): String =
        (listOfNotNull(thirdPartyKeyboard?.let { "k:${it.id}" }) + accessibility.map { "a:${it.id}" })
            .sorted().joinToString("|")

    /** Avertissement « clavier », ou `null`. */
    fun keyboardWarning(): String? = thirdPartyKeyboard?.let {
        "Votre clavier vient d'une application installée : ${it.shown()}. Un clavier voit tout ce que " +
            "vous tapez, phrase de passe comprise, et pourrait l'enregistrer ou l'envoyer. Préférez le " +
            "clavier fourni avec le système (réglages du téléphone, « Clavier à l'écran »)."
    }

    /** Avertissement « accessibilité », ou `null`. */
    fun accessibilityWarning(): String? = accessibility.takeIf { it.isNotEmpty() }?.let { list ->
        val names = list.joinToString(", ") { it.shown() + if (it.system) " [fourni avec le système]" else "" }
        "Service d'accessibilité actif : $names. Un tel service peut lire l'écran et ce que vous tapez " +
            "dans toutes les applications, celle-ci comprise. Si vous ne l'avez pas activé vous-même " +
            "(lecteur d'écran, par exemple), désactivez-le dans les réglages du téléphone, « Accessibilité »."
    }

    companion object {
        /** Rien à signaler. */
        val NONE = LocalThreats(null, emptyList())
    }
}

/** Lecture des menaces locales ; remplacée dans les tests. */
fun interface LocalThreatSource {
    fun read(): LocalThreats
}

/**
 * Lecture sur le téléphone. Aucune permission : le clavier actif et les services d'accessibilité actifs
 * se lisent dans les réglages du système. Une application qu'on ne peut pas examiner est tenue pour
 * installée par l'utilisateur (on avertit plutôt que de se taire).
 */
class AndroidLocalThreats(private val context: Context) : LocalThreatSource {
    override fun read(): LocalThreats = LocalThreats(keyboard(), accessibility())

    private fun setting(name: String): String =
        runCatching { Settings.Secure.getString(context.contentResolver, name) }.getOrNull().orEmpty()

    private fun keyboard(): LocalComponent? =
        ComponentName.unflattenFromString(setting(Settings.Secure.DEFAULT_INPUT_METHOD))?.let { component(it.packageName) }

    private fun accessibility(): List<LocalComponent> {
        val listed = setting(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).split(':')
            .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
        val running = runCatching {
            context.getSystemService(AccessibilityManager::class.java)
                ?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
        }.getOrNull().orEmpty()
        return (listed + running).distinct().sorted().take(MAX_SERVICES).map(::component)
    }

    private fun component(pkg: String): LocalComponent {
        val pm = context.packageManager
        val info = try {
            pm.getApplicationInfo(pkg, 0)
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
        val label = info?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() }.orEmpty()
        val system = info != null &&
            info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        return LocalComponent(pkg, label.ifBlank { pkg }, system)
    }

    private companion object {
        /** Borne d'affichage. */
        const val MAX_SERVICES = 8
    }
}
