// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Lecture du clavier actif et des services d'accessibilité actifs dans les réglages du système. */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class LocalThreatsTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun install(pkg: String, label: String, flags: Int) {
        val info = PackageInfo().apply {
            packageName = pkg
            applicationInfo = ApplicationInfo().apply {
                packageName = pkg
                this.flags = flags
                nonLocalizedLabel = label
            }
        }
        shadowOf(context.packageManager).installPackage(info)
    }

    private fun secure(name: String, value: String?) {
        Settings.Secure.putString(context.contentResolver, name, value)
    }

    private fun read() = AndroidLocalThreats(context).read()

    @Test
    fun nothing_is_reported_on_a_phone_without_keyboard_setting_or_service() {
        assertEquals(LocalThreats.NONE, read())
        assertFalse(read().any)
    }

    @Test
    fun a_keyboard_installed_by_the_user_is_reported_and_a_system_one_is_not() {
        install("com.example.clavier", "Clavier Malin", 0)
        secure(Settings.Secure.DEFAULT_INPUT_METHOD, "com.example.clavier/.Ime")
        assertEquals(LocalComponent("com.example.clavier", "Clavier Malin", false), read().thirdPartyKeyboard)

        install("com.android.inputmethod.latin", "Clavier AOSP", ApplicationInfo.FLAG_SYSTEM)
        secure(Settings.Secure.DEFAULT_INPUT_METHOD, "com.android.inputmethod.latin/.LatinIME")
        assertNull(read().thirdPartyKeyboard)
        assertFalse(read().any)

        // Clavier du système mis à jour par un magasin : toujours « du système ».
        install("com.example.usine", "Clavier d'usine", ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)
        secure(Settings.Secure.DEFAULT_INPUT_METHOD, "com.example.usine/.Ime")
        assertNull(read().thirdPartyKeyboard)
    }

    /** Une application qu'on ne peut pas examiner est signalée (on avertit plutôt que de se taire). */
    @Test
    fun a_keyboard_that_cannot_be_examined_is_reported() {
        secure(Settings.Secure.DEFAULT_INPUT_METHOD, "com.example.invisible/.Ime")
        assertEquals(LocalComponent("com.example.invisible", "com.example.invisible", false), read().thirdPartyKeyboard)
        // Réglage illisible : pas de clavier connu, rien d'inventé.
        secure(Settings.Secure.DEFAULT_INPUT_METHOD, "n'importe quoi")
        assertNull(read().keyboard)
    }

    @Test
    fun every_enabled_accessibility_service_is_reported_once() {
        install("com.example.lecteur", "Lecteur", ApplicationInfo.FLAG_SYSTEM)
        install("com.example.espion", "Aide utile", 0)
        secure(
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            "com.example.lecteur/.Service:com.example.espion/.A:com.example.espion/.B:pas un composant",
        )
        assertEquals(
            listOf(
                LocalComponent("com.example.espion", "Aide utile", false),
                LocalComponent("com.example.lecteur", "Lecteur", true),
            ),
            read().accessibility,
        )
        assertTrue(read().any)
        assertEquals("a:com.example.espion|a:com.example.lecteur", read().signature())
    }

    /** Le libellé vient d'une autre application : borné et sans caractère de contrôle à l'affichage. */
    @Test
    fun names_shown_to_the_user_are_bounded() {
        val long = LocalComponent("com.example." + "x".repeat(200), "Ligne 1\nLigne 2" + "y".repeat(200), false)
        val shown = long.shown()
        assertFalse(shown.contains('\n'))
        assertTrue(shown.length <= 48 + 48 + 3)
        assertEquals("com.example.a", LocalComponent("com.example.a", "com.example.a", false).shown())
        assertEquals("com.example.a", LocalComponent("com.example.a", "  ", false).shown())
        val texts = (context as TestApplication).model.texts
        val threats = LocalThreats(LocalComponent("k", "K", false), listOf(LocalComponent("a", "A", true)))
        assertEquals("a:a|k:k", threats.signature())
        assertTrue(requireNotNull(threats.keyboardWarning(texts)).contains("K (k)"))
        assertTrue(requireNotNull(threats.accessibilityWarning(texts)).contains("A (a) [fourni avec le système]"))
        assertNull(LocalThreats.NONE.keyboardWarning(texts))
        assertNull(LocalThreats.NONE.accessibilityWarning(texts))
    }
}
