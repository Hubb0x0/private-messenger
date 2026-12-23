// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.util.TypedValue
import android.view.View
import android.widget.EditText
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import app.privatemessenger.ui.appColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Champs natifs lisibles en clair et en sombre (texte blanc sur fond clair, vu sur un vrai téléphone). */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [28, 36], qualifiers = "fr-notnight")
class ThemeTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val nav by lazy { Nav(rule) { (rule.activity.application as TestApplication).model } }

    private fun contrast(a: Color, b: Color): Float {
        val (x, y) = a.luminance() to b.luminance()
        return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
    }

    private fun EditText.themeColor(attr: Int): Color {
        val v = TypedValue()
        assertTrue(context.theme.resolveAttribute(attr, v, true))
        return Color(if (v.resourceId != 0) context.getColor(v.resourceId) else v.data)
    }

    private fun check(dark: Boolean) {
        val colors = appColors(dark)
        nav.click("welcome-next")
        nav.click("relay-intro-next")
        for (tag in listOf("passphrase", "confirm", "relay")) {
            if (tag == "relay") {
                nav.type("passphrase", PASS)
                nav.type("confirm", PASS)
                nav.click("passphrase-next")
            }
            val field = nav.field(tag)
            // Fond du champ, fond de l'écran, et fond des boîtes de dialogue qui contiennent les mêmes champs.
            for (ground in listOf(colors.surfaceVariant, colors.surface, colors.surfaceContainerHigh)) {
                fun atLeast(min: Float, what: String, color: Color, on: Color = ground) {
                    val c = contrast(color.compositeOver(on), on)
                    assertTrue("$tag, $what : contraste $c", c >= min)
                }
                atLeast(4.5f, "texte", Color(field.currentTextColor))
                val hint = Color(field.currentHintTextColor)
                if (hint.alpha == 0f) {
                    // Le nom du champ est écrit au-dessus, dans la couleur du texte ; dedans il ne sert qu'à TalkBack.
                    assertTrue("$tag : nom au-dessus", nav.present("$tag-label"))
                    atLeast(4.5f, "nom du champ", colors.onSurface)
                } else {
                    atLeast(4.5f, "indication", hint)
                }
                atLeast(4.5f, "texte sélectionné", Color(field.currentTextColor), Color(field.highlightColor).compositeOver(ground))
                atLeast(3f, "curseur et poignées", field.themeColor(android.R.attr.colorAccent))
            }
        }
        // Icônes du système (heure, batterie) lisibles sur le fond de l'écran.
        val v = TypedValue()
        rule.activity.theme.resolveAttribute(android.R.attr.windowLightStatusBar, v, true)
        assertEquals("icônes foncées sur fond clair", !dark, v.data != 0)
        assertEquals(View.VISIBLE, rule.activity.window.decorView.visibility)
    }

    @Test
    fun native_fields_are_readable_in_light_mode() = check(dark = false)

    @Test
    @Config(qualifiers = "fr-night")
    fun native_fields_are_readable_in_dark_mode() = check(dark = true)

    @Test
    fun the_relay_can_be_scanned_from_the_first_screen() {
        nav.click("welcome-next")
        nav.click("relay-intro-next")
        nav.type("passphrase", PASS)
        nav.type("confirm", PASS)
        nav.click("passphrase-next")
        rule.onNodeWithTag("relay-help").performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag("relay-scan").performScrollTo().performClick()
        rule.waitForIdle()
        // Sans permission, la caméra ne s'ouvre pas : le texte d'explication s'affiche, le scan peut s'arrêter.
        rule.onNodeWithTag("camera-permission").performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag("relay-scan").performScrollTo().performClick()
        rule.onNodeWithTag("camera-permission").assertDoesNotExist()
    }

    private companion object {
        const val PASS = "cheval correct pile agrafe"
    }
}
