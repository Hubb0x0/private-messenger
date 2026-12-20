// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.widget.EditText
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * L'application en anglais (langue par défaut des ressources) : premier écran, erreur du modèle, puis
 * les écrans qui suivent la création du compte. Les textes français sont vérifiés par [AppTest].
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "en")
class EnglishTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val model get() = (rule.activity.application as TestApplication).model

    private fun field(tag: String): EditText {
        rule.waitForIdle()
        return requireNotNull(rule.activity.window.decorView.findViewWithTag(tag)) { "champ $tag absent" }
    }

    private fun type(tag: String, text: String) {
        rule.runOnUiThread { field(tag).setText(text) }
    }

    private fun click(tag: String) {
        rule.onNodeWithTag(tag).apply { runCatching { performScrollTo() } }.performClick()
        rule.waitForIdle()
    }

    @Test
    fun the_first_screen_and_the_screens_after_account_creation_are_in_english() {
        // Premier écran : titre, explication, champs et bouton.
        rule.onNodeWithText("Private Messenger").assertExists()
        rule.onNodeWithText("No phone number, no email", substring = true).assertExists()
        assertEquals("Passphrase (at least 12 characters)", field("passphrase").hint.toString())
        assertEquals("Confirm the passphrase", field("confirm").hint.toString())
        assertEquals("Relay (.onion:port address)", field("relay").hint.toString())
        rule.onNodeWithTag("create").assertTextEquals("Create my identity")

        // Erreur produite par le modèle (hors de Compose) : elle vient des mêmes ressources.
        click("create")
        rule.onNodeWithTag("error").assertTextEquals("The passphrase must be at least 12 characters long.")

        type("passphrase", PASS)
        type("confirm", PASS)
        type("relay", RELAY)
        click("create")
        assertTrue(model.unlocked)

        // Après la création du compte : explication du rythme du facteur, puis la liste des contacts.
        rule.onNodeWithText("Welcome: the courier").assertExists()
        rule.onNodeWithTag("rhythm-explanation").assertTextContains("The courier is a separate part of the app", substring = true)
        rule.onNodeWithTag("mode-DISCREET").assertTextContains("Discreet (default)")
        rule.onNodeWithTag("mode-BALANCED").assertTextContains("Balanced")
        rule.onNodeWithTag("mode-FAST").assertTextContains("Fast")
        click("rhythm-done")
        rule.onNodeWithText("Contacts").assertExists()
        rule.onNodeWithTag("poll").assertTextEquals("Collect")
        rule.onNodeWithTag("lock").assertTextEquals("Lock")
        rule.onNodeWithTag("invite").assertTextEquals("Invite")
        rule.onNodeWithTag("accept").assertTextEquals("Accept an invitation")

        click("lock")
        rule.onNodeWithText("App locked").assertExists()
        rule.onNodeWithTag("unlock").assertTextEquals("Unlock")
    }

    private companion object {
        const val PASS = "correct horse battery staple"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
    }
}
