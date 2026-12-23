// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertContentDescriptionEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Accessibilité : ce qu'un lecteur d'écran (TalkBack) reçoit, et l'écran avec une police deux fois
 * plus grande. Le comportement réel de TalkBack se vérifie sur appareil (docs/ACCESSIBILITY.md).
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class AccessibilityTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val app get() = rule.activity.application as TestApplication
    private val model get() = app.model

    private val nav by lazy { Nav(rule) { model } }
    private fun field(tag: String) = nav.field(tag)
    private fun type(tag: String, text: String) = nav.type(tag, text)
    private fun click(tag: String) = nav.click(tag)

    private fun onboard(finish: Boolean = true) = nav.onboard(PASS, RELAY, finish = finish)

    private fun addContact() {
        click("accept")
        type("contact-name", "Alice")
        type("invite-input", "pm://invite/fake")
        click("accept-review")
        click("accept-confirm")
    }

    @Test
    fun symbol_buttons_are_read_by_their_meaning_not_by_their_symbol() {
        onboard()
        addContact()
        rule.onNodeWithTag("menu").assertContentDescriptionEquals("Menu de la conversation")
        rule.onNodeWithTag("safety").assertContentDescriptionEquals("Numéro de sécurité")
        rule.onNodeWithTag("attach").assertContentDescriptionEquals("Joindre")
        rule.onNodeWithTag("voice-record").assertContentDescriptionEquals("Enregistrer un message vocal")
        // Le symbole lui-même n'est pas lu.
        rule.onNodeWithText("⋮").assertDoesNotExist()
        rule.onNodeWithText("🎤").assertDoesNotExist()

        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        click("groups")
        click("group-create")
        type("group-name", "Famille")
        type("group-alias", "Moi")
        click("group-create-confirm")
        rule.onNodeWithTag("group-menu").assertContentDescriptionEquals("Menu du groupe")
    }

    @Test
    fun screen_titles_are_headings_and_messages_are_announced() {
        rule.onNodeWithText("Messagerie privée").assert(isHeading())
        click("welcome-next")
        click("relay-intro-next")
        // Une erreur est une zone « vivante » : le lecteur d'écran la lit dès qu'elle apparaît.
        click("passphrase-next")
        rule.onNodeWithTag("error").assert(
            SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite),
        )
        onboard(finish = false)
        rule.onNodeWithText("Bienvenue : le facteur").assert(isHeading())
        // Un choix exclusif est annoncé comme un bouton radio, avec son état.
        rule.onNodeWithTag("mode-DISCREET")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton))
            .assertIsSelected()
        nav.finishFirstLaunch()
        // Le titre de l'écran est un titre ; l'onglet du même nom est un onglet, annoncé avec son état.
        rule.onNode(hasText("Discussions") and isHeading()).assertExists()
        rule.onNodeWithTag("tab-chats")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab))
            .assertIsSelected()
        click("tab-contacts")
        rule.onNode(hasText("Contacts") and isHeading()).assertExists()
    }

    @Test
    fun the_first_screen_explains_what_a_relay_is() {
        click("welcome-next")
        for (drawing in 1..3) rule.onNodeWithTag("relay-drawing-$drawing").performScrollTo().assertIsDisplayed()
        click("relay-intro-next")
        type("passphrase", PASS)
        type("confirm", PASS)
        click("passphrase-next")
        rule.onNodeWithText("Un relais est un serveur", substring = true).assertExists()
    }

    @Test
    @Config(fontScale = 2f)
    fun with_a_font_twice_as_large_every_button_of_the_main_screen_stays_reachable() {
        assertEquals(2f, rule.activity.resources.configuration.fontScale, 0f)
        onboard()
        assertTrue(model.unlocked)
        rule.onNode(hasText("Discussions") and isHeading()).assertIsDisplayed()
        for (tag in listOf("poll", "lock", "new", "tab-chats", "tab-contacts", "settings")) {
            rule.onNodeWithTag(tag).assertIsDisplayed()
        }
        rule.onNodeWithTag("groups").performScrollTo().assertIsDisplayed()
        click("tab-contacts")
        for (tag in listOf("invite", "accept")) rule.onNodeWithTag(tag).performScrollTo().assertIsDisplayed()
        click("settings")
        rule.onNode(hasText("Réglages") and isHeading()).assertIsDisplayed()
    }

    private companion object {
        const val PASS = "cheval correct pile agrafe"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
    }
}
