// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.text.InputType
import android.text.method.PasswordTransformationMethod
import androidx.activity.ComponentActivity
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertContentDescriptionEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import app.privatemessenger.ui.appColors
import app.privatemessenger.ui.chatColors
import app.privatemessenger.ui.clockTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.pm_ffi.MessengerEvent

/** Nouvelle interface : navigation, non lus, recherche, saisie, alertes, contrastes, QR codes. */
@RunWith(RobolectricTestRunner::class)
// Texte mesuré et dessiné pour de vrai : sans cela, « coupé » ou « à l'écran » ne voudrait rien dire.
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr-w411dp-h891dp")
class DesignTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val app get() = rule.activity.application as TestApplication
    private val model get() = app.model
    private val state get() = app.factory.state
    private val nav by lazy { Nav(rule) { model } }
    private fun click(tag: String) = nav.click(tag)

    private fun contact(name: String): String {
        val id = FakeBackend(state).accept("pm://invite/fake", RELAY, name)
        return id
    }

    private fun receive(contact: String, text: String) {
        state.receive(contact, text)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
    }

    private fun back() {
        rule.runOnUiThread { (rule.activity as ComponentActivity).onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
    }

    private fun heading(text: String) = rule.onNode(hasText(text) and isHeading()).assertIsDisplayed()

    @Test
    fun three_tabs_and_the_back_key_lead_where_expected() {
        nav.onboard(PASS, RELAY)
        heading("Discussions")
        rule.onNodeWithTag("tab-chats").assertIsSelected()
        click("tab-contacts")
        heading("Contacts")
        rule.onNodeWithTag("tab-contacts").assertIsSelected()
        click("settings")
        heading("Réglages")
        click("section-security")
        heading("Verrouillage et sécurité")
        assertFalse("pas d'onglets dans une page", nav.present("tab-chats"))
        back()
        heading("Réglages")
        back()
        heading("Discussions")
        val id = contact("Alice")
        receive(id, "salut")
        click("contact-Alice")
        click("menu")
        assertEquals(Screen.ChatSettings(id), model.screen)
        back()
        assertEquals(Screen.Conversation(id), model.screen)
        click("safety")
        back()
        assertEquals(Screen.Conversation(id), model.screen)
        back()
        heading("Discussions")
    }

    /** Seul le scan vérifie : c'est écrit, et aucun bouton ne permet de s'en passer. */
    @Test
    fun the_safety_screen_says_that_only_a_scan_in_person_verifies() {
        nav.onboard(PASS, RELAY)
        val id = contact("Alice")
        rule.runOnUiThread { model.show(Screen.Conversation(id)) }
        click("safety")
        rule.onNodeWithTag("safety-remote").performScrollTo().assertTextEquals(
            "À distance, vous pouvez comparer les chiffres, mais le contact ne passe « vérifié » qu'après un scan en personne.",
        )
        val actions = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes().mapNotNull { it.config.getOrNull(SemanticsProperties.TestTag) }
        assertEquals(setOf("back", "safety-scan"), actions.toSet())
        rule.runOnUiThread { model.verifyScanned(id, model.safety!!.qr) }
        rule.waitForIdle()
        assertTrue(model.contacts.single { it.id == id }.verified)
        assertFalse(nav.present("safety-remote"))
    }

    /** RT-38 : dit partout où l'on pourrait renvoyer le message, et disparaît dès qu'il est confié. */
    @Test
    fun messages_kept_in_the_app_are_announced_until_they_leave() {
        nav.onboard(PASS, RELAY)
        val id = contact("Alice")
        assertFalse(nav.present("kept-here"))
        state.unsent = true
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        rule.onNodeWithTag("kept-here").assertExists()
        rule.runOnUiThread { model.show(Screen.Conversation(id)) }
        rule.waitForIdle()
        rule.onNodeWithTag("kept-here").assertIsDisplayed()
        state.unsent = false
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        assertFalse(nav.present("kept-here"))
    }

    @Test
    fun the_first_contact_tutorial_can_be_skipped_and_seen_again_from_the_help() {
        nav.onboard(PASS, RELAY, finish = false)
        click("rhythm-done")
        assertEquals(Screen.Tutorial(first = true), model.screen)
        click("tutorial-skip")
        assertEquals(Screen.Chats, model.screen)
        click("settings")
        click("section-help")
        for (n in 1..3) rule.onNodeWithTag("relay-drawing-$n").performScrollTo().assertIsDisplayed()
        click("help-tutorial")
        click("tutorial-next")
        rule.onNodeWithText("Comparez le numéro de sécurité").assertExists()
        click("tutorial-next")
        // L'avancement est l'état réel : rien n'est coché tant que rien n'est fait.
        rule.onNodeWithTag("step-code").assertExists()
        assertEquals(0, rule.onAllNodes(androidx.compose.ui.test.hasContentDescription("Fait", substring = true)).fetchSemanticsNodes().size)
        click("tutorial-done")
        assertEquals("retour là d'où l'on vient", Screen.SettingsPage(SettingsSection.HELP), model.screen)
    }

    /** Non lus : comptés dans la mémoire, seul le repère « lu jusqu'ici » est gardé, dans le coffre. */
    @Test
    fun unread_messages_are_counted_until_the_conversation_is_opened_and_only_the_vault_remembers() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        val before = state.prefs.keys.toSet()
        receive(alice, "un")
        receive(alice, "deux")
        assertEquals(2, model.summaries.getValue(alice).unread)
        rule.onNodeWithTag("tab-chats-count", useUnmergedTree = true).assertExists()
        assertEquals("recevoir n'écrit rien", before, state.prefs.keys)
        click("filter-unread")
        rule.onNodeWithTag("contact-Alice").assertIsDisplayed()
        click("contact-Alice")
        back()
        assertEquals(0, model.summaries.getValue(alice).unread)
        assertFalse(nav.present("contact-Alice"))
        rule.onNodeWithTag("empty-unread").assertExists()
        assertEquals(setOf("read_$alice"), state.prefs.keys - before)
        assertFalse("aucun texte dans le repère", state.prefs.getValue("read_$alice").contains("deux"))
        // Un message lu le reste après un verrouillage ; rien ne reste en mémoire pendant.
        click("lock")
        assertTrue(model.summaries.isEmpty())
        nav.type("passphrase", PASS)
        click("unlock")
        assertEquals(0, model.summaries.getValue(alice).unread)
        // Contact supprimé : son repère aussi.
        rule.runOnUiThread { model.deleteContact(alice) }
        rule.waitForIdle()
        assertEquals(before, state.prefs.keys.toSet())
    }

    /** Recherche : dans le coffre ouvert, sans rien écrire, oubliée au verrouillage. */
    @Test
    fun search_finds_names_and_messages_and_leaves_no_trace() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        contact("Bruno")
        receive(alice, "Rendez-vous à l'Été prochain")
        val prefs = state.prefs.toMap()
        val files = rule.activity.dataDir.walkTopDown().filter { it.isFile }.map { it.path to it.length() }.toSet()
        nav.type("search", "ete")
        nav.settleSearch()
        rule.onNodeWithTag("contact-Alice").assertIsDisplayed()
        rule.onNodeWithTag("preview", useUnmergedTree = true).assertTextContains("Été prochain", substring = true)
        assertFalse(nav.present("contact-Bruno"))
        nav.type("search", "BRU")
        nav.settleSearch()
        rule.onNodeWithTag("contact-Bruno").assertIsDisplayed()
        assertFalse(nav.present("contact-Alice"))
        nav.type("search", "zzz")
        nav.settleSearch()
        rule.onNodeWithTag("empty-search").assertExists()
        assertEquals("rien d'écrit dans le coffre", prefs, state.prefs.toMap())
        assertEquals("aucun fichier", files, rule.activity.dataDir.walkTopDown().filter { it.isFile }.map { it.path to it.length() }.toSet())
        click("lock")
        assertEquals("", model.search)
        assertTrue(model.searchHits.isEmpty())
    }

    @Test
    fun the_microphone_becomes_send_as_soon_as_something_is_written() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        assertTrue(nav.present("voice-record") && !nav.present("send"))
        nav.type("message-input", "   ")
        assertFalse("des espaces ne sont pas un message", nav.present("send"))
        nav.type("message-input", "bonjour")
        assertTrue(nav.present("send") && !nav.present("voice-record"))
        click("send")
        assertTrue("champ vidé : retour du micro", nav.present("voice-record"))
        // L'heure et rien d'autre : l'app ne connaît ni « en attente de départ » ni « déposé ».
        val at = state.histories.getValue(alice).single().at.toLong()
        rule.onNodeWithTag("message-time").assertTextEquals(clockTime(at))
        rule.runOnUiThread { model.setVoiceOff(true) }
        rule.waitForIdle()
        assertTrue("sans vocaux, « Envoyer » est toujours là", nav.present("send"))
    }

    @Test
    fun a_changed_key_is_shown_as_an_alert_that_leads_to_the_safety_number() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        state.update(alice) { it.copy(identityChanged = true) }
        state.events += MessengerEvent.IdentityChanged(alice)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        rule.onNodeWithTag("contact-Alice").assertTextContains("clé changée", substring = true)
        click("contact-Alice")
        rule.onNodeWithText("Envoi bloqué : la clé a changé").assertIsDisplayed()
        rule.onNodeWithTag("key-changed").assertIsDisplayed()
        nav.type("message-input", "secret")
        click("send")
        assertTrue("toujours bloqué", state.histories[alice].isNullOrEmpty())
        click("key-changed-check")
        assertEquals(Screen.Safety(alice), model.screen)
    }

    /** Soixante chiffres, sans coupe ni points de suspension, même en très grande police. */
    private fun fullNumber() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        rule.runOnUiThread { model.show(Screen.Safety(alice)) }
        rule.onNodeWithTag("digits").performScrollTo()
        val tiles = rule.onAllNodes(androidx.compose.ui.test.hasTestTag("digits-tile"), useUnmergedTree = true)
        val width = rule.activity.window.decorView.width
        val seen = StringBuilder()
        for (i in 0 until tiles.fetchSemanticsNodes().size) {
            val bounds = tiles[i].performScrollTo().fetchSemanticsNode().boundsInRoot
            assertTrue("case $i hors de l'écran", bounds.left >= 0f && bounds.right <= width)
            val layouts = mutableListOf<TextLayoutResult>()
            tiles[i].performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            seen.append(layout.layoutInput.text.text)
            assertEquals("case $i sur une ligne", 1, layout.lineCount)
            assertFalse("case $i coupée", layout.didOverflowHeight || layout.didOverflowWidth || layout.isLineEllipsized(0))
        }
        assertEquals("0123456789".repeat(6), seen.toString())
    }

    @Test
    fun the_safety_number_is_shown_in_full() = fullNumber()

    @Test
    @Config(qualifiers = "fr-w320dp-h568dp", fontScale = 2f)
    fun the_safety_number_is_shown_in_full_on_a_small_phone_with_a_large_font() = fullNumber()

    /** Petit téléphone, police doublée : on peut toujours écrire, et l'avertissement reste lisible. */
    @Test
    @Config(qualifiers = "fr-w320dp-h568dp", fontScale = 2f)
    fun the_input_stays_on_screen_on_a_small_phone_with_a_large_font() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        state.update(alice) { it.copy(identityChanged = true, introducedBy = "Bruno") }
        state.groups[GROUP] = FakeGroup().apply { members += uniffi.pm_ffi.MemberView(0u, "Moi", true, true) }
        state.events += MessengerEvent.GroupJoined(GROUP)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        for ((screen, tag) in listOf(Screen.Conversation(alice) to "message-input", Screen.Group(GROUP) to "group-input")) {
            rule.runOnUiThread { model.show(screen) }
            val field = nav.field(tag)
            val at = IntArray(2).also(field::getLocationInWindow)
            val height = rule.activity.window.decorView.height
            assertTrue("$tag : ${at[1]} + ${field.height} > $height", field.height > 0 && at[1] + field.height <= height)
            rule.onNodeWithTag("attach").assertIsDisplayed()
        }
        rule.onNodeWithTag("groups-less-discreet").assertIsDisplayed()
    }

    @Test
    fun the_passphrase_is_never_shown_in_clear() {
        click("welcome-next")
        click("relay-intro-next")
        for (tag in listOf("passphrase", "confirm")) {
            val field = nav.field(tag)
            assertEquals(InputType.TYPE_TEXT_VARIATION_PASSWORD, field.inputType and InputType.TYPE_MASK_VARIATION)
            assertTrue(tag, field.transformationMethod is PasswordTransformationMethod)
        }
        nav.type("passphrase", PASS)
        nav.type("confirm", PASS)
        click("passphrase-next")
        assertEquals("gardée masquée, et invisible", android.view.View.GONE, nav.field("passphrase").visibility)
    }

    /** Une indication trop longue pour son champ est écrite en entier au-dessus ; une courte ne l'est pas deux fois. */
    @Test
    @Config(qualifiers = "fr-w360dp-h800dp")
    fun a_hint_too_long_for_its_field_is_also_written_above_it() {
        nav.onboard(PASS, RELAY)
        assertFalse(nav.present("search-label"))
        click("tab-contacts")
        click("accept")
        assertTrue(nav.present("contact-name-label"))
        assertFalse(nav.present("invite-input-label"))
    }

    // --- Disposition (image des seize écrans) ---

    private fun box(tag: String) = rule.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().boundsInRoot

    /** Le bouton principal est en bas de l'écran quand il y a la place, jamais au milieu. */
    private fun atTheBottom(tag: String) {
        val height = rule.activity.window.decorView.height
        assertTrue("$tag : ${box(tag).bottom} sur $height", box(tag).bottom > height * 0.9f && box(tag).bottom <= height)
    }

    @Test
    fun the_main_button_is_at_the_bottom_of_each_first_screen() {
        for (tag in listOf("welcome-next", "relay-intro-next")) {
            atTheBottom(tag)
            click(tag)
        }
        atTheBottom("passphrase-next")
        assertTrue("le titre du champ est au-dessus", box("passphrase-label").bottom <= box("passphrase-next").top)
        nav.onboard(PASS, RELAY)
        click("lock")
        atTheBottom("unlock")
        assertTrue(nav.present("passphrase-label"))
    }

    /** Petit écran, texte doublé : le bouton du bas ne cache rien, on l'atteint en faisant défiler. */
    @Test
    @Config(qualifiers = "fr-w320dp-h568dp", fontScale = 2f)
    fun nothing_is_hidden_behind_the_bottom_button_on_a_small_phone() {
        click("welcome-next")
        click("relay-intro-next")
        rule.onNodeWithTag("screen-lock-warning").performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag("passphrase-next").performScrollTo().assertIsDisplayed()
        assertTrue(box("screen-lock-warning").bottom <= box("passphrase-next").top)
        // Une indication trop longue est écrite au-dessus du champ, jamais dessus.
        nav.onboard(PASS, RELAY)
        val at = IntArray(2)
        rule.onNodeWithTag("search-label", useUnmergedTree = true).performScrollTo()
        nav.field("search").getLocationInWindow(at)
        assertTrue(rule.onNodeWithTag("search-label", useUnmergedTree = true).fetchSemanticsNode().boundsInWindow.bottom <= at[1])
    }

    @Test
    fun the_four_steps_are_shown_and_the_arrow_goes_back() {
        click("welcome-next")
        assertFalse(nav.present("progress"))
        click("relay-intro-next")
        rule.onNodeWithTag("progress").assertContentDescriptionEquals("Étape 1 sur 4")
        click("back")
        assertTrue(nav.present("relay-intro-next"))
        click("relay-intro-next")
        nav.type("passphrase", PASS)
        nav.type("confirm", PASS)
        click("passphrase-next")
        rule.onNodeWithTag("progress").assertContentDescriptionEquals("Étape 2 sur 4")
        nav.type("relay", RELAY)
        click("create")
        rule.onNodeWithTag("progress").assertContentDescriptionEquals("Étape 3 sur 4")
        click("rhythm-done")
        rule.onNodeWithTag("progress").assertContentDescriptionEquals("Étape 4 sur 4")
    }

    @Test
    fun the_safety_number_is_laid_out_in_three_columns_read_line_by_line() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        rule.runOnUiThread { model.show(Screen.Safety(alice)) }
        rule.waitForIdle()
        val tiles = rule.onAllNodes(androidx.compose.ui.test.hasTestTag("digits-tile"), useUnmergedTree = true).fetchSemanticsNodes().map { it.boundsInRoot }
        assertEquals(12, tiles.size)
        for ((i, t) in tiles.withIndex()) {
            assertEquals("colonne de $i", tiles[i % 3].left, t.left, 1f)
            assertEquals("ligne de $i", tiles[i - i % 3].top, t.top, 1f)
        }
        assertTrue(tiles[0].right < tiles[1].left && tiles[0].bottom < tiles[3].top)
    }

    @Test
    fun the_paper_clip_is_inside_the_field_and_the_time_beside_a_short_message() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        receive(alice, "oui")
        receive(alice, "un texte bien plus long ".repeat(4).trim())
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        val field = box("composer-field")
        val clip = box("attach")
        assertTrue("dedans", clip.left >= field.left && clip.right <= field.right && clip.top >= field.top && clip.bottom <= field.bottom)
        assertTrue("à droite", clip.center.x > field.center.x)
        assertTrue("micro à côté", box("voice-record").left >= field.right)
        val texts = rule.onAllNodes(androidx.compose.ui.test.hasTestTag("message-text"), useUnmergedTree = true).fetchSemanticsNodes().map { it.boundsInRoot }
        val times = rule.onAllNodes(androidx.compose.ui.test.hasTestTag("message-time"), useUnmergedTree = true).fetchSemanticsNodes().map { it.boundsInRoot }
        assertTrue("sur la même ligne", times[0].left >= texts[0].right && times[0].top < texts[0].bottom)
        for (i in 0..1) assertTrue("jamais l'un sur l'autre", times[i].bottom > texts[i].top)
    }

    @Test
    fun contacts_and_settings_start_with_the_code_and_their_actions() {
        nav.onboard(PASS, RELAY)
        contact("Alice")
        click("tab-contacts")
        val rows = listOf("invite", "accept", "contacts-group", "contact-Alice").map { box(it).top }
        assertEquals(rows.sorted(), rows)
        click("contacts-group")
        rule.onNodeWithTag("groups-less-discreet").assertIsDisplayed()
        assertTrue(nav.present("group-create"))
        click("settings")
        val order = listOf("settings-code", "rhythm-open", "section-messages", "section-security", "section-relays", "wake-open").map { box(it).top }
        assertEquals(order.sorted(), order)
        click("settings-code")
        assertTrue(model.screen is Screen.Invite)
    }

    private fun contrast(a: Color, b: Color): Float {
        val (x, y) = a.compositeOver(b).luminance() to b.luminance()
        return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
    }

    @Test
    fun every_text_colour_has_enough_contrast_on_every_background() {
        for (dark in listOf(false, true)) {
            val c = appColors(dark)
            val chat = chatColors(dark)
            val pairs = mapOf(
                "texte / fond" to (c.onSurface to c.surface),
                "secondaire / fond" to (c.onSurfaceVariant to c.surface),
                "principale / fond" to (c.primary to c.surface),
                "erreur / fond" to (c.error to c.surface),
                "sur principale" to (c.onPrimary to c.primary),
                "sur teinte légère" to (c.onPrimaryContainer to c.primaryContainer),
                "principale / teinte légère" to (c.primary to c.primaryContainer),
                "erreur / teinte légère" to (c.error to c.primaryContainer),
                "texte / champ" to (c.onSurface to c.surfaceVariant),
                "secondaire / champ" to (c.onSurfaceVariant to c.surfaceVariant),
                "alerte" to (c.onErrorContainer to c.errorContainer),
                "texte / dialogue" to (c.onSurface to c.surfaceContainerHigh),
                "secondaire / dialogue" to (c.onSurfaceVariant to c.surfaceContainerHigh),
                "principale / dialogue" to (c.primary to c.surfaceContainerHigh),
                "texte / menu" to (c.onSurface to c.surfaceContainer),
                "secondaire / fond de discussion" to (c.onSurfaceVariant to chat.ground),
                "texte / bulle reçue" to (c.onSurface to chat.received),
                "secondaire / bulle reçue" to (c.onSurfaceVariant to chat.received),
                "principale / bulle reçue" to (c.primary to chat.received),
                "texte / bulle envoyée" to (c.onSurface to chat.sent),
                "principale / bulle envoyée" to (c.primary to chat.sent),
            )
            val weak = pairs.mapValues { contrast(it.value.first, it.value.second) }.filterValues { it < 4.5f }
            assertTrue("sombre=$dark : $weak", weak.isEmpty())
        }
    }

    /** En mode sombre aussi, le QR code est noir sur blanc, avec sa marge blanche : sinon il ne se lit pas. */
    @Test
    @Config(qualifiers = "fr-w411dp-h891dp-night")
    fun the_qr_code_is_black_on_white_even_in_dark_mode() {
        nav.onboard(PASS, RELAY)
        click("tab-contacts")
        click("invite")
        val node = rule.onNodeWithTag("qr").performScrollTo().fetchSemanticsNode()
        val view = rule.activity.window.decorView
        val image = android.graphics.Bitmap.createBitmap(view.width, view.height, android.graphics.Bitmap.Config.ARGB_8888)
        rule.runOnUiThread { view.draw(android.graphics.Canvas(image)) }
        val box = node.boundsInWindow
        val seen = mutableMapOf<Int, Int>()
        for (y in box.top.toInt() until box.bottom.toInt()) for (x in box.left.toInt() until box.right.toInt()) {
            seen.merge(image.getPixel(x, y), 1, Int::plus)
        }
        val total = seen.values.sum()
        val pure = (seen[android.graphics.Color.BLACK] ?: 0) + (seen[android.graphics.Color.WHITE] ?: 0)
        assertTrue("noir : ${seen[android.graphics.Color.BLACK]}", (seen[android.graphics.Color.BLACK] ?: 0) > total / 10)
        assertTrue("noir et blanc seulement : $pure sur $total", pure > total * 9 / 10)
        // Marge blanche autour des modules.
        assertEquals(android.graphics.Color.WHITE, image.getPixel(box.center.x.toInt(), box.top.toInt() + 2))
    }

    /** Rien de tout cela n'existe dans l'app : aucun texte ne doit le laisser croire. */
    @Test
    fun no_text_suggests_calls_presence_or_read_state() {
        val r = rule.activity.resources
        val words = Regex("(?i)\\ben ligne\\b|\\bvu à\\b|en train d'écrire|\\bappel(er|s)?\\b (audio|vidéo|vocal)|\\b(is typing|last seen|online now)\\b|✓|✔")
        val bad = R.string::class.java.fields.map { it.name to r.getString(it.getInt(null)) }
            .filter { (name, text) -> name != "welcome_text" && words.containsMatchIn(text) }
        assertTrue("$bad", bad.isEmpty())
    }

    /** Une coche dit « vérifié » : elle n'apparaît ni pour un contact non vérifié, ni sur l'alerte de clé changée. */
    @Test
    fun a_check_mark_is_only_shown_for_a_verified_contact() {
        nav.onboard(PASS, RELAY)
        val alice = contact("Alice")
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        rule.onNodeWithTag("safety").assertContentDescriptionEquals("Numéro de sécurité")
        state.update(alice) { it.copy(verified = true) }
        // Une action quelconque relit la liste des contacts.
        rule.runOnUiThread { model.rename(alice, "Alice") }
        rule.waitForIdle()
        rule.onNodeWithTag("safety").assertContentDescriptionEquals("Numéro de sécurité, contact vérifié")
    }

    private companion object {
        const val PASS = "cheval correct pile agrafe"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
        const val GROUP = "00000000000000000000000000000abc"
    }
}
