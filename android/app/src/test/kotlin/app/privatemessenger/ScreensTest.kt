// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import android.view.WindowManager
import android.view.inspector.WindowInspector
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import java.io.File
import java.time.LocalDate
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.GroupMessageView
import uniffi.pm_ffi.IntroductionState
import uniffi.pm_ffi.IntroductionView
import uniffi.pm_ffi.MemberView
import uniffi.pm_ffi.MessageView

/**
 * Visite de tous les écrans, avec de fausses données, dessinés pour de vrai. À chaque écran :
 * chaque commande mesure au moins 48 dp et a un nom pour TalkBack, et l'image est écrite dans
 * `app/build/screens/<nom de la visite>/` pour être relue. La même visite est faite en clair, en sombre,
 * en anglais, sur un petit téléphone avec une police doublée, et sur une tablette.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr-w411dp-h891dp-notnight-xhdpi")
class ScreensTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val app get() = rule.activity.application as TestApplication
    private val model get() = app.model
    private val state get() = app.factory.state
    private val nav by lazy { Nav(rule) { model } }
    private fun click(tag: String) = nav.click(tag)

    private lateinit var folder: File
    private var count = 0

    @Test
    fun every_screen_in_light_mode() = visit("clair")

    @Test
    @Config(qualifiers = "fr-w411dp-h891dp-night-xhdpi")
    fun every_screen_in_dark_mode() = visit("sombre")

    @Test
    @Config(qualifiers = "en-w411dp-h891dp-notnight-xhdpi")
    fun every_screen_in_english() = visit("anglais")

    @Test
    @Config(qualifiers = "fr-w320dp-h568dp-notnight-hdpi", fontScale = 2f)
    fun every_screen_on_a_small_phone_with_a_font_twice_as_large() = visit("petit-200")

    @Test
    @Config(qualifiers = "fr-w800dp-h1280dp-night-mdpi")
    fun every_screen_on_a_tablet() = visit("tablette")

    // --- Outils ---

    /** Dessine toutes les fenêtres affichées (écran, menus, dialogues) comme à l'écran. */
    private fun draw(): Bitmap {
        lateinit var image: Bitmap
        rule.runOnUiThread {
            val base = rule.activity.window.decorView
            image = Bitmap.createBitmap(base.width, base.height, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(image)
            for (view in WindowInspector.getGlobalWindowViews()) {
                if (!view.isShown || view.width == 0) continue
                val params = view.layoutParams as? WindowManager.LayoutParams
                if (params != null && params.flags and WindowManager.LayoutParams.FLAG_DIM_BEHIND != 0) canvas.drawColor(Color.argb(110, 0, 0, 0))
                val at = IntArray(2).also(view::getLocationOnScreen)
                val centered = view !== base && at[0] == 0 && at[1] == 0 && params?.flags?.and(WindowManager.LayoutParams.FLAG_DIM_BEHIND) != 0
                canvas.save()
                if (centered) canvas.translate((base.width - view.width) / 2f, (base.height - view.height) / 2f)
                else canvas.translate(at[0].toFloat(), at[1].toFloat())
                view.draw(canvas)
                canvas.restore()
            }
        }
        return image
    }

    private fun SemanticsNode.spoken(): Boolean =
        config.getOrNull(SemanticsProperties.ContentDescription).orEmpty().any { it.isNotBlank() } ||
            config.getOrNull(SemanticsProperties.Text).orEmpty().any { it.text.isNotBlank() } ||
            children.any { it.spoken() }

    /** Un écran de la visite : contrôles, puis image. */
    private fun screen(name: String) {
        rule.waitForIdle()
        val density = rule.activity.resources.displayMetrics.density
        val nodes = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes()
        for (node in nodes) {
            val tag = node.config.getOrNull(SemanticsProperties.TestTag) ?: "?"
            val label = "$name, $tag"
            // Les éléments coupés par le bord d'une zone qui défile gardent leur taille réelle.
            val (w, h) = node.size.width / density to node.size.height / density
            val touch = node.touchBoundsInRoot
            assertTrue("$label : ${w}x$h dp", (w >= 47.5f || touch.width / density >= 47.5f) && (h >= 47.5f || touch.height / density >= 47.5f))
            assertTrue("$label : sans nom pour TalkBack", node.spoken())
        }
        count++
        val image = draw()
        // Une image vide serait une visite pour rien.
        val colors = (0 until image.height step 7).flatMap { y -> (0 until image.width step 7).map { image.getPixel(it, y) } }.toSet()
        assertTrue("$name : image vide", colors.size > 3)
        File(folder, "%02d-%s.png".format(count, name)).outputStream().use { image.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun scrollTo(tag: String) {
        rule.onNodeWithTag(tag).performScrollTo()
        rule.waitForIdle()
    }

    private val today = LocalDate.now().atTime(9, 41).atZone(ZoneId.systemDefault()).toEpochSecond()

    private fun message(out: Boolean, at: Long, content: Content, reply: String? = null, expires: Long? = null) =
        MessageView(state.nextId(), out, at.toULong(), expires?.toULong(), reply, null, content)

    private fun text(out: Boolean, at: Long, text: String, reply: String? = null, expires: Long? = null) =
        message(out, at, Content.Text(text), reply, expires)

    private fun attachment(kind: AttachmentType, data: ByteArray, name: String? = null, once: Boolean = false) =
        Content.Attachment(kind, if (kind == AttachmentType.FILE) "application/pdf" else "", name, data, once, false)

    /** Fausses conversations : aucun nom ni texte réel. */
    private fun fill() {
        val b = FakeBackend(state)
        val (alice, bruno, chloe) = listOf("Alice", "Bruno", "Chloé").map { b.accept("pm://invite/fake", RELAY, it) }
        state.update(alice) { it.copy(verified = true, ephemeralSecs = 604_800u) }
        state.update(chloe) { it.copy(connected = false) }
        val yesterday = today - 86_400
        val first = text(false, yesterday, "Tu viens samedi ?")
        state.histories[alice] = mutableListOf(
            first,
            text(true, yesterday + 240, "Oui, avec plaisir !", reply = first.id),
            message(false, today - 900, attachment(AttachmentType.IMAGE, ByteArray(180_000))),
            message(false, today - 600, attachment(AttachmentType.VOICE, FakeVoiceCodec.message(12_000))),
            message(true, today - 300, attachment(AttachmentType.FILE, ByteArray(42_000), "recette.pdf")),
            message(false, today - 200, attachment(AttachmentType.IMAGE, ByteArray(0), once = true)),
            text(false, today, "Super, à samedi 14 h devant la gare.", expires = today + 604_800),
        )
        state.histories[bruno] = mutableListOf(
            text(true, yesterday, "Merci pour hier."),
            text(false, today - 4_000, "De rien ! On remet ça quand tu veux."),
            text(false, today - 3_900, "Et pense à me rendre mon livre."),
        )
        state.groups[GROUP] = FakeGroup().apply {
            members += MemberView(0u, "Moi", true, true)
            members += MemberView(1u, "Alice", false, false)
            members += MemberView(2u, "Hugo", false, false)
            history += GroupMessageView("Alice", text(false, today - 7_000, "Qui apporte le dessert ?"))
            history += GroupMessageView("", text(true, today - 6_900, "Moi ! Une tarte aux pommes."))
            history += GroupMessageView("Hugo", text(false, today - 6_800, "Parfait, je m'occupe des boissons."))
        }
        state.prefs["group_name_$GROUP"] = "Week-end à la mer"
        state.groupKeys[bruno] = "Bruno"
        state.introductions += IntroductionView("aa", IntroductionState.PROPOSED, alice, null, "Inès")
    }

    private fun visit(name: String) {
        folder = File("build/screens/$name").apply { deleteRecursively(); mkdirs() }
        app.battery.exempt = false
        // Sans cela, l'image de test (ancienne) afficherait partout l'avertissement de correctif.
        org.robolectric.util.ReflectionHelpers.setStaticField(android.os.Build.VERSION::class.java, "SECURITY_PATCH", LocalDate.now().toString())
        // 1 et 2 : premier lancement.
        screen("bienvenue")
        click("welcome-next")
        screen("explication-relais")
        click("relay-intro-next")
        screen("phrase-de-passe")
        nav.type("passphrase", "court")
        nav.type("confirm", "court")
        click("passphrase-next")
        screen("phrase-de-passe-erreur")
        nav.type("passphrase", PASS)
        nav.type("confirm", PASS)
        click("passphrase-next")
        nav.type("relay", RELAY)
        screen("relais")
        click("create")
        screen("rythme")
        scrollTo("rhythm-done")
        screen("rythme-suite")
        click("rhythm-done")
        screen("batterie")
        click("battery-later")
        // 3 : tutoriel.
        screen("tutoriel-code")
        click("tutorial-next")
        screen("tutoriel-numero")
        click("tutorial-next")
        screen("tutoriel-etapes")
        click("tutorial-done")
        // 4 et 5 : discussions.
        screen("discussions-vide-avertissement")
        app.battery.exempt = true
        // Retour depuis l'écran d'Android où l'exemption s'accorde.
        rule.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.STARTED)
        rule.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
        rule.waitForIdle()
        assertTrue("avertissement périmé", !nav.present("battery-required"))
        screen("discussions-vide")
        click("tab-contacts")
        screen("contacts-vide")
        fill()
        click("tab-chats")
        click("poll")
        screen("discussions")
        click("filter-unread")
        screen("discussions-non-lues")
        click("groups")
        screen("discussions-groupes")
        click("filter-all")
        nav.type("search", "samedi")
        nav.settleSearch()
        screen("recherche")
        nav.type("search", "introuvable")
        nav.settleSearch()
        screen("recherche-sans-resultat")
        nav.type("search", "")
        click("new")
        screen("nouvelle-discussion")
        click("accept")
        screen("accepter-une-invitation")
        nav.type("contact-name", "David")
        nav.type("invite-input", "pm://invite/fake")
        click("accept-review")
        screen("confirmer-une-invitation")
        click("accept-cancel")
        rule.runOnUiThread { model.show(Screen.Contacts) }
        // 7 : contacts.
        screen("contacts")
        click("invite")
        screen("inviter")
        rule.runOnUiThread { model.show(Screen.Chats) }
        // 6 : discussion.
        val alice = state.contacts.single { it.name == "Alice" }.id
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        screen("discussion")
        nav.type("message-input", "À samedi !")
        screen("discussion-ecrire")
        nav.type("message-input", "")
        click("attach")
        screen("discussion-joindre")
        click("view-once-toggle")
        screen("discussion-vue-unique")
        click("view-once-toggle")
        rule.onNodeWithText("Super, à samedi 14 h devant la gare.").performTouchInput { longClick() }
        screen("discussion-menu-message")
        click("reply")
        screen("discussion-repondre")
        click("reply-cancel")
        org.robolectric.Shadows.shadowOf(app).grantPermissions(android.Manifest.permission.RECORD_AUDIO)
        click("voice-record")
        screen("discussion-enregistrer")
        click("voice-cancel")
        click("menu")
        screen("reglages-conversation")
        scrollTo("delete-contact")
        screen("reglages-conversation-suite")
        click("delete-contact")
        screen("supprimer-un-contact")
        rule.runOnUiThread { model.show(Screen.Safety(alice)) }
        screen("numero-de-securite")
        state.update(alice) { it.copy(identityChanged = true, verified = false) }
        state.events += uniffi.pm_ffi.MessengerEvent.IdentityChanged(alice)
        rule.runOnUiThread { model.pollNow() }
        screen("numero-de-securite-cle-changee")
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        screen("discussion-cle-changee")
        rule.runOnUiThread { model.show(Screen.Conversation(state.contacts.single { it.name == "Chloé" }.id)) }
        screen("discussion-en-attente")
        // 8 : groupes.
        rule.runOnUiThread { model.show(Screen.Group(GROUP)) }
        screen("groupe")
        click("group-menu")
        screen("reglages-groupe")
        scrollTo("group-leave")
        screen("reglages-groupe-suite")
        rule.runOnUiThread { model.show(Screen.Chats) }
        click("groups")
        click("group-create")
        screen("creer-un-groupe")
        org.robolectric.shadows.ShadowDialog.getLatestDialog()?.let { d -> rule.runOnUiThread { d.cancel() } }
        click("filter-all")
        // 7 : réglages.
        click("settings")
        screen("reglages")
        for ((tag, label) in listOf(
            "section-security" to "securite", "section-relays" to "relais", "section-messages" to "messages",
            "section-queues" to "files", "section-bridges" to "ponts", "section-backup" to "sauvegarde", "section-help" to "aide",
        )) {
            click(tag)
            screen("reglages-$label")
            click("back")
        }
        click("section-help")
        click("help-tutorial")
        screen("aide-tutoriel")
        rule.runOnUiThread { model.show(Screen.Settings) }
        click("wake-open")
        screen("reglages-reveils")
        rule.runOnUiThread { model.show(Screen.Settings) }
        click("measures-open")
        screen("mesures-debug")
        // Erreur de réseau, puis relais des invitations muet.
        rule.runOnUiThread { model.show(Screen.Chats) }
        state.pollFails = true
        click("poll")
        screen("erreur-reseau")
        state.pollFails = false
        click("lock")
        screen("verrouille")
        nav.type("passphrase", "mauvaise phrase de passe")
        click("unlock")
        screen("verrouille-erreur")
        assertEquals(count, folder.listFiles().orEmpty().size)
    }

    private companion object {
        const val PASS = "cheval correct pile agrafe"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
        const val GROUP = "00000000000000000000000000000abc"
    }
}
