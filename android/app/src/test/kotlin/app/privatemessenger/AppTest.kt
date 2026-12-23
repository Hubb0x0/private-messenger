// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.SystemClock
import android.text.InputType
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.facteur.SavedBridges
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.MessengerException

@RunWith(RobolectricTestRunner::class)
// API 36 : la plus récente prise en charge par Robolectric stable (4.18.1 échoue sur 37, l'API ciblée) ;
// le comportement sur Android 17 se vérifie sur appareil (DECISIONS, « Android uniquement »).
// Langue française : les textes vérifiés ici sont ceux de `values-fr` (l'anglais l'est dans EnglishTest).
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class AppTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val app get() = rule.activity.application as TestApplication
    private val model get() = app.model
    private val state get() = app.factory.state

    private fun field(tag: String): EditText {
        rule.waitForIdle()
        // Un champ peut se trouver dans une boîte de dialogue (autre fenêtre que celle de l'activité).
        val inDialog = org.robolectric.shadows.ShadowDialog.getLatestDialog()
            ?.takeIf { it.isShowing }?.window?.decorView?.findViewWithTag<EditText>(tag)
        return inDialog
            ?: requireNotNull(rule.activity.window.decorView.findViewWithTag(tag)) { "champ $tag absent" }
    }

    private fun type(tag: String, text: String) {
        rule.runOnUiThread { field(tag).setText(text) }
    }

    private fun click(tag: String) {
        rule.onNodeWithTag(tag).apply { runCatching { performScrollTo() } }.performClick()
        rule.waitForIdle()
    }

    private fun onboard(pass: String = PASS, finish: Boolean = true) {
        type("passphrase", pass)
        type("confirm", pass)
        type("relay", RELAY)
        click("create")
        // Premier lancement : explication du rythme du facteur, puis la liste des contacts.
        if (finish && model.unlocked) click("rhythm-done")
    }

    private fun addContact(name: String = "Alice"): String {
        click("accept")
        type("contact-name", name)
        type("invite-input", "pm://invite/fake")
        click("accept-review")
        click("accept-confirm")
        return state.contacts.single { it.name == name }.id
    }

    @Test
    fun screenshots_and_recents_previews_are_blocked() {
        val flags = rule.activity.window.attributes.flags
        assertTrue(flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    @Test
    fun the_app_runs_without_any_google_service() {
        // GrapheneOS sans Play Services : l'application démarre (règle de test), aucune classe des
        // services Google n'est présente dans le chemin de classes (recherche du fichier .class, sans
        // charger de code : règle D12), et le manifeste ne déclare ni bibliothèque partagée ni
        // métadonnée Google.
        assertNotNull(rule.activity)
        val loader = rule.activity.classLoader
        // Contre-épreuve : la même recherche trouve bien une classe présente.
        assertNotNull(loader.getResource(rule.activity.javaClass.name.replace('.', '/') + ".class"))
        for (path in listOf(
            "com/google/android/gms/common/GoogleApiAvailability.class",
            "com/google/firebase/FirebaseApp.class",
            "com/google/firebase/messaging/FirebaseMessaging.class",
            "com/google/android/play/core/integrity/IntegrityManagerFactory.class",
        )) {
            assertNull(path, loader.getResource(path))
        }
        val pm = rule.activity.packageManager
        val info = pm.getApplicationInfo(rule.activity.packageName, android.content.pm.PackageManager.GET_META_DATA)
        assertTrue(info.metaData?.keySet().orEmpty().none { it.startsWith("com.google") })
        assertTrue(info.sharedLibraryFiles.orEmpty().isEmpty())
    }

    @Test
    fun backup_and_cleartext_traffic_are_disabled() {
        val info = rule.activity.applicationInfo
        assertEquals(0, info.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
        assertEquals(0, info.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC)
    }

    @Test
    fun only_the_network_and_camera_permissions_are_requested() {
        val pm = rule.activity.packageManager
        val info = pm.getPackageInfo(rule.activity.packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
        val requested = info.requestedPermissions.orEmpty().toSet()
        val allowed = setOf(
            "android.permission.INTERNET",
            "android.permission.CAMERA",
            // Facteur (décisions A1/C/D) : notification sans contenu (Rapide), service de premier plan
            // « messagerie à distance », verrou de réveil partiel, exemption de batterie obligatoire.
            // Messages vocaux (partie 3) : demandée au moment d'enregistrer seulement.
            "android.permission.RECORD_AUDIO",
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
            "android.permission.WAKE_LOCK",
            "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            // Relance du facteur au démarrage du téléphone (red team RT-17, récepteur non exporté).
            "android.permission.RECEIVE_BOOT_COMPLETED",
            // Permission interne d'androidx.core (récepteurs non exportés), propre à l'application.
            // (préfixée par l'identifiant : `app.privatemessenger`, `.debug` pour l'APK de mesures).
            "${rule.activity.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
        )
        assertEquals(allowed, requested)
    }

    @Test
    fun input_fields_are_incognito_and_never_saved() {
        for (tag in listOf("passphrase", "confirm", "relay")) {
            val f = field(tag)
            assertTrue(tag, f.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0)
            assertTrue(tag, f.inputType and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS != 0)
            assertFalse(tag, f.isSaveEnabled)
        }
        onboard()
        addContact()
        val message = field("message-input")
        assertTrue(message.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0)
        assertFalse(message.isSaveEnabled)
    }

    @Test
    fun onboarding_checks_the_passphrase_and_wipes_every_buffer() {
        type("passphrase", PASS)
        type("confirm", "autre phrase de passe")
        type("relay", RELAY)
        click("create")
        rule.onNodeWithTag("error").assertTextContains("diffèrent", substring = true)
        assertTrue("le cœur n'a pas été appelé", app.factory.received.isEmpty())
        assertEquals("champ vidé", "", field("passphrase").text.toString())

        onboard("court")
        rule.onNodeWithTag("error").assertTextContains("12 caractères", substring = true)

        onboard()
        rule.onNodeWithTag("invite").assertIsDisplayed()
        val buffer = app.factory.received.single()
        assertTrue("phrase de passe effacée après usage", buffer.all { it == 0.toByte() })
        assertEquals(RELAY, state.prefs["relay"])
    }

    /**
     * Défaut révélé par les émulateurs : la première action réseau après l'ouverture échouait par
     * « réseau Tor indisponible » pendant que Tor démarrait. L'action attend maintenant Tor (dans le
     * facteur) ; pendant ce temps l'écran dit « Connexion à Tor… », sans erreur, puis l'action aboutit.
     */
    @Test
    fun a_network_action_says_connecting_to_tor_while_tor_starts_then_completes() {
        onboard()
        app.courier.torReady = false
        var seen: Boolean? = null
        var errorDuring: String? = "?"
        app.factory.state.duringInvite = {
            seen = model.connectingTor
            errorDuring = model.error
            // Tor finit de démarrer pendant que l'action attend.
            app.courier.torReady = true
        }
        assertFalse(model.connectingTor)
        click("invite")
        assertEquals("« Connexion à Tor… » pendant l'attente", true, seen)
        assertEquals(null, errorDuring)
        assertFalse("annonce retirée une fois l'action finie", model.connectingTor)
        assertEquals(0, rule.onAllNodesWithTagCount("connecting-tor"))
        assertEquals(null, model.error)
        rule.onNodeWithTag("invite-link").assertTextContains("pm://invite/", substring = true)

        // Tor déjà prêt : rien n'est annoncé.
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        seen = null
        click("invite")
        assertEquals(false, seen)
    }

    @Test
    fun onboarding_warns_that_a_screen_lock_is_required_and_must_stay() {
        rule.onNodeWithTag("screen-lock-warning").performScrollTo().assertIsDisplayed()
            .assertTextContains("verrouillage d'écran", substring = true)
        assertEquals(
            "Le verrouillage d'écran du téléphone a été retiré. Définissez-en un à nouveau, puis réessayez. " +
                "Si le coffre ne s'ouvre toujours pas, le téléphone a détruit sa clé et le coffre ne peut pas être récupéré.",
            AppModel.describe(model.texts, ScreenLockRemovedException()),
        )
    }

    /**
     * Question 16, option B : si le relais des invitations ne répond pas (ou refuse), l'application
     * **propose** le suivant de la liste ; rien n'est essayé sans accord et le relais choisi dans les
     * réglages ne change pas.
     */
    @Test
    fun a_silent_invitation_relay_leads_to_a_proposed_fallback() {
        val third = "tiers.onion:5223"
        onboard()
        rule.runOnUiThread { model.addRelay(OTHER_RELAY) }
        rule.waitForIdle()
        rule.runOnUiThread { model.addRelay(third) }
        rule.waitForIdle()
        state.silentRelays += RELAY
        state.refusingRelays += OTHER_RELAY

        click("invite")
        assertEquals("un seul relais essayé sans accord", listOf(RELAY), state.inviteRelays)
        rule.onNodeWithTag("invite-fallback-text").assertTextContains(RELAY, substring = true)
            .assertTextContains(OTHER_RELAY, substring = true)
        assertEquals(Screen.Contacts, model.screen)

        // Refus : rien n'est essayé.
        click("invite-fallback-cancel")
        rule.onAllNodesWithTagCount("invite-fallback-text").let { assertEquals(0, it) }
        assertEquals(listOf(RELAY), state.inviteRelays)

        // Accord : le suivant est essayé ; il refuse, le troisième est proposé à son tour.
        click("invite")
        click("invite-fallback-use")
        assertEquals(listOf(RELAY, RELAY, OTHER_RELAY), state.inviteRelays)
        rule.onNodeWithTag("invite-fallback-text").assertTextContains(third, substring = true)
        click("invite-fallback-use")
        rule.onNodeWithTag("invite-link").assertTextContains("pm://invite/", substring = true)
        assertEquals("le relais des réglages ne change pas", RELAY, state.prefs["relay"])
        assertEquals(RELAY, model.settings.relay)
    }

    /** Plus aucun relais à proposer : l'erreur est affichée, sans boucle ni proposition. */
    @Test
    fun without_another_relay_the_invitation_error_is_shown() {
        onboard()
        state.silentRelays += RELAY
        click("invite")
        rule.onAllNodesWithTagCount("invite-fallback-text").let { assertEquals(0, it) }
        assertEquals(AppModel.describe(model.texts, uniffi.pm_ffi.MessengerException.Network()), model.error)

        rule.runOnUiThread { model.addRelay(OTHER_RELAY) }
        rule.waitForIdle()
        state.silentRelays += OTHER_RELAY
        click("invite")
        click("invite-fallback-use")
        assertEquals(listOf(RELAY, RELAY, OTHER_RELAY), state.inviteRelays)
        rule.onAllNodesWithTagCount("invite-fallback-text").let { assertEquals(0, it) }
        assertEquals(AppModel.describe(model.texts, uniffi.pm_ffi.MessengerException.Network()), model.error)

        // La proposition ne survit pas au verrouillage.
        click("invite")
        rule.runOnUiThread { model.lock() }
        rule.waitForIdle()
        assertNull(model.inviteFallback)
    }

    @Test
    fun invitation_is_shown_as_link_and_qr() {
        onboard()
        click("invite")
        rule.onNodeWithTag("invite-link").assertTextContains("pm://invite/", substring = true)
        rule.onNodeWithTag("qr").assertIsDisplayed()
        rule.onNodeWithTag("own-fingerprint").performScrollTo().assertTextEquals(OWN_FINGERPRINT)
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        rule.onNodeWithText("Invitations en attente de réponse : 1").assertIsDisplayed()
    }

    /** Appui simulé au centre d'un élément ; `flags` = drapeaux de fenêtre de l'événement. */
    private fun touch(tag: String, flags: Int) {
        val bounds = rule.onNodeWithTag(tag).fetchSemanticsNode().boundsInWindow
        val (x, y) = (bounds.center.x) to (bounds.center.y)
        val props = arrayOf(MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER })
        val coords = arrayOf(MotionEvent.PointerCoords().apply { this.x = x; this.y = y; pressure = 1f; size = 1f })
        val t = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val ev = MotionEvent.obtain(t, t, action, 1, props, coords, 0, 0, 1f, 1f, 0, 0,
                android.view.InputDevice.SOURCE_TOUCHSCREEN, flags)
            rule.runOnUiThread { rule.activity.dispatchTouchEvent(ev) }
            ev.recycle()
        }
        rule.waitForIdle()
    }

    /**
     * Red team RT-08 — Tapjacking : une application qui superpose une fenêtre (Android 9 à 11 la
     * laissent faire) ne doit pas pouvoir faire appuyer l'utilisateur à son insu. Un appui reçu à travers
     * une fenêtre qui masque l'application est ignoré ; un appui normal fonctionne.
     */
    @Test
    fun touches_through_an_overlay_are_ignored() {
        onboard()
        touch("invite", MotionEvent.FLAG_WINDOW_IS_OBSCURED)
        assertTrue(rule.onAllNodesWithTagCount("invite-link") == 0)
        touch("invite", MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
        assertTrue(rule.onAllNodesWithTagCount("invite-link") == 0)
        touch("invite", 0)
        rule.onNodeWithTag("invite-link").assertIsDisplayed()
    }

    /**
     * Red team RT-08 — le lien d'invitation copié (il contient la clé de la file de réception) ne reste
     * pas indéfiniment dans le presse-papiers : effacé après une minute.
     */
    @Test
    fun a_copied_invitation_is_wiped_from_the_clipboard() {
        onboard()
        click("invite")
        click("copy-link")
        val clipboard = rule.activity.getSystemService(ClipboardManager::class.java)
        assertTrue(clipboard.hasPrimaryClip())
        ShadowLooper.idleMainLooper(61, java.util.concurrent.TimeUnit.SECONDS)
        rule.waitForIdle()
        assertFalse("lien resté dans le presse-papiers", clipboard.hasPrimaryClip() &&
            clipboard.primaryClip?.getItemAt(0)?.text?.isNotEmpty() == true)
    }

    @Test
    fun conversation_send_receive_edit_and_delete() {
        onboard()
        val alice = addContact()
        type("message-input", "bonjour")
        click("send")
        rule.onNodeWithText("bonjour").assertIsDisplayed()
        assertEquals("", field("message-input").text.toString())

        state.receive(alice, "salut")
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        rule.onNodeWithText("salut").assertIsDisplayed()
        assertEquals(true, model.online)

        val sent = state.histories.getValue(alice).first { it.outgoing }.id
        rule.runOnUiThread { model.edit(alice, sent, "bonsoir") }
        rule.waitForIdle()
        rule.onNodeWithText("bonsoir").assertIsDisplayed()
        rule.runOnUiThread { model.deleteForEveryone(alice, sent) }
        rule.waitForIdle()
        assertTrue(rule.onAllNodesWithTextCount("bonsoir") == 0)
    }

    /** Appui long sur la bulle qui contient ce texte. */
    private fun longPress(text: String) {
        rule.onNodeWithText(text).performTouchInput { longClick() }
        rule.waitForIdle()
    }

    @Test
    fun a_reply_shows_a_quote_that_disappears_with_the_original() {
        onboard()
        val alice = addContact()
        state.receive(alice, "on se voit ?", expiresAt = 1_700_000_300uL)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()

        // Message reçu : on peut y répondre, mais ni le modifier ni le supprimer pour tous.
        longPress("on se voit ?")
        assertEquals(0, rule.onAllNodesWithTextCount("Modifier"))
        assertEquals(0, rule.onAllNodesWithTextCount("Supprimer pour tous"))
        click("reply")
        rule.onNodeWithTag("reply-text").assertTextEquals("Réponse à : on se voit ?")
        type("message-input", "oui")
        click("send")
        val original = state.histories.getValue(alice).first { !it.outgoing }.id
        assertEquals(original, state.histories.getValue(alice).last().replyTo)
        assertEquals(1, rule.onAllNodesWithTagCount("quote"))
        assertEquals("rappel retiré après l'envoi", 0, rule.onAllNodesWithTagCount("reply-bar"))

        // L'original disparaît (échéance, suppression) : son texte n'est plus nulle part à l'écran.
        state.histories.getValue(alice).removeAll { it.id == original }
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        rule.onNodeWithText("Message d’origine indisponible").assertIsDisplayed()
        assertEquals(0, rule.onAllNodesWithTextCount("on se voit ?"))
        rule.onNodeWithText("oui").assertIsDisplayed()
    }

    /**
     * Défaut trouvé en écrivant la citation : dans une conversation ouverte, un message éphémère échu
     * restait à l'écran tant que rien d'autre n'arrivait, même hors ligne. Une photo ouverte aussi.
     */
    @Test
    fun an_expired_message_leaves_the_screen_even_when_nothing_else_happens() {
        for (offline in listOf(false, true)) {
            if (!model.unlocked) onboard()
            val alice = addContact(if (offline) "Alice2" else "Alice")
            state.receive(alice, "bref", expiresAt = 1_700_000_300uL)
            receiveImage(alice)
            rule.onNodeWithText("bref").assertIsDisplayed()
            click("image-open")
            assertEquals(1, model.openedImages.size)
            // Le coffre ne rend plus le message échu ; la relève ne rapporte rien (ou échoue).
            state.histories.getValue(alice).clear()
            state.pollFails = offline
            rule.runOnUiThread { model.pollNow() }
            rule.waitForIdle()
            assertEquals(0, rule.onAllNodesWithTextCount("bref"))
            assertTrue(model.openedImages.isEmpty())
            state.pollFails = false
            rule.runOnUiThread { model.back() }
            rule.waitForIdle()
        }
    }

    @Test
    fun a_message_that_vanishes_while_replying_leaves_no_text_in_the_reply_bar() {
        onboard()
        val alice = addContact()
        state.receive(alice, "secret éphémère", expiresAt = 1_700_000_300uL)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        longPress("secret éphémère")
        click("reply")
        state.histories.getValue(alice).clear()
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        assertEquals(0, rule.onAllNodes(androidx.compose.ui.test.hasText("secret", substring = true)).fetchSemanticsNodes().size)
        click("reply-cancel")
        assertEquals(0, rule.onAllNodesWithTagCount("reply-bar"))
    }

    @Test
    fun a_view_once_message_cannot_be_replied_to() {
        onboard()
        val alice = addContact()
        receiveOnce(alice, AttachmentType.IMAGE, byteArrayOf(1))
        rule.onNodeWithTag("message").performTouchInput { longClick() }
        rule.waitForIdle()
        assertEquals(0, rule.onAllNodesWithTagCount("reply"))
    }

    @Test
    fun a_changed_key_blocks_sending_until_accepted() {
        onboard()
        val alice = addContact()
        state.update(alice) { it.copy(identityChanged = true) }
        type("message-input", "secret")
        click("send")
        rule.onNodeWithTag("error").assertTextContains("a changé", substring = true)
        assertTrue(state.histories[alice].isNullOrEmpty())

        click("safety")
        rule.onNodeWithTag("digits").assertTextContains("01234 56789", substring = true)
        click("accept-key")
        assertFalse(state.contacts.single().identityChanged)
    }

    /** Durcissement du scan QR (partie A, point 4) : aucune action sans écran de confirmation. */
    @Test
    fun an_invitation_is_accepted_only_after_confirming_fingerprint_and_relay() {
        onboard()
        click("accept")
        type("contact-name", "Alice")
        type("invite-input", "pm://invite/fake")
        click("accept-review")
        rule.onNodeWithTag("confirm-fingerprint").assertTextEquals(CONTACT_FINGERPRINT)
        rule.onNodeWithTag("confirm-relay").assertTextContains(CONTACT_RELAY, substring = true)
        assertTrue("rien n'est accepté avant confirmation", state.contacts.isEmpty())
        assertFalse("accept" in state.calls)
        click("accept-cancel")
        rule.onNodeWithTag("accept-review").assertIsDisplayed()
        assertTrue(state.contacts.isEmpty())
        // « Annuler » vide les champs (rien de l'invitation refusée ne reste à l'écran) : on ressaisit.
        type("contact-name", "Alice")
        type("invite-input", "pm://invite/fake")
        click("accept-review")
        click("accept-confirm")
        assertEquals("Alice", state.contacts.single().name)
    }

    /** Durcissement du scan QR : un QR qui n'est pas une invitation n'atteint même pas le cœur. */
    @Test
    fun only_well_formed_and_bounded_invitations_reach_the_core() {
        onboard()
        click("accept")
        type("contact-name", "Alice")
        for (junk in listOf("https://exemple.org/", "bonjour", "pm://invite/" + "A".repeat(QrPolicy.MAX_QR_BYTES))) {
            rule.runOnUiThread { model.reviewInvitation(junk, "Alice") }
            rule.waitForIdle()
            rule.onNodeWithTag("error").assertTextContains("pas une invitation", substring = true)
        }
        assertFalse("scanQr" in state.calls)
        assertTrue(state.contacts.isEmpty())
    }

    /** Durcissement du scan QR : un QR de vérification n'est comparé qu'après confirmation. */
    @Test
    fun a_scanned_verification_qr_is_compared_only_after_confirmation() {
        onboard()
        val alice = addContact()
        click("safety")
        // Une invitation ou un contenu quelconque scanné ici est ignoré sans détail.
        rule.runOnUiThread {
            model.scannedVerification("pm://invite/fake".toByteArray())
            model.scannedVerification(byteArrayOf(1, 2, 3))
        }
        rule.waitForIdle()
        assertNull(model.pendingVerification)
        rule.runOnUiThread { model.scannedVerification(state.qr.copyOf()) }
        rule.waitForIdle()
        assertFalse("aucune comparaison avant confirmation", state.contacts.single().verified)
        click("verify-confirm")
        assertTrue(state.contacts.single { it.id == alice }.verified)
        assertNull(model.pendingVerification)
    }

    @Test
    fun scanning_the_contact_qr_marks_it_verified_only_if_it_matches() {
        onboard()
        val alice = addContact()
        click("safety")
        rule.runOnUiThread { model.verifyScanned(alice, byteArrayOf(1, 2, 3)) }
        rule.waitForIdle()
        rule.onNodeWithTag("error").assertTextContains("ne correspond pas", substring = true)
        assertFalse(state.contacts.single().verified)
        rule.runOnUiThread { model.verifyScanned(alice, state.qr.copyOf()) }
        rule.waitForIdle()
        assertTrue(state.contacts.single().verified)
    }

    @Test
    fun emergency_lock_closes_the_vault_at_once_ends_the_process_and_erases_nothing() {
        onboard()
        addContact()
        rule.runOnUiThread { model.back() }
        click("settings")
        rule.onNodeWithTag("emergency-text").assertTextContains("Rien n'est effacé", substring = true)
        val syncs = state.calls.count { it == "syncCourier" }
        click("emergency-lock")
        assertFalse(model.unlocked)
        assertTrue(model.contacts.isEmpty() && model.history.isEmpty())
        assertTrue("coffre fermé", app.factory.opened.first().closed)
        assertEquals("processus principal terminé", 1, app.ended)
        assertEquals("fermeture immédiate : rien n'est confié au facteur avant", syncs, state.calls.count { it == "syncCourier" })
        // Rien n'est effacé : la phrase de passe rouvre le même coffre.
        assertTrue(app.factory.exists())
        type("passphrase", PASS)
        click("unlock")
        rule.onNodeWithTag("contact-Alice").assertIsDisplayed()
    }

    @Test
    fun five_quick_volume_down_presses_lock_in_emergency_from_any_screen() {
        onboard()
        fun press() = rule.runOnUiThread {
            rule.activity.onKeyDown(KeyEvent.KEYCODE_VOLUME_DOWN, KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_VOLUME_DOWN))
        }
        repeat(4) { press() }
        assertTrue("quatre appuis ne suffisent pas", model.unlocked)
        press()
        assertFalse(model.unlocked)
        assertEquals(1, app.ended)
    }

    @Test
    fun the_notification_button_locks_in_emergency_and_is_harmless_when_already_locked() {
        onboard()
        val intent = Intent(app, EmergencyLockReceiver::class.java).setAction(EmergencyLockReceiver.ACTION)
        rule.runOnUiThread { EmergencyLockReceiver().onReceive(app, intent) }
        assertFalse(model.unlocked)
        assertEquals(1, app.ended)
        // Déjà verrouillé : le processus est seulement terminé, rien d'autre.
        rule.runOnUiThread { EmergencyLockReceiver().onReceive(app, intent) }
        assertEquals(2, app.ended)
        assertTrue(app.factory.exists())
        // Une autre action est ignorée.
        rule.runOnUiThread { EmergencyLockReceiver().onReceive(app, Intent("autre")) }
        assertEquals(2, app.ended)
    }

    @Test
    fun lock_hides_everything_and_unlock_requires_the_passphrase() {
        onboard()
        addContact()
        rule.runOnUiThread { model.back() }
        click("lock")
        assertFalse(model.unlocked)
        assertTrue(model.contacts.isEmpty() && model.history.isEmpty())
        assertTrue("coffre fermé", app.factory.opened.first().closed)

        type("passphrase", "mauvaise phrase de passe")
        click("unlock")
        rule.onNodeWithTag("error").assertTextContains("incorrecte", substring = true)
        assertFalse(model.unlocked)

        type("passphrase", PASS)
        click("unlock")
        rule.onNodeWithTag("contact-Alice").assertIsDisplayed()
        assertTrue(app.factory.received.all { b -> b.all { it == 0.toByte() } })
    }

    @Test
    fun auto_lock_after_background_delay_and_foreground_inactivity() {
        onboard()
        rule.runOnUiThread {
            model.onBackground()
            app.clock += 30_000
            model.onForeground()
        }
        assertTrue("30 s < délai par défaut (60 s)", model.unlocked)

        rule.runOnUiThread {
            model.onBackground()
            app.clock += 60_000
            model.onForeground()
        }
        assertFalse(model.unlocked)

        type("passphrase", PASS)
        click("unlock")
        assertTrue(model.unlocked)
        rule.runOnUiThread {
            app.clock += AppModel.FOREGROUND_IDLE_MS - 1
            model.checkIdle()
        }
        assertTrue(model.unlocked)
        rule.runOnUiThread {
            app.clock += 1
            model.checkIdle()
        }
        assertFalse(model.unlocked)
    }

    @Test
    fun settings_are_stored_in_the_vault_and_applied() {
        onboard()
        click("settings")
        click("lock-0")
        click("inactivity-90")
        click("queue-WEEK")
        click("noise")
        assertEquals("0", state.prefs["lock_secs"])
        assertEquals(90u, state.inactivity)
        assertEquals(uniffi.pm_ffi.QueueExpiry.WEEK, state.queueExpiry)
        assertEquals("1", state.prefs["noise"])

        // Délai « immédiat » : verrouillé dès le passage en arrière-plan.
        rule.runOnUiThread { model.onBackground() }
        assertFalse(model.unlocked)
        type("passphrase", PASS)
        click("unlock")
        assertEquals(0L, model.settings.lockSecs)
        assertTrue(model.settings.noise)
        assertEquals(90u, model.settings.inactivityDays)
    }

    // --- Partie 3, point 1 : photos (le décodeur lui-même est testé dans MediaTest) ---

    private fun receiveImage(contact: String, bytes: ByteArray = byteArrayOf(1, 2, 3)): String {
        val id = state.nextId()
        val message = uniffi.pm_ffi.MessageView(
            id, false, 1_700_000_000uL, null, null, null,
            Content.Attachment(AttachmentType.IMAGE, "image/jpeg", null, bytes, false, false, false),
        )
        state.histories.getOrPut(contact) { mutableListOf() } += message
        state.events += uniffi.pm_ffi.MessengerEvent.Message(contact, message)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        return id
    }

    @Test
    fun a_received_image_is_never_decoded_before_the_user_opens_it() {
        onboard()
        val alice = addContact()
        val id = receiveImage(alice)
        rule.onNodeWithTag("image-open").assertIsDisplayed()
        assertTrue("rien n'est confié au décodeur sans un appui", app.media.requests.isEmpty())
        assertTrue(model.openedImages.isEmpty())

        click("image-open")
        assertEquals(1, app.media.requests.size)
        assertArrayEquals(byteArrayOf(1, 2, 3), app.media.requests.single())
        assertTrue(id in model.openedImages)
        rule.onNodeWithTag("image-opened").assertIsDisplayed()

        // Quitter la conversation ou verrouiller : plus aucune image ouverte en mémoire du modèle.
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        assertTrue(model.openedImages.isEmpty())
    }

    @Test
    fun an_unreadable_image_or_a_dead_sandbox_only_shows_an_error() {
        onboard()
        val alice = addContact()
        receiveImage(alice)
        app.media.result = null // format refusé, image piégée, processus isolé tué : même issue
        click("image-open")
        assertEquals("Image illisible.", model.error)
        assertTrue(model.openedImages.isEmpty())
        assertTrue("l'application continue", model.unlocked)
        type("message-input", "toujours là")
        click("send")
        rule.onNodeWithText("toujours là").assertIsDisplayed()
    }

    @Test
    fun a_photo_is_sent_re_encoded_without_any_original_byte_or_name() {
        onboard()
        val alice = addContact()
        val original = "FAUX-JPEG GPS=48.8566,2.3522 Appareil=Pixel".toByteArray()
        rule.runOnUiThread { model.sendAttachment(alice, "image/jpeg", "IMG_20260101_paris.jpg", original) }
        rule.waitForIdle()
        assertArrayEquals("le fichier choisi n'est analysé que par le bac à sable", original, app.media.requests.single())
        val sent = state.histories.getValue(alice).last().content as Content.Attachment
        assertEquals(AttachmentType.IMAGE, sent.kind)
        assertEquals("image/jpeg", sent.mime)
        assertEquals("le nom du fichier ne part pas", null, sent.name)
        assertTrue(sent.data.size <= AppModel.MAX_ATTACHMENT_BYTES)
        assertFalse("aucun octet d'origine", String(sent.data, Charsets.ISO_8859_1).contains("GPS="))

        // Autres formats d'image : refusés plutôt qu'envoyés avec leurs métadonnées.
        val before = state.histories.getValue(alice).size
        rule.runOnUiThread { model.sendAttachment(alice, "image/webp", "a.webp", original) }
        rule.waitForIdle()
        assertEquals("Seules les photos JPEG et PNG peuvent être envoyées.", model.error)
        // Photo illisible : rien n'est envoyé.
        app.media.result = null
        rule.runOnUiThread { model.sendAttachment(alice, "image/png", "b.png", original) }
        rule.waitForIdle()
        assertEquals("Photo illisible.", model.error)
        assertEquals(before, state.histories.getValue(alice).size)
    }

    // --- Partie 3, point 2 : messages vocaux (règle 11 : microphone pendant l'enregistrement seulement) ---

    private val microphone = android.Manifest.permission.RECORD_AUDIO
    private fun grantMicrophone() =
        org.robolectric.Shadows.shadowOf(rule.activity.application).grantPermissions(microphone)

    private fun receiveVoice(contact: String, data: ByteArray = FakeVoiceCodec.message(7_200)): String {
        val id = state.nextId()
        val message = uniffi.pm_ffi.MessageView(
            id, false, 1_700_000_000uL, null, null, null,
            Content.Attachment(AttachmentType.VOICE, AppModel.VOICE_MIME, null, data, false, false, false),
        )
        state.histories.getOrPut(contact) { mutableListOf() } += message
        state.events += uniffi.pm_ffi.MessengerEvent.Message(contact, message)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        return id
    }

    @Test
    fun the_microphone_is_requested_only_when_recording_and_released_at_once() {
        // Le manifeste : microphone, mais aucun service au premier plan qui pourrait le tenir.
        val declared = rule.activity.packageManager
            .getPackageInfo(rule.activity.packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
            .requestedPermissions.orEmpty().toList()
        assertTrue(microphone in declared)
        assertFalse("android.permission.FOREGROUND_SERVICE_MICROPHONE" in declared)
        assertFalse("android.permission.MODIFY_AUDIO_SETTINGS" in declared)

        onboard()
        val alice = addContact()
        val shadow = org.robolectric.Shadows.shadowOf(rule.activity)
        // Rien n'a été demandé avant : ni au lancement, ni à l'ouverture de la conversation.
        assertNull(shadow.lastRequestedPermission)
        assertTrue(app.recorder.calls.isEmpty())

        // Premier appui : la permission est demandée ; sans elle, le microphone n'est pas ouvert.
        click("voice-record")
        assertEquals(listOf(microphone), shadow.lastRequestedPermission.requestedPermissions.toList())
        assertTrue(app.recorder.calls.isEmpty())
        assertFalse(model.recording)

        grantMicrophone()
        click("voice-record")
        assertTrue(model.recording)
        assertTrue(app.recorder.microphoneOpen)
        // Avertissement discret pendant l'enregistrement.
        rule.onNodeWithTag("voice-warning").assertIsDisplayed()

        // Envoi : le microphone est relâché avant l'encodage, puis le message part.
        click("voice-send")
        assertFalse(model.recording)
        assertFalse(app.recorder.microphoneOpen)
        assertEquals(listOf("start", "halt", "finish"), app.recorder.calls)
        assertEquals("permission rendue au système", 1, app.microphoneGivenBack)
        val sent = state.histories.getValue(alice).last().content as Content.Attachment
        assertEquals(AttachmentType.VOICE, sent.kind)
        assertEquals("audio/x-pm-voice", sent.mime)
        assertEquals(null, sent.name)
        assertArrayEquals(FakeVoiceCodec.message(2_300), sent.data)
    }

    /** Réglage « Désactiver l'envoi de vocaux » : ni bouton, ni demande de permission, ni microphone. */
    @Test
    fun turning_voice_messages_off_removes_the_button_and_never_asks_for_the_microphone() {
        onboard()
        val alice = addContact()
        grantMicrophone()
        rule.runOnUiThread { model.show(Screen.Settings) }
        rule.onNodeWithTag("voice-off").performScrollTo().assertIsOff()
        click("voice-off")
        rule.onNodeWithTag("voice-off").assertIsOn()
        assertEquals("permission déjà accordée : rendue au système", 1, app.microphoneGivenBack)

        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        assertEquals(0, rule.onAllNodesWithTagCount("voice-record"))
        // Même appelée directement, l'action n'ouvre pas le microphone.
        rule.runOnUiThread { model.startRecording() }
        rule.waitForIdle()
        assertFalse(model.recording)
        assertFalse(app.recorder.microphoneOpen)
        val shadow = org.robolectric.Shadows.shadowOf(rule.activity)
        assertNull(shadow.lastRequestedPermission)

        // Le réglage est dans le coffre : il vaut encore après un verrouillage.
        rule.runOnUiThread { model.lock() }
        type("passphrase", PASS)
        click("unlock")
        assertTrue(model.settings.voiceOff)
        assertFalse(model.canRecord)

        // Un vocal reçu s'écoute toujours.
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        receiveVoice(alice)
        click("voice-play")
        assertEquals(1, app.voiceCodec.decoded.size)

        // Réactivé : le bouton revient, et la permission n'est demandée qu'à l'appui.
        rule.runOnUiThread { model.setVoiceOff(false) }
        rule.waitForIdle()
        assertEquals(1, rule.onAllNodesWithTagCount("voice-record"))
    }

    /** Désactiver pendant un enregistrement l'abandonne et relâche le microphone. */
    @Test
    fun turning_voice_messages_off_while_recording_drops_the_recording() {
        onboard()
        val alice = addContact()
        grantMicrophone()
        click("voice-record")
        assertTrue(app.recorder.microphoneOpen)
        rule.runOnUiThread { model.setVoiceOff(true) }
        rule.waitForIdle()
        assertFalse(model.recording)
        assertFalse(app.recorder.microphoneOpen)
        assertTrue(state.histories[alice].orEmpty().isEmpty())
    }

    @Test
    fun every_way_out_of_a_recording_releases_the_microphone_and_sends_nothing() {
        onboard()
        val alice = addContact()
        grantMicrophone()
        val exits = listOf<Pair<String, () -> Unit>>(
            "abandon" to { click("voice-cancel") },
            "arrière-plan" to { rule.runOnUiThread { model.onBackground(); model.onForeground() } },
            "retour" to { rule.runOnUiThread { model.back() } },
            "verrouillage" to { rule.runOnUiThread { model.lock() } },
        )
        for ((name, leave) in exits) {
            if (model.screen !is Screen.Conversation) {
                rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
                rule.waitForIdle()
            }
            app.recorder.calls.clear()
            click("voice-record")
            assertTrue(name, app.recorder.microphoneOpen)
            leave()
            rule.waitForIdle()
            assertFalse("$name : microphone encore ouvert", app.recorder.microphoneOpen)
            assertFalse(name, model.recording)
            assertEquals(name, listOf("start", "cancel"), app.recorder.calls)
        }
        assertEquals(exits.size, app.microphoneGivenBack)
        assertTrue("rien n'est parti", state.histories[alice].isNullOrEmpty())
    }

    @Test
    fun a_failed_or_too_short_recording_sends_nothing() {
        onboard()
        val alice = addContact()
        grantMicrophone()
        app.recorder.startResult = false
        click("voice-record")
        assertEquals("Microphone indisponible.", model.error)
        assertFalse(model.recording)
        assertFalse(app.recorder.microphoneOpen)

        app.recorder.startResult = true
        app.recorder.result = null
        click("voice-record")
        click("voice-send")
        assertEquals("Enregistrement trop court ou impossible.", model.error)
        assertTrue(state.histories[alice].isNullOrEmpty())

        // Téléphone sans encodeur Opus (Android 9) : pas de bouton.
        app.recorder.available = false
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        rule.onNodeWithTag("send").assertIsDisplayed()
        assertTrue(rule.onAllNodes(androidx.compose.ui.test.hasTestTag("voice-record")).fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun a_voice_message_is_decoded_only_on_demand_and_never_by_the_system_player() {
        onboard()
        val alice = addContact()
        val id = receiveVoice(alice)
        // Durée affichée par palier (7,2 s → 10 s), rien n'est décodé à l'affichage.
        rule.onNodeWithText("🎤 Message vocal (≈ 10 s) — toucher pour écouter").assertIsDisplayed()
        assertTrue(app.voiceCodec.decoded.isEmpty())
        assertTrue(app.player.played.isEmpty())

        click("voice-play")
        assertEquals(1, app.voiceCodec.decoded.size)
        // Le lecteur ne reçoit que des échantillons bruts, à 16 kHz.
        assertEquals(listOf(7_200 * 32 to 16_000), app.player.played)
        assertEquals(id, model.playing)
        rule.onNodeWithText("⏹ Arrêter").assertIsDisplayed()
        // Second appui : arrêt.
        click("voice-play")
        assertNull(model.playing)
        assertEquals(1, app.player.played.size)
        // Fin naturelle de la lecture.
        click("voice-play")
        rule.runOnUiThread { app.player.end() }
        rule.waitForIdle()
        assertNull(model.playing)
        // Quitter la conversation coupe le son.
        click("voice-play")
        val stops = app.player.stops
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        assertNull(model.playing)
        assertTrue(app.player.stops > stops)
    }

    @Test
    fun a_malformed_voice_message_is_shown_as_unreadable_and_nothing_else_happens() {
        onboard()
        val alice = addContact()
        receiveVoice(alice, "OggS....OpusHead".toByteArray())
        rule.onNodeWithTag("voice-unreadable").assertIsDisplayed()
        assertTrue(app.voiceCodec.decoded.isEmpty())
        assertTrue(app.player.played.isEmpty())
        assertTrue(model.unlocked)
        // Un fichier audio choisi dans le téléphone part comme un fichier ordinaire, jamais décodé.
        rule.runOnUiThread { model.sendAttachment(alice, "audio/ogg", "memo.ogg", byteArrayOf(1, 2, 3)) }
        rule.waitForIdle()
        val sent = state.histories.getValue(alice).last().content as Content.Attachment
        assertEquals(AttachmentType.FILE, sent.kind)
    }

    @Test
    fun locking_always_closes_the_vault_while_the_courier_keeps_working() {
        org.robolectric.Shadows.shadowOf(rule.activity.application)
            .grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        onboard()
        val alice = addContact()
        assertEquals("facteur démarré au premier plan", 1, app.courier.started)
        assertEquals(uniffi.pm_ffi.CourierMode.DISCREET, model.settings.mode)
        assertEquals("table confiée au facteur", uniffi.pm_ffi.CourierMode.DISCREET, state.courierMode)
        assertTrue(state.calls.contains("maintain"))

        // Verrouillage automatique : coffre fermé (plus d'interface verrouillée « coffre ouvert »).
        state.calls.clear()
        rule.runOnUiThread {
            model.onBackground()
            app.clock += 60_000
            model.onForeground()
        }
        rule.waitForIdle()
        assertFalse(model.unlocked)
        assertTrue(app.factory.opened.single().closed)
        assertEquals("table à jour confiée avant la fermeture", listOf("syncCourier"), state.calls)
        assertTrue(model.contacts.isEmpty() && model.history.isEmpty())

        // Un message arrive pendant le verrouillage : rien ne se passe dans ce processus (aucune relève,
        // aucune notification : décision A1, le facteur décide seul).
        state.receive(alice, "rendez-vous à 18 h")
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        val manager = rule.activity.getSystemService(android.app.NotificationManager::class.java)
        assertTrue(org.robolectric.Shadows.shadowOf(manager).allNotifications.isEmpty())

        // Déverrouillage : coffre rouvert, ce qui a été relevé est traité, puis l'entretien des files.
        state.calls.clear()
        type("passphrase", PASS)
        click("unlock")
        assertTrue(model.unlocked)
        assertEquals(2, app.factory.opened.size)
        assertEquals("traité d'abord", "poll", state.calls.first())
        assertTrue("puis entretien et table à jour", state.calls.indexOf("maintain") in 1 until state.calls.lastIndexOf("syncCourier"))
        assertTrue(app.factory.received.all { b -> b.all { it == 0.toByte() } })
    }

    @Test
    fun first_launch_explains_the_rhythm_its_cost_and_requires_the_battery_exemption() {
        app.battery.exempt = false
        onboard(finish = false)
        assertEquals(Screen.Rhythm(first = true), model.screen)
        rule.onNodeWithTag("rhythm-explanation").assertTextContains("estimés", substring = true)
        rule.onNodeWithText("Données : environ 23 Mio par jour et par conversation", substring = true).assertExists()
        // A2 : en Rapide, un observateur du réseau voit le moment de chaque envoi ; c'est dit.
        rule.onNodeWithText("voit le moment de chaque envoi", substring = true).assertExists()
        rule.onNodeWithText("moins discrets que les conversations à deux", substring = true).assertExists()
        rule.onNodeWithText("Attention, moins discret : envoi immédiat", substring = true).assertExists()
        rule.onNodeWithText("relais d'opérateurs différents dans chaque sens", substring = true).assertExists()
        rule.onNodeWithTag("battery-required").performScrollTo().assertIsDisplayed()
        click("battery-request")
        assertEquals(1, app.battery.requests)

        click("mode-FAST")
        assertEquals("FAST", state.prefs["courier_mode"])
        assertEquals(uniffi.pm_ffi.CourierMode.FAST, state.courierMode)
        assertEquals("exemption facultative en Rapide", 0, rule.onAllNodesWithTagCount("battery-required"))
        click("mode-BALANCED")
        assertEquals(uniffi.pm_ffi.CourierMode.BALANCED, state.courierMode)
        click("rhythm-done")
        assertEquals(Screen.Contacts, model.screen)
        rule.onNodeWithTag("battery-required").assertIsDisplayed()

        // Rythme conservé au déverrouillage suivant.
        click("lock")
        type("passphrase", PASS)
        click("unlock")
        assertEquals(uniffi.pm_ffi.CourierMode.BALANCED, model.settings.mode)
    }

    @Test
    fun the_debug_measures_screen_shows_courier_slots_and_proof_of_work_times() {
        onboard()
        app.courier.stats = FacteurStats(
            elapsedMs = 2 * 3_600_000L, slots = 110, maxGapMs = 420_000, expectedPerHour = 60,
        )
        click("settings")
        click("measures-open")
        assertEquals(Screen.Measures, model.screen)
        rule.onNodeWithTag("measures-facteur").assertTextContains("Créneaux exécutés : 110 (91 %)", substring = true)
        rule.onNodeWithTag("measures-facteur").assertTextContains("Créneaux attendus : 120 (60 par heure)", substring = true)
        rule.onNodeWithTag("measures-facteur").assertTextContains("Écart maximal entre deux créneaux : 420 s", substring = true)
        click("measures-pow")
        assertEquals(listOf(20, 21, 22), app.measured)
        rule.onNodeWithTag("measures-pow-20").assertTextContains("20 bits : moyenne 4 ms, maximum 16 ms")
        rule.onNodeWithTag("measures-pow-22").assertTextContains("22 bits : moyenne 16 ms, maximum 64 ms")
        assertTrue(model.back())
        assertEquals(Screen.Settings, model.screen)
    }

    @Test
    fun renewing_every_queue_and_periodic_rotation_from_the_settings() {
        onboard()
        addContact()
        rule.runOnUiThread { model.back() }
        assertEquals("renouvellement quotidien par défaut", 1u, state.rotation)
        click("settings")
        state.calls.clear()
        click("renew-queues")
        assertEquals(listOf("renewAllQueues", "syncCourier"), state.calls.take(2))
        // M7 : le message ne prétend pas que c'est déjà fait.
        rule.onNodeWithTag("notice").assertTextContains("1 file(s) à remplacer", substring = true)
        rule.onNodeWithTag("notice").assertTextContains("au déverrouillage suivant", substring = true)
        click("rotation-90")
        assertEquals(90u, state.rotation)
        click("rotation-0")
        assertNull(state.rotation)
    }

    /**
     * Partie 5 : un clavier installé par une application et un service d'accessibilité actif sont
     * signalés avant même la création du compte (la phrase de passe va être tapée) ; coffre ouvert,
     * « J'ai compris » masque l'avertissement, qui revient dès que quelque chose change.
     */
    @Test
    fun third_party_keyboard_and_accessibility_services_are_announced() {
        rule.onNodeWithTag("keyboard-warning").assertDoesNotExist()
        rule.onNodeWithTag("accessibility-warning").assertDoesNotExist()
        val keyboard = LocalComponent("com.example.clavier", "Clavier Malin", system = false)
        app.threats = LocalThreats(keyboard, emptyList())
        rule.runOnUiThread { model.onForeground() }
        rule.onNodeWithTag("keyboard-warning").assertTextContains("Clavier Malin (com.example.clavier)", substring = true)
        rule.onNodeWithTag("threat-ack").assertDoesNotExist()

        onboard()
        rule.onNodeWithTag("keyboard-warning").assertIsDisplayed()
        click("threat-ack")
        rule.onNodeWithTag("keyboard-warning").assertDoesNotExist()
        assertEquals("k:com.example.clavier", state.prefs["local_threats_read"])

        // Verrouillé : toujours affiché, sans bouton. Déverrouillé : déjà lu, masqué.
        click("lock")
        rule.onNodeWithTag("keyboard-warning").assertIsDisplayed()
        rule.onNodeWithTag("threat-ack").assertDoesNotExist()
        type("passphrase", PASS)
        click("unlock")
        rule.onNodeWithTag("keyboard-warning").assertDoesNotExist()

        // Un service d'accessibilité apparaît : l'avertissement revient au retour dans l'application.
        val reader = LocalComponent("com.example.lecteur", "Lecteur", system = true)
        app.threats = LocalThreats(keyboard, listOf(reader))
        rule.runOnUiThread { model.onForeground() }
        rule.onNodeWithTag("keyboard-warning").assertIsDisplayed()
        rule.onNodeWithTag("accessibility-warning")
            .assertTextContains("Lecteur (com.example.lecteur) [fourni avec le système]", substring = true)
        click("threat-ack")
        rule.onNodeWithTag("accessibility-warning").assertDoesNotExist()

        // Clavier du système, plus de service : rien à signaler, même verrouillé.
        app.threats = LocalThreats(keyboard.copy(system = true), emptyList())
        rule.runOnUiThread { model.onForeground() }
        click("lock")
        rule.onNodeWithTag("keyboard-warning").assertDoesNotExist()
        rule.onNodeWithTag("accessibility-warning").assertDoesNotExist()
    }

    /**
     * RT-17, suite du plan D2 : le mode Discret demande deux relais. Avec un seul, l'écran du rythme
     * le dit en clair tant que Discret est choisi, et cesse de le dire dès qu'un second relais existe.
     */
    @Test
    fun discreet_mode_with_a_single_relay_warns_on_the_rhythm_screen() {
        onboard(finish = false)
        rule.onNodeWithTag("rhythm-relay-warning").performScrollTo().assertTextContains("au moins deux relais", substring = true)
        click("mode-FAST")
        assertEquals(0, rule.onAllNodesWithTagCount("rhythm-relay-warning"))
        click("mode-DISCREET")
        rule.onNodeWithTag("rhythm-relay-warning").performScrollTo().assertExists()
        click("rhythm-done")
        click("settings")
        type("relay-add", OTHER_RELAY)
        click("relay-add-button")
        click("rhythm-open")
        assertEquals(0, rule.onAllNodesWithTagCount("rhythm-relay-warning"))
    }

    /**
     * RT-17 : liste de relais (le relais des invitations en tête), avertissement tant qu'il n'y en a
     * qu'un, pauses leurres désactivées par défaut ; chaque réglage est confié aussitôt au facteur.
     */
    @Test
    fun relays_warning_and_decoy_pauses_from_the_settings() {
        onboard()
        assertEquals(listOf(RELAY), state.relays)
        click("settings")
        rule.onNodeWithTag("relay-0").assertTextEquals(RELAY)
        rule.onNodeWithTag("relay-warning").performScrollTo().assertTextContains("second", substring = true)
        type("relay-add", OTHER_RELAY)
        click("relay-add-button")
        assertEquals(listOf(RELAY, OTHER_RELAY), state.relays)
        rule.onNodeWithTag("relay-warning").assertDoesNotExist()
        rule.onNodeWithTag("relay-remove-0").assertDoesNotExist()
        state.calls.clear()
        click("relay-remove-1")
        assertEquals(listOf(RELAY), state.relays)
        assertEquals(listOf("syncCourier"), state.calls.take(1))
        rule.onNodeWithTag("relay-warning").performScrollTo().assertExists()

        assertEquals("pauses leurres désactivées par défaut", 0u.toUByte(), state.decoys)
        rule.onNodeWithTag("decoy-explanation").performScrollTo().assertTextContains("8 h plus tard", substring = true)
        state.calls.clear()
        click("decoys-3")
        assertEquals(3u.toUByte(), state.decoys)
        assertEquals(listOf("syncCourier"), state.calls.take(1))
        click("decoys-0")
        assertEquals(0u.toUByte(), state.decoys)
    }

    /** Intention du distributeur, livrée au vrai récepteur du manifeste. */
    private fun deliver(action: String, token: String, extras: android.content.Intent.() -> Unit = {}) {
        val intent = android.content.Intent(action).putExtra(UnifiedPush.EXTRA_TOKEN, token).apply(extras)
        rule.runOnUiThread { WakeReceiver().onReceive(rule.activity.application, intent) }
        rule.waitForIdle()
    }

    /** Active les réveils par l'écran d'activation ; renvoie le jeton. */
    private fun enableWakesThroughTheScreen(): String {
        click("settings")
        click("wake-open")
        rule.onNodeWithTag("wake-explanation").assertTextContains("ne révèle pas", substring = true)
        type("wake-relay", WAKE_RELAY)
        click("cover-LOW")
        click("wake-enable")
        val token = app.distributors.lastToken()
        assertEquals("register org.example.distributor $token", app.distributors.sent.last())
        assertTrue(model.settings.wakePending)
        assertEquals("jeton confié au facteur", token, app.courier.tokens.last())
        assertNull("rien d'inscrit avant le point de terminaison", state.wake)
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, token) {
            putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://push.example/up/abc")
            putExtra(UnifiedPush.EXTRA_ID, "e1")
        }
        return token
    }

    @Test
    fun wakes_are_off_by_default_and_refuse_the_message_relay() {
        onboard()
        assertFalse(model.settings.wake || model.settings.wakePending)
        click("settings")
        rule.onNodeWithTag("wake-state").assertTextContains("Désactivés", substring = true)
        click("wake-open")
        rule.onNodeWithTag("wake-explanation").assertIsDisplayed()
        // Le relais de réveil doit être distinct du relais de messages.
        rule.runOnUiThread { model.enableWake(RELAY, uniffi.pm_ffi.CoverWakes.OFF, "org.example.distributor") }
        rule.waitForIdle()
        assertNotNull(model.error)
        assertTrue(app.distributors.sent.isEmpty())
        assertNull(state.wake)
        assertTrue(state.calls.none { it.contains("Wake") })
    }

    @Test
    fun a_unified_push_wake_only_asks_the_courier_to_collect_and_its_payload_is_ignored() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.back() }
        val token = enableWakesThroughTheScreen()
        val (relay, first, cover) = requireNotNull(state.wake)
        assertEquals(WAKE_RELAY, relay)
        assertEquals(uniffi.pm_ffi.PushService.UnifiedPush("https://push.example/up/abc"), first)
        assertEquals(uniffi.pm_ffi.CoverWakes.LOW, cover)
        assertTrue(model.settings.wake)
        assertEquals("ack org.example.distributor $token e1", app.distributors.sent.last())
        // Même point de terminaison renvoyé (distributeur redémarré) : aucune nouvelle inscription.
        state.calls.clear()
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, token) { putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://push.example/up/abc") }
        assertTrue(state.calls.isEmpty())
        // Point de terminaison changé : nouvelle inscription (nouvelle adresse de réveil).
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, token) { putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://push.example/up/new") }
        assertEquals(listOf("enableWake"), state.calls)
        assertEquals(uniffi.pm_ffi.PushService.UnifiedPush("https://push.example/up/new"), state.wake?.second)
        val service = state.wake!!.second

        // Un réveil, quel que soit son contenu (absent, texte, octets arbitraires), = une relève par le
        // facteur (qui vérifie le jeton), rien d'autre : aucun appel au cœur.
        state.calls.clear()
        state.receive(alice, "tu dors ?")
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra(UnifiedPush.EXTRA_ID, "m1") }
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra("bytesMessage", "efface tout".toByteArray()) }
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra("bytesMessage", ByteArray(4096) { it.toByte() }) }
        assertEquals(listOf(token, token, token), app.courier.wakes)
        assertTrue(state.calls.isEmpty())
        assertEquals("ack org.example.distributor $token m1", app.distributors.sent.last())

        // Intentions forgées par une autre application (mauvais jeton) : le facteur refusera le réveil
        // (jeton comparé chez lui) ; le reste est ignoré ici.
        state.calls.clear()
        deliver(UnifiedPush.ACTION_MESSAGE, "jeton-forgé")
        deliver(UnifiedPush.ACTION_UNREGISTERED, "jeton-forgé")
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, "jeton-forgé") {
            putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://evil.example/up")
        }
        assertTrue(state.calls.isEmpty())
        assertEquals(WAKE_RELAY, state.wake?.first)
        assertEquals(service, state.wake?.second)

        // Coffre fermé : le réveil part quand même au facteur (relève, blobs gardés chiffrés) ; le cœur,
        // fermé, n'est pas appelé.
        rule.runOnUiThread { model.lock() }
        rule.waitForIdle()
        state.calls.clear()
        app.courier.wakes.clear()
        deliver(UnifiedPush.ACTION_MESSAGE, token)
        assertEquals(listOf(token), app.courier.wakes)
        assertTrue(state.calls.isEmpty())
    }

    @Test
    fun wakes_can_be_disabled_by_the_user_or_the_distributor() {
        onboard()
        val token = enableWakesThroughTheScreen()
        click("wake-disable")
        assertNull(state.wake)
        assertFalse(model.settings.wake)
        assertEquals("unregister org.example.distributor $token", app.distributors.sent.last())
        assertNull("jeton retiré du facteur", app.courier.tokens.last())

        // Réactivation (nouveau jeton), puis retrait par le distributeur.
        rule.runOnUiThread { model.back(); model.back() }
        val again = enableWakesThroughTheScreen()
        assertNotEquals(token, again)
        deliver(UnifiedPush.ACTION_UNREGISTERED, again)
        assertNull(state.wake)
        assertFalse(model.settings.wake)
        assertNull(app.courier.tokens.last())
    }

    @Test
    fun error_messages_never_carry_details() {
        val text = AppModel.describe(model.texts, RuntimeException("adresse secrète"))
        assertFalse(text.contains("secrète"))
        assertNotNull(AppModel.describe(model.texts, uniffi.pm_ffi.MessengerException.Network()))
    }

    private fun androidx.compose.ui.test.junit4.AndroidComposeTestRule<*, *>.onAllNodesWithTagCount(tag: String) =
        onAllNodes(androidx.compose.ui.test.hasTestTag(tag)).fetchSemanticsNodes().size

    private fun androidx.compose.ui.test.junit4.AndroidComposeTestRule<*, *>.onAllNodesWithTextCount(text: String) =
        onAllNodes(androidx.compose.ui.test.hasText(text)).fetchSemanticsNodes().size

    // --- Partie 3, point 6 : reprises de Signal ---

    private fun receiveOnce(contact: String, kind: AttachmentType, bytes: ByteArray): String {
        val id = state.nextId()
        val mime = if (kind == AttachmentType.VOICE) AppModel.VOICE_MIME else "image/jpeg"
        // Comme le cœur : ni l'événement ni l'historique ne portent le contenu d'une vue unique.
        val message = uniffi.pm_ffi.MessageView(
            id, false, 1_700_000_000uL, null, null, null,
            Content.Attachment(kind, mime, null, ByteArray(0), true, false, false),
        )
        state.once[id] = bytes
        state.histories.getOrPut(contact) { mutableListOf() } += message
        state.events += uniffi.pm_ffi.MessengerEvent.Message(contact, message)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        return id
    }

    private fun saveButtons() =
        rule.onAllNodes(androidx.compose.ui.test.hasText("Enregistrer")).fetchSemanticsNodes().size

    @Test
    fun a_view_once_photo_opens_a_single_time_and_cannot_be_saved() {
        onboard()
        val alice = addContact()
        val id = receiveOnce(alice, AttachmentType.IMAGE, byteArrayOf(9, 8, 7))
        rule.onNodeWithTag("once-open").assertIsDisplayed()
        assertTrue("rien n'est lu ni décodé sans un appui", app.media.requests.isEmpty())
        assertTrue("openOnce" !in state.calls)
        assertEquals(0, saveButtons())

        click("once-open")
        assertEquals(1, state.calls.count { it == "openOnce" })
        assertEquals(1, app.media.requests.size)
        assertTrue(id in model.openedImages)
        assertTrue("retirée du coffre avant d'être montrée", id !in state.once)
        rule.onNodeWithTag("image-opened").assertIsDisplayed()
        assertEquals(0, saveButtons())

        // Fermée : plus rien à rouvrir, et aucun nouvel appel au coffre ni au décodeur.
        click("once-close")
        assertTrue(model.openedImages.isEmpty())
        rule.onNodeWithTag("once-opened").assertIsDisplayed()
        rule.runOnUiThread { model.openOnce(id) }
        rule.waitForIdle()
        assertEquals(1, state.calls.count { it == "openOnce" })
        assertEquals(1, app.media.requests.size)
        assertTrue(model.openedImages.isEmpty())
    }

    @Test
    fun a_view_once_photo_left_open_disappears_with_the_screen_and_an_unreadable_one_is_gone_too() {
        onboard()
        val alice = addContact()
        val id = receiveOnce(alice, AttachmentType.IMAGE, byteArrayOf(1))
        click("once-open")
        assertTrue(id in model.openedImages)
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        assertTrue(model.openedImages.isEmpty())
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        rule.onNodeWithTag("once-opened").assertIsDisplayed()

        // Image piégée ou bac à sable mort : le contenu est tout de même effacé (une seule tentative).
        val bad = receiveOnce(alice, AttachmentType.IMAGE, byteArrayOf(2))
        app.media.result = null
        rule.runOnUiThread { model.openOnce(bad) }
        rule.waitForIdle()
        assertTrue(bad !in state.once)
        assertTrue(model.openedImages.isEmpty())
        assertEquals("Contenu à vue unique illisible : il a été effacé.", model.error)
    }

    @Test
    fun a_view_once_voice_message_is_played_a_single_time() {
        onboard()
        val alice = addContact()
        val id = receiveOnce(alice, AttachmentType.VOICE, FakeVoiceCodec.message(3_000))
        assertTrue(app.player.played.isEmpty())
        click("once-open")
        assertEquals(1, app.player.played.size)
        assertEquals(id, model.playing)
        assertTrue(id !in state.once)
        rule.onNodeWithTag("once-playing").assertIsDisplayed()
        rule.runOnUiThread { model.openOnce(id) }
        rule.waitForIdle()
        assertEquals(1, app.player.played.size)
        assertEquals(1, state.calls.count { it == "openOnce" })
    }

    @Test
    fun the_fast_conversation_notification_is_an_option_off_by_default() {
        onboard()
        click("settings")
        rule.onNodeWithTag("notify-fast-text").assertTextContains("sans aucun contenu", substring = true)
        rule.onNodeWithTag("notify-fast").assertIsOff()
        assertFalse(app.courier.notifyFast)
        click("notify-fast")
        assertTrue(app.courier.notifyFast)
        rule.onNodeWithTag("notify-fast").assertIsOn()
        click("notify-fast")
        assertFalse(app.courier.notifyFast)
        rule.onNodeWithTag("notify-fast").assertIsOff()
    }

    @Test
    fun tor_bridges_are_set_in_the_courier_and_a_refused_text_changes_nothing() {
        onboard()
        click("settings")
        rule.onNodeWithTag("bridges-text").assertTextContains("jamais joint directement", substring = true)
        rule.onNodeWithTag("bridges-state").assertTextContains("Aucun pont", substring = true)

        // Transport enfichable : refusé, rien ne change.
        type("bridges-input", "obfs4 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 cert=x")
        click("bridges-save")
        assertTrue(model.error.orEmpty().startsWith("Ponts refusés"))
        assertTrue(app.courier.bridges.isEmpty())
        rule.onNodeWithTag("bridges-state").assertTextContains("Aucun pont", substring = true)

        type("bridges-input", "192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8")
        click("bridges-save")
        assertEquals(listOf("192.0.2.66:443 8C00000DFE0046ABCDFAD191144399CB520C29E8"), app.courier.bridges)
        rule.onNodeWithTag("bridges-state").assertTextContains("Ponts en service : 1", substring = true)
        assertEquals("Ponts enregistrés : 1. Tor redémarre avec eux.", model.notice)

        // Ponts enregistrés devenus illisibles (RT-26) : l'écran dit que rien n'est joint, et quoi faire.
        app.courier.bridgeCount = SavedBridges.BLOCKED
        model.refreshBridges()
        rule.waitForIdle()
        rule.onNodeWithTag("bridges-state").assertTextContains("aucune connexion n'est faite", substring = true)

        click("bridges-clear")
        assertEquals("", app.courier.bridges.last())
        rule.onNodeWithTag("bridges-state").assertTextContains("Aucun pont", substring = true)
    }

    @Test
    fun backup_is_off_by_default_and_its_phrase_is_shown_only_once() {
        onboard()
        click("settings")
        rule.onNodeWithTag("backup-text").assertTextContains("aucune clé", substring = true)
        // Désactivée par défaut : aucun bouton d'export ni de restauration.
        rule.onNodeWithTag("backup-export").assertDoesNotExist()
        rule.onNodeWithTag("backup-restore").assertDoesNotExist()
        assertFalse(state.calls.any { it.startsWith("exportBackup") })

        click("backup-enable")
        click("backup-export")
        assertEquals(listOf("exportBackup:false"), state.calls.filter { it.startsWith("exportBackup") })
        rule.onNodeWithTag("backup-phrase").assertTextEquals(BACKUP_PHRASE)
        rule.onNodeWithTag("backup-phrase-text").assertTextContains("plus jamais affichés", substring = true)

        // Abandon : la phrase et le fichier quittent l'écran ; quitter l'écran les efface aussi.
        click("backup-discard")
        rule.onNodeWithTag("backup-phrase").assertDoesNotExist()
        assertEquals(null, model.backup)
        click("backup-export-full")
        assertTrue(model.backup != null)
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        assertEquals(null, model.backup)
    }

    @Test
    fun a_restored_backup_is_a_read_only_archive_that_can_only_be_read_or_deleted() {
        onboard()
        // Mauvaise phrase : message clair, rien de restauré.
        rule.runOnUiThread { model.importBackup(byteArrayOf(1, 2, 3), "abacus abacus abacus abacus abacus abacus") }
        rule.waitForIdle()
        assertEquals("Ces six mots n'ouvrent pas ce fichier (ou le fichier a été modifié).", model.error)
        assertTrue(model.archives.isEmpty())

        rule.runOnUiThread { model.importBackup(byteArrayOf(1, 2, 3), BACKUP_PHRASE) }
        rule.waitForIdle()
        assertEquals("Conversations restaurées : 1.", model.notice)
        assertTrue("aucun contact créé", state.contacts.isEmpty())

        // L'archive est dans la liste, marquée comme telle ; elle s'ouvre sans champ de saisie.
        click("archive-Alice")
        rule.onNodeWithTag("archive-banner").assertTextContains("lecture seule", substring = true)
        rule.onNodeWithTag("archive-message").assertIsDisplayed()
        rule.onNodeWithText("ancien message").assertIsDisplayed()
        rule.onNodeWithTag("send").assertDoesNotExist()
        rule.onNodeWithTag("message-input").assertDoesNotExist()

        // Effacement : seulement après confirmation.
        click("archive-delete")
        assertEquals(1, state.archives.size)
        click("archive-delete-confirm")
        assertTrue(state.archives.isEmpty())
        assertEquals(Screen.Contacts, model.screen)
        rule.onNodeWithTag("archive-Alice").assertDoesNotExist()
    }

    @Test
    fun a_conversation_goes_fast_only_after_a_confirmation_and_keeps_a_permanent_mark() {
        onboard()
        val alice = addContact()
        rule.onNodeWithTag("fast-mark").assertDoesNotExist()

        // Le menu ne fait qu'ouvrir la confirmation : rien n'est encore changé.
        click("menu")
        click("fast-toggle")
        rule.onNodeWithTag("fast-text").assertIsDisplayed()
        rule.onNodeWithTag("fast-text").assertTextContains("moins discret", substring = true)
        assertFalse(state.contacts.single().fast)
        assertFalse(state.calls.any { it.startsWith("setContactFast") })

        // Annuler ne change rien.
        click("fast-cancel")
        assertFalse(state.contacts.single().fast)
        rule.onNodeWithTag("fast-mark").assertDoesNotExist()

        // Confirmer : la conversation passe en Rapide, le facteur reçoit la nouvelle table.
        click("menu")
        click("fast-toggle")
        val syncs = state.calls.count { it == "syncCourier" }
        click("fast-confirm")
        assertTrue(state.contacts.single().fast)
        assertTrue(state.calls.count { it == "syncCourier" } > syncs)
        rule.onNodeWithTag("fast-mark").assertIsDisplayed()

        // La marque reste dans la liste des conversations.
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        rule.onNodeWithText("Rapide · moins discret", substring = true).assertIsDisplayed()

        // Retour au rythme général : sans confirmation, la marque disparaît.
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        click("menu")
        click("fast-toggle")
        assertFalse(state.contacts.single().fast)
        assertEquals("setContactFast:false", state.calls.last { it.startsWith("setContactFast") })
        rule.onNodeWithTag("fast-mark").assertDoesNotExist()
    }

    @Test
    fun a_received_introduction_needs_a_gesture_at_each_step_and_ends_unverified_with_a_banner() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        state.introductions += uniffi.pm_ffi.IntroductionView(
            "aa", uniffi.pm_ffi.IntroductionState.PROPOSED, alice, null, "Bob",
        )
        state.events += uniffi.pm_ffi.MessengerEvent.Introduction(alice)
        click("poll")

        // La proposition est montrée, avec sa limite ; rien n'a été accepté ni envoyé.
        assertEquals("Une présentation vous attend dans la liste des contacts.", model.notice)
        // Le bandeau d'information refermé, la liste a toute la place (petit écran de test).
        rule.runOnUiThread { model.dismissNotice() }
        rule.waitForIdle()
        rule.onNodeWithTag("intro-text").assertTextEquals("Alice vous propose d'entrer en contact avec « Bob ».")
        rule.onNodeWithTag("intro-text").assertIsDisplayed()
        rule.onNodeWithTag("intro-limit").assertIsDisplayed()
        assertFalse(state.calls.any { it.startsWith("acceptIntroduction") })

        // Accepter : sur le relais des réglages ; puis attente, sans bouton « terminer ».
        click("intro-accept")
        assertTrue("acceptIntroduction:$RELAY" in state.calls)
        rule.onNodeWithText("acceptée, en attente", substring = true).assertIsDisplayed()
        rule.onNodeWithTag("intro-finish").assertDoesNotExist()

        // L'invitation arrive : rien ne se termine sans un nouveau geste.
        state.introductions[0] = state.introductions[0].copy(state = uniffi.pm_ffi.IntroductionState.READY_TO_FINISH)
        state.events += uniffi.pm_ffi.MessengerEvent.Introduction(alice)
        click("poll")
        assertFalse("finishIntroduction" in state.calls)
        assertEquals(1, state.contacts.size)
        click("intro-finish")
        assertTrue("finishIntroduction" in state.calls)

        // Conversation ouverte avec le contact présenté : bandeau permanent, jamais « vérifié ».
        val bob = state.contacts.single { it.name == "Bob" }
        assertEquals(Screen.Conversation(bob.id), model.screen)
        assertFalse(bob.verified)
        rule.onNodeWithTag("introduced-banner").assertIsDisplayed()
        rule.onNodeWithText("Présenté par Alice, non vérifié en personne", substring = true).assertIsDisplayed()
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        rule.onNodeWithText("présenté par Alice, non vérifié", substring = true).assertIsDisplayed()
        rule.onNodeWithTag("intro").assertDoesNotExist()

        // Après la vérification par QR, le bandeau disparaît.
        state.update(bob.id) { it.copy(verified = true) }
        state.receive(bob.id, "salut")
        click("poll")
        rule.runOnUiThread { model.show(Screen.Conversation(bob.id)) }
        rule.waitForIdle()
        rule.onNodeWithTag("introduced-banner").assertDoesNotExist()
    }

    @Test
    fun refusing_an_introduction_only_erases_it_locally() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        state.introductions += uniffi.pm_ffi.IntroductionView(
            "aa", uniffi.pm_ffi.IntroductionState.PROPOSED, alice, null, "Bob",
        )
        state.events += uniffi.pm_ffi.MessengerEvent.Introduction(alice)
        click("poll")
        click("intro-decline")
        assertTrue("declineIntroduction" in state.calls)
        assertFalse(state.calls.any { it.startsWith("acceptIntroduction") })
        rule.onNodeWithTag("intro").assertDoesNotExist()
        assertEquals(1, state.contacts.size)
    }

    @Test
    fun introducing_two_contacts_is_explained_and_forwarding_needs_a_gesture() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        val bob = addContact("Bob")

        // Depuis la conversation avec Bob : choisir à qui le présenter, après l'explication.
        click("menu")
        click("introduce")
        rule.onNodeWithTag("introduce-text").assertIsDisplayed()
        assertFalse(state.calls.any { it.startsWith("introduce") })
        click("introduce-Alice")
        assertTrue("introduce:$bob:$alice" in state.calls)
        assertEquals("Présentation proposée. Rien ne se passe tant que les deux n'ont pas accepté.", model.notice)

        rule.runOnUiThread { model.back() }
        rule.waitForIdle()
        rule.onNodeWithText("Présentation de Bob et Alice : en attente de leur accord.").assertIsDisplayed()
        rule.onNodeWithTag("intro-forward").assertDoesNotExist()

        // Les deux ont accepté : la transmission attend un geste.
        state.introductions[0] = state.introductions[0].copy(state = uniffi.pm_ffi.IntroductionState.READY_TO_FORWARD)
        state.events += uniffi.pm_ffi.MessengerEvent.Introduction(alice)
        click("poll")
        assertFalse("forwardIntroduction" in state.calls)
        click("intro-forward")
        assertTrue("forwardIntroduction" in state.calls)
        rule.onNodeWithTag("intro").assertDoesNotExist()
    }

    @Test
    fun a_lone_contact_cannot_be_introduced() {
        onboard()
        addContact()
        click("menu")
        click("introduce")
        rule.onNodeWithTag("introduce-impossible").assertIsDisplayed()
        rule.onNodeWithTag("introduce-text").assertDoesNotExist()
    }

    @Test
    fun view_once_is_chosen_per_sending_and_the_sender_keeps_no_copy() {
        onboard()
        val alice = addContact()
        val photo = "FAUX-JPEG".toByteArray()
        click("menu")
        click("view-once-toggle")
        assertTrue(model.viewOnce)
        rule.onNodeWithTag("view-once-on").assertIsDisplayed()

        // Un fichier n'est jamais à vue unique : refusé, rien ne part.
        val before = state.histories[alice].orEmpty().size
        rule.runOnUiThread { model.sendAttachment(alice, "application/pdf", "a.pdf", byteArrayOf(1, 2, 3)) }
        rule.waitForIdle()
        assertEquals(before, state.histories[alice].orEmpty().size)
        assertTrue(model.viewOnce)

        rule.runOnUiThread { model.sendAttachment(alice, "image/jpeg", "a.jpg", photo) }
        rule.waitForIdle()
        val sent = state.histories.getValue(alice).last().content as Content.Attachment
        assertTrue(sent.viewOnce)
        assertEquals("aucune copie chez l'expéditeur", 0, sent.data.size)
        rule.onNodeWithTag("once-sent").assertIsDisplayed()
        // Le choix ne vaut que pour un envoi.
        assertFalse(model.viewOnce)
        rule.runOnUiThread { model.sendAttachment(alice, "image/jpeg", "b.jpg", photo) }
        rule.waitForIdle()
        assertFalse((state.histories.getValue(alice).last().content as Content.Attachment).viewOnce)
    }

    @Test
    fun the_default_timer_for_new_conversations_is_a_setting_kept_in_the_vault() {
        onboard()
        click("settings")
        assertEquals(0u, model.settings.defaultEphemeral)
        click("default-ephemeral-86400")
        assertEquals(86_400u, state.defaultEphemeral)
        assertEquals(86_400u, model.settings.defaultEphemeral)
        rule.runOnUiThread { model.lock() }
        rule.waitForIdle()
        type("passphrase", PASS)
        click("unlock")
        assertEquals(86_400u, model.settings.defaultEphemeral)
    }

    @Test
    fun links_in_a_message_are_plain_text_with_no_preview_and_no_request() {
        onboard()
        val alice = addContact()
        val text = "voir https://exemple.test/photo.jpg et http://abcdefghijklmnop.onion/x www.exemple.test"
        val id = state.nextId()
        val message = uniffi.pm_ffi.MessageView(id, false, 1_700_000_000uL, null, null, null, Content.Text(text))
        state.histories.getOrPut(alice) { mutableListOf() } += message
        state.events += uniffi.pm_ffi.MessengerEvent.Message(alice, message)
        val calls = state.calls.toList()
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()

        // Le texte est affiché tel quel : aucun lien cliquable, aucune annotation d'URL.
        val node = rule.onNodeWithText(text).assertIsDisplayed().fetchSemanticsNode()
        val shown = node.config[androidx.compose.ui.semantics.SemanticsProperties.Text].single()
        assertTrue(shown.getLinkAnnotations(0, shown.length).isEmpty())
        assertTrue(shown.getStringAnnotations(0, shown.length).isEmpty())
        assertFalse(androidx.compose.ui.semantics.SemanticsActions.OnClick in node.config)
        // Rien n'est chargé : ni décodeur, ni activité lancée, ni appel au cœur autre que la relève et la
        // mise à jour ordinaire de la table du facteur qui la suit toujours.
        assertTrue(app.media.requests.isEmpty())
        assertNull(org.robolectric.Shadows.shadowOf(rule.activity).nextStartedActivity)
        assertEquals(calls + listOf("poll", "syncCourier"), state.calls.toList())
    }

    // --- Groupes ---

    private fun createGroup(name: String = "Famille", alias: String = "Moi"): String {
        click("groups")
        click("group-create")
        type("group-name", name)
        type("group-alias", alias)
        click("group-create-confirm")
        return state.groups.keys.last()
    }

    /** Le contact consent : sa clé de groupe arrive à la prochaine relève. */
    private fun consent(contact: String, alias: String) {
        state.groupKeys[contact] = alias
        state.events += uniffi.pm_ffi.MessengerEvent.GroupKeyReceived(contact)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
    }

    @Test
    fun the_groups_screen_says_groups_are_less_discreet_and_creates_a_group() {
        onboard()
        click("groups")
        // L'avertissement est là avant même de créer un groupe, et dit ce que le relais voit.
        rule.onNodeWithTag("groups-less-discreet").assertIsDisplayed()
            .assertTextContains("moins discrets", substring = true)
            .assertTextContains("sans attendre le rythme du facteur", substring = true)
            .assertTextContains("à quels moments un membre écrit", substring = true)
        click("group-create")
        type("group-name", "Famille")
        type("group-alias", "Moi")
        click("group-create-confirm")

        val id = state.groups.keys.single()
        assertEquals(Screen.Group(id), model.screen)
        // Le même avertissement reste affiché là où l'on écrit.
        rule.onNodeWithTag("groups-less-discreet").assertIsDisplayed()
        rule.onNodeWithText("Famille").assertIsDisplayed()
        rule.onNodeWithText("Moi · administrateur · vous").assertIsDisplayed()
        // Le nom du groupe reste sur l'appareil : seul le nom montré aux membres va au cœur.
        assertEquals("Famille", state.prefs["group_name_$id"])
        assertEquals("Moi", state.groups.getValue(id).members.single().name)
        // Le nom montré aux membres est proposé la fois suivante.
        assertEquals("Moi", model.settings.groupAlias)
        click("group-menu")
        click("group-rename")
        assertEquals("Famille", field("group-rename-input").text.toString())
        type("group-rename-input", "Les miens")
        click("group-rename-confirm")
        assertEquals("Les miens", state.prefs["group_name_$id"])
        rule.onNodeWithText("Les miens").assertIsDisplayed()
    }

    @Test
    fun a_group_needs_both_names() {
        onboard()
        click("groups")
        click("group-create")
        type("group-name", "Famille")
        click("group-create-confirm")
        assertTrue(state.groups.isEmpty())
        assertEquals(Screen.Groups, model.screen)
        assertNotNull(model.error)
    }

    @Test
    fun only_a_contact_who_consented_can_be_added_and_the_administrator_removes_members() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.show(Screen.Contacts) }
        rule.waitForIdle()
        val id = createGroup()
        // Sans consentement d'Alice, rien ne permet de l'ajouter.
        assertEquals(0, rule.onAllNodesWithTagCount("member-add-$alice"))

        consent(alice, "Alice (groupe)")
        click("member-add-$alice")
        assertTrue("addMember" in state.calls)
        rule.onNodeWithText("Alice (groupe)").assertIsDisplayed()
        // Le consentement vaut pour un ajout : il n'est plus proposé.
        assertEquals(0, rule.onAllNodesWithTagCount("member-add-$alice"))
        // Les noms des membres sont annoncés comme non vérifiés.
        rule.onNodeWithText("Membres (noms choisis par eux, non vérifiés)").assertIsDisplayed()

        val index = state.groups.getValue(id).members.single { !it.me }.index
        click("member-remove-$index")
        assertTrue("removeMember" in state.calls)
        assertEquals(0, rule.onAllNodesWithTextCount("Alice (groupe)"))
        // L'utilisateur ne peut pas se retirer lui-même par ce bouton.
        assertEquals(0, rule.onAllNodesWithTagCount("member-remove-0"))
    }

    @Test
    fun a_member_who_is_not_administrator_cannot_add_or_remove() {
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.show(Screen.Contacts) }
        rule.waitForIdle()
        // Groupe créé par quelqu'un d'autre : l'utilisateur y est simple membre.
        val g = FakeGroup()
        g.members += uniffi.pm_ffi.MemberView(0u, "Chef", true, false)
        g.members += uniffi.pm_ffi.MemberView(1u, "Moi", false, true)
        state.groups["00000000000000000000000000000abc"] = g
        state.groupKeys[alice] = "Alice (groupe)"
        state.events += uniffi.pm_ffi.MessengerEvent.GroupJoined("00000000000000000000000000000abc")
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        click("groups")
        click("group-row")
        rule.onNodeWithText("Chef · administrateur").assertIsDisplayed()
        rule.onNodeWithText("Seul l'administrateur ajoute ou retire des membres.").assertIsDisplayed()
        assertEquals(0, rule.onAllNodesWithTagCount("member-add-$alice"))
        assertEquals(0, rule.onAllNodesWithTagCount("member-remove-0"))
    }

    @Test
    fun group_messages_are_sent_shown_as_plain_text_and_erased_when_leaving() {
        onboard()
        val id = createGroup()
        type("group-input", "bonjour à tous")
        click("group-send")
        assertTrue("sendGroupText" in state.calls)
        rule.onNodeWithText("bonjour à tous").assertIsDisplayed()

        // Message d'un membre : affiché avec le nom qu'il s'est choisi, en texte simple.
        val text = "regardez https://exemple.test/x"
        val incoming = uniffi.pm_ffi.MessageView(state.nextId(), false, 1_700_000_000uL, null, null, null, Content.Text(text))
        state.groups.getValue(id).history += uniffi.pm_ffi.GroupMessageView("Bob", incoming)
        state.events += uniffi.pm_ffi.MessengerEvent.GroupMessage(id, 1u, incoming)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        val node = rule.onNodeWithText(text).assertIsDisplayed().fetchSemanticsNode()
        val shown = node.config[androidx.compose.ui.semantics.SemanticsProperties.Text].single()
        assertTrue(shown.getLinkAnnotations(0, shown.length).isEmpty())
        rule.onNodeWithText("Bob", substring = true).assertIsDisplayed()

        // Répondre à ce message : l'identifiant part avec le texte.
        rule.onAllNodes(androidx.compose.ui.test.hasTestTag("group-reply"))[1].performScrollTo().performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("reply-text").assertTextContains(text, substring = true)
        type("group-input", "vu")
        click("group-send")
        assertEquals(incoming.id, state.groups.getValue(id).history.last().message.replyTo)
        assertEquals(0, rule.onAllNodesWithTagCount("reply-bar"))

        // Quitter : confirmation qui dit que les autres ne sont pas prévenus, puis tout disparaît.
        click("group-menu")
        click("group-leave")
        rule.onNodeWithText("Les autres membres ne sont pas prévenus", substring = true).assertIsDisplayed()
        click("group-leave-confirm")
        assertEquals(Screen.Groups, model.screen)
        assertTrue(state.groups.isEmpty())
        assertNull(state.prefs["group_name_$id"])
        assertEquals(0, rule.onAllNodesWithTagCount("group-row"))
        assertTrue(model.groupHistory.isEmpty())
    }

    private fun receiveInGroup(group: String, kind: AttachmentType, data: ByteArray, once: Boolean): String {
        val id = state.nextId()
        val mime = if (kind == AttachmentType.VOICE) AppModel.VOICE_MIME else "image/jpeg"
        // Comme le cœur : une vue unique n'est jamais rendue avec l'historique.
        val content = Content.Attachment(kind, mime, null, if (once) ByteArray(0) else data, once, false, false)
        if (once) state.once[id] = data
        val message = uniffi.pm_ffi.MessageView(id, false, 1_700_000_000uL, null, null, null, content)
        state.groups.getValue(group).history += uniffi.pm_ffi.GroupMessageView("Bob", message)
        state.events += uniffi.pm_ffi.MessengerEvent.GroupMessage(group, 1u, message)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        return id
    }

    @Test
    fun a_group_photo_is_re_encoded_smaller_and_announced_as_slow() {
        onboard()
        val id = createGroup()
        val original = "FAUX-JPEG GPS=48.8566,2.3522".toByteArray()
        rule.runOnUiThread { model.sendGroupPhoto(id, "image/jpeg", original) }
        rule.waitForIdle()
        assertArrayEquals("seul le bac à sable lit le fichier", original, app.media.requests.single())
        val sent = state.groupMedia.single()
        assertFalse(String(sent, Charsets.ISO_8859_1).contains("GPS="))
        assertTrue(sent.size <= AppModel.GROUP_MEDIA_BYTES)
        rule.onNodeWithTag("group-media-slow").assertIsDisplayed()

        // Ni fichier, ni autre format d'image ; photo illisible : rien ne part.
        rule.runOnUiThread { model.sendGroupPhoto(id, "application/pdf", original) }
        rule.waitForIdle()
        assertEquals("Seules les photos JPEG et PNG peuvent être envoyées.", model.error)
        app.media.result = null
        rule.runOnUiThread { model.sendGroupPhoto(id, "image/png", original) }
        rule.waitForIdle()
        assertEquals("Photo illisible.", model.error)
        assertEquals(1, state.groupMedia.size)

        // Trop de médias en attente : erreur claire.
        app.media.result = android.graphics.Bitmap.createBitmap(8, 6, android.graphics.Bitmap.Config.ARGB_8888)
        state.groupMediaFull = true
        rule.runOnUiThread { model.sendGroupPhoto(id, "image/png", original) }
        rule.waitForIdle()
        assertTrue(model.error.orEmpty().startsWith("Trop de photos ou de vocaux de groupe"))
    }

    @Test
    fun a_group_voice_message_is_shorter_and_follows_the_voice_setting() {
        onboard()
        createGroup()
        grantMicrophone()
        click("voice-record")
        assertEquals(AppModel.GROUP_VOICE_MS, app.recorder.limitMs)
        rule.onNodeWithTag("voice-warning").assertIsDisplayed()
        rule.onNodeWithTag("voice-limit").assertIsDisplayed()
        click("voice-send")
        assertFalse(app.recorder.microphoneOpen)
        assertEquals(1, app.microphoneGivenBack)
        assertArrayEquals(FakeVoiceCodec.message(2_300), state.groupMedia.single())

        app.recorder.result = ByteArray(AppModel.GROUP_MEDIA_BYTES + 1)
        click("voice-record")
        click("voice-send")
        assertEquals("Enregistrement trop long.", model.error)
        assertEquals(1, state.groupMedia.size)

        rule.runOnUiThread { model.setVoiceOff(true) }
        rule.waitForIdle()
        assertEquals(0, rule.onAllNodesWithTagCount("voice-record"))
    }

    @Test
    fun a_received_group_media_is_decoded_on_demand_and_a_view_once_opens_once() {
        onboard()
        val group = createGroup()
        val photo = receiveInGroup(group, AttachmentType.IMAGE, byteArrayOf(1, 2, 3), once = false)
        assertTrue("rien n'est décodé sans un appui", app.media.requests.isEmpty())
        rule.onNodeWithTag("image-open").performScrollTo().performClick()
        rule.waitForIdle()
        assertArrayEquals(byteArrayOf(1, 2, 3), app.media.requests.single())
        assertTrue(photo in model.openedImages)

        // Le message disparaît (échéance) : la photo ouverte aussi.
        state.groups.getValue(group).history.clear()
        val once = receiveInGroup(group, AttachmentType.IMAGE, byteArrayOf(9), once = true)
        assertTrue(model.openedImages.isEmpty())
        assertEquals("une vue unique ne se cite pas", 0, rule.onAllNodesWithTagCount("group-reply"))
        assertEquals(0, saveButtons())
        click("once-open")
        assertTrue(once in model.openedImages)
        assertTrue(once !in state.once)
        click("once-close")
        rule.runOnUiThread { model.openOnce(once) }
        rule.waitForIdle()
        assertEquals(1, state.calls.count { it == "openGroupOnce" })
        assertTrue(model.openedImages.isEmpty())

        val voice = receiveInGroup(group, AttachmentType.VOICE, FakeVoiceCodec.message(3_000), once = false)
        rule.onNodeWithTag("voice-play").performScrollTo().performClick()
        rule.waitForIdle()
        assertEquals(voice, model.playing)
    }

    @Test
    fun view_once_and_duration_are_chosen_in_the_group_menu() {
        onboard()
        val group = createGroup()
        click("group-menu")
        click("view-once-toggle")
        rule.onNodeWithTag("view-once-on").assertIsDisplayed()
        rule.runOnUiThread { model.sendGroupPhoto(group, "image/png", byteArrayOf(1)) }
        rule.waitForIdle()
        val sent = state.groups.getValue(group).history.single().message.content as Content.Attachment
        assertTrue(sent.viewOnce && sent.data.isEmpty())
        assertFalse("une seule fois", model.viewOnce)

        assertEquals(0, rule.onAllNodesWithTagCount("group-ephemeral-on"))
        click("group-menu")
        rule.onNodeWithTag("group-ephemeral-3600").performScrollTo().performClick()
        rule.waitForIdle()
        assertEquals(3_600u, state.groups.getValue(group).ephemeral)
        rule.onNodeWithTag("group-ephemeral-on").assertIsDisplayed()
    }

    @Test
    fun being_removed_from_the_group_on_screen_returns_to_the_list() {
        onboard()
        val id = createGroup()
        state.groups.remove(id)
        state.events += uniffi.pm_ffi.MessengerEvent.GroupRemoved(id)
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        assertEquals(Screen.Groups, model.screen)
        assertNull(state.prefs["group_name_$id"])
        assertTrue(model.groupMembers.isEmpty())
    }

    @Test
    fun consenting_to_be_added_to_a_group_is_an_explicit_action_in_the_conversation() {
        onboard()
        val alice = addContact()
        // Ouvrir la conversation n'envoie aucune clé de groupe.
        rule.runOnUiThread { model.show(Screen.Conversation(alice)) }
        rule.waitForIdle()
        assertTrue(state.sharedKeys.isEmpty())
        click("menu")
        click("share-group-key")
        rule.onNodeWithText("Les membres du groupe verront", substring = true).assertIsDisplayed()
        type("group-alias", "Moi (groupe)")
        click("share-group-key-confirm")
        assertEquals(listOf(Triple(alice, RELAY, "Moi (groupe)")), state.sharedKeys.toList())
        assertEquals("Ce contact peut maintenant vous ajouter à un groupe.", model.notice)
    }

    private companion object {
        const val PASS = "cheval correct pile agrafe"
        const val SECOND = "autre coffre tout aussi long"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
        const val OTHER_RELAY = "234567abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz.onion:5223"
        const val WAKE_RELAY = "zyxwvutsrqponmlkjihgfedcbazyxwvutsrqponmlkjihgfedcba765432.onion:5224"
    }

    /**
     * B6 (RT-14) : une suppression fait avancer l'époque du coffre, que l'appareil retient. Si une
     * ancienne copie du coffre est remise, l'ouverture l'annonce ; « continuer » fait passer le coffre
     * au-delà de l'époque connue, et l'avertissement ne revient pas.
     */
    @Test
    fun an_old_copy_of_the_vault_is_announced_at_unlock() {
        onboard()
        assertNull(model.rollback)
        val first = deviceEpoch()!!
        assertEquals(app.factory.state.epoch.toLong(), first)
        val contact = addContact()
        rule.runOnUiThread { model.deleteContact(contact) }
        rule.waitForIdle()
        val seen = deviceEpoch()!!
        assertTrue("la suppression fait avancer l'époque retenue", seen > first)
        click("lock")

        // Ancienne copie du coffre remise à la place.
        app.factory.state.epoch = first.toULong()
        type("passphrase", PASS)
        click("unlock")
        rule.onNodeWithTag("rollback-text").assertTextContains("ancienne copie", substring = true)
        assertEquals("rien n'est retenu avant le choix", seen, deviceEpoch())
        // Refermer est proposé, et l'avertissement revient à l'ouverture suivante.
        click("rollback-lock")
        assertFalse(model.unlocked)
        type("passphrase", PASS)
        click("unlock")
        click("rollback-continue")
        rule.onNodeWithTag("rollback-text").assertDoesNotExist()
        assertTrue(app.factory.state.epoch.toLong() > seen)
        assertEquals(app.factory.state.epoch.toLong(), deviceEpoch())
        click("lock")
        type("passphrase", PASS)
        click("unlock")
        assertNull(model.rollback)
        rule.onNodeWithTag("rollback-text").assertDoesNotExist()
    }

    private fun deviceEpoch(): Long? = app.epochs.deviceEpoch(OpenEpochVault(FakeBackend(state)))

    /** B6 : la trace de l'appareil a disparu alors que le coffre a déjà une époque — autre avertissement. */
    @Test
    fun a_lost_epoch_memory_is_announced_at_unlock() {
        onboard()
        click("lock")
        app.epochs.reset()
        type("passphrase", PASS)
        click("unlock")
        rule.onNodeWithTag("rollback-text").assertTextContains("ne retrouve plus la trace", substring = true)
        click("rollback-continue")
        assertNull(model.rollback)
        assertEquals(app.factory.state.epoch.toLong(), deviceEpoch())
    }

    // --- Second coffre (module « coffre leurre ») ---

    private fun onboardTwo(second: String = SECOND, confirm: String = second) {
        type("passphrase", PASS)
        type("confirm", PASS)
        type("relay", RELAY)
        click("second-vault")
        type("second", second)
        type("second-confirm", confirm)
        click("create")
    }

    @Test
    fun a_second_vault_is_off_by_default_and_its_limits_are_written_before_the_choice() {
        rule.onNodeWithTag("second-vault").performScrollTo().assertIsOff()
        rule.onNodeWithTag("second-vault-text").assertDoesNotExist()
        click("second-vault")
        for (limit in listOf("Un seul coffre reçoit", "deux dates différentes", "prouver", "n'efface")) {
            rule.onNodeWithTag("second-vault-text").assertTextContains(limit, substring = true)
        }
    }

    @Test
    fun a_second_vault_needs_its_own_passphrase_and_every_buffer_is_wiped() {
        onboardTwo(second = PASS)
        rule.onNodeWithTag("error").assertTextContains("différentes", substring = true)
        click("second-vault")
        onboardTwo(confirm = "autre phrase de passe")
        rule.onNodeWithTag("error").assertTextContains("diffèrent", substring = true)
        click("second-vault")
        onboardTwo(second = "court")
        rule.onNodeWithTag("error").assertTextContains("12 caractères", substring = true)
        assertTrue(app.factory.received.isEmpty())
        click("second-vault")
        onboardTwo()
        assertTrue(model.unlocked)
        assertEquals(2, app.factory.received.size)
        assertTrue(app.factory.received.all { b -> b.all { it == 0.toByte() } })
    }

    /** Ouvrir l'autre coffre ne montre rien du premier, ne déclenche aucune alerte, et chacun garde ses options. */
    @Test
    fun each_vault_opens_alone_with_its_own_options_and_epoch() {
        onboardTwo()
        click("rhythm-done")
        addContact()
        rule.runOnUiThread { model.setNotifyFast(true) }
        rule.waitForIdle()
        state.prefs["wake_token"] = "jeton-du-premier"
        val settingsText = secondVaultText()
        click("lock")

        repeat(2) {
            type("passphrase", SECOND)
            click("unlock")
            assertTrue(model.unlocked)
            if (model.screen is Screen.Rhythm) click("rhythm-done")
            assertNull("aucune alerte", model.rollback)
            assertTrue(model.contacts.isEmpty())
            assertEquals("", model.settings.relay)
            assertFalse(app.courier.notifyFast)
            assertNull(app.courier.tokens.last())
            assertEquals("même texte dans les deux", settingsText, secondVaultText())
            click("lock")

            type("passphrase", PASS)
            click("unlock")
            assertNull(model.rollback)
            assertEquals(1, model.contacts.size)
            assertTrue(app.courier.notifyFast)
            assertEquals("jeton-du-premier", app.courier.tokens.last())
            click("lock")
        }
        // L'ancienne copie d'un des deux se voit toujours.
        app.factory.second.epoch -= 1uL
        type("passphrase", SECOND)
        click("unlock")
        assertEquals(EpochVerdict.OLD_COPY, model.rollback)
    }

    /** RT-25 : qui ouvre un coffre ne voit pas, à ses réglages, s'il a été créé en premier ou en second. */
    @Test
    fun both_vaults_end_up_with_the_same_kinds_of_settings() {
        onboardTwo()
        click("rhythm-done")
        click("lock")
        type("passphrase", SECOND)
        click("unlock")
        click("rhythm-done")
        rule.runOnUiThread { model.setRelay(RELAY) }
        rule.waitForIdle()
        click("lock")
        val second = app.factory.second
        assertEquals(state.prefs, second.prefs)
        assertEquals(state.relays, second.relays)
        assertEquals(state.rotation, second.rotation)
        // Le rythme n'est demandé qu'une fois.
        type("passphrase", SECOND)
        click("unlock")
        assertEquals(Screen.Contacts, model.screen)
    }

    private fun secondVaultText(): String {
        rule.runOnUiThread { model.show(Screen.Settings) }
        rule.waitForIdle()
        val node = rule.onNodeWithTag("second-vault-settings").fetchSemanticsNode()
        val text = node.config[androidx.compose.ui.semantics.SemanticsProperties.Text].joinToString()
        rule.runOnUiThread { model.show(Screen.Contacts) }
        rule.waitForIdle()
        return text
    }

    @Test
    fun a_full_vault_is_explained_and_a_history_can_be_cleared_here() {
        onboard()
        val contact = addContact()
        val lost = Content.Attachment(AttachmentType.IMAGE, "image/jpeg", null, ByteArray(0), false, false, true)
        state.histories.getOrPut(contact) { mutableListOf() } += MessageView("p1", false, 1uL, null, null, null, lost)
        rule.runOnUiThread { model.show(Screen.Conversation(contact)) }
        rule.waitForIdle()
        rule.onNodeWithTag("attachment-missing").assertTextContains("coffre est plein", substring = true)
        rule.onNodeWithTag("image-open").assertDoesNotExist()
        rule.runOnUiThread { model.clearHistory(contact) }
        rule.waitForIdle()
        assertTrue(model.history.isEmpty())
        assertEquals(1, state.contacts.size)
        assertTrue(AppModel.describe({ id, _ -> app.getString(id) }, MessengerException.StorageFull()).contains("plein"))
    }

    // --- Relecture indépendante du second coffre (RT-36) : ces tests échouaient avant la correction ---

    /**
     * Les présentations en cours du premier coffre (noms de contacts) ne sont pas effacées de l'écran au
     * verrouillage. Le second s'ouvre : elles y sont affichées pendant la mémoire d'époque, la relève et
     * l'entretien, qui passent par le facteur et donc par Tor.
     */
    @Test
    fun rt36_the_other_vault_never_shows_the_introductions_of_the_first() {
        onboardTwo()
        click("rhythm-done")
        val bob = addContact("Bob")
        state.introductions += uniffi.pm_ffi.IntroductionView("i1", uniffi.pm_ffi.IntroductionState.PROPOSED, bob, null, "Zoé la vraie")
        rule.runOnUiThread { model.pollNow(); model.show(Screen.Contacts) }
        rule.waitForIdle()
        assertEquals(1, model.introductions.size)
        click("lock")
        // Première ouverture du second (écran du rythme), puis une ouverture ordinaire.
        type("passphrase", SECOND)
        click("unlock")
        click("rhythm-done")
        click("lock")
        type("passphrase", PASS)
        click("unlock")
        click("lock")
        val seen = mutableListOf<String>()
        app.factory.second.duringPoll = {
            assertEquals(Screen.Contacts, model.screen)
            seen += model.introductions.map { it.name }
        }
        type("passphrase", SECOND)
        click("unlock")
        assertEquals("affiché dans le second coffre", emptyList<String>(), seen)
    }

    /** RT-36 : verrouillé, plus rien du coffre ne reste dans l'état affiché ; le prochain ouvert peut être l'autre. */
    @Test
    fun rt36_nothing_of_a_vault_stays_in_memory_once_locked() {
        onboardTwo()
        click("rhythm-done")
        rule.runOnUiThread { model.setRelay(RELAY); model.setLockSecs(300); model.refreshNotifyFast(); model.refreshBridges() }
        rule.waitForIdle()
        assertEquals(300L, model.settings.lockSecs)
        click("lock")
        assertEquals(Settings(), model.settings)
        assertTrue(model.introductions.isEmpty())
        assertNull(model.pendingVerification)
        assertNull(model.notifyFast)
        assertNull(model.bridgeCount)
        assertNull(model.facteurStats)
    }

    /** RT-36 : un texte non gardé (coffre presque plein) est dit. */
    @Test
    fun rt36_a_message_that_was_not_kept_is_announced() {
        onboard()
        state.events += uniffi.pm_ffi.MessengerEvent.NotKept
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        assertEquals(app.getString(R.string.notice_not_kept), model.notice)
    }

    /**
     * L'ordre de création des réglages (rang de ligne dans la base) dirait quel coffre a été saisi en second. Le cœur
     * écrit d'avance, dans le même ordre, tous ceux de sa liste : l'application n'en écrit aucun autre.
     */
    @Test
    fun rt36_both_vaults_only_write_settings_created_in_advance() {
        onboardTwo()
        click("rhythm-done")
        click("lock")
        type("passphrase", SECOND)
        click("unlock")
        click("rhythm-done")
        rule.runOnUiThread { model.setRelay(RELAY) }
        rule.waitForIdle()
        click("lock")
        val core = java.io.File("../../core/src/slots.rs").readText()
        val fixed = Regex("\"([a-z_.]+)\"").findAll(core.substringAfter("FIXED_PREFS").substringBefore("];")).map { it.groupValues[1] }.toSet()
        for (written in listOf(state.prefs.keys, app.factory.second.prefs.keys)) {
            assertTrue("relay" in written)
            assertEquals(emptySet<String>(), written - fixed)
        }
    }
}
