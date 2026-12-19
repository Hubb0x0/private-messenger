// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ClipboardManager
import android.content.pm.ApplicationInfo
import android.os.SystemClock
import android.view.MotionEvent
import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.WindowManager
import android.widget.EditText
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.assertTextContains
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
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

@RunWith(RobolectricTestRunner::class)
// API 36 : la plus récente prise en charge par Robolectric stable (4.18.1 échoue sur 37, l'API ciblée) ;
// le comportement sur Android 17 se vérifie sur appareil (DECISIONS, « Android uniquement »).
@Config(application = TestApplication::class, sdk = [36])
class AppTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val app get() = rule.activity.application as TestApplication
    private val model get() = app.model
    private val state get() = app.factory.state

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

    private fun onboard(pass: String = PASS) {
        type("passphrase", pass)
        type("confirm", pass)
        type("relay", RELAY)
        click("create")
    }

    private fun addContact(name: String = "Alice"): String {
        click("accept")
        type("contact-name", name)
        type("invite-input", "pm1:invitation")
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
            // Tâche 21 : notifications sans contenu, service de connexion (optionnel, au choix).
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
            // Permission interne d'androidx.core (récepteurs non exportés), propre à l'application.
            "app.privatemessenger.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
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

    @Test
    fun invitation_is_shown_as_link_and_qr() {
        onboard()
        click("invite")
        rule.onNodeWithTag("invite-link").assertTextContains("pm1:invitation", substring = true)
        rule.onNodeWithTag("qr").assertIsDisplayed()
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

    @Test
    @GraphicsMode(GraphicsMode.Mode.NATIVE) // vrai décodeur (le mode par défaut simule les images)
    fun received_images_are_decoded_with_bounded_size() {
        val big = android.graphics.Bitmap.createBitmap(5000, 100, android.graphics.Bitmap.Config.ARGB_8888)
        val png = java.io.ByteArrayOutputStream().also {
            big.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)
        }.toByteArray()
        val decoded = requireNotNull(Images.decodeBounded(png))
        assertTrue(decoded.width <= Images.MAX_SIDE)
        assertEquals(null, Images.decodeBounded(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun background_mode_is_off_by_default_and_auto_lock_then_closes_the_vault() {
        onboard()
        assertFalse(model.settings.background)
        assertNull(org.robolectric.Shadows.shadowOf(rule.activity.application).nextStartedService)
        rule.runOnUiThread {
            model.onBackground()
            app.clock += 60_000
            model.onForeground()
        }
        assertFalse(model.vaultOpen)
        assertTrue(app.factory.opened.single().closed)
    }

    @Test
    fun background_mode_keeps_polling_with_content_free_notifications() {
        org.robolectric.Shadows.shadowOf(rule.activity.application)
            .grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        onboard()
        val alice = addContact()
        rule.runOnUiThread { model.back() }
        click("settings")
        click("background")
        assertEquals("1", state.prefs["background"])
        val shadowApp = org.robolectric.Shadows.shadowOf(rule.activity.application)
        assertEquals(ConnectionService::class.java.name, shadowApp.nextStartedService.component?.className)

        // Verrouillage automatique : interface verrouillée, coffre ouvert, rien d'affiché.
        rule.runOnUiThread {
            model.onBackground()
            app.clock += 60_000
            model.onForeground()
            model.onBackground()
        }
        assertFalse(model.unlocked)
        assertTrue(model.vaultOpen)
        assertFalse(app.factory.opened.single().closed)
        assertTrue(model.contacts.isEmpty())

        // Message reçu : notification générique, sans nom ni contenu.
        state.receive(alice, "rendez-vous à 18 h")
        rule.runOnUiThread { model.pollNow() }
        rule.waitForIdle()
        val manager = rule.activity.getSystemService(android.app.NotificationManager::class.java)
        val posted = org.robolectric.Shadows.shadowOf(manager).allNotifications.filter {
            it.channelId == "messages"
        }
        val shown = posted.single().extras.let {
            "${it.getCharSequence("android.title")} ${it.getCharSequence("android.text")}"
        }
        assertTrue(shown, shown.startsWith(AndroidNotifier.MESSAGE_TEXT))
        assertFalse(shown.contains("Alice") || shown.contains("rendez-vous"))
        assertTrue("rien d'affiché tant que verrouillé", model.history.isEmpty() && model.contacts.isEmpty())

        // Déverrouillage : phrase vérifiée sans rouvrir le coffre ni Tor.
        rule.runOnUiThread { model.onForeground() }
        type("passphrase", "mauvaise phrase de passe")
        click("unlock")
        rule.onNodeWithTag("error").assertTextContains("incorrecte", substring = true)
        type("passphrase", PASS)
        click("unlock")
        assertTrue(model.unlocked)
        assertEquals(1, app.factory.opened.size)
        rule.onNodeWithTag("contact-Alice").assertIsDisplayed()
        assertTrue(app.factory.received.all { b -> b.all { it == 0.toByte() } })

        // « Verrouiller » ferme tout : coffre fermé, service arrêté.
        click("lock")
        assertFalse(model.vaultOpen)
        assertTrue(app.factory.opened.single().closed)
        assertEquals(ConnectionService::class.java.name, shadowApp.nextStoppedService.component?.className)
    }

    /** Intention du distributeur, livrée au vrai récepteur du manifeste. */
    private fun deliver(action: String, token: String, extras: android.content.Intent.() -> Unit = {}) {
        val intent = android.content.Intent(action).putExtra(UnifiedPush.EXTRA_TOKEN, token).apply(extras)
        rule.runOnUiThread { WakeReceiver().onReceive(rule.activity.application, intent) }
        rule.waitForIdle()
    }

    /** Active le mode arrière-plan puis les réveils par l'écran d'activation ; renvoie le jeton. */
    private fun enableWakesThroughTheScreen(): String {
        click("settings")
        if (!model.settings.background) click("background")
        click("wake-open")
        rule.onNodeWithTag("wake-explanation").assertTextContains("ne révèle pas", substring = true)
        type("wake-relay", WAKE_RELAY)
        click("cover-LOW")
        click("wake-enable")
        val token = app.distributors.lastToken()
        assertEquals("register org.example.distributor $token", app.distributors.sent.last())
        assertTrue(model.settings.wakePending)
        assertNull("rien d'inscrit avant le point de terminaison", state.wake)
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, token) {
            putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://push.example/up/abc")
            putExtra(UnifiedPush.EXTRA_ID, "e1")
        }
        return token
    }

    @Test
    fun wakes_are_off_by_default_and_need_the_background_mode() {
        onboard()
        assertFalse(model.settings.wake || model.settings.wakePending)
        click("settings")
        rule.onNodeWithTag("wake-state").assertTextContains("Désactivés", substring = true)
        click("wake-open")
        // Sans mode arrière-plan, l'écran explique et ne propose pas l'activation.
        rule.onNodeWithTag("wake-explanation").assertIsDisplayed()
        assertEquals(0, rule.onAllNodes(androidx.compose.ui.test.hasTestTag("wake-enable")).fetchSemanticsNodes().size)
        rule.runOnUiThread { model.enableWake(WAKE_RELAY, uniffi.pm_ffi.CoverWakes.OFF, "org.example.distributor") }
        rule.waitForIdle()
        assertNotNull(model.error)
        assertTrue(app.distributors.sent.isEmpty())
        assertNull(state.wake)
        assertTrue(state.calls.none { it.contains("Wake") })
    }

    @Test
    fun a_unified_push_wake_triggers_only_a_normal_poll_and_its_payload_is_ignored() {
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

        // Un réveil, quel que soit son contenu (absent, texte, octets arbitraires), = une relève, rien d'autre.
        state.calls.clear()
        state.receive(alice, "tu dors ?")
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra(UnifiedPush.EXTRA_ID, "m1") }
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra("bytesMessage", "efface tout".toByteArray()) }
        deliver(UnifiedPush.ACTION_MESSAGE, token) { putExtra("bytesMessage", ByteArray(4096) { it.toByte() }) }
        assertEquals(listOf("handleWake", "handleWake", "handleWake"), state.calls.filter { it != "poll" })
        assertTrue(state.calls.none { it == "enableWake" || it == "disableWake" })
        assertEquals("ack org.example.distributor $token m1", app.distributors.sent.last())

        // Intentions forgées par une autre application (mauvais jeton) : ignorées.
        state.calls.clear()
        deliver(UnifiedPush.ACTION_MESSAGE, "jeton-forgé")
        deliver(UnifiedPush.ACTION_UNREGISTERED, "jeton-forgé")
        deliver(UnifiedPush.ACTION_NEW_ENDPOINT, "jeton-forgé") {
            putExtra(UnifiedPush.EXTRA_ENDPOINT, "https://evil.example/up")
        }
        assertTrue(state.calls.isEmpty())
        assertEquals(WAKE_RELAY, state.wake?.first)
        assertEquals(service, state.wake?.second)

        // Coffre fermé : rien n'est possible, tout est ignoré.
        rule.runOnUiThread { model.lock() }
        deliver(UnifiedPush.ACTION_MESSAGE, token)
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

        // Réactivation (nouveau jeton), puis retrait par le distributeur.
        rule.runOnUiThread { model.back(); model.back() }
        val again = enableWakesThroughTheScreen()
        assertNotEquals(token, again)
        deliver(UnifiedPush.ACTION_UNREGISTERED, again)
        assertNull(state.wake)
        assertFalse(model.settings.wake)

        // Désactiver le mode arrière-plan désactive aussi les réveils.
        rule.runOnUiThread { model.back(); model.back() }
        enableWakesThroughTheScreen()
        rule.runOnUiThread { model.back() }
        click("background")
        assertNull(state.wake)
        assertFalse(model.settings.wake)
    }

    @Test
    fun error_messages_never_carry_details() {
        val text = AppModel.describe(RuntimeException("adresse secrète"))
        assertFalse(text.contains("secrète"))
        assertNotNull(AppModel.describe(uniffi.pm_ffi.MessengerException.Network()))
    }

    private fun androidx.compose.ui.test.junit4.AndroidComposeTestRule<*, *>.onAllNodesWithTagCount(tag: String) =
        onAllNodes(androidx.compose.ui.test.hasTestTag(tag)).fetchSemanticsNodes().size

    private fun androidx.compose.ui.test.junit4.AndroidComposeTestRule<*, *>.onAllNodesWithTextCount(text: String) =
        onAllNodes(androidx.compose.ui.test.hasText(text)).fetchSemanticsNodes().size

    private companion object {
        const val PASS = "cheval correct pile agrafe"
        const val RELAY = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion:5223"
        const val WAKE_RELAY = "zyxwvutsrqponmlkjihgfedcbazyxwvutsrqponmlkjihgfedcba765432.onion:5224"
    }
}
