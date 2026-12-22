// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.e2e

import android.graphics.Bitmap
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inspector.WindowInspector
import android.widget.EditText
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import app.privatemessenger.AppModel
import app.privatemessenger.MainActivity
import app.privatemessenger.PmApplication
import app.privatemessenger.Screen
import java.io.ByteArrayOutputStream
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.CourierMode

/**
 * Étapes des scénarios de bout en bout sur émulateur (docs/LOCAL_EMULATOR.md). Chaque méthode est une
 * étape, lancée seule sur un émulateur par `scripts/emulator-e2e.sh` (`am instrument -e class …#étape`),
 * avec ses paramètres en arguments. L'application est la vraie : vrai cœur Rust, vrai facteur, vrai
 * réseau Tor, vrais relais. Rien n'est simulé ici.
 *
 * Android arrête l'application à la fin de chaque étape : chaque étape commence donc par l'écran de
 * phrase de passe, comme après un redémarrage de l'application.
 *
 * Aucune étape n'écrit de contenu de message, de clé ou de phrase de passe dans les journaux : les
 * échecs ne citent que le nom de ce qui était attendu.
 */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 29)
class Steps {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val args: Bundle get() = InstrumentationRegistry.getArguments()
    private val model: AppModel get() = (rule.activity.application as PmApplication).model

    private fun arg(name: String): String = requireNotNull(args.getString(name)) { "argument « $name » manquant" }

    private fun minutes(name: String, default: Long): Long = (args.getString(name)?.toLong() ?: default) * 60_000

    private fun ui(block: () -> Unit) = rule.runOnUiThread(block)

    /** Résultat rendu au script (ligne `INSTRUMENTATION_STATUS: clé=valeur`). */
    private fun report(key: String, value: String) =
        instrumentation.sendStatus(0, Bundle().apply { putString(key, value) })

    /** Champ de saisie natif, dans la fenêtre de l'activité ou dans une boîte de dialogue. */
    private fun field(tag: String): EditText {
        var found: EditText? = null
        waitFor("champ $tag", 30_000) {
            // L'horloge de test de Compose n'avance que sur demande : sans cela, un écran tout juste
            // affiché n'est jamais composé et ses champs natifs n'existent pas encore.
            runCatching { rule.waitForIdle() }
            ui {
                found = WindowInspector.getGlobalWindowViews().firstNotNullOfOrNull { it.findTagged(tag) }
            }
            found != null
        }
        return requireNotNull(found)
    }

    private fun View.findTagged(tag: String): EditText? {
        if (this is EditText && this.tag == tag) return this
        if (this is ViewGroup) for (i in 0 until childCount) getChildAt(i).findTagged(tag)?.let { return it }
        return null
    }

    private fun type(tag: String, text: String) {
        val view = field(tag)
        ui { view.setText(text) }
    }

    private fun click(tag: String) {
        waitFor("bouton $tag", 30_000) { rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }
        rule.onAllNodes(hasTestTag(tag)).onFirst().apply { runCatching { performScrollTo() } }.performClick()
    }

    private fun shown(tag: String): Boolean = rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()

    /**
     * Attend une condition. Pendant l'attente, l'utilisateur est tenu pour présent (pas de verrouillage
     * automatique pour inactivité) quand le coffre est ouvert.
     */
    private fun waitFor(what: String, timeoutMs: Long, present: Boolean = false, condition: () -> Boolean) {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (true) {
            if (condition()) return
            if (System.nanoTime() > deadline) throw AssertionError("délai dépassé : $what ; ${state()}")
            if (present) ui { model.touch() }
            Thread.sleep(1_000)
        }
    }

    /**
     * État de l'application joint à tout échec d'attente : écran, occupation, message d'erreur affiché
     * (un texte de l'interface : ni contenu de message, ni clé, ni adresse), et si une proposition de
     * relais de repli attend une réponse.
     */
    private fun state(): String =
        "écran=${model.screen::class.simpleName}, occupé=${model.busy}, ouvert=${model.unlocked}, " +
            "erreur=${model.error}, repli=${model.inviteFallback != null}, tor_en_connexion=${model.connectingTor}"

    /**
     * Sonde de diagnostic, jointe à un échec d'ouverture ou de création du coffre : l'application
     * n'écrit rien dans le journal (règle 5), il faut donc rejouer ici, à part, les opérations du
     * système dont elle dépend. Ne rapporte que des noms de classes d'exception et leurs messages
     * système ; la clé d'essai est détruite aussitôt.
     */
    private fun probe(): String {
        fun attempt(label: String, block: () -> Unit) =
            label + "=" + runCatching(block).fold({ "ok" }) { e ->
                generateSequence(e) { it.cause }.take(3).joinToString(" <- ") { "${it::class.java.name}: ${it.message?.take(160)}" }
            }
        fun keystore(unlockedOnly: Boolean) {
            val alias = "pm_e2e_probe"
            val store = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            try {
                val spec = android.security.keystore.KeyGenParameterSpec.Builder(
                    alias,
                    android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUnlockedDeviceRequired(unlockedOnly)
                    .build()
                val generator = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore")
                generator.init(spec)
                val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, generator.generateKey())
                cipher.doFinal(ByteArray(32))
            } finally {
                runCatching { store.deleteEntry(alias) }
            }
        }
        val keyguard = rule.activity.getSystemService(android.app.KeyguardManager::class.java)
        return listOf(
            "verrou d'écran=${keyguard.isDeviceSecure}",
            attempt("keystore(appareil déverrouillé exigé)") { keystore(true) },
            attempt("keystore(sans cette exigence)") { keystore(false) },
            attempt("bibliothèque native") { System.loadLibrary("pm_ffi") },
        ).joinToString(" ; ")
    }

    /** Attend la fin d'une opération ; échoue tout de suite si elle se termine par une erreur affichée. */
    private fun waitDone(what: String, timeoutMs: Long, done: () -> Boolean) =
        waitFor(what, timeoutMs) {
            if (done()) return@waitFor true
            if (!model.busy && model.error != null) throw AssertionError("échec : $what ; ${state()} ; ${probe()}")
            false
        }

    /** Ouvre le coffre avec la phrase de passe de test, si l'application est verrouillée. */
    private fun open() {
        if (model.unlocked) return
        assertEquals(Screen.Unlock, model.screen)
        type("passphrase", PASS)
        click("unlock")
        waitDone("déverrouillage", SLOW) { model.unlocked }
        // Le chargement des réglages se termine un peu après l'ouverture du coffre.
        waitFor("fin de l'ouverture", SLOW) { !model.busy && model.screen != Screen.Unlock }
    }

    /** Le seul contact, ou celui qui porte ce nom. */
    private fun contact(name: String? = args.getString("contact")): String {
        val all = model.contacts
        val match = if (name == null) all.singleOrNull() else all.singleOrNull { it.name == name }
        return requireNotNull(match) { "contact introuvable (${all.size} contact(s))" }.id
    }

    private fun showConversation(id: String) {
        ui { model.show(Screen.Conversation(id)) }
        waitFor("conversation ouverte", 30_000) { model.screen == Screen.Conversation(id) && !model.busy }
    }

    private fun texts(): List<String> =
        model.history.mapNotNull { (it.content as? Content.Text)?.text }

    /**
     * Garde l'application ouverte jusqu'à ce que le script le demande (fichier `cache/e2e-release`,
     * créé par `run-as`) ou jusqu'au délai : le facteur a ainsi le temps de déposer ce qui part.
     */
    private fun linger() {
        val release = File(rule.activity.cacheDir, "e2e-release")
        val limit = minutes("linger", 0)
        if (limit == 0L) return
        report("pm_step", "linger")
        val deadline = System.nanoTime() + limit * 1_000_000
        while (!release.exists() && System.nanoTime() < deadline) {
            ui { model.touch() }
            Thread.sleep(1_000)
        }
        release.delete()
    }

    // --- Coffre, phrase de passe, verrouillage ---

    /**
     * Android 14 et antérieurs, téléphone sans verrouillage d'écran : le keystore refuse la clé « utilisable
     * seulement téléphone déverrouillé ». L'application doit le dire clairement et ne rien créer (elle ne
     * retente pas avec une clé moins protégée). `relay`.
     */
    @Test
    fun screenLockRequired() {
        val keyguard = rule.activity.getSystemService(android.app.KeyguardManager::class.java)
        assertFalse("étape prévue pour un appareil sans verrouillage d'écran", keyguard.isDeviceSecure)
        assertEquals(Screen.Onboarding, model.screen)
        type("passphrase", PASS)
        type("confirm", PASS)
        type("relay", arg("relay"))
        click("create")
        waitFor("refus sans verrouillage d'écran", SLOW) { !model.busy && (model.error != null || model.unlocked) }
        assertFalse("coffre créé sans verrouillage d'écran", model.unlocked)
        assertEquals(rule.activity.getString(app.privatemessenger.R.string.error_screen_lock_required), model.error)
        assertEquals(Screen.Onboarding, model.screen)
    }

    /** Crée le coffre : phrase de passe, relais, rythme, second relais. `relay`, `relay2`, `mode`. */
    @Test
    fun createVault() {
        assertEquals(Screen.Onboarding, model.screen)
        // Une confirmation différente est refusée et rien n'est créé.
        type("passphrase", PASS)
        type("confirm", PASS + "x")
        type("relay", arg("relay"))
        click("create")
        waitFor("refus d'une confirmation différente", 30_000) { model.error != null }
        assertFalse(model.unlocked)

        type("passphrase", PASS)
        type("confirm", PASS)
        type("relay", arg("relay"))
        click("create")
        waitDone("création du coffre", SLOW) { model.unlocked }
        waitFor("écran du rythme", SLOW) { model.screen == Screen.Rhythm(first = true) }
        click("mode-" + arg("mode"))
        waitFor("rythme enregistré", SLOW) { model.settings.mode == CourierMode.valueOf(arg("mode")) && !model.busy }
        click("rhythm-done")
        waitFor("liste des contacts", 30_000) { model.screen == Screen.Contacts }

        click("settings")
        type("relay-add", arg("relay2"))
        click("relay-add-button")
        waitFor("second relais enregistré", SLOW) { model.settings.relays.size == 2 }
        assertFalse("avertissement « un seul relais » encore affiché", model.settings.relayWarning)
    }

    /** Verrouillage, mauvaise phrase de passe refusée, bonne phrase de passe acceptée ; FLAG_SECURE. */
    @Test
    fun lockAndUnlock() {
        assertEquals(Screen.Unlock, model.screen)
        var flags = 0
        ui { flags = rule.activity.window.attributes.flags }
        assertTrue("FLAG_SECURE absent", flags and WindowManager.LayoutParams.FLAG_SECURE != 0)

        type("passphrase", PASS + " fausse")
        click("unlock")
        waitFor("refus de la mauvaise phrase de passe", SLOW) { model.error != null && !model.busy }
        assertFalse(model.unlocked)

        open()
        assertEquals(Screen.Contacts, model.screen)
        click("lock")
        waitFor("verrouillage", 30_000) { !model.unlocked && model.screen == Screen.Unlock }
        assertTrue(model.contacts.isEmpty())
        assertTrue(model.history.isEmpty())
        open()
    }

    // --- Contacts ---

    /** Crée une invitation ; le lien est rendu au script (`pm_invite`). */
    @Test
    fun invite() {
        open()
        click("invite")
        waitFor("invitation créée (Tor, relais, preuve de travail)", NETWORK, present = true) {
            model.screen is Screen.Invite || model.error != null || model.inviteFallback != null
        }
        // Premier relais injoignable : l'application propose le relais suivant (question 16, option B).
        // L'étape ne l'accepte pas à la place de l'utilisateur : l'échec du premier relais est un échec.
        assertTrue("premier relais injoignable, repli proposé (non accepté par le test) ; ${state()}", model.inviteFallback == null)
        val screen = model.screen
        assertTrue("invitation refusée ; ${state()}", screen is Screen.Invite)
        report("pm_invite", (screen as Screen.Invite).link)
        linger()
    }

    /**
     * Mesure (diagnostic, hors scénarios) : chronomètre une invitation depuis l'ouverture du coffre.
     * Rend au script, en millisecondes depuis l'ouverture : la fin de « connexion à Tor… », puis l'issue
     * de chaque relais tenté. Si le premier échoue et qu'un repli est proposé, le repli est accepté
     * **ici seulement**, pour chronométrer le second relais ; l'échec du premier est rendu d'abord
     * (`pm_relais1=repli`). Ne rend ni lien, ni adresse : seulement des durées et des états.
     */
    @Test
    fun measureInvite() {
        val t0 = System.nanoTime()
        fun ms() = (System.nanoTime() - t0) / 1_000_000
        open()
        report("pm_t_ouvert", ms().toString())
        click("invite")
        var torSeen = false
        var torReady = -1L
        var lastTick = 0L
        fun poll(what: String, done: () -> Boolean) {
            waitFor(what, NETWORK, present = true) {
                if (model.connectingTor) torSeen = true
                if (torReady < 0 && torSeen && !model.connectingTor) {
                    torReady = ms(); report("pm_t_tor_pret", torReady.toString())
                }
                if (ms() - lastTick >= 30_000) { lastTick = ms(); report("pm_tick", "${ms()} ; ${state()}") }
                done()
            }
        }
        poll("issue du relais 1") { model.screen is Screen.Invite || model.error != null || model.inviteFallback != null }
        if (torReady < 0) report("pm_t_tor_pret", if (torSeen) "jamais" else "déjà prêt")
        val outcome1 = when {
            model.inviteFallback != null -> "repli"
            model.screen is Screen.Invite -> "ok"
            else -> "erreur"
        }
        report("pm_relais1", "$outcome1 à ${ms()} ms ; ${state()}")
        if (outcome1 != "repli") return
        val t1 = ms()
        click("invite-fallback-use")
        waitFor("repli accepté", 30_000) { model.inviteFallback == null }
        poll("issue du relais 2") { model.screen is Screen.Invite || model.error != null || model.inviteFallback != null }
        val outcome2 = when {
            model.inviteFallback != null -> "repli"
            model.screen is Screen.Invite -> "ok"
            else -> "erreur"
        }
        report("pm_relais2", "$outcome2 en ${ms() - t1} ms ; ${state()}")
    }

    /** Accepte l'invitation `invite` sous le nom `name`, après l'écran de confirmation. */
    @Test
    fun accept() {
        open()
        val before = model.contacts.size
        click("accept")
        type("contact-name", arg("name"))
        // QR réel impossible sur émulateur : le texte décodé est saisi directement (limite documentée).
        type("invite-input", arg("invite"))
        click("accept-review")
        waitFor("écran de confirmation", SLOW) { model.screen is Screen.ConfirmInvitation }
        assertTrue(shown("confirm-fingerprint"))
        // Tor vient de redémarrer avec l'étape (le lanceur de tests arrête l'application entre deux
        // étapes) : une première tentative peut dépasser le délai réseau. Comme un utilisateur, on
        // réessaie, trois fois au plus, et seulement sur l'erreur « réseau » ; toute autre erreur échoue.
        val network = rule.activity.getString(app.privatemessenger.R.string.error_network)
        for (attempt in 1..3) {
            click("accept-confirm")
            waitFor("invitation acceptée (Tor)", NETWORK, present = true) {
                model.contacts.size == before + 1 || (model.error != null && !model.busy)
            }
            if (model.contacts.size == before + 1 || model.error != network) break
            if (model.screen !is Screen.ConfirmInvitation) break
            report("pm_retry", "accept-$attempt")
            if (attempt < 3) ui { model.dismissNotice() }
        }
        assertEquals("invitation refusée ; ${state()}", before + 1, model.contacts.size)
        linger()
    }

    /** Attend que `count` contacts (défaut 1) soient connectés ; nomme `rename` le contact sans nom. */
    @Test
    fun waitConnected() {
        open()
        val count = args.getString("count")?.toInt() ?: 1
        waitFor("poignée de main terminée", minutes("timeout", 20), present = true) {
            model.contacts.count { it.connected } >= count
        }
        args.getString("rename")?.let { name ->
            val unnamed = model.contacts.filter { c -> c.connected && c.name != name && c.name != args.getString("keep") }
            assertEquals("un seul contact à nommer attendu", 1, unnamed.size)
            ui { model.rename(unnamed.single().id, name) }
            waitFor("contact renommé", SLOW) { model.contacts.any { it.name == name } }
        }
        linger()
    }

    // --- Messages ---

    /** Envoie `text` au contact, puis reste ouverte le temps que le facteur dépose (`linger`). */
    @Test
    fun send() {
        open()
        val id = contact()
        showConversation(id)
        type("message-input", arg("text"))
        click("send")
        waitFor("message dans l'historique", SLOW) { arg("text") in texts() }
        assertEquals(null, model.error)
        linger()
    }

    /** Attend le texte `text` du contact (`timeout` minutes), conversation ouverte. */
    @Test
    fun expect() {
        open()
        val id = contact()
        showConversation(id)
        waitFor("message attendu", minutes("timeout", 10), present = true) { arg("text") in texts() }
        assertTrue(rule.onAllNodes(hasText(arg("text"))).fetchSemanticsNodes().isNotEmpty())
        linger()
    }

    /**
     * Application verrouillée, facteur actif : ouvre le coffre (le facteur démarre), verrouille, attend
     * le signal du script (le contact envoie pendant ce temps), puis déverrouille : le message doit être
     * là sans nouvelle attente du réseau (`grace` secondes, le temps d'importer ce que le facteur tient).
     */
    @Test
    fun lockedReceive() {
        open()
        click("lock")
        waitFor("verrouillage", 30_000) { !model.unlocked }
        val release = File(rule.activity.cacheDir, "e2e-release")
        report("pm_step", "locked")
        waitFor("signal du script", minutes("timeout", 15)) { release.exists() }
        release.delete()
        assertFalse("le coffre s'est ouvert pendant l'attente", model.unlocked)
        open()
        showConversation(contact())
        val grace = (args.getString("grace")?.toLong() ?: 20) * 1_000
        waitFor("message relevé pendant le verrouillage", grace) { arg("text") in texts() }
    }

    /** Règle la durée des messages éphémères de la conversation (`seconds`). */
    @Test
    fun setEphemeral() {
        open()
        val id = contact()
        showConversation(id)
        ui { model.setEphemeral(id, arg("seconds").toUInt()) }
        waitFor("durée enregistrée", SLOW) {
            model.contacts.single { it.id == id }.ephemeralSecs == arg("seconds").toUInt() && !model.busy
        }
        linger()
    }

    /** Attend que le texte `text` ait disparu de la conversation (message éphémère échu). */
    @Test
    fun expectGone() {
        open()
        showConversation(contact())
        waitFor("message éphémère effacé", minutes("timeout", 10), present = true) {
            if (!model.busy) ui { model.pollNow() }
            arg("text") !in texts()
        }
    }

    // --- Photos, vue unique, messages vocaux (processus isolé) ---

    private fun attachments(kind: AttachmentType, once: Boolean, outgoing: Boolean) = model.history.filter {
        val c = it.content as? Content.Attachment
        c != null && c.kind == kind && c.viewOnce == once && it.outgoing == outgoing
    }

    /** Envoie une photo (PNG fabriqué ici), en vue unique si `once` = 1. Le sélecteur de fichiers du
     *  système n'est pas piloté : la photo entre par le même chemin que celle qu'il aurait rendue. */
    @Test
    fun sendPhoto() {
        open()
        val id = contact()
        showConversation(id)
        val once = args.getString("once") == "1"
        if (once != model.viewOnce) ui { model.toggleViewOnce() }
        val before = attachments(AttachmentType.IMAGE, once, outgoing = true).size
        val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(20, 120, 220)) }
        val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        ui { model.sendAttachment(id, "image/png", "photo.png", png) }
        waitFor("photo envoyée (ré-encodée par le processus isolé)", NETWORK, present = true) {
            attachments(AttachmentType.IMAGE, once, outgoing = true).size == before + 1 || model.error != null
        }
        assertEquals(null, model.error)
        linger()
    }

    /** Attend une photo ordinaire, l'ouvre (décodage dans le processus isolé) et vérifie l'affichage. */
    @Test
    fun expectPhoto() {
        open()
        showConversation(contact())
        waitFor("photo reçue", minutes("timeout", 10), present = true) {
            attachments(AttachmentType.IMAGE, once = false, outgoing = false).isNotEmpty()
        }
        assertFalse("la photo a été décodée avant d'être ouverte", shown("image-opened"))
        click("image-open")
        waitFor("photo décodée et affichée", SLOW) { shown("image-opened") || model.error != null }
        assertTrue("photo illisible", shown("image-opened"))
    }

    /** Attend une photo en vue unique, l'ouvre une fois, la ferme : elle ne peut plus être rouverte. */
    @Test
    fun expectPhotoOnce() {
        open()
        showConversation(contact())
        waitFor("photo en vue unique reçue", minutes("timeout", 10), present = true) { shown("once-open") }
        click("once-open")
        waitFor("photo affichée", SLOW) { shown("image-opened") || model.error != null }
        assertTrue("photo en vue unique illisible", shown("image-opened"))
        click("once-close")
        waitFor("photo fermée", SLOW) { !shown("image-opened") }
        assertFalse("la vue unique peut être rouverte", shown("once-open"))
        assertTrue(shown("once-opened"))
    }

    /** Enregistre un message vocal de quelques secondes avec le microphone de l'émulateur et l'envoie. */
    @Test
    fun sendVoice() {
        open()
        val id = contact()
        showConversation(id)
        if (model.viewOnce) ui { model.toggleViewOnce() }
        assertTrue("enregistrement indisponible sur cet appareil", model.canRecord)
        click("voice-record")
        waitFor("enregistrement démarré", SLOW) { model.recording || model.error != null }
        assertTrue("le microphone n'a pas démarré", model.recording)
        Thread.sleep(4_000)
        click("voice-send")
        waitFor("message vocal envoyé", NETWORK, present = true) {
            (!model.recording && attachments(AttachmentType.VOICE, once = false, outgoing = true).isNotEmpty()) ||
                model.error != null
        }
        assertEquals(null, model.error)
        linger()
    }

    /** Attend un message vocal et le lit (décodage dans le processus isolé, jamais le lecteur du système). */
    @Test
    fun expectVoice() {
        open()
        showConversation(contact())
        waitFor("message vocal reçu", minutes("timeout", 10), present = true) {
            attachments(AttachmentType.VOICE, once = false, outgoing = false).isNotEmpty()
        }
        assertFalse("message vocal illisible", shown("voice-unreadable"))
        click("voice-play")
        waitFor("lecture démarrée", SLOW) { model.playing != null || model.error != null }
        assertEquals(null, model.error)
        waitFor("lecture terminée", 60_000) { model.playing == null }
    }

    // --- Files, groupes ---

    /** « Renouveler toutes mes files » depuis les réglages. */
    @Test
    fun renewQueues() {
        open()
        click("settings")
        ui { model.dismissNotice() }
        click("renew-queues")
        waitFor("files renouvelées (Tor)", NETWORK, present = true) { (model.notice != null && !model.busy) || model.error != null }
        assertEquals(null, model.error)
        linger()
    }

    /** Consent à être ajouté à un groupe par le contact (`alias` : nom vu par le groupe). */
    @Test
    fun groupConsent() {
        open()
        val id = contact()
        showConversation(id)
        ui { model.dismissNotice() }
        ui { model.shareGroupKey(id, arg("alias")) }
        waitFor("consentement envoyé", NETWORK, present = true) { (model.notice != null && !model.busy) || model.error != null }
        assertEquals(null, model.error)
        linger()
    }

    /** Crée un groupe (`name`, `alias`), y ajoute le contact qui a consenti, envoie `text`. */
    @Test
    fun groupCreate() {
        open()
        val id = contact()
        click("groups")
        ui { model.createGroup(arg("name"), arg("alias")) }
        waitFor("groupe créé (Tor)", NETWORK, present = true) { model.screen is Screen.Group || model.error != null }
        val group = (model.screen as? Screen.Group)?.group ?: throw AssertionError("groupe refusé")
        waitFor("consentement du contact reçu", minutes("timeout", 15), present = true) {
            ui { model.show(Screen.Group(group)) }
            id in model.groupCandidates
        }
        ui { model.addGroupMember(group, id) }
        waitFor("membre ajouté", NETWORK, present = true) { (model.groupMembers.size == 2 && !model.busy) || model.error != null }
        assertEquals(2, model.groupMembers.size)
        ui { model.sendGroup(group, arg("text")) }
        waitFor("message de groupe envoyé", NETWORK, present = true) {
            model.groupHistory.any { (it.message.content as? Content.Text)?.text == arg("text") }
        }
        linger()
    }

    /** Attend d'être ajouté à un groupe et d'y lire `text`, puis y répond par `reply`. */
    @Test
    fun groupExpect() {
        open()
        waitFor("ajout au groupe", minutes("timeout", 15), present = true) { model.groups.isNotEmpty() }
        val group = model.groups.single().id
        ui { model.show(Screen.Group(group)) }
        waitFor("message de groupe reçu", minutes("timeout", 15), present = true) {
            model.groupHistory.any { (it.message.content as? Content.Text)?.text == arg("text") }
        }
        assertEquals(2, model.groupMembers.size)
        args.getString("reply")?.let { reply ->
            ui { model.sendGroup(group, reply) }
            waitFor("réponse envoyée", NETWORK, present = true) {
                model.groupHistory.any { (it.message.content as? Content.Text)?.text == reply }
            }
        }
        linger()
    }

    /** Attend `text` dans le seul groupe. */
    @Test
    fun groupExpectReply() {
        open()
        val group = model.groups.single().id
        ui { model.show(Screen.Group(group)) }
        waitFor("réponse du groupe reçue", minutes("timeout", 15), present = true) {
            model.groupHistory.any { (it.message.content as? Content.Text)?.text == arg("text") }
        }
    }

    // --- Réglages, états ---

    /** Change le rythme du facteur (`mode` : DISCREET, BALANCED ou FAST). */
    @Test
    fun setMode() {
        open()
        val mode = CourierMode.valueOf(arg("mode"))
        ui { model.setMode(mode) }
        waitFor("rythme enregistré", SLOW) { model.settings.mode == mode && !model.busy }
        if (mode != CourierMode.FAST) assertTrue("exemption de batterie absente", model.batteryExempt)
        linger()
    }

    /**
     * Après la réinstallation du contact : son ancien nom ne reçoit plus rien, aucune alerte de clé
     * n'apparaît d'elle-même, et le contact revenu par une nouvelle invitation est un **autre** contact,
     * non vérifié. `old`, `new`.
     */
    @Test
    fun reinstalledContactIsANewUnverifiedContact() {
        open()
        val old = model.contacts.single { it.name == arg("old") }
        val new = model.contacts.single { it.name == arg("new") }
        assertNotEquals(old.id, new.id)
        assertFalse("le contact revenu est marqué vérifié", new.verified)
        assertFalse(new.identityChanged)
        assertTrue(new.connected)
    }

    /** Vérifie que le coffre est vide de tout contact (application réinstallée). */
    @Test
    fun expectNoContact() {
        open()
        ui { model.pollNow() }
        Thread.sleep(minutes("wait", 1))
        assertTrue("un contact est apparu sans invitation", model.contacts.isEmpty())
    }

    private companion object {
        /** Phrase de passe des coffres de test (aucune valeur : coffres jetables, relais de test). */
        const val PASS = "phrase de passe des essais 2026"

        /** Opération locale lente (Argon2id, ouverture du coffre) sur un émulateur chargé. */
        const val SLOW = 240_000L

        /** Opération qui passe par Tor (amorçage compris) et une preuve de travail. */
        const val NETWORK = 1_200_000L
    }
}
