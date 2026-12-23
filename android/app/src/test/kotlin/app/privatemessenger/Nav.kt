// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.widget.EditText
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode

/**
 * Chemins de l'interface à trois onglets, partagés par les tests : chaque commande est atteinte par de vrais
 * appuis (onglet, bouton +, partie des réglages, trombone), jamais en appelant le modèle.
 */
internal class Nav(private val rule: AndroidComposeTestRule<*, MainActivity>, private val model: () -> AppModel) {
    fun field(tag: String): EditText {
        rule.waitForIdle()
        // Un champ peut se trouver dans une boîte de dialogue (autre fenêtre que celle de l'activité).
        val inDialog = org.robolectric.shadows.ShadowDialog.getLatestDialog()
            ?.takeIf { it.isShowing }?.window?.decorView?.findViewWithTag<EditText>(tag)
        return inDialog
            ?: requireNotNull(rule.activity.window.decorView.findViewWithTag(tag)) { "champ $tag absent" }
    }

    fun type(tag: String, text: String) {
        rule.runOnUiThread { field(tag).setText(text) }
        rule.waitForIdle()
    }

    fun present(tag: String): Boolean = rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()

    /** Laisse passer le court délai entre la frappe et la recherche. */
    fun settleSearch() {
        org.robolectric.shadows.ShadowLooper.idleMainLooper(AppModel.SEARCH_DELAY_MS + 1, java.util.concurrent.TimeUnit.MILLISECONDS)
        rule.waitForIdle()
    }

    /** Appuie sur une commande, après être allé là où elle se trouve. */
    fun click(tag: String) {
        rule.waitForIdle()
        reach(tag)
        press(tag)
    }

    /** Va là où se trouve cette commande, sans appuyer dessus. */
    fun reach(tag: String) {
        if (present(tag)) return
        val screen = model().screen
        val section = SECTIONS.entries.firstOrNull { (_, tags) -> tags.any { tag == it || (it.endsWith("-") && tag.startsWith(it)) } }?.key
        when {
            section != null && (screen == Screen.Settings || screen is Screen.SettingsPage) -> {
                if (screen is Screen.SettingsPage) press("back")
                press(section)
            }
            tag in setOf("invite", "accept") && screen == Screen.Chats -> press("new")
            tag == "group-create" && screen == Screen.Chats -> press("groups")
            tag in setOf("attach-file", "group-photo", "view-once-toggle") -> press("attach")
        }
    }

    private fun press(tag: String) {
        // Une liste ne compose que ce qui est visible : la faire défiler comme le ferait un doigt.
        if (!present(tag)) runCatching { rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasTestTag(tag)) }
        rule.onNodeWithTag(tag).apply { runCatching { performScrollTo() } }.performClick()
        rule.waitForIdle()
    }

    /** Premier lancement jusqu'au bouton « Créer » ; s'arrête à la phrase de passe si elle est refusée. */
    fun onboard(pass: String, relay: String, confirm: String = pass, finish: Boolean = true) {
        rule.waitForIdle()
        if (present("welcome-next")) press("welcome-next")
        if (present("relay-intro-next")) press("relay-intro-next")
        type("passphrase", pass)
        type("confirm", confirm)
        press("passphrase-next")
        if (!present("create")) return
        type("relay", relay)
        press("create")
        if (finish && model().unlocked) finishFirstLaunch()
    }

    /** Rythme, exemption de batterie si elle est demandée, tutoriel : tout se passe. */
    fun finishFirstLaunch() {
        press("rhythm-done")
        if (model().screen == Screen.Battery) press(if (present("battery-done")) "battery-done" else "battery-later")
        press("tutorial-skip")
    }

    private companion object {
        val SECTIONS = mapOf(
            "section-security" to listOf("lock-", "inactivity-"),
            "section-relays" to listOf("relay-", "relays-"),
            "section-messages" to listOf("default-ephemeral-", "voice-off", "notify-fast"),
            "section-queues" to listOf("renew-queues", "rotation-", "decoys-", "decoy-", "queue-", "noise"),
            "section-bridges" to listOf("bridges-"),
            "section-backup" to listOf("backup-"),
            "section-help" to listOf("help-"),
        )
    }
}
