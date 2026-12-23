// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.R
import app.privatemessenger.Screen

/** Le relais des invitations ne répond pas ou refuse : un autre est proposé, jamais essayé d'office. */
@Composable
private fun InviteFallbackDialog(model: AppModel, fallback: app.privatemessenger.InviteFallback) {
    AlertDialog(
        onDismissRequest = { model.declineInviteFallback() },
        title = { Text(stringResource(R.string.invite_fallback_title)) },
        text = {
            Text(
                stringResource(R.string.invite_fallback_text, fallback.failed, fallback.next),
                Modifier.testTag("invite-fallback-text"),
            )
        },
        confirmButton = {
            TextButton(onClick = { model.acceptInviteFallback() }, Modifier.testTag("invite-fallback-use")) {
                Text(stringResource(R.string.invite_fallback_use))
            }
        },
        dismissButton = {
            TextButton(onClick = { model.declineInviteFallback() }, Modifier.testTag("invite-fallback-cancel")) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}

/**
 * Le coffre ouvert est une ancienne copie, ou l'appareil ne sait plus quel état il avait vu (RT-14).
 * L'utilisateur choisit : continuer avec ce coffre, ou le refermer. Pas de fermeture en touchant à côté.
 */
@Composable
private fun RollbackDialog(model: AppModel, verdict: app.privatemessenger.EpochVerdict) {
    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(R.string.rollback_title)) },
        text = {
            Text(
                stringResource(
                    if (verdict == app.privatemessenger.EpochVerdict.OLD_COPY) R.string.rollback_old_copy else R.string.rollback_memory_lost,
                ),
                Modifier.testTag("rollback-text"),
            )
        },
        confirmButton = {
            TextButton(onClick = { model.continueAfterRollback() }, Modifier.testTag("rollback-continue")) {
                Text(stringResource(R.string.rollback_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = { model.lock() }, Modifier.testTag("rollback-lock")) {
                Text(stringResource(R.string.rollback_lock))
            }
        },
    )
}

/** Racine de l'interface. */
@Composable
fun App(model: AppModel) {
    AppTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding()) {
                BackHandler(enabled = model.unlocked && model.screen != Screen.Chats) { model.back() }
                if (model.busy) LinearProgressIndicator(Modifier.fillMaxWidth().testTag("busy"))
                if (model.connectingTor) {
                    Text(
                        stringResource(R.string.connecting_tor),
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag("connecting-tor"),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                model.rollback?.let { RollbackDialog(model, it) }
                model.inviteFallback?.let { InviteFallbackDialog(model, it) }
                model.error?.let { Banner(it, error = true) { model.dismissNotice() } }
                model.notice?.let { Banner(it, error = false) { model.dismissNotice() } }
                Box(Modifier.weight(1f).fillMaxWidth()) { Current(model) }
                if (model.screen == Screen.Chats || model.screen == Screen.Contacts || model.screen == Screen.Settings) Tabs(model)
            }
        }
    }
}

@Composable
private fun Current(model: AppModel) {
    when (val s = model.screen) {
        Screen.Onboarding -> OnboardingScreen(model)
        Screen.Unlock -> UnlockScreen(model)
        Screen.Chats -> ChatsScreen(model)
        Screen.Contacts -> ContactsScreen(model)
        is Screen.Tutorial -> TutorialScreen(model, s.first)
        Screen.Battery -> BatteryScreen(model)
        is Screen.Invite -> InviteScreen(model, s.link, s.fingerprint)
        Screen.Accept -> AcceptScreen(model)
        is Screen.ConfirmInvitation -> ConfirmInvitationScreen(model, s)
        is Screen.Conversation -> ConversationScreen(model, s.contact)
        is Screen.ChatSettings -> ChatSettingsScreen(model, s.contact)
        is Screen.Group -> GroupScreen(model, s.group)
        is Screen.GroupSettings -> GroupSettingsScreen(model, s.group)
        is Screen.Safety -> SafetyScreen(model, s.contact)
        Screen.Settings -> SettingsScreen(model)
        is Screen.SettingsPage -> SettingsPage(model, s.section)
        Screen.Wake -> WakeScreen(model)
        is Screen.Rhythm -> RhythmScreen(model, s.first)
        Screen.Measures -> MeasuresScreen(model)
        is Screen.Archive -> ArchiveScreen(model, s.archive)
    }
}
