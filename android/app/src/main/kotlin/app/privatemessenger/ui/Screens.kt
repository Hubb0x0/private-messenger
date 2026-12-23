// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.MicrophonePermission
import app.privatemessenger.POW_RUNS
import app.privatemessenger.QrPolicy
import app.privatemessenger.R
import app.privatemessenger.Screen
import app.privatemessenger.SecurityPatch
import app.privatemessenger.Texts
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.facteur.SavedBridges
import app.privatemessenger.radio.RadioPermissions
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import uniffi.pm_ffi.ArchiveView
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.CourierMode
import uniffi.pm_ffi.CoverWakes
import uniffi.pm_ffi.IntroductionState
import uniffi.pm_ffi.IntroductionView
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.QueueExpiry
import uniffi.pm_ffi.QuoteView
import uniffi.pm_ffi.QuotedContent
import uniffi.pm_ffi.RadioStatus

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
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding()) {
                BackHandler(enabled = model.unlocked && model.screen != Screen.Contacts) { model.back() }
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
                when (val s = model.screen) {
                    Screen.Onboarding -> OnboardingScreen(model)
                    Screen.Unlock -> UnlockScreen(model)
                    Screen.Contacts -> ContactsScreen(model)
                    is Screen.Invite -> InviteScreen(model, s.link, s.fingerprint)
                    Screen.Accept -> AcceptScreen(model)
                    is Screen.ConfirmInvitation -> ConfirmInvitationScreen(model, s)
                    is Screen.Conversation -> ConversationScreen(model, s.contact)
                    Screen.Groups -> GroupsScreen(model)
                    is Screen.Group -> GroupScreen(model, s.group)
                    is Screen.Safety -> SafetyScreen(model, s.contact)
                    Screen.Settings -> SettingsScreen(model)
                    Screen.Wake -> WakeScreen(model)
                    is Screen.Rhythm -> RhythmScreen(model, s.first)
                    Screen.Measures -> MeasuresScreen(model)
                    is Screen.Archive -> ArchiveScreen(model, s.archive)
                }
            }
        }
    }
}

@Composable
private fun Banner(text: String, error: Boolean, onDismiss: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Text(
        text,
        color = if (error) colors.onErrorContainer else colors.onSecondaryContainer,
        modifier = Modifier
            .fillMaxWidth()
            .background(if (error) colors.errorContainer else colors.secondaryContainer)
            .clickable(onClick = onDismiss)
            .padding(12.dp)
            // Lecteur d'écran : le message est annoncé dès qu'il apparaît.
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag(if (error) "error" else "notice"),
    )
}

@Composable
private fun Header(title: String, onBack: (() -> Unit)? = null, actions: @Composable () -> Unit = {}) {
    // Titre sur une ligne, actions sur la suivante (défilable) : avec une grande taille de police, les
    // boutons ne chassent pas le titre et restent tous atteignables.
    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) TextButton(onClick = onBack) { Text(stringResource(R.string.common_back)) }
            Text(
                title,
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.weight(1f).padding(horizontal = 8.dp).semantics { heading() },
            )
        }
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            verticalAlignment = Alignment.CenterVertically,
        ) { actions() }
    }
}

/** Bouton réduit à un symbole : le lecteur d'écran lit `description`, pas le symbole. */
@Composable
private fun SymbolButton(symbol: String, description: String, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.testTag(tag).semantics { contentDescription = description },
    ) { Text(symbol, Modifier.clearAndSetSemantics { }) }
}

@Composable
private fun Page(content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) { content() }
}

// --- Compte ---

@Composable
private fun OnboardingScreen(model: AppModel) {
    val pass = remember { FieldHandle() }
    val confirm = remember { FieldHandle() }
    val relay = remember { FieldHandle() }
    Page {
        Text(stringResource(R.string.onboarding_title), Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
        Text(stringResource(R.string.onboarding_intro))
        ThreatBanner(model)
        IncognitoField(pass, stringResource(R.string.onboarding_passphrase_hint), "passphrase", password = true)
        IncognitoField(confirm, stringResource(R.string.onboarding_confirm_hint), "confirm", password = true)
        IncognitoField(relay, stringResource(R.string.onboarding_relay_hint), "relay")
        Text(stringResource(R.string.onboarding_relay_help), style = MaterialTheme.typography.bodySmall)
        Text(
            stringResource(R.string.onboarding_screen_lock_warning),
            Modifier.testTag("screen-lock-warning"),
            style = MaterialTheme.typography.bodySmall,
        )
        Button(
            onClick = { model.createAccount(pass.takeSecret(), confirm.takeSecret(), relay.text()) },
            enabled = !model.busy,
            modifier = Modifier.testTag("create"),
        ) { Text(stringResource(R.string.onboarding_create)) }
    }
}

@Composable
private fun UnlockScreen(model: AppModel) {
    val pass = remember { FieldHandle() }
    Page {
        Text(stringResource(R.string.unlock_title), Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
        ThreatBanner(model)
        IncognitoField(pass, stringResource(R.string.unlock_passphrase_hint), "passphrase", password = true)
        Button(
            onClick = { model.unlock(pass.takeSecret()) },
            enabled = !model.busy,
            modifier = Modifier.testTag("unlock"),
        ) { Text(stringResource(R.string.unlock_button)) }
    }
}

// --- Contacts ---

@Composable
private fun ContactsScreen(model: AppModel) {
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.contacts_title)) {
            TextButton(onClick = { model.pollNow() }, Modifier.testTag("poll")) { Text(stringResource(R.string.contacts_collect)) }
            TextButton(onClick = { model.show(Screen.Groups) }, Modifier.testTag("groups")) { Text(stringResource(R.string.contacts_groups)) }
            TextButton(onClick = { model.show(Screen.Settings) }, Modifier.testTag("settings")) { Text(stringResource(R.string.contacts_settings)) }
            TextButton(onClick = { model.lock() }, Modifier.testTag("lock")) { Text(stringResource(R.string.contacts_lock)) }
        }
        if (SecurityPatch.tooOld(Build.VERSION.SECURITY_PATCH, LocalDate.now())) {
            Text(
                stringResource(R.string.contacts_patch_warning, SecurityPatch.MAX_AGE_DAYS),
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp).testTag("patch-warning"),
            )
        }
        Column(Modifier.padding(horizontal = 16.dp)) {
            ThreatBanner(model)
            BatteryBanner(model)
        }
        Text(
            when (model.online) {
                null -> stringResource(R.string.contacts_courier_starting)
                true -> stringResource(R.string.contacts_courier_active)
                false -> stringResource(R.string.contacts_courier_unreachable)
            },
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
        // Défilable : avec une grande police, les deux boutons ne s'écrasent pas l'un l'autre.
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(onClick = { model.invite() }, enabled = !model.busy, modifier = Modifier.testTag("invite")) {
                Text(stringResource(R.string.contacts_invite))
            }
            OutlinedButton(onClick = { model.show(Screen.Accept) }, modifier = Modifier.testTag("accept")) {
                Text(stringResource(R.string.contacts_accept_invitation))
            }
        }
        if (model.pending > 0) {
            Text(
                stringResource(R.string.contacts_pending, model.pending),
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.introductions, key = { "intro-" + it.id }) { intro ->
                IntroductionRow(model, intro)
                HorizontalDivider()
            }
            items(model.contacts, key = { it.id }) { contact ->
                ContactRow(contact) { model.show(Screen.Conversation(contact.id)) }
                HorizontalDivider()
            }
            items(model.archives, key = { "archive-" + it.id }) { archive ->
                ArchiveRow(archive) { model.show(Screen.Archive(archive.id)) }
                HorizontalDivider()
            }
        }
    }
}

/**
 * Présentation de contacts en cours. Chaque étape demande un geste : accepter ou refuser, transmettre,
 * terminer. La proposition dit d'emblée que le contact ne sera pas vérifié.
 */
@Composable
private fun IntroductionRow(model: AppModel, intro: IntroductionView) {
    val unknown = stringResource(R.string.intro_unknown_contact)
    fun nameOf(id: String?) = model.contacts.firstOrNull { it.id == id }?.name?.ifBlank { null } ?: unknown
    val who = nameOf(intro.contact)
    Column(Modifier.fillMaxWidth().padding(16.dp).testTag("intro")) {
        Text(
            when (intro.state) {
                IntroductionState.PROPOSED -> stringResource(R.string.intro_proposed, who, intro.name)
                IntroductionState.WAITING -> stringResource(R.string.intro_waiting, intro.name, who)
                IntroductionState.READY_TO_FINISH -> stringResource(R.string.intro_ready_to_finish, intro.name, who)
                IntroductionState.SENT -> stringResource(R.string.intro_sent, who, nameOf(intro.other))
                IntroductionState.READY_TO_FORWARD -> stringResource(R.string.intro_ready_to_forward, who, nameOf(intro.other))
            },
            modifier = Modifier.testTag("intro-text"),
        )
        if (intro.state == IntroductionState.PROPOSED) {
            Text(
                stringResource(R.string.intro_limit, who),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.testTag("intro-limit"),
            )
        }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            when (intro.state) {
                IntroductionState.PROPOSED ->
                    Button(onClick = { model.acceptIntroduction(intro.id) }, enabled = !model.busy, modifier = Modifier.testTag("intro-accept")) {
                        Text(stringResource(R.string.intro_accept))
                    }
                IntroductionState.READY_TO_FINISH ->
                    Button(onClick = { model.finishIntroduction(intro.id) }, enabled = !model.busy, modifier = Modifier.testTag("intro-finish")) {
                        Text(stringResource(R.string.intro_finish))
                    }
                IntroductionState.READY_TO_FORWARD ->
                    Button(onClick = { model.forwardIntroduction(intro.id) }, enabled = !model.busy, modifier = Modifier.testTag("intro-forward")) {
                        Text(stringResource(R.string.intro_forward))
                    }
                IntroductionState.WAITING, IntroductionState.SENT -> Unit
            }
            OutlinedButton(onClick = { model.declineIntroduction(intro.id) }, modifier = Modifier.testTag("intro-decline")) {
                Text(
                    stringResource(
                        if (intro.state == IntroductionState.PROPOSED) R.string.intro_decline else R.string.intro_cancel,
                    ),
                )
            }
        }
    }
}

/** Conversation restaurée d'une sauvegarde : jamais confondue avec un contact joignable. */
@Composable
private fun ArchiveRow(archive: ArchiveView, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(16.dp).testTag("archive-${archive.name}")) {
        Text(archive.name, fontWeight = FontWeight.Bold)
        Text(
            stringResource(R.string.archive_state),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** Historique d'une conversation archivée : lecture seule, aucun champ de saisie, aucun envoi. */
@Composable
private fun ArchiveScreen(model: AppModel, archiveId: String) {
    val archive = model.archives.firstOrNull { it.id == archiveId }
    var deleting by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header(archive?.name ?: stringResource(R.string.archive_title), onBack = { model.back() }) {
            TextButton(onClick = { deleting = true }, Modifier.testTag("archive-delete")) { Text(stringResource(R.string.common_delete)) }
        }
        Text(
            stringResource(R.string.archive_banner),
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag("archive-banner"),
        )
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.history, key = { it.id }) { message ->
                val body = when (val c = message.content) {
                    is Content.Text -> c.text
                    is Content.Attachment -> stringResource(R.string.archive_attachment, c.name ?: c.mime)
                    else -> ""
                }
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp).testTag("archive-message")) {
                    Text(
                        stringResource(if (message.outgoing) R.string.archive_from_me else R.string.archive_from_them, time(message.at.toLong())),
                        style = MaterialTheme.typography.labelSmall,
                    )
                    Text(body)
                }
            }
        }
    }
    if (deleting) {
        AlertDialog(
            onDismissRequest = { deleting = false },
            title = { Text(stringResource(R.string.archive_delete_title)) },
            text = { Text(stringResource(R.string.archive_delete_text)) },
            confirmButton = {
                TextButton(onClick = { deleting = false; model.deleteArchive(archiveId) }, Modifier.testTag("archive-delete-confirm")) {
                    Text(stringResource(R.string.common_delete))
                }
            },
            dismissButton = { TextButton(onClick = { deleting = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

/**
 * Sauvegarde chiffrée manuelle : désactivée tant que l'utilisateur ne l'a pas demandée sur cet écran,
 * jamais automatique. L'export montre une phrase de six mots une seule fois ; le fichier est écrit là où
 * l'utilisateur le choisit.
 */
@Composable
private fun BackupSection(model: AppModel) {
    var enabled by remember { mutableStateOf(false) }
    var restoring by remember { mutableStateOf(false) }
    val phrase = remember { FieldHandle() }
    var typed by remember { mutableStateOf("") }
    val context = LocalContext.current
    val filename = stringResource(R.string.backup_filename)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val data = model.backup?.file
        if (uri != null && data != null) {
            context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
            model.backupDone()
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        val words = typed
        typed = ""
        if (uri == null) return@rememberLauncherForActivityResult
        val data = context.contentResolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_BACKUP_BYTES + 1) }
        if (data != null) model.importBackup(data, words)
    }
    Text(stringResource(R.string.backup_title), fontWeight = FontWeight.Bold)
    Text(stringResource(R.string.backup_text), style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("backup-text"))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Switch(checked = enabled, onCheckedChange = { enabled = it }, modifier = Modifier.testTag("backup-enable"))
        Text(stringResource(R.string.backup_enable), Modifier.padding(start = 8.dp))
    }
    if (enabled) {
        OutlinedButton(onClick = { model.exportBackup(false) }, enabled = !model.busy, modifier = Modifier.testTag("backup-export")) {
            Text(stringResource(R.string.backup_export))
        }
        OutlinedButton(onClick = { model.exportBackup(true) }, enabled = !model.busy, modifier = Modifier.testTag("backup-export-full")) {
            Text(stringResource(R.string.backup_export_full))
        }
        OutlinedButton(onClick = { restoring = true }, enabled = !model.busy, modifier = Modifier.testTag("backup-restore")) {
            Text(stringResource(R.string.backup_restore))
        }
    }
    model.backup?.let { made ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.backup_phrase_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(made.phrase, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("backup-phrase"))
                    Text(stringResource(R.string.backup_phrase_text), modifier = Modifier.testTag("backup-phrase-text"))
                }
            },
            confirmButton = {
                TextButton(onClick = { save.launch(filename) }, Modifier.testTag("backup-save")) { Text(stringResource(R.string.backup_save)) }
            },
            dismissButton = {
                TextButton(onClick = { model.backupDone() }, Modifier.testTag("backup-discard")) { Text(stringResource(R.string.backup_discard)) }
            },
        )
    }
    if (restoring) {
        AlertDialog(
            onDismissRequest = { restoring = false },
            title = { Text(stringResource(R.string.backup_restore_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.backup_restore_text), modifier = Modifier.testTag("backup-restore-text"))
                    IncognitoField(phrase, stringResource(R.string.backup_phrase_hint), "backup-phrase-input")
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        typed = phrase.takeText()
                        restoring = false
                        pick.launch(arrayOf("*/*"))
                    },
                    Modifier.testTag("backup-pick"),
                ) { Text(stringResource(R.string.backup_pick)) }
            },
            dismissButton = { TextButton(onClick = { restoring = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

@Composable
private fun ContactRow(contact: ContactView, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(16.dp).testTag("contact-${contact.name}")) {
        Text(contact.name, fontWeight = FontWeight.Bold)
        val pending = stringResource(R.string.contacts_state_pending)
        val trust = when {
            contact.identityChanged -> stringResource(R.string.contacts_state_key_changed)
            contact.verified -> stringResource(R.string.contacts_state_verified)
            // Présenté par un tiers : jamais un état rassurant tant que le QR n'a pas été comparé.
            contact.introducedBy != null -> stringResource(R.string.contacts_state_introduced, contact.introducedBy.orEmpty())
            else -> stringResource(R.string.contacts_state_unverified)
        }
        val ephemeral = stringResource(R.string.contacts_state_ephemeral, duration(contact.ephemeralSecs.toLong()))
        val fastMark = stringResource(R.string.conversation_fast_mark)
        val states = buildList {
            if (!contact.connected) add(pending)
            add(trust)
            if (contact.ephemeralSecs > 0u) add(ephemeral)
            if (contact.fast) add(fastMark)
        }
        Text(
            states.joinToString(" · "),
            style = MaterialTheme.typography.bodySmall,
            color = if (contact.identityChanged) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun InviteScreen(model: AppModel, link: String, fingerprint: String) {
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.invite_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.invite_explanation))
            QrImage(link.toByteArray(Charsets.ISO_8859_1))
            Text(link, fontFamily = FontFamily.Monospace, modifier = Modifier.testTag("invite-link"))
            CopyButton(link)
            if (fingerprint.isNotEmpty()) {
                Text(stringResource(R.string.invite_own_fingerprint))
                Text(fingerprint, fontFamily = FontFamily.Monospace, modifier = Modifier.testTag("own-fingerprint"))
            }
        }
    }
}

/** Délai d'effacement d'un lien d'invitation copié (red team RT-08). */
private const val CLIPBOARD_WIPE_MS = 60_000L

@Composable
private fun CopyButton(text: String) {
    val context = LocalContext.current
    OutlinedButton(onClick = {
        val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
        val clip = android.content.ClipData.newPlainText("invitation", text)
        // Android 13+ : contenu marqué sensible (masqué dans l'aperçu du presse-papiers).
        clip.description.extras = android.os.PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        clipboard?.setPrimaryClip(clip)
        // Le lien contient la clé de la file de réception : effacé du presse-papiers après une minute
        // (red team RT-08), sauf si l'utilisateur a copié autre chose entre-temps (description lisible).
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            val label = clipboard?.primaryClipDescription?.label
            if (label == null || label == "invitation") clipboard?.clearPrimaryClip()
        }, CLIPBOARD_WIPE_MS)
    }, modifier = Modifier.testTag("copy-link")) { Text(stringResource(R.string.invite_copy_link)) }
}

@Composable
private fun AcceptScreen(model: AppModel) {
    val name = remember { FieldHandle() }
    val link = remember { FieldHandle() }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.accept_title), onBack = { model.back() })
        Page {
            IncognitoField(name, stringResource(R.string.accept_name_hint), "contact-name")
            IncognitoField(link, stringResource(R.string.accept_link_hint), "invite-input")
            if (scanning) {
                QrScanner(expected = QrPolicy.Kind.INVITATION, open = { model.openQrScan() }, onResult = {
                    scanning = false
                    model.reviewInvitation(String(it, Charsets.ISO_8859_1), name.text())
                })
            } else {
                OutlinedButton(onClick = { scanning = true }) { Text(stringResource(R.string.accept_scan)) }
            }
            Button(
                onClick = { model.reviewInvitation(link.text(), name.text()) },
                enabled = !model.busy,
                modifier = Modifier.testTag("accept-review"),
            ) { Text(stringResource(R.string.common_continue)) }
        }
    }
}

@Composable
private fun ConfirmInvitationScreen(model: AppModel, s: Screen.ConfirmInvitation) {
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.confirm_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.confirm_explanation, s.name))
            Text(stringResource(R.string.confirm_fingerprint_label))
            Text(
                s.fingerprint,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag("confirm-fingerprint"),
            )
            Text(stringResource(R.string.confirm_relay, s.relay), modifier = Modifier.testTag("confirm-relay"))
            Button(
                onClick = { model.confirmInvitation(s) },
                enabled = !model.busy,
                modifier = Modifier.testTag("accept-confirm"),
            ) { Text(stringResource(R.string.confirm_accept)) }
            OutlinedButton(onClick = { model.back() }, modifier = Modifier.testTag("accept-cancel")) {
                Text(stringResource(R.string.common_cancel))
            }
        }
    }
}

// --- Conversation ---

@Composable
private fun ConversationScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    val input = remember { FieldHandle() }
    var editing by remember { mutableStateOf<String?>(null) }
    var replying by remember { mutableStateOf<String?>(null) }
    var menu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    var confirmingFast by remember { mutableStateOf(false) }
    var confirmingRadio by remember { mutableStateOf(false) }
    val bluetooth = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.isNotEmpty() && granted.values.all { it }) model.startRadio(contactId) else model.radioRefused()
    }
    var introducing by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf<ByteArray?>(null) }
    val context = LocalContext.current
    val attachmentName = stringResource(R.string.conversation_attachment_filename)
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val data = resolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_IMAGE_SOURCE_BYTES + 1) }
        if (data != null) model.sendAttachment(contactId, mime, uri.lastPathSegment?.substringAfterLast('/'), data)
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val data = saving
        saving = null
        if (uri != null && data != null) {
            context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
        }
    }
    Column(Modifier.fillMaxSize()) {
        Header(contact?.name ?: stringResource(R.string.conversation_title_default), onBack = { model.back() }) {
            TextButton(onClick = { model.show(Screen.Safety(contactId)) }, Modifier.testTag("safety")) { Text(stringResource(R.string.conversation_safety)) }
            Box {
                SymbolButton("⋮", stringResource(R.string.conversation_menu), "menu") { menu = true }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    EPHEMERAL_CHOICES.forEach { secs ->
                        DropdownMenuItem(
                            text = { Text(if (secs == 0L) stringResource(R.string.conversation_ephemeral_off) else stringResource(R.string.conversation_ephemeral_choice, duration(secs))) },
                            onClick = {
                                menu = false
                                model.setEphemeral(contactId, secs.toUInt())
                            },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(if (model.viewOnce) R.string.conversation_view_once_yes else R.string.conversation_view_once_no)) },
                        onClick = {
                            menu = false
                            model.toggleViewOnce()
                        },
                        modifier = Modifier.testTag("view-once-toggle"),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(if (contact?.fast == true) R.string.conversation_fast_off else R.string.conversation_fast_on)) },
                        onClick = {
                            menu = false
                            // Revenir au rythme général ne demande rien ; passer en Rapide, si.
                            if (contact?.fast == true) model.setContactFast(contactId, false) else confirmingFast = true
                        },
                        modifier = Modifier.testTag("fast-toggle"),
                    )
                    if (contact != null && model.canRadio) {
                        if (contact.radio == RadioStatus.AGREED) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.radio_now)) },
                                onClick = {
                                    menu = false
                                    // Permissions demandées ici seulement, au moment de s'en servir.
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                        if (RadioPermissions.granted(context)) model.startRadio(contactId)
                                        else bluetooth.launch(RadioPermissions.NAMES)
                                    }
                                },
                                enabled = !model.busy && model.radioWith == null,
                                modifier = Modifier.testTag("radio-now"),
                            )
                        }
                        val off = contact.radio == RadioStatus.OFF || contact.radio == RadioStatus.PROPOSED
                        DropdownMenuItem(
                            text = {
                                Text(
                                    stringResource(
                                        when (contact.radio) {
                                            RadioStatus.OFF -> R.string.radio_propose
                                            RadioStatus.PROPOSED -> R.string.radio_answer
                                            RadioStatus.OFFERED -> R.string.radio_cancel_offer
                                            RadioStatus.AGREED -> R.string.radio_forbid
                                        },
                                    ),
                                )
                            },
                            onClick = {
                                menu = false
                                // Retirer l'accord ne demande rien ; le donner, si.
                                if (off) confirmingRadio = true else model.forbidRadio(contactId)
                            },
                            modifier = Modifier.testTag("radio-toggle"),
                        )
                    }
                    DropdownMenuItem(text = { Text(stringResource(R.string.conversation_attach)) }, onClick = {
                        menu = false
                        pick.launch(arrayOf("*/*"))
                    })
                    DropdownMenuItem(text = { Text(stringResource(R.string.common_rename)) }, onClick = { menu = false; renaming = true })
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.conversation_allow_group)) },
                        onClick = { menu = false; sharing = true },
                        modifier = Modifier.testTag("share-group-key"),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.conversation_introduce)) },
                        onClick = { menu = false; introducing = true },
                        modifier = Modifier.testTag("introduce"),
                    )
                    DropdownMenuItem(text = { Text(stringResource(R.string.conversation_postpone_expiry)) }, onClick = {
                        menu = false
                        model.postponeExpiry(contactId)
                    })
                    DropdownMenuItem(text = { Text(stringResource(R.string.conversation_delete_contact)) }, onClick = { menu = false; deleting = true })
                }
            }
        }
        if (model.radioWith == contactId) {
            // Visible tant que le téléphone émet ou cherche.
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp).testTag("radio-on"), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(if (model.radioTalking) R.string.radio_talking else R.string.radio_looking),
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = { model.stopRadio() }, Modifier.testTag("radio-stop")) { Text(stringResource(R.string.radio_stop)) }
            }
        }
        if (contact?.radio == RadioStatus.PROPOSED && model.canRadio) {
            Text(
                stringResource(R.string.radio_proposed),
                modifier = Modifier.padding(horizontal = 16.dp).clickable { confirmingRadio = true }.testTag("radio-proposed"),
            )
        }
        if (contact?.fast == true) {
            // Marque permanente : visible tant que la conversation est en Rapide.
            Text(
                stringResource(R.string.conversation_fast_mark),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp).testTag("fast-mark"),
            )
        }
        if (contact != null && contact.introducedBy != null && !contact.verified) {
            // Bandeau permanent jusqu'à la vérification par QR : mène à l'écran du numéro de sécurité.
            Text(
                stringResource(R.string.conversation_introduced, contact.introducedBy.orEmpty()),
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp).clickable { model.show(Screen.Safety(contactId)) }.testTag("introduced-banner"),
            )
        }
        if (contact?.identityChanged == true) {
            Text(
                stringResource(R.string.conversation_key_changed),
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp).clickable { model.show(Screen.Safety(contactId)) },
            )
        } else if (contact != null && !contact.connected) {
            Text(stringResource(R.string.conversation_waiting), modifier = Modifier.padding(horizontal = 16.dp))
        }
        val listState = rememberLazyListState()
        LaunchedEffect(model.history.size) {
            if (model.history.isNotEmpty()) listState.scrollToItem(model.history.size - 1)
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listState) {
            items(model.history, key = { it.id }) { message ->
                MessageBubble(
                    message,
                    opened = model.openedImages[message.id],
                    voice = (message.content as? Content.Attachment)
                        ?.takeIf { it.kind == AttachmentType.VOICE && !it.viewOnce }
                        .let { c ->
                            VoiceView(
                                seconds = c?.let { remember(message.id) { model.voiceSeconds(it.data) } },
                                playing = model.playing == message.id,
                                onPlay = { model.playVoice(message.id) },
                            )
                        },
                    onOpen = { model.openImage(message.id) },
                    onOpenOnce = { model.openOnce(message.id) },
                    onClose = { model.closeImage(message.id) },
                    onEdit = { text ->
                        replying = null
                        editing = message.id
                        input.set(text)
                    },
                    onReply = {
                        if (editing != null) input.clear()
                        editing = null
                        replying = message.id
                    },
                    onDelete = { model.deleteForEveryone(contactId, message.id) },
                    onSave = { data ->
                        saving = data
                        save.launch((message.content as? Content.Attachment)?.name ?: attachmentName)
                    },
                )
            }
        }
        if (editing != null) {
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.conversation_editing), Modifier.weight(1f))
                TextButton(onClick = { editing = null; input.clear() }) { Text(stringResource(R.string.common_cancel)) }
            }
        }
        ReplyBar(replying, model.history) { replying = null }
        ViewOnceNotice(model)
        RecordingBar(model, group = false) { model.finishRecording(contactId, it) }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { IncognitoField(input, stringResource(R.string.conversation_message_hint), "message-input", multiLine = true) }
            if (editing == null) RecordButton(model)
            Button(
                onClick = {
                    val target = editing
                    val text = input.takeText()
                    if (target != null) model.edit(contactId, target, text) else model.send(contactId, text, replying)
                    editing = null
                    if (target == null && text.isNotBlank()) replying = null
                },
                enabled = !model.busy && !model.recording,
                modifier = Modifier.padding(start = 8.dp).testTag("send"),
            ) { Text(stringResource(R.string.common_send)) }
        }
    }
    if (renaming) {
        val name = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { renaming = false },
            title = { Text(stringResource(R.string.common_rename)) },
            text = { IncognitoField(name, stringResource(R.string.conversation_name_hint), "rename-input", initial = contact?.name.orEmpty()) },
            confirmButton = {
                TextButton(onClick = { model.rename(contactId, name.takeText()); renaming = false }) { Text(stringResource(R.string.common_save)) }
            },
            dismissButton = { TextButton(onClick = { renaming = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (sharing) {
        val alias = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { sharing = false },
            title = { Text(stringResource(R.string.conversation_share_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.conversation_share_text))
                    IncognitoField(alias, stringResource(R.string.conversation_share_alias_hint), "group-alias", initial = model.settings.groupAlias)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { model.shareGroupKey(contactId, alias.takeText()); sharing = false },
                    modifier = Modifier.testTag("share-group-key-confirm"),
                ) { Text(stringResource(R.string.conversation_share_confirm)) }
            },
            dismissButton = { TextButton(onClick = { sharing = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (introducing) {
        val others = model.contacts.filter { it.id != contactId && it.connected && it.name.isNotBlank() }
        AlertDialog(
            onDismissRequest = { introducing = false },
            title = { Text(stringResource(R.string.introduce_title, contact?.name.orEmpty())) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    when {
                        contact == null || !contact.connected || contact.name.isBlank() ->
                            Text(stringResource(R.string.introduce_needs_name), modifier = Modifier.testTag("introduce-impossible"))
                        others.isEmpty() ->
                            Text(stringResource(R.string.introduce_nobody), modifier = Modifier.testTag("introduce-impossible"))
                        else -> {
                            Text(stringResource(R.string.introduce_text), modifier = Modifier.testTag("introduce-text"))
                            others.forEach { other ->
                                TextButton(
                                    onClick = { introducing = false; model.introduce(contactId, other.id) },
                                    modifier = Modifier.testTag("introduce-${other.name}"),
                                ) { Text(other.name) }
                            }
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { introducing = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (confirmingRadio && contact != null) {
        AlertDialog(
            onDismissRequest = { confirmingRadio = false },
            title = { Text(stringResource(R.string.radio_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(stringResource(R.string.radio_text), modifier = Modifier.testTag("radio-text"))
                    if (!contact.verified) {
                        Text(stringResource(R.string.radio_verify_first), color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("radio-unverified"))
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { confirmingRadio = false; model.allowRadio(contactId) },
                    enabled = contact.verified,
                    modifier = Modifier.testTag("radio-confirm"),
                ) { Text(stringResource(R.string.radio_confirm)) }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        confirmingRadio = false
                        if (contact.radio == RadioStatus.PROPOSED) model.forbidRadio(contactId)
                    },
                    modifier = Modifier.testTag("radio-cancel"),
                ) { Text(stringResource(if (contact.radio == RadioStatus.PROPOSED) R.string.radio_refuse else R.string.common_cancel)) }
            },
        )
    }
    if (confirmingFast) {
        AlertDialog(
            onDismissRequest = { confirmingFast = false },
            title = { Text(stringResource(R.string.conversation_fast_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.rhythm_cost_fast))
                    Text(stringResource(R.string.conversation_fast_text), modifier = Modifier.testTag("fast-text"))
                }
            },
            confirmButton = {
                TextButton(onClick = { confirmingFast = false; model.setContactFast(contactId, true) }, Modifier.testTag("fast-confirm")) {
                    Text(stringResource(R.string.conversation_fast_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmingFast = false }, Modifier.testTag("fast-cancel")) { Text(stringResource(R.string.common_cancel)) }
            },
        )
    }
    if (deleting) {
        AlertDialog(
            onDismissRequest = { deleting = false },
            title = { Text(stringResource(R.string.conversation_delete_title)) },
            text = { Text(stringResource(R.string.conversation_delete_text)) },
            confirmButton = {
                TextButton(onClick = { deleting = false; model.deleteContact(contactId) }, Modifier.testTag("delete-confirm")) {
                    Text(stringResource(R.string.common_delete))
                }
            },
            dismissButton = { TextButton(onClick = { deleting = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

@Composable
private fun MessageBubble(
    message: MessageView,
    opened: Bitmap?,
    voice: VoiceView,
    onOpen: () -> Unit,
    onEdit: (String) -> Unit,
    onReply: () -> Unit,
    onDelete: () -> Unit,
    onSave: (ByteArray) -> Unit,
    onOpenOnce: () -> Unit,
    onClose: () -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 2.dp),
        horizontalArrangement = if (message.outgoing) Arrangement.End else Arrangement.Start,
    ) {
        Box {
            Column(
                Modifier
                    .heightIn(min = 32.dp)
                    .background(
                        if (message.outgoing) colors.primaryContainer else colors.surfaceVariant,
                        RoundedCornerShape(12.dp),
                    )
                    .pointerInput(message.id) { detectTapGestures(onLongPress = { menu = message.outgoing || replyable(message) }) }
                    .padding(10.dp)
                    .testTag("message"),
            ) {
                message.quote?.let { Quote(it) }
                when (val c = message.content) {
                    is Content.Text -> Text(c.text)
                    is Content.EphemeralTimer -> Text(
                        if (c.seconds == 0u) stringResource(R.string.conversation_ephemeral_disabled)
                        else stringResource(R.string.conversation_ephemeral_set, duration(c.seconds.toLong())),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    is Content.Attachment ->
                        if (c.viewOnce) {
                            OnceView(c, message.outgoing, opened, voice.playing, onOpenOnce, onClose)
                        } else {
                            AttachmentView(c, opened, voice, onOpen, onSave)
                        }
                }
                Text(
                    message.expiresAt?.let { stringResource(R.string.conversation_time_expires, time(message.at.toLong()), time(it.toLong())) }
                        ?: time(message.at.toLong()),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                )
            }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                if (replyable(message)) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.conversation_reply)) },
                        onClick = { menu = false; onReply() },
                        modifier = Modifier.testTag("reply"),
                    )
                }
                if (message.outgoing) {
                    val text = (message.content as? Content.Text)?.text
                    if (text != null) {
                        DropdownMenuItem(text = { Text(stringResource(R.string.conversation_edit)) }, onClick = { menu = false; onEdit(text) })
                    }
                    DropdownMenuItem(text = { Text(stringResource(R.string.conversation_delete_for_everyone)) }, onClick = { menu = false; onDelete() })
                }
            }
        }
    }
}

/** Vrai si l'on peut répondre à ce message : jamais à une vue unique ni à un changement de réglage. */
private fun replyable(message: MessageView): Boolean = when (val c = message.content) {
    is Content.Text -> true
    is Content.Attachment -> !c.viewOnce
    is Content.EphemeralTimer -> false
}

/** Citation au-dessus d'une réponse, calculée par le cœur : elle disparaît avec le message d'origine. */
@Composable
private fun Quote(quote: QuoteView) {
    val what = when (val c = quote.content) {
        is QuotedContent.Text -> c.excerpt
        QuotedContent.Photo -> stringResource(R.string.conversation_photo)
        QuotedContent.Voice -> stringResource(R.string.conversation_voice_message)
        QuotedContent.File -> stringResource(R.string.conversation_quote_file)
        QuotedContent.Unavailable -> stringResource(R.string.conversation_quote_gone)
    }
    val author = when {
        quote.content == QuotedContent.Unavailable -> null
        quote.outgoing -> stringResource(R.string.groups_you)
        else -> quote.sender.ifEmpty { null }
    }
    Column(
        Modifier
            .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 4.dp)
            .testTag("quote"),
    ) {
        if (author != null) Text(author, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
        Text(what, style = MaterialTheme.typography.bodySmall)
    }
}

/**
 * Rappel « réponse à… » au-dessus de la saisie. Lu dans l'historique affiché : si le message disparaît
 * pendant la rédaction, son texte disparaît aussi d'ici (le cœur enverra alors sans référence).
 */
@Composable
private fun ReplyBar(target: String?, history: List<MessageView>, onCancel: () -> Unit) {
    if (target == null) return
    val message = history.firstOrNull { it.id == target }
    val what = when (val c = message?.content) {
        is Content.Text -> c.text
        is Content.Attachment -> when (c.kind) {
            AttachmentType.IMAGE -> stringResource(R.string.conversation_photo)
            AttachmentType.VOICE -> stringResource(R.string.conversation_voice_message)
            AttachmentType.FILE -> stringResource(R.string.conversation_quote_file)
        }
        else -> stringResource(R.string.conversation_quote_gone)
    }
    Row(Modifier.padding(horizontal = 16.dp).testTag("reply-bar"), verticalAlignment = Alignment.CenterVertically) {
        Text(
            stringResource(R.string.conversation_replying, what),
            Modifier.weight(1f).testTag("reply-text"),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall,
        )
        TextButton(onClick = onCancel, modifier = Modifier.testTag("reply-cancel")) { Text(stringResource(R.string.common_cancel)) }
    }
}

/**
 * Pièce jointe. Une image n'est **jamais affichée d'office** : l'utilisateur la touche pour l'ouvrir, et
 * elle est alors décodée dans le processus isolé (`AppModel.openImage`). Ce fichier ne décode rien.
 */
@Composable
private fun AttachmentView(
    c: Content.Attachment,
    opened: Bitmap?,
    voice: VoiceView,
    onOpen: () -> Unit,
    onSave: (ByteArray) -> Unit,
) {
    if (c.kind == AttachmentType.IMAGE) {
        if (opened != null) {
            Image(
                opened.asImageBitmap(),
                contentDescription = stringResource(R.string.conversation_photo),
                modifier = Modifier.width(220.dp).testTag("image-opened"),
            )
        } else {
            TextButton(onClick = onOpen, modifier = Modifier.testTag("image-open")) {
                Text(stringResource(R.string.conversation_photo_open, c.data.size / 1024 + 1))
            }
        }
    } else if (c.kind == AttachmentType.VOICE) {
        // Message vocal : rien n'est décodé avant l'appui ; pas d'enregistrement dans un fichier (le
        // conteneur n'est lisible que par l'application).
        val seconds = voice.seconds
        if (seconds == null) {
            Text(stringResource(R.string.conversation_voice_unreadable), Modifier.testTag("voice-unreadable"))
        } else {
            TextButton(onClick = voice.onPlay, modifier = Modifier.testTag("voice-play")) {
                Text(if (voice.playing) stringResource(R.string.conversation_voice_stop) else stringResource(R.string.conversation_voice_play, seconds))
            }
        }
        return
    } else {
        Text(stringResource(R.string.conversation_file, c.name ?: c.mime, c.data.size / 1024 + 1))
    }
    TextButton(onClick = { onSave(c.data) }) { Text(stringResource(R.string.common_save)) }
}

/**
 * Photo ou message vocal à vue unique. L'expéditeur n'en garde aucune copie ; le destinataire l'ouvre une
 * seule fois (`AppModel.openOnce`) et ne peut pas l'enregistrer.
 */
@Composable
private fun OnceView(
    c: Content.Attachment,
    outgoing: Boolean,
    opened: Bitmap?,
    playing: Boolean,
    onOpen: () -> Unit,
    onClose: () -> Unit,
) {
    val what = stringResource(if (c.kind == AttachmentType.VOICE) R.string.conversation_voice_message else R.string.conversation_photo)
    when {
        outgoing -> Text(stringResource(R.string.conversation_once_sent, what), Modifier.testTag("once-sent"))
        opened != null -> {
            Image(
                opened.asImageBitmap(),
                contentDescription = stringResource(R.string.conversation_photo),
                modifier = Modifier.width(220.dp).testTag("image-opened"),
            )
            TextButton(onClick = onClose, modifier = Modifier.testTag("once-close")) { Text(stringResource(R.string.conversation_once_close)) }
        }
        playing -> Text(stringResource(R.string.conversation_once_playing, what), Modifier.testTag("once-playing"))
        c.opened -> Text(stringResource(R.string.conversation_once_opened, what), Modifier.testTag("once-opened"))
        else -> TextButton(onClick = onOpen, modifier = Modifier.testTag("once-open")) {
            Text(stringResource(R.string.conversation_once_open, what))
        }
    }
}

/** Rappel tant que la vue unique est demandée pour le prochain envoi. */
@Composable
private fun ViewOnceNotice(model: AppModel) {
    if (!model.viewOnce) return
    Text(
        stringResource(R.string.conversation_view_once_notice),
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.padding(horizontal = 16.dp).testTag("view-once-on"),
    )
}

/** Bouton d'enregistrement d'un vocal ; absent si l'envoi de vocaux est désactivé ou impossible. */
@Composable
private fun RecordButton(model: AppModel) {
    val context = LocalContext.current
    val microphone = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) model.startRecording() else model.microphoneRefused()
    }
    if (!model.canRecord || model.recording) return
    val label = stringResource(R.string.conversation_record)
    TextButton(
        onClick = {
            // Le microphone n'est demandé qu'ici, au moment d'enregistrer.
            if (MicrophonePermission.granted(context)) model.startRecording()
            else microphone.launch(MicrophonePermission.NAME)
        },
        enabled = !model.busy,
        modifier = Modifier.testTag("voice-record").semantics { contentDescription = label },
    ) { Text("🎤", Modifier.clearAndSetSemantics { }) }
}

/** Enregistrement en cours : rien d'autre que l'arrêt, l'abandon et l'avertissement. */
@Composable
private fun RecordingBar(model: AppModel, group: Boolean, onFinish: (Boolean) -> Unit) {
    if (!model.recording) return
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        Text(
            stringResource(R.string.conversation_voice_warning),
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.testTag("voice-warning"),
        )
        if (group) {
            Text(
                stringResource(R.string.groups_voice_limit, AppModel.GROUP_VOICE_MS / 1000),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("voice-limit"),
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.conversation_recording), Modifier.weight(1f))
            TextButton(onClick = { onFinish(false) }, modifier = Modifier.testTag("voice-cancel")) {
                Text(stringResource(R.string.conversation_discard))
            }
            Button(onClick = { onFinish(true) }, modifier = Modifier.testTag("voice-send")) {
                Text(stringResource(R.string.common_send))
            }
        }
    }
}

/** Ce qu'il faut pour afficher un message vocal. */
private class VoiceView(val seconds: Int?, val playing: Boolean, val onPlay: () -> Unit)

// --- Groupes ---

/** Rappel affiché partout où l'on écrit dans un groupe, tant que les textes de groupe partent immédiatement. */
@Composable
private fun GroupsLessDiscreet() {
    Text(
        stringResource(R.string.groups_less_discreet),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag("groups-less-discreet"),
    )
}

@Composable
private fun GroupsScreen(model: AppModel) {
    var creating by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.groups_title), onBack = { model.back() })
        GroupsLessDiscreet()
        Row(Modifier.padding(16.dp)) {
            Button(onClick = { creating = true }, enabled = !model.busy, modifier = Modifier.testTag("group-create")) {
                Text(stringResource(R.string.groups_create))
            }
        }
        if (model.groups.isEmpty()) {
            Text(
                stringResource(R.string.groups_empty),
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.groups, key = { it.id }) { group ->
                Text(
                    group.name,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { model.show(Screen.Group(group.id)) }
                        .padding(16.dp)
                        .testTag("group-row"),
                )
                HorizontalDivider()
            }
        }
    }
    if (creating) {
        val name = remember { FieldHandle() }
        val alias = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { creating = false },
            title = { Text(stringResource(R.string.groups_create)) },
            text = {
                Column {
                    IncognitoField(name, stringResource(R.string.groups_name_hint), "group-name")
                    IncognitoField(
                        alias,
                        stringResource(R.string.groups_alias_hint),
                        "group-alias",
                        initial = model.settings.groupAlias,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { model.createGroup(name.takeText(), alias.takeText()); creating = false },
                    modifier = Modifier.testTag("group-create-confirm"),
                ) { Text(stringResource(R.string.groups_create_confirm)) }
            },
            dismissButton = { TextButton(onClick = { creating = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

@Composable
private fun GroupScreen(model: AppModel, groupId: String) {
    val group = model.groups.firstOrNull { it.id == groupId }
    val admin = model.groupMembers.any { it.me && it.admin }
    val input = remember { FieldHandle() }
    var replying by remember { mutableStateOf<String?>(null) }
    var menu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var leaving by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf<ByteArray?>(null) }
    val context = LocalContext.current
    val photoName = stringResource(R.string.conversation_attachment_filename)
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        val data = resolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_IMAGE_SOURCE_BYTES + 1) }
        if (data != null) model.sendGroupPhoto(groupId, resolver.getType(uri).orEmpty(), data)
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val data = saving
        saving = null
        if (uri != null && data != null) context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
    }
    Column(Modifier.fillMaxSize()) {
        Header(group?.name ?: stringResource(R.string.groups_title_default), onBack = { model.back() }) {
            Box {
                SymbolButton("⋮", stringResource(R.string.groups_menu), "group-menu") { menu = true }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.groups_photo)) },
                        onClick = { menu = false; pick.launch(arrayOf("image/jpeg", "image/png")) },
                        modifier = Modifier.testTag("group-photo"),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(if (model.viewOnce) R.string.conversation_view_once_yes else R.string.conversation_view_once_no)) },
                        onClick = { menu = false; model.toggleViewOnce() },
                        modifier = Modifier.testTag("view-once-toggle"),
                    )
                    EPHEMERAL_CHOICES.forEach { secs ->
                        DropdownMenuItem(
                            text = {
                                Text(
                                    if (secs == 0L) stringResource(R.string.groups_ephemeral_off)
                                    else stringResource(R.string.groups_ephemeral_choice, duration(secs)),
                                )
                            },
                            onClick = { menu = false; model.setGroupEphemeral(groupId, secs.toUInt()) },
                            modifier = Modifier.testTag("group-ephemeral-$secs"),
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.groups_rename_local)) },
                        onClick = { menu = false; renaming = true },
                        modifier = Modifier.testTag("group-rename"),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.groups_leave)) },
                        onClick = { menu = false; leaving = true },
                        modifier = Modifier.testTag("group-leave"),
                    )
                }
            }
        }
        GroupsLessDiscreet()
        if (model.groupEphemeral != 0u) {
            Text(
                stringResource(R.string.groups_ephemeral_on, duration(model.groupEphemeral.toLong())),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp).testTag("group-ephemeral-on"),
            )
        }
        val listState = rememberLazyListState()
        LaunchedEffect(model.groupHistory.size) {
            val last = model.groupMembers.size + model.groupCandidates.size + model.groupHistory.size + 1
            if (model.groupHistory.isNotEmpty()) listState.scrollToItem(last)
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listState) {
            item {
                Text(
                    stringResource(R.string.groups_members_header),
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            items(model.groupMembers, key = { "m" + it.index }) { member ->
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    val role = if (member.admin) stringResource(R.string.groups_member_admin, member.name) else member.name
                    Text(
                        if (member.me) stringResource(R.string.groups_member_me, role) else role,
                        modifier = Modifier.weight(1f).testTag("member"),
                    )
                    if (admin && !member.me) {
                        TextButton(
                            onClick = { model.removeGroupMember(groupId, member.index) },
                            enabled = !model.busy,
                            modifier = Modifier.testTag("member-remove-${member.index}"),
                        ) { Text(stringResource(R.string.common_remove)) }
                    }
                }
            }
            if (admin) {
                items(model.groupCandidates, key = { "c$it" }) { contactId ->
                    val name = model.contacts.firstOrNull { it.id == contactId }?.name ?: stringResource(R.string.groups_contact_default)
                    TextButton(
                        onClick = { model.addGroupMember(groupId, contactId) },
                        enabled = !model.busy,
                        modifier = Modifier.padding(horizontal = 8.dp).testTag("member-add-$contactId"),
                    ) { Text(stringResource(R.string.groups_add_member, name)) }
                }
                item {
                    Text(
                        stringResource(R.string.groups_add_hint),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp),
                    )
                }
            } else {
                item {
                    Text(
                        stringResource(R.string.groups_admin_only),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp),
                    )
                }
            }
            item { HorizontalDivider(Modifier.padding(vertical = 4.dp)) }
            items(model.groupHistory, key = { it.message.id }) { entry ->
                val message = entry.message
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag("group-message")) {
                    Text(
                        stringResource(
                            R.string.groups_message_header,
                            when {
                                entry.message.outgoing -> stringResource(R.string.groups_you)
                                entry.sender.isEmpty() -> stringResource(R.string.groups_member_default)
                                else -> entry.sender
                            },
                            time(entry.message.at.toLong()),
                        ),
                        style = MaterialTheme.typography.labelSmall,
                    )
                    entry.message.quote?.let { Quote(it) }
                    when (val c = message.content) {
                        is Content.Text -> Text(c.text)
                        is Content.Attachment -> {
                            val opened = model.openedImages[message.id]
                            val voice = VoiceView(
                                seconds = c.takeIf { it.kind == AttachmentType.VOICE && !it.viewOnce }
                                    ?.let { remember(message.id) { model.voiceSeconds(it.data) } },
                                playing = model.playing == message.id,
                                onPlay = { model.playVoice(message.id) },
                            )
                            if (c.viewOnce) {
                                OnceView(c, message.outgoing, opened, voice.playing, { model.openOnce(message.id) }) { model.closeImage(message.id) }
                            } else {
                                AttachmentView(c, opened, voice, { model.openImage(message.id) }) { data ->
                                    saving = data
                                    save.launch(c.name ?: photoName)
                                }
                            }
                            if (message.outgoing) {
                                Text(stringResource(R.string.groups_media_slow), style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("group-media-slow"))
                            }
                        }
                        is Content.EphemeralTimer -> Unit
                    }
                    message.expiresAt?.let {
                        Text(
                            stringResource(R.string.conversation_time_expires, time(message.at.toLong()), time(it.toLong())),
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                    if (replyable(message)) {
                        TextButton(onClick = { replying = message.id }, modifier = Modifier.testTag("group-reply")) {
                            Text(stringResource(R.string.conversation_reply))
                        }
                    }
                }
            }
        }
        ReplyBar(replying, model.groupHistory.map { it.message }) { replying = null }
        ViewOnceNotice(model)
        RecordingBar(model, group = true) { model.finishGroupRecording(groupId, it) }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { IncognitoField(input, stringResource(R.string.groups_message_hint), "group-input", multiLine = true) }
            RecordButton(model)
            Button(
                onClick = {
                    val text = input.takeText()
                    model.sendGroup(groupId, text, replying)
                    if (text.isNotBlank()) replying = null
                },
                enabled = !model.busy && !model.recording,
                modifier = Modifier.testTag("group-send"),
            ) { Text(stringResource(R.string.common_send)) }
        }
    }
    if (renaming) {
        val name = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { renaming = false },
            title = { Text(stringResource(R.string.groups_rename_title)) },
            text = { IncognitoField(name, stringResource(R.string.groups_rename_hint), "group-rename-input", initial = group?.name.orEmpty()) },
            confirmButton = {
                TextButton(
                    onClick = { model.renameGroup(groupId, name.takeText()); renaming = false },
                    modifier = Modifier.testTag("group-rename-confirm"),
                ) { Text(stringResource(R.string.common_save)) }
            },
            dismissButton = { TextButton(onClick = { renaming = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (leaving) {
        AlertDialog(
            onDismissRequest = { leaving = false },
            title = { Text(stringResource(R.string.groups_leave_title)) },
            text = {
                Text(stringResource(R.string.groups_leave_text))
            },
            confirmButton = {
                TextButton(onClick = { leaving = false; model.leaveGroup(groupId) }, Modifier.testTag("group-leave-confirm")) {
                    Text(stringResource(R.string.groups_leave_confirm))
                }
            },
            dismissButton = { TextButton(onClick = { leaving = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

// --- Vérification ---

@Composable
private fun SafetyScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.safety_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.safety_explanation, contact?.name ?: stringResource(R.string.safety_contact_default)))
            val number = model.safety
            if (number != null) {
                Text(
                    number.digits.chunked(5).chunked(4).joinToString("\n") { it.joinToString(" ") },
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.testTag("digits"),
                )
                QrImage(number.qr)
            }
            Text(
                when {
                    contact?.identityChanged == true -> stringResource(R.string.safety_key_changed)
                    contact?.verified == true -> stringResource(R.string.safety_verified)
                    else -> stringResource(R.string.safety_unverified)
                },
            )
            val pendingQr = model.pendingVerification
            if (pendingQr != null) {
                Text(stringResource(R.string.safety_qr_read, contact?.name ?: stringResource(R.string.safety_this_contact)))
                Button(onClick = { model.verifyScanned(contactId, pendingQr) }, modifier = Modifier.testTag("verify-confirm")) {
                    Text(stringResource(R.string.safety_compare))
                }
                OutlinedButton(onClick = { model.cancelVerification() }) { Text(stringResource(R.string.common_cancel)) }
            } else if (scanning) {
                QrScanner(expected = QrPolicy.Kind.VERIFICATION, open = { model.openQrScan() }, onResult = {
                    scanning = false
                    model.scannedVerification(it)
                })
            } else {
                OutlinedButton(onClick = { scanning = true }) { Text(stringResource(R.string.safety_scan)) }
            }
            if (contact?.identityChanged == true) {
                Button(onClick = { model.acceptIdentityChange(contactId) }, modifier = Modifier.testTag("accept-key")) {
                    Text(stringResource(R.string.safety_accept_key))
                }
            }
        }
    }
}

// --- Réglages ---

@Composable
private fun SettingsScreen(model: AppModel) {
    val relay = remember { FieldHandle() }
    val s = model.settings
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.settings_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.settings_emergency_title), fontWeight = FontWeight.Bold)
            Text(
                stringResource(R.string.settings_emergency_text),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("emergency-text"),
            )
            OutlinedButton(onClick = { model.emergencyLock() }, Modifier.testTag("emergency-lock")) {
                Text(stringResource(R.string.settings_emergency_button))
            }

            Text(stringResource(R.string.settings_invitation_relay), fontWeight = FontWeight.Bold)
            IncognitoField(relay, stringResource(R.string.common_onion_hint), "relay-setting", initial = s.relay)
            OutlinedButton(onClick = { model.setRelay(relay.text()) }) { Text(stringResource(R.string.settings_save_relay)) }

            Text(stringResource(R.string.settings_relays_title), fontWeight = FontWeight.Bold)
            Text(
                stringResource(R.string.settings_relays_text),
                style = MaterialTheme.typography.bodySmall,
            )
            s.relays.forEachIndexed { i, r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(r, Modifier.weight(1f).testTag("relay-$i"), style = MaterialTheme.typography.bodySmall)
                    if (r != s.relay) {
                        TextButton(onClick = { model.removeRelay(r) }, Modifier.testTag("relay-remove-$i")) {
                            Text(stringResource(R.string.common_remove))
                        }
                    }
                }
            }
            val extra = remember { FieldHandle() }
            IncognitoField(extra, stringResource(R.string.settings_relay_add_hint), "relay-add", initial = "")
            OutlinedButton(onClick = { model.addRelay(extra.text()) }, Modifier.testTag("relay-add-button")) {
                Text(stringResource(R.string.settings_relay_add))
            }
            if (s.relayWarning) {
                Text(
                    stringResource(R.string.settings_relay_warning),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.testTag("relay-warning"),
                )
            }

            Text(stringResource(R.string.settings_lock_title), fontWeight = FontWeight.Bold)
            AppModel.LOCK_CHOICES.forEach { secs ->
                Choice(if (secs == 0L) stringResource(R.string.settings_lock_immediate) else duration(secs), s.lockSecs == secs, "lock-$secs") {
                    model.setLockSecs(secs)
                }
            }
            Text(
                stringResource(R.string.settings_lock_idle),
                style = MaterialTheme.typography.bodySmall,
            )

            Text(stringResource(R.string.settings_ephemeral_title), fontWeight = FontWeight.Bold)
            EPHEMERAL_CHOICES.forEach { secs ->
                Choice(
                    if (secs == 0L) stringResource(R.string.settings_ephemeral_off) else duration(secs),
                    s.defaultEphemeral.toLong() == secs,
                    "default-ephemeral-$secs",
                ) { model.setDefaultEphemeral(secs.toUInt()) }
            }
            Text(
                stringResource(R.string.settings_ephemeral_text),
                style = MaterialTheme.typography.bodySmall,
            )

            Text(stringResource(R.string.settings_inactivity_title), fontWeight = FontWeight.Bold)
            INACTIVITY_CHOICES.forEach { days ->
                Choice(days?.let { stringResource(R.string.settings_days, it.toInt()) } ?: stringResource(R.string.settings_inactivity_off), s.inactivityDays == days, "inactivity-${days ?: 0u}") {
                    model.setInactivityLimit(days)
                }
            }

            Text(stringResource(R.string.settings_queue_expiry_title), fontWeight = FontWeight.Bold)
            Text(stringResource(R.string.settings_queue_expiry_text), style = MaterialTheme.typography.bodySmall)
            QueueExpiry.entries.forEach { e ->
                val label = when (e) {
                    QueueExpiry.RELAY -> stringResource(R.string.settings_queue_expiry_relay)
                    QueueExpiry.WEEK -> stringResource(R.string.settings_days, 7)
                    QueueExpiry.MONTH -> stringResource(R.string.settings_days, 30)
                }
                Choice(label, s.queueExpiry == e, "queue-${e.name}") { model.setQueueExpiry(e) }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_noise_title), fontWeight = FontWeight.Bold)
                    Text(
                        stringResource(R.string.settings_noise_text),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = s.noise, onCheckedChange = { model.setNoise(it) }, modifier = Modifier.testTag("noise"))
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_voice_off_title), fontWeight = FontWeight.Bold)
                    Text(
                        stringResource(R.string.settings_voice_off_text),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = s.voiceOff, onCheckedChange = { model.setVoiceOff(it) }, modifier = Modifier.testTag("voice-off"))
            }
            Text(stringResource(R.string.settings_rhythm_title), fontWeight = FontWeight.Bold)
            Text(
                stringResource(R.string.settings_rhythm_state, modeLabel(s.mode)),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("rhythm-state"),
            )
            OutlinedButton(onClick = { model.show(Screen.Rhythm(first = false)) }, Modifier.testTag("rhythm-open")) {
                Text(stringResource(R.string.settings_rhythm_open))
            }

            Text(stringResource(R.string.settings_queues_title), fontWeight = FontWeight.Bold)
            Text(stringResource(R.string.settings_renew_explanation), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { model.renewAllQueues() }, Modifier.testTag("renew-queues")) {
                Text(stringResource(R.string.settings_renew_button))
            }
            Text(stringResource(R.string.settings_rotation_title), fontWeight = FontWeight.Bold)
            ROTATION_CHOICES.forEach { days ->
                val label = when (days) {
                    null -> stringResource(R.string.settings_rotation_off)
                    1u -> stringResource(R.string.settings_rotation_daily)
                    else -> stringResource(R.string.settings_days, days.toInt())
                }
                Choice(label, s.rotationDays == days, "rotation-${days ?: 0u}") { model.setRotation(days) }
            }
            Text(stringResource(R.string.settings_rotation_explanation), style = MaterialTheme.typography.bodySmall)

            Text(stringResource(R.string.settings_decoy_title), fontWeight = FontWeight.Bold)
            AppModel.DECOY_CHOICES.forEach { n ->
                val label = if (n.toInt() == 0) stringResource(R.string.settings_decoy_off) else stringResource(
                    if (n.toInt() == 1) R.string.settings_decoy_1 else R.string.settings_decoy_3,
                )
                Choice(label, s.decoyPauses == n, "decoys-$n") { model.setDecoyPauses(n) }
            }
            Text(
                stringResource(R.string.settings_decoy_explanation),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("decoy-explanation"),
            )

            Text(stringResource(R.string.settings_wake_title), fontWeight = FontWeight.Bold)
            Text(
                when {
                    s.wake -> stringResource(R.string.settings_wake_on, s.wakeRelay)
                    s.wakePending -> stringResource(R.string.settings_wake_pending)
                    else -> stringResource(R.string.settings_wake_off)
                },
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("wake-state"),
            )
            OutlinedButton(onClick = { model.show(Screen.Wake) }, Modifier.testTag("wake-open")) {
                Text(stringResource(R.string.settings_wake_open))
            }
            if (model.debugTools) {
                OutlinedButton(onClick = { model.openMeasures() }, Modifier.testTag("measures-open")) {
                    Text(stringResource(R.string.measures_title))
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.notify_fast_title), fontWeight = FontWeight.Bold)
                    Text(
                        stringResource(R.string.notify_fast_text),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.testTag("notify-fast-text"),
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(
                    checked = model.notifyFast == true,
                    onCheckedChange = { model.setNotifyFast(it) },
                    enabled = model.notifyFast != null,
                    modifier = Modifier.testTag("notify-fast"),
                )
            }
            val bridges = remember { FieldHandle() }
            Text(stringResource(R.string.bridges_title), fontWeight = FontWeight.Bold)
            Text(stringResource(R.string.bridges_text), style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("bridges-text"))
            Text(
                when (val n = model.bridgeCount) {
                    null -> stringResource(R.string.bridges_state_unknown)
                    0 -> stringResource(R.string.bridges_state_off)
                    SavedBridges.BLOCKED -> stringResource(R.string.bridges_state_blocked)
                    else -> stringResource(R.string.bridges_state_on, n)
                },
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("bridges-state"),
            )
            IncognitoField(bridges, stringResource(R.string.bridges_hint), "bridges-input", multiLine = true)
            OutlinedButton(onClick = { model.setBridges(bridges.takeText()) }, Modifier.testTag("bridges-save")) {
                Text(stringResource(R.string.bridges_save))
            }
            OutlinedButton(onClick = { model.setBridges("") }, Modifier.testTag("bridges-clear")) {
                Text(stringResource(R.string.bridges_clear))
            }

            BackupSection(model)
        }
    }
}

/** Nom affiché d'un rythme. */
@Composable
internal fun modeLabel(mode: CourierMode): String = stringResource(
    when (mode) {
        CourierMode.DISCREET -> R.string.rhythm_discreet
        CourierMode.BALANCED -> R.string.rhythm_balanced
        CourierMode.FAST -> R.string.rhythm_fast
    },
)

/**
 * Description d'un rythme : délai, données et batterie (estimée). Les chiffres de données sont ceux
 * mesurés par `courier/tests/cost.rs` (facteur réel, tailles réelles des blocs, hors surcoût de Tor).
 */
@Composable
internal fun modeCost(mode: CourierMode): String = stringResource(
    when (mode) {
        CourierMode.DISCREET -> R.string.rhythm_cost_discreet
        CourierMode.BALANCED -> R.string.rhythm_cost_balanced
        CourierMode.FAST -> R.string.rhythm_cost_fast
    },
)

@Composable
private fun RhythmScreen(model: AppModel, first: Boolean) {
    val s = model.settings
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(if (first) R.string.rhythm_welcome_title else R.string.settings_rhythm_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.rhythm_explanation), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("rhythm-explanation"))
            CourierMode.entries.forEach { m ->
                Choice(modeLabel(m), s.mode == m, "mode-${m.name}") {
                    if (m == CourierMode.FAST && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    }
                    model.setMode(m)
                }
                Text(modeCost(m), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 40.dp))
            }
            Text(stringResource(R.string.rhythm_notes), style = MaterialTheme.typography.bodySmall)
            // RT-17 : le mode Discret ne tient sa promesse qu'avec deux relais, un par sens.
            if (s.mode == CourierMode.DISCREET && s.relayWarning) {
                Text(
                    stringResource(R.string.rhythm_relay_warning),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.testTag("rhythm-relay-warning").semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            BatteryBanner(model)
            if (first) {
                Button(onClick = { model.show(Screen.Contacts) }, Modifier.testTag("rhythm-done")) { Text(stringResource(R.string.common_continue)) }
            }
        }
    }
}

/**
 * « Mesures (debug) » (APK de debug seulement, docs/DEVICE_TESTING.md) : créneaux du facteur pour le test
 * de 24 h écran éteint, et temps de la preuve de travail à 20, 21 et 22 bits (RT-06).
 */
@Composable
private fun MeasuresScreen(model: AppModel) {
    LaunchedEffect(Unit) { model.refreshFacteurStats() }
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.measures_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.measures_courier_title), fontWeight = FontWeight.Bold)
            Text(
                model.facteurStats?.let { facteurSummary(it) } ?: stringResource(R.string.measures_courier_unreachable),
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.testTag("measures-facteur"),
            )
            OutlinedButton(onClick = { model.refreshFacteurStats() }, Modifier.testTag("measures-refresh")) {
                Text(stringResource(R.string.measures_refresh))
            }
            HorizontalDivider()
            Text(stringResource(R.string.measures_pow_title, POW_RUNS), fontWeight = FontWeight.Bold)
            Button(
                onClick = { model.measurePow() },
                enabled = !model.measuring,
                modifier = Modifier.testTag("measures-pow"),
            ) { Text(stringResource(if (model.measuring) R.string.measures_running else R.string.measures_pow_button)) }
            if (model.measuring) LinearProgressIndicator(Modifier.fillMaxWidth())
            model.powResults.forEach { r ->
                Text(
                    stringResource(R.string.measures_pow_result, r.bits, r.meanMs, r.maxMs),
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.testTag("measures-pow-${r.bits}"),
                )
            }
            Text(
                stringResource(R.string.measures_note),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** Résumé des créneaux du facteur : exécutés, attendus, écart maximal. */
@Composable
internal fun facteurSummary(s: FacteurStats): String {
    val slots = if (s.expectedSlots > 0) {
        stringResource(R.string.measures_slots_ratio, s.slots, s.slots * 100 / s.expectedSlots)
    } else {
        s.slots.toString()
    }
    return stringResource(
        R.string.measures_summary,
        s.elapsedMs / 60_000,
        slots,
        s.expectedSlots,
        s.expectedPerHour,
        s.maxGapMs / 1000,
    )
}

/** Exemption de batterie manquante alors qu'elle est obligatoire (Discret, Équilibré). */
/**
 * Clavier installé par une application, service d'accessibilité actif : l'application ne peut pas les
 * empêcher de voir ce qui est tapé ou affiché, elle avertit. Coffre ouvert, « J'ai compris » masque
 * l'avertissement jusqu'au prochain changement.
 */
@Composable
internal fun ThreatBanner(model: AppModel) {
    val threats = model.threatWarning ?: return
    threats.keyboardWarning(model.texts)?.let {
        Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("keyboard-warning"))
    }
    threats.accessibilityWarning(model.texts)?.let {
        Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("accessibility-warning"))
    }
    if (model.unlocked) {
        TextButton(onClick = { model.acknowledgeThreats() }, Modifier.testTag("threat-ack")) {
            Text(stringResource(R.string.threats_ack))
        }
    }
}

@Composable
internal fun BatteryBanner(model: AppModel) {
    if (model.settings.mode == CourierMode.FAST || model.batteryExempt) return
    Text(
        stringResource(R.string.rhythm_battery_required),
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.testTag("battery-required"),
    )
    Button(onClick = { model.requestBatteryExemption() }, Modifier.testTag("battery-request")) {
        Text(stringResource(R.string.rhythm_battery_grant))
    }
}

@Composable
private fun WakeScreen(model: AppModel) {
    val relay = remember { FieldHandle() }
    val s = model.settings
    val found = remember { model.distributors() }
    var distributor by remember { mutableStateOf(s.wakeDistributor.takeIf { it in found } ?: found.firstOrNull()) }
    var cover by remember { mutableStateOf(s.wakeCover) }
    Column(Modifier.fillMaxSize()) {
        Header(stringResource(R.string.wake_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.wake_explanation), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("wake-explanation"))
            if (s.wake || s.wakePending) {
                Text(stringResource(if (s.wake) R.string.wake_enabled else R.string.wake_registering), fontWeight = FontWeight.Bold)
                Button(onClick = { model.disableWake() }, Modifier.testTag("wake-disable")) { Text(stringResource(R.string.wake_disable)) }
                return@Page
            }
            if (found.isEmpty()) {
                Text(
                    stringResource(R.string.wake_no_distributor),
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.testTag("wake-no-distributor"),
                )
                return@Page
            }
            Text(stringResource(R.string.wake_distributor_title), fontWeight = FontWeight.Bold)
            found.forEach { d -> Choice(d, distributor == d, "distributor-$d") { distributor = d } }
            Text(stringResource(R.string.wake_relay_title), fontWeight = FontWeight.Bold)
            IncognitoField(relay, stringResource(R.string.common_onion_hint), "wake-relay", initial = s.wakeRelay)
            Text(stringResource(R.string.wake_cover_title), fontWeight = FontWeight.Bold)
            listOf(
                CoverWakes.OFF to R.string.wake_cover_off,
                CoverWakes.LOW to R.string.wake_cover_low,
                CoverWakes.HIGH to R.string.wake_cover_high,
            ).forEach { (c, label) -> Choice(stringResource(label), cover == c, "cover-${c.name}") { cover = c } }
            Button(
                onClick = { distributor?.let { model.enableWake(relay.text(), cover, it) } },
                modifier = Modifier.testTag("wake-enable"),
            ) { Text(stringResource(R.string.wake_enable)) }
        }
    }
}

@Composable
private fun Choice(label: String, selected: Boolean, tag: String, onSelect: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton, onClick = onSelect).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(label, Modifier.padding(start = 8.dp))
    }
}

// --- Outils ---

private val EPHEMERAL_CHOICES = listOf(0L, 300L, 3_600L, 86_400L, 604_800L, 2_419_200L)
private val INACTIVITY_CHOICES: List<UInt?> = listOf(null, 30u, 90u, 180u, 365u)
private val ROTATION_CHOICES: List<UInt?> = listOf(1u, 7u, 30u, 90u, 365u, null)

/** Durée lisible : la plus grande unité entière (ressource de l'unité, nombre d'unités). */
private fun durationParts(secs: Long): Pair<Int, Long> = when {
    secs % 604_800L == 0L -> R.string.duration_weeks to secs / 604_800L
    secs % 86_400L == 0L -> R.string.duration_days to secs / 86_400L
    secs % 3_600L == 0L -> R.string.duration_hours to secs / 3_600L
    secs % 60L == 0L -> R.string.duration_minutes to secs / 60L
    else -> R.string.duration_seconds to secs
}

/** Durée lisible, hors de Compose. */
internal fun duration(texts: Texts, secs: Long): String = durationParts(secs).let { (id, n) -> texts.get(id, n) }

/** Durée lisible. */
@Composable
internal fun duration(secs: Long): String = durationParts(secs).let { (id, n) -> stringResource(id, n) }

private val TIME = DateTimeFormatter.ofPattern("dd/MM HH:mm")

private fun time(secs: Long): String =
    TIME.format(Instant.ofEpochSecond(secs).atZone(ZoneId.systemDefault()))

/** Lit au plus `limit` octets. */
private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (out.size() < limit) {
        val n = read(buf, 0, minOf(buf.size, limit - out.size()))
        if (n < 0) break
        out.write(buf, 0, n)
    }
    return out.toByteArray()
}
