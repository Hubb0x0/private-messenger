// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.POW_RUNS
import app.privatemessenger.R
import app.privatemessenger.Screen
import app.privatemessenger.SettingsSection
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.facteur.SavedBridges
import uniffi.pm_ffi.CoverWakes
import uniffi.pm_ffi.QueueExpiry

/** Sommaire des réglages. Un avertissement en cours est rappelé sur sa ligne. */
@Composable
internal fun SettingsScreen(model: AppModel) {
    val s = model.settings
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.settings_title)) {
            ActionIcon(AppIcons.Lock, stringResource(R.string.contacts_lock), "lock") { model.lock() }
        }
        Page {
            ActionCard(AppIcons.Qr, stringResource(R.string.tutorial_show), "settings-code", enabled = !model.busy) { model.invite() }
            Column {
                MenuRow(AppIcons.Clock, stringResource(R.string.settings_rhythm_title), "rhythm-open", stringResource(R.string.settings_rhythm_state, modeLabel(s.mode)), "rhythm-state") {
                    model.show(Screen.Rhythm(first = false))
                }
                MenuRow(AppIcons.Chats, stringResource(R.string.settings_messages), "section-messages", stringResource(R.string.settings_messages_text)) {
                    model.show(Screen.SettingsPage(SettingsSection.MESSAGES))
                }
                MenuRow(AppIcons.Lock, stringResource(R.string.settings_security), "section-security", stringResource(R.string.settings_security_text)) {
                    model.show(Screen.SettingsPage(SettingsSection.SECURITY))
                }
                MenuRow(
                    AppIcons.Relay,
                    stringResource(R.string.settings_relays_title),
                    "section-relays",
                    if (s.relayWarning) stringResource(R.string.settings_relays_one) else stringResource(R.string.settings_relays_count, s.relays.size),
                    alert = s.relayWarning,
                ) { model.show(Screen.SettingsPage(SettingsSection.RELAYS)) }
                MenuRow(
                    AppIcons.Bell,
                    stringResource(R.string.settings_wake_title),
                    "wake-open",
                    when {
                        s.wake -> stringResource(R.string.settings_wake_on, s.wakeRelay)
                        s.wakePending -> stringResource(R.string.settings_wake_pending)
                        else -> stringResource(R.string.settings_wake_off)
                    },
                    "wake-state",
                ) { model.show(Screen.Wake) }
                MenuRow(AppIcons.Refresh, stringResource(R.string.settings_queues), "section-queues", stringResource(R.string.settings_queues_text)) {
                    model.show(Screen.SettingsPage(SettingsSection.QUEUES))
                }
                MenuRow(AppIcons.Network, stringResource(R.string.bridges_title), "section-bridges", bridgesState(model), alert = model.bridgeCount == SavedBridges.BLOCKED) {
                    model.show(Screen.SettingsPage(SettingsSection.BRIDGES))
                }
                MenuRow(AppIcons.Save, stringResource(R.string.settings_backup), "section-backup", stringResource(R.string.settings_backup_text)) {
                    model.show(Screen.SettingsPage(SettingsSection.BACKUP))
                }
                MenuRow(AppIcons.Help, stringResource(R.string.settings_help), "section-help", stringResource(R.string.settings_help_text)) {
                    model.show(Screen.SettingsPage(SettingsSection.HELP))
                }
                if (model.debugTools) {
                    MenuRow(AppIcons.Measure, stringResource(R.string.measures_title), "measures-open") { model.openMeasures() }
                }
            }
            Section(stringResource(R.string.settings_emergency_title))
            Hint(stringResource(R.string.settings_emergency_text), "emergency-text")
            SideButton(stringResource(R.string.settings_emergency_button), "emergency-lock") { model.emergencyLock() }
        }
    }
}

@Composable
private fun bridgesState(model: AppModel): String = when (val n = model.bridgeCount) {
    null -> stringResource(R.string.bridges_state_unknown)
    0 -> stringResource(R.string.bridges_state_off)
    SavedBridges.BLOCKED -> stringResource(R.string.bridges_state_blocked)
    else -> stringResource(R.string.bridges_state_on, n)
}

/** Une partie des réglages. */
@Composable
internal fun SettingsPage(model: AppModel, section: SettingsSection) {
    Column(Modifier.fillMaxSize()) {
        TopBar(
            stringResource(
                when (section) {
                    SettingsSection.SECURITY -> R.string.settings_security
                    SettingsSection.RELAYS -> R.string.settings_relays_title
                    SettingsSection.MESSAGES -> R.string.settings_messages
                    SettingsSection.QUEUES -> R.string.settings_queues
                    SettingsSection.BRIDGES -> R.string.bridges_title
                    SettingsSection.BACKUP -> R.string.settings_backup
                    SettingsSection.HELP -> R.string.settings_help
                },
            ),
            onBack = { model.back() },
        )
        Page {
            when (section) {
                SettingsSection.SECURITY -> SecuritySettings(model)
                SettingsSection.RELAYS -> RelaySettings(model)
                SettingsSection.MESSAGES -> MessageSettings(model)
                SettingsSection.QUEUES -> QueueSettings(model)
                SettingsSection.BRIDGES -> BridgeSettings(model)
                SettingsSection.BACKUP -> BackupSection(model)
                SettingsSection.HELP -> Help(model)
            }
        }
    }
}

@Composable
private fun Help(model: AppModel) {
    SideButton(stringResource(R.string.help_tutorial), "help-tutorial") { model.show(Screen.Tutorial(first = false)) }
    Section(stringResource(R.string.relay_intro_title))
    RelayDrawings()
}

@Composable
private fun SecuritySettings(model: AppModel) {
    val s = model.settings
    Section(stringResource(R.string.settings_lock_title))
    AppModel.LOCK_CHOICES.forEach { secs ->
        Choice(if (secs == 0L) stringResource(R.string.settings_lock_immediate) else duration(secs), s.lockSecs == secs, "lock-$secs") {
            model.setLockSecs(secs)
        }
    }
    Hint(stringResource(R.string.settings_lock_idle))

    Section(stringResource(R.string.settings_inactivity_title))
    INACTIVITY_CHOICES.forEach { days ->
        Choice(days?.let { stringResource(R.string.settings_days, it.toInt()) } ?: stringResource(R.string.settings_inactivity_off), s.inactivityDays == days, "inactivity-${days ?: 0u}") {
            model.setInactivityLimit(days)
        }
    }
}

@Composable
private fun RelaySettings(model: AppModel) {
    val relay = remember { FieldHandle() }
    val s = model.settings
    Section(stringResource(R.string.settings_invitation_relay))
    RelayField(model, relay, stringResource(R.string.common_onion_hint), "relay-setting", initial = s.relay)
    SideButton(stringResource(R.string.settings_save_relay), "relay-save") { model.setRelay(relay.text()) }

    Section(stringResource(R.string.settings_relays_title))
    Hint(stringResource(R.string.settings_relays_text))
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
    RelayField(model, extra, stringResource(R.string.settings_relay_add_hint), "relay-add")
    SideButton(stringResource(R.string.settings_relay_add), "relay-add-button") { model.addRelay(extra.text()) }
    if (s.relayWarning) {
        Notice(stringResource(R.string.settings_relay_warning), "relay-warning", alert = true)
    }
}

@Composable
private fun MessageSettings(model: AppModel) {
    val s = model.settings
    Section(stringResource(R.string.settings_ephemeral_title))
    EPHEMERAL_CHOICES.forEach { secs ->
        Choice(
            if (secs == 0L) stringResource(R.string.settings_ephemeral_off) else duration(secs),
            s.defaultEphemeral.toLong() == secs,
            "default-ephemeral-$secs",
        ) { model.setDefaultEphemeral(secs.toUInt()) }
    }
    Hint(stringResource(R.string.settings_ephemeral_text))
    SwitchRow(stringResource(R.string.settings_voice_off_title), stringResource(R.string.settings_voice_off_text), s.voiceOff, "voice-off") {
        model.setVoiceOff(it)
    }
    SwitchRow(
        stringResource(R.string.notify_fast_title),
        stringResource(R.string.notify_fast_text),
        checked = model.notifyFast == true,
        tag = "notify-fast",
        enabled = model.notifyFast != null,
        textTag = "notify-fast-text",
    ) { model.setNotifyFast(it) }
}

@Composable
private fun QueueSettings(model: AppModel) {
    val s = model.settings
    Section(stringResource(R.string.settings_queues_title))
    Hint(stringResource(R.string.settings_renew_explanation))
    SideButton(stringResource(R.string.settings_renew_button), "renew-queues") { model.renewAllQueues() }
    Section(stringResource(R.string.settings_rotation_title))
    ROTATION_CHOICES.forEach { days ->
        val label = when (days) {
            null -> stringResource(R.string.settings_rotation_off)
            1u -> stringResource(R.string.settings_rotation_daily)
            else -> stringResource(R.string.settings_days, days.toInt())
        }
        Choice(label, s.rotationDays == days, "rotation-${days ?: 0u}") { model.setRotation(days) }
    }
    Hint(stringResource(R.string.settings_rotation_explanation))

    Section(stringResource(R.string.settings_decoy_title))
    AppModel.DECOY_CHOICES.forEach { n ->
        val label = if (n.toInt() == 0) stringResource(R.string.settings_decoy_off) else stringResource(
            if (n.toInt() == 1) R.string.settings_decoy_1 else R.string.settings_decoy_3,
        )
        Choice(label, s.decoyPauses == n, "decoys-$n") { model.setDecoyPauses(n) }
    }
    Hint(stringResource(R.string.settings_decoy_explanation), "decoy-explanation")

    Section(stringResource(R.string.settings_queue_expiry_title))
    Hint(stringResource(R.string.settings_queue_expiry_text))
    QueueExpiry.entries.forEach { e ->
        val label = when (e) {
            QueueExpiry.RELAY -> stringResource(R.string.settings_queue_expiry_relay)
            QueueExpiry.WEEK -> stringResource(R.string.settings_days, 7)
            QueueExpiry.MONTH -> stringResource(R.string.settings_days, 30)
        }
        Choice(label, s.queueExpiry == e, "queue-${e.name}") { model.setQueueExpiry(e) }
    }
    SwitchRow(stringResource(R.string.settings_noise_title), stringResource(R.string.settings_noise_text), s.noise, "noise") { model.setNoise(it) }
}

@Composable
private fun BridgeSettings(model: AppModel) {
    val bridges = remember { FieldHandle() }
    Section(stringResource(R.string.bridges_title))
    Hint(stringResource(R.string.bridges_text), "bridges-text")
    Notice(bridgesState(model), "bridges-state", alert = model.bridgeCount == SavedBridges.BLOCKED)
    IncognitoField(bridges, stringResource(R.string.bridges_hint), "bridges-input", multiLine = true)
    SideButton(stringResource(R.string.bridges_save), "bridges-save") { model.setBridges(bridges.takeText()) }
    SideButton(stringResource(R.string.bridges_clear), "bridges-clear") { model.setBridges("") }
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
    Section(stringResource(R.string.backup_title))
    Hint(stringResource(R.string.backup_text), "backup-text")
    SwitchRow(stringResource(R.string.backup_enable), null, enabled, "backup-enable") { enabled = it }
    if (enabled) {
        SideButton(stringResource(R.string.backup_export), "backup-export", enabled = !model.busy) { model.exportBackup(false) }
        SideButton(stringResource(R.string.backup_export_full), "backup-export-full", enabled = !model.busy) { model.exportBackup(true) }
        SideButton(stringResource(R.string.backup_restore), "backup-restore", enabled = !model.busy) { restoring = true }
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

/**
 * « Mesures (debug) » (APK de debug seulement, docs/DEVICE_TESTING.md) : créneaux du facteur pour le test
 * de 24 h écran éteint, et temps de la preuve de travail à 20, 21 et 22 bits (RT-06).
 */
@Composable
internal fun MeasuresScreen(model: AppModel) {
    LaunchedEffect(Unit) { model.refreshFacteurStats() }
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.measures_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.measures_courier_title), fontWeight = FontWeight.Bold)
            Text(
                model.facteurStats?.let { facteurSummary(it) } ?: stringResource(R.string.measures_courier_unreachable),
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.testTag("measures-facteur"),
            )
            SideButton(stringResource(R.string.measures_refresh), "measures-refresh") { model.refreshFacteurStats() }
            HorizontalDivider()
            Text(stringResource(R.string.measures_pow_title, POW_RUNS), fontWeight = FontWeight.Bold)
            MainButton(stringResource(if (model.measuring) R.string.measures_running else R.string.measures_pow_button), "measures-pow", enabled = !model.measuring) { model.measurePow() }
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

@Composable
internal fun WakeScreen(model: AppModel) {
    val relay = remember { FieldHandle() }
    val s = model.settings
    val found = remember { model.distributors() }
    var distributor by remember { mutableStateOf(s.wakeDistributor.takeIf { it in found } ?: found.firstOrNull()) }
    var cover by remember { mutableStateOf(s.wakeCover) }
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.wake_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.wake_explanation), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("wake-explanation"))
            if (s.wake || s.wakePending) {
                Text(stringResource(if (s.wake) R.string.wake_enabled else R.string.wake_registering), fontWeight = FontWeight.Bold)
                SideButton(stringResource(R.string.wake_disable), "wake-disable") { model.disableWake() }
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
            Section(stringResource(R.string.wake_distributor_title))
            found.forEach { d -> Choice(d, distributor == d, "distributor-$d") { distributor = d } }
            Section(stringResource(R.string.wake_relay_title))
            IncognitoField(relay, stringResource(R.string.common_onion_hint), "wake-relay", initial = s.wakeRelay)
            Section(stringResource(R.string.wake_cover_title))
            listOf(
                CoverWakes.OFF to R.string.wake_cover_off,
                CoverWakes.LOW to R.string.wake_cover_low,
                CoverWakes.HIGH to R.string.wake_cover_high,
            ).forEach { (c, label) -> Choice(stringResource(label), cover == c, "cover-${c.name}") { cover = c } }
            MainButton(stringResource(R.string.wake_enable), "wake-enable") { distributor?.let { model.enableWake(relay.text(), cover, it) } }
        }
    }
}
