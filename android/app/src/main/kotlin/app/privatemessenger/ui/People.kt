// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.QrPolicy
import app.privatemessenger.R
import app.privatemessenger.Screen
import uniffi.pm_ffi.Content

@Composable
internal fun InviteScreen(model: AppModel, link: String, fingerprint: String) {
    Column(Modifier.fillMaxSize()) {
        StepBar({ model.back() })
        Page {
            BigTitle(stringResource(R.string.invite_title))
            Card {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    QrImage(link.toByteArray(Charsets.ISO_8859_1))
                }
                Text(stringResource(R.string.invite_explanation), Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
            }
            if (fingerprint.isNotEmpty()) {
                Section(stringResource(R.string.invite_own_fingerprint))
                Text(fingerprint, fontFamily = FontFamily.Monospace, modifier = Modifier.testTag("own-fingerprint"))
            }
            Section(stringResource(R.string.invite_link_title))
            Text(link, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("invite-link"))
            CopyButton(link)
            Section(stringResource(R.string.tutorial_steps_title))
            FirstContactSteps(model)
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
    }, modifier = Modifier.fillMaxWidth().heightIn(min = TOUCH).testTag("copy-link")) {
        Text(stringResource(R.string.invite_copy_link), color = MaterialTheme.colorScheme.primary)
    }
}

@Composable
internal fun AcceptScreen(model: AppModel) {
    val name = remember { FieldHandle() }
    val link = remember { FieldHandle() }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.accept_title), onBack = { model.back() })
        Page {
            Text(stringResource(R.string.accept_text))
            IncognitoField(name, stringResource(R.string.accept_name_hint), "contact-name")
            if (scanning) {
                QrScanner(expected = QrPolicy.Kind.INVITATION, open = { model.openQrScan() }, onResult = {
                    scanning = false
                    model.reviewInvitation(String(it, Charsets.ISO_8859_1), name.text())
                })
            } else {
                SideButton(stringResource(R.string.accept_scan), "accept-scan") { scanning = true }
            }
            IncognitoField(link, stringResource(R.string.accept_link_hint), "invite-input")
            MainButton(stringResource(R.string.common_continue), "accept-review", enabled = !model.busy) {
                model.reviewInvitation(link.text(), name.text())
            }
        }
    }
}

@Composable
internal fun ConfirmInvitationScreen(model: AppModel, s: Screen.ConfirmInvitation) {
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.confirm_title), onBack = { model.back() }, avatar = s.name)
        Page {
            Text(stringResource(R.string.confirm_explanation, s.name))
            Section(stringResource(R.string.confirm_fingerprint_label))
            Text(
                s.fingerprint,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag("confirm-fingerprint"),
            )
            Hint(stringResource(R.string.confirm_relay, s.relay), "confirm-relay")
            MainButton(stringResource(R.string.confirm_accept), "accept-confirm", enabled = !model.busy) { model.confirmInvitation(s) }
            SideButton(stringResource(R.string.common_cancel), "accept-cancel") { model.back() }
        }
    }
}

@Composable
internal fun SafetyScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        StepBar({ model.back() })
        Page {
            BigTitle(stringResource(R.string.safety_title))
            when {
                contact?.identityChanged == true -> Notice(stringResource(R.string.safety_key_changed), "safety-state", alert = true)
                contact?.verified == true -> Notice(stringResource(R.string.safety_verified), "safety-state", icon = AppIcons.ShieldVerified)
                else -> Notice(stringResource(R.string.safety_unverified), "safety-state", icon = AppIcons.Warning)
            }
            Text(stringResource(R.string.safety_explanation, contact?.name ?: stringResource(R.string.safety_contact_default)))
            if (contact?.verified != true) Text(stringResource(R.string.safety_remote), Modifier.testTag("safety-remote"))
            model.safety?.let { number ->
                Card {
                    contact?.let {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Avatar(it.name, 40)
                            Text(it.name, Modifier.padding(start = 12.dp), fontWeight = FontWeight.Bold)
                        }
                    }
                    Digits(number.digits)
                }
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) { QrImage(number.qr) }
            }
            val pendingQr = model.pendingVerification
            if (pendingQr != null) {
                Text(stringResource(R.string.safety_qr_read, contact?.name ?: stringResource(R.string.safety_this_contact)))
                MainButton(stringResource(R.string.safety_compare), "verify-confirm") { model.verifyScanned(contactId, pendingQr) }
                SideButton(stringResource(R.string.common_cancel), "verify-cancel") { model.cancelVerification() }
            } else if (scanning) {
                QrScanner(expected = QrPolicy.Kind.VERIFICATION, open = { model.openQrScan() }, onResult = {
                    scanning = false
                    model.scannedVerification(it)
                })
            } else {
                SideButton(stringResource(R.string.safety_scan), "safety-scan") { scanning = true }
            }
            if (contact?.identityChanged == true) {
                MainButton(stringResource(R.string.safety_accept_key), "accept-key") { model.acceptIdentityChange(contactId) }
            }
        }
    }
}

/**
 * Les soixante chiffres, toujours tous : douze cases de cinq, lues ligne par ligne. Trois colonnes, ou deux quand le
 * texte est très agrandi ; chaque case garde ses cinq chiffres sur une ligne.
 */
@Composable
private fun Digits(digits: String) {
    val columns = if (largeFont()) 2 else 3
    Column(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}.testTag("digits"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        digits.chunked(5).chunked(columns).forEach { line ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                line.forEach { group ->
                    Text(
                        group,
                        Modifier.weight(1f).background(MaterialTheme.colorScheme.surface, RoundedCornerShape(10.dp)).padding(vertical = 10.dp).testTag("digits-tile"),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.titleMedium,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

/** Réglages d'une conversation. */
@Composable
internal fun ChatSettingsScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    var renaming by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    var confirmingFast by remember { mutableStateOf(false) }
    var introducing by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        TopBar(
            contact?.name ?: stringResource(R.string.conversation_title_default),
            onBack = { model.back() },
            subtitle = contact?.let { trustText(it) },
            subtitleError = contact?.identityChanged == true,
            avatar = contact?.name,
        )
        Page {
            MenuRow(AppIcons.Shield, stringResource(R.string.safety_title), "chat-safety", stringResource(R.string.chat_settings_safety)) {
                model.show(Screen.Safety(contactId))
            }
            MenuRow(AppIcons.Contacts, stringResource(R.string.common_rename), "rename", stringResource(R.string.chat_settings_rename)) { renaming = true }

            Section(stringResource(R.string.chat_settings_ephemeral))
            EPHEMERAL_CHOICES.forEach { secs ->
                Choice(
                    if (secs == 0L) stringResource(R.string.settings_ephemeral_off) else duration(secs),
                    contact?.ephemeralSecs?.toLong() == secs,
                    "chat-ephemeral-$secs",
                ) { model.setEphemeral(contactId, secs.toUInt()) }
            }

            Section(stringResource(R.string.settings_rhythm_title))
            if (contact?.fast == true) Hint(stringResource(R.string.conversation_fast_mark), "fast-mark")
            SideButton(stringResource(if (contact?.fast == true) R.string.conversation_fast_off else R.string.conversation_fast_on), "fast-toggle") {
                // Revenir au rythme général ne demande rien ; passer en Rapide, si.
                if (contact?.fast == true) model.setContactFast(contactId, false) else confirmingFast = true
            }

            Section(stringResource(R.string.chat_settings_more))
            SideButton(stringResource(R.string.conversation_allow_group), "share-group-key") { sharing = true }
            SideButton(stringResource(R.string.conversation_introduce), "introduce") { introducing = true }
            SideButton(stringResource(R.string.conversation_postpone_expiry), "postpone-expiry") { model.postponeExpiry(contactId) }
            SideButton(stringResource(R.string.conversation_delete_contact), "delete-contact") { deleting = true }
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

/** Réglages d'un groupe : membres, durée des messages envoyés, nom local, départ. */
@Composable
internal fun GroupSettingsScreen(model: AppModel, groupId: String) {
    val group = model.groups.firstOrNull { it.id == groupId }
    val admin = model.groupMembers.any { it.me && it.admin }
    var renaming by remember { mutableStateOf(false) }
    var leaving by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        TopBar(group?.name ?: stringResource(R.string.groups_title_default), onBack = { model.back() }, avatar = group?.name)
        Page {
            GroupsLessDiscreet()
            Section(stringResource(R.string.groups_members_header))
            model.groupMembers.forEach { member ->
                Row(Modifier.fillMaxWidth().heightIn(min = TOUCH), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(member.name, 40)
                    val role = if (member.admin) stringResource(R.string.groups_member_admin, member.name) else member.name
                    Text(
                        if (member.me) stringResource(R.string.groups_member_me, role) else role,
                        modifier = Modifier.weight(1f).padding(start = 12.dp).testTag("member"),
                    )
                    if (admin && !member.me) {
                        TextButton(
                            onClick = { model.removeGroupMember(groupId, member.index) },
                            enabled = !model.busy,
                            modifier = Modifier.heightIn(min = TOUCH).testTag("member-remove-${member.index}"),
                        ) { Text(stringResource(R.string.common_remove)) }
                    }
                }
            }
            if (admin) {
                model.groupCandidates.forEach { contactId ->
                    val name = model.contacts.firstOrNull { it.id == contactId }?.name ?: stringResource(R.string.groups_contact_default)
                    SideButton(stringResource(R.string.groups_add_member, name), "member-add-$contactId", enabled = !model.busy) {
                        model.addGroupMember(groupId, contactId)
                    }
                }
                Hint(stringResource(R.string.groups_add_hint))
            } else {
                Hint(stringResource(R.string.groups_admin_only))
            }

            Section(stringResource(R.string.groups_ephemeral_title))
            EPHEMERAL_CHOICES.forEach { secs ->
                Choice(
                    if (secs == 0L) stringResource(R.string.settings_ephemeral_off) else duration(secs),
                    model.groupEphemeral.toLong() == secs,
                    "group-ephemeral-$secs",
                ) { model.setGroupEphemeral(groupId, secs.toUInt()) }
            }

            Section(stringResource(R.string.chat_settings_more))
            SideButton(stringResource(R.string.groups_rename_local), "group-rename") { renaming = true }
            SideButton(stringResource(R.string.groups_leave), "group-leave") { leaving = true }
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

/** Historique d'une conversation archivée : lecture seule, aucun champ de saisie, aucun envoi. */
@Composable
internal fun ArchiveScreen(model: AppModel, archiveId: String) {
    val archive = model.archives.firstOrNull { it.id == archiveId }
    var deleting by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        TopBar(archive?.name ?: stringResource(R.string.archive_title), onBack = { model.back() }) {
            TextButton(onClick = { deleting = true }, Modifier.heightIn(min = TOUCH).testTag("archive-delete")) { Text(stringResource(R.string.common_delete)) }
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
