// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.privatemessenger.AppModel
import app.privatemessenger.ChatFilter
import app.privatemessenger.ChatList
import app.privatemessenger.ChatPreview
import app.privatemessenger.ChatSummary
import app.privatemessenger.PreviewKind
import app.privatemessenger.R
import app.privatemessenger.Screen
import app.privatemessenger.SecurityPatch
import java.time.LocalDate
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.IntroductionState
import uniffi.pm_ffi.IntroductionView

/** Gestes attendus de l'utilisateur sur l'onglet Contacts (présentations à accepter, transmettre, terminer). */
private fun waitingGestures(model: AppModel): Int =
    model.introductions.count { it.state != IntroductionState.WAITING && it.state != IntroductionState.SENT }

/** Trois onglets en bas de l'écran. */
@Composable
internal fun Tabs(model: AppModel) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Row(Modifier.fillMaxWidth().selectableGroup()) {
        val unread = model.summaries.values.sumOf { it.unread }
        Tab(AppIcons.Chats, stringResource(R.string.tab_chats), "tab-chats", model.screen == Screen.Chats, unread, stringResource(R.string.unread_badge, unread)) {
            model.show(Screen.Chats)
        }
        val waiting = waitingGestures(model)
        Tab(AppIcons.Contacts, stringResource(R.string.contacts_title), "tab-contacts", model.screen == Screen.Contacts, waiting, stringResource(R.string.tab_waiting, waiting)) {
            model.show(Screen.Contacts)
        }
        Tab(AppIcons.Settings, stringResource(R.string.settings_title), "settings", model.screen == Screen.Settings, 0, "") {
            model.show(Screen.Settings)
        }
    }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.Tab(
    icon: ImageVector,
    label: String,
    tag: String,
    selected: Boolean,
    count: Int,
    countText: String,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val ink = if (selected) colors.primary else colors.onSurfaceVariant
    Column(
        Modifier
            .weight(1f)
            .heightIn(min = 60.dp)
            .selectable(selected = selected, role = Role.Tab, onClick = onClick)
            .testTag(tag)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .background(if (selected) colors.primaryContainer else colors.surface, CircleShape)
                    .padding(horizontal = 16.dp, vertical = 3.dp),
            ) { Icon(icon, contentDescription = null, tint = ink) }
            CountBadge(count, countText, "$tag-count")
        }
        Text(
            label,
            color = ink,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            textAlign = TextAlign.Center,
            // Trois libellés de même taille, qui tiennent en entier même quand le texte est très agrandi.
            fontSize = minOf(12f, 14f / LocalDensity.current.fontScale).sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** Ligne de la liste des discussions. */
private class ChatEntry(val id: String, val name: String, val contact: ContactView?, val summary: ChatSummary?)

@Composable
internal fun ChatsScreen(model: AppModel) {
    var adding by remember { mutableStateOf(false) }
    var creating by remember { mutableStateOf(false) }
    val query = model.search
    val entries = remember(model.contacts, model.groups, model.summaries, model.filter, query, model.searchHits) {
        val all = model.contacts.map { ChatEntry(it.id, it.name, it, model.summaries[it.id]) } +
            model.groups.map { ChatEntry(it.id, it.name, null, model.summaries[it.id]) }
        all.filter {
            when (model.filter) {
                ChatFilter.ALL -> true
                ChatFilter.UNREAD -> (it.summary?.unread ?: 0) > 0
                ChatFilter.GROUPS -> it.contact == null
            }
        }.filter { query.isEmpty() || it.id in model.searchHits || ChatList.matches(it.name, query) }
            .sortedWith(compareByDescending<ChatEntry> { it.summary?.at ?: 0L }.thenBy { it.name.lowercase() })
    }
    val archives = if (model.filter == ChatFilter.ALL) model.archives.filter { query.isEmpty() || ChatList.matches(it.name, query) } else emptyList()
    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            TopBar(
                stringResource(R.string.tab_chats),
                subtitle = when (model.online) {
                    null -> stringResource(R.string.contacts_courier_starting)
                    true -> stringResource(R.string.contacts_courier_active)
                    false -> stringResource(R.string.contacts_courier_unreachable)
                },
                subtitleError = model.online == false,
            ) {
                ActionIcon(AppIcons.Refresh, stringResource(R.string.contacts_collect), "poll") { model.pollNow() }
                ActionIcon(AppIcons.Lock, stringResource(R.string.contacts_lock), "lock") { model.lock() }
            }
            // Tout défile, recherche comprise : avec une grande police, rien ne devient inatteignable.
            LazyColumn(Modifier.fillMaxSize().testTag("chats-list")) {
                item(key = "head") {
                    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (SecurityPatch.tooOld(Build.VERSION.SECURITY_PATCH, LocalDate.now())) {
                            Notice(stringResource(R.string.contacts_patch_warning, SecurityPatch.MAX_AGE_DAYS), "patch-warning", alert = true)
                        }
                        ThreatBanner(model)
                        BatteryBanner(model)
                        KeptBanner(model)
                        val search = remember { FieldHandle() }
                        IncognitoField(search, stringResource(R.string.chats_search_hint), "search", icon = AppIcons.Search, round = true) {
                            model.searchFor(it.toString())
                        }
                        Row(Modifier.horizontalScroll(rememberScrollState()).selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Filter(model, ChatFilter.ALL, R.string.filter_all, "filter-all")
                            Filter(model, ChatFilter.UNREAD, R.string.filter_unread, "filter-unread")
                            Filter(model, ChatFilter.GROUPS, R.string.contacts_groups, "groups")
                        }
                        if (model.filter == ChatFilter.GROUPS) {
                            GroupsLessDiscreet()
                            SideButton(stringResource(R.string.groups_create), "group-create", enabled = !model.busy) { creating = true }
                        }
                    }
                }
                items(entries, key = { it.id }) { entry ->
                    ChatRow(entry, if (query.isEmpty()) null else model.searchHits[entry.id]) {
                        model.show(if (entry.contact != null) Screen.Conversation(entry.id) else Screen.Group(entry.id))
                    }
                }
                items(archives, key = { "archive-" + it.id }) { archive ->
                    ListRow(
                        archive.name,
                        "archive-${archive.name}",
                        onClick = { model.show(Screen.Archive(archive.id)) },
                    ) { Hint(stringResource(R.string.archive_state)) }
                }
                if (entries.isEmpty() && archives.isEmpty()) {
                    item(key = "empty") { NoChats(model, query.isNotEmpty()) }
                }
                item(key = "end") { ListEnd() }
            }
        }
        Box(Modifier.align(Alignment.BottomEnd).padding(16.dp)) {
            Box(
                Modifier
                    .size(56.dp)
                    .background(MaterialTheme.colorScheme.primary, RoundedCornerShape(18.dp)),
                contentAlignment = Alignment.Center,
            ) { ActionIcon(AppIcons.Plus, stringResource(R.string.chats_new), "new", filled = true) { adding = true } }
            DropdownMenu(expanded = adding, onDismissRequest = { adding = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.contacts_invite)) },
                    leadingIcon = { Icon(AppIcons.Qr, contentDescription = null) },
                    enabled = !model.busy,
                    onClick = { adding = false; model.invite() },
                    modifier = Modifier.testTag("invite"),
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.contacts_accept_invitation)) },
                    leadingIcon = { Icon(AppIcons.Contacts, contentDescription = null) },
                    onClick = { adding = false; model.show(Screen.Accept) },
                    modifier = Modifier.testTag("accept"),
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.groups_create)) },
                    leadingIcon = { Icon(AppIcons.Chats, contentDescription = null) },
                    enabled = !model.busy,
                    onClick = {
                        adding = false
                        // L'avertissement « moins discrets » est affiché avant la création.
                        model.selectFilter(ChatFilter.GROUPS)
                        creating = true
                    },
                    modifier = Modifier.testTag("new-group"),
                )
            }
        }
    }
    if (creating) CreateGroupDialog(model) { creating = false }
}

@Composable
private fun Filter(model: AppModel, value: ChatFilter, label: Int, tag: String) {
    val selected = model.filter == value
    FilterChip(
        selected = selected,
        onClick = { model.selectFilter(value) },
        label = { Text(stringResource(label)) },
        shape = CircleShape,
        modifier = Modifier.heightIn(min = TOUCH).testTag(tag),
    )
}

/** Liste vide : la raison, et le geste utile. */
@Composable
private fun NoChats(model: AppModel, searching: Boolean) {
    when {
        searching -> Empty(AppIcons.Search, stringResource(R.string.empty_search_title), stringResource(R.string.empty_search_text), "empty-search")
        model.filter == ChatFilter.UNREAD ->
            Empty(AppIcons.Check, stringResource(R.string.empty_unread_title), stringResource(R.string.empty_unread_text), "empty-unread")
        model.filter == ChatFilter.GROUPS ->
            Empty(AppIcons.Contacts, stringResource(R.string.empty_groups_title), stringResource(R.string.groups_empty), "empty-groups")
        else -> Empty(AppIcons.Chats, stringResource(R.string.empty_chats_title), stringResource(R.string.empty_chats_text), "empty-chats") {
            MainButton(stringResource(R.string.empty_chats_start), "empty-start") { model.show(Screen.Tutorial(first = true)) }
            FirstContactSteps(model)
        }
    }
}

/** Ligne commune : avatar, nom, contenu, et à droite l'heure et la pastille. */
@Composable
private fun ListRow(
    name: String,
    tag: String,
    onClick: () -> Unit,
    end: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 72.dp)
            .clickable(onClick = onClick)
            .testTag(tag)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Avatar(name)
        Column(Modifier.weight(1f).padding(horizontal = 14.dp)) {
            Text(name, fontWeight = FontWeight.Bold, maxLines = 2, overflow = TextOverflow.Ellipsis)
            content()
        }
        end()
    }
}

@Composable
private fun ChatRow(entry: ChatEntry, hit: String?, onClick: () -> Unit) {
    val contact = entry.contact
    val unread = entry.summary?.unread ?: 0
    val colors = MaterialTheme.colorScheme
    ListRow(
        entry.name,
        if (contact != null) "contact-${contact.name}" else "group-row",
        onClick,
        end = {
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val at = entry.summary?.at ?: 0L
                if (at > 0) {
                    Text(
                        shortTime(at),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (unread > 0) colors.primary else colors.onSurfaceVariant,
                    )
                }
                CountBadge(unread, pluralStringResource(R.plurals.unread_messages, unread, unread), "unread")
            }
        },
    ) {
        val preview = entry.summary?.last
        val line = when {
            hit != null -> hit
            contact != null && !contact.connected -> stringResource(R.string.chat_waiting)
            preview == null -> stringResource(R.string.chat_nothing)
            else -> previewText(preview)
        }
        Text(
            line,
            style = MaterialTheme.typography.bodyMedium,
            color = if (unread > 0) colors.onSurface else colors.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.testTag("preview"),
        )
        if (contact != null) TrustLine(contact)
    }
}

@Composable
private fun previewText(p: ChatPreview): String {
    val what = when (p.kind) {
        PreviewKind.TEXT -> p.text
        PreviewKind.PHOTO -> stringResource(R.string.conversation_photo)
        PreviewKind.VOICE -> stringResource(R.string.conversation_voice_message)
        PreviewKind.FILE -> p.text.ifEmpty { stringResource(R.string.conversation_quote_file) }
        PreviewKind.TIMER -> stringResource(R.string.preview_timer)
    }
    val body = if (p.viewOnce) stringResource(R.string.preview_once, what) else what
    return if (p.outgoing) stringResource(R.string.preview_you, body) else body
}

/** État de confiance d'un contact, jamais plus rassurant que la réalité. */
@Composable
internal fun trustText(contact: ContactView): String {
    val pending = stringResource(R.string.contacts_state_pending)
    val trust = when {
        contact.identityChanged -> stringResource(R.string.contacts_state_key_changed)
        contact.verified -> stringResource(R.string.contacts_state_verified)
        // Présenté par un tiers : jamais un état rassurant tant que le QR n'a pas été comparé.
        contact.introducedBy != null -> stringResource(R.string.contacts_state_introduced, contact.introducedBy.orEmpty())
        else -> stringResource(R.string.contacts_state_unverified)
    }
    val ephemeral = stringResource(R.string.contacts_state_ephemeral, duration(contact.ephemeralSecs.toLong()))
    val fast = stringResource(R.string.conversation_fast_mark)
    return buildList {
        if (!contact.connected) add(pending)
        add(trust)
        if (contact.ephemeralSecs > 0u) add(ephemeral)
        if (contact.fast) add(fast)
    }.joinToString(" · ")
}

@Composable
private fun TrustLine(contact: ContactView) {
    val colors = MaterialTheme.colorScheme
    val ink = if (contact.identityChanged) colors.error else colors.onSurfaceVariant
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        // Le bouclier coché dit « vérifié », et rien d'autre.
        if (contact.verified && !contact.identityChanged) {
            Icon(AppIcons.ShieldVerified, contentDescription = null, tint = ink, modifier = Modifier.size(14.dp))
        }
        Text(trustText(contact), style = MaterialTheme.typography.bodySmall, color = ink)
    }
}

@Composable
internal fun ContactsScreen(model: AppModel) {
    Column(Modifier.fillMaxSize()) {
        TopBar(stringResource(R.string.contacts_title)) {
            ActionIcon(AppIcons.Lock, stringResource(R.string.contacts_lock), "lock") { model.lock() }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            item(key = "head") {
                Column {
                    ActionRow(AppIcons.Qr, stringResource(R.string.contacts_invite), "invite", enabled = !model.busy) { model.invite() }
                    ActionRow(AppIcons.Scan, stringResource(R.string.contacts_accept_invitation), "accept") { model.show(Screen.Accept) }
                    // Mène à la liste des groupes : l'avertissement « moins discrets » y est lu avant de créer.
                    ActionRow(AppIcons.Contacts, stringResource(R.string.groups_create), "contacts-group") {
                        model.selectFilter(ChatFilter.GROUPS)
                        model.show(Screen.Chats)
                    }
                    if (model.pending > 0) {
                        Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { Hint(stringResource(R.string.contacts_pending, model.pending)) }
                    }
                }
            }
            items(model.introductions, key = { "intro-" + it.id }) { intro -> IntroductionRow(model, intro) }
            if (model.contacts.isNotEmpty()) {
                item(key = "mine") { Box(Modifier.padding(horizontal = 16.dp)) { Section(stringResource(R.string.contacts_mine)) } }
            }
            items(model.contacts.sortedBy { it.name.lowercase() }, key = { it.id }) { contact ->
                ListRow(contact.name, "contact-${contact.name}", onClick = { model.show(Screen.Conversation(contact.id)) }) { TrustLine(contact) }
            }
            if (model.contacts.isEmpty()) {
                item(key = "empty") {
                    Empty(AppIcons.Contacts, stringResource(R.string.empty_contacts_title), stringResource(R.string.empty_contacts_text), "empty-contacts")
                }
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
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(16.dp))
            .padding(14.dp)
            .testTag("intro"),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            when (intro.state) {
                IntroductionState.PROPOSED -> stringResource(R.string.intro_proposed, who, intro.name)
                IntroductionState.WAITING -> stringResource(R.string.intro_waiting, intro.name, who)
                IntroductionState.READY_TO_FINISH -> stringResource(R.string.intro_ready_to_finish, intro.name, who)
                IntroductionState.SENT -> stringResource(R.string.intro_sent, who, nameOf(intro.other))
                IntroductionState.READY_TO_FORWARD -> stringResource(R.string.intro_ready_to_forward, who, nameOf(intro.other))
            },
            color = MaterialTheme.colorScheme.onPrimaryContainer,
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
        when (intro.state) {
            IntroductionState.PROPOSED ->
                MainButton(stringResource(R.string.intro_accept), "intro-accept", enabled = !model.busy) { model.acceptIntroduction(intro.id) }
            IntroductionState.READY_TO_FINISH ->
                MainButton(stringResource(R.string.intro_finish), "intro-finish", enabled = !model.busy) { model.finishIntroduction(intro.id) }
            IntroductionState.READY_TO_FORWARD ->
                MainButton(stringResource(R.string.intro_forward), "intro-forward", enabled = !model.busy) { model.forwardIntroduction(intro.id) }
            IntroductionState.WAITING, IntroductionState.SENT -> Unit
        }
        SideButton(
            stringResource(if (intro.state == IntroductionState.PROPOSED) R.string.intro_decline else R.string.intro_cancel),
            "intro-decline",
        ) { model.declineIntroduction(intro.id) }
    }
}

/** Rappel affiché partout où l'on écrit dans un groupe, tant que les textes de groupe partent immédiatement. */
/** Envois pas encore confiés au service en arrière-plan : à ne pas renvoyer (RT-38). */
@Composable
internal fun KeptBanner(model: AppModel) {
    if (model.keptHere) Notice(stringResource(R.string.kept_here), "kept-here", alert = true)
}

@Composable
internal fun GroupsLessDiscreet() = Notice(stringResource(R.string.groups_less_discreet), "groups-less-discreet", alert = true)

@Composable
private fun CreateGroupDialog(model: AppModel, onClose: () -> Unit) {
    val name = remember { FieldHandle() }
    val alias = remember { FieldHandle() }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(R.string.groups_create)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                IncognitoField(name, stringResource(R.string.groups_name_hint), "group-name")
                IncognitoField(alias, stringResource(R.string.groups_alias_hint), "group-alias", initial = model.settings.groupAlias)
            }
        },
        confirmButton = {
            TextButton(
                onClick = { model.createGroup(name.takeText(), alias.takeText()); onClose() },
                modifier = Modifier.testTag("group-create-confirm"),
            ) { Text(stringResource(R.string.groups_create_confirm)) }
        },
        dismissButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.common_cancel)) } },
    )
}
