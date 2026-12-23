// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onLongClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.ResolvedTextDirection
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.MicrophonePermission
import app.privatemessenger.R
import app.privatemessenger.Screen
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.QuoteView
import uniffi.pm_ffi.QuotedContent
import kotlin.math.ceil

@Composable
internal fun ConversationScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    val input = remember { FieldHandle() }
    var editing by remember { mutableStateOf<String?>(null) }
    var replying by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val data = resolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_IMAGE_SOURCE_BYTES + 1) }
        if (data != null) model.sendAttachment(contactId, mime, uri.lastPathSegment?.substringAfterLast('/'), data)
    }
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val most = maxHeight * 0.4f
        Column(Modifier.fillMaxSize()) {
            TopBar(
                contact?.name ?: stringResource(R.string.conversation_title_default),
                onBack = { model.back() },
                subtitle = contact?.let { trustText(it) },
                subtitleError = contact?.identityChanged == true,
                avatar = contact?.name,
            ) {
                val verified = contact?.verified == true && !contact.identityChanged
                ActionIcon(
                    if (verified) AppIcons.ShieldVerified else AppIcons.Shield,
                    stringResource(if (verified) R.string.safety_button_verified else R.string.safety_title),
                    "safety",
                ) { model.show(Screen.Safety(contactId)) }
                ActionIcon(AppIcons.More, stringResource(R.string.conversation_menu), "menu") { model.show(Screen.ChatSettings(contactId)) }
            }
            // Petit écran ou grande police : les avertissements défilent, la saisie reste toujours visible.
            Column(
                Modifier.heightIn(max = most).verticalScroll(rememberScrollState()).padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                KeptBanner(model)
                if (contact?.fast == true) {
                    // Marque permanente : visible tant que la conversation est en Rapide.
                    Text(
                        stringResource(R.string.conversation_fast_mark),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.testTag("fast-mark"),
                    )
                }
                if (contact?.identityChanged == true) {
                    // L'envoi est refusé par le cœur tant que la nouvelle clé n'est pas acceptée.
                    Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                        Notice(
                            stringResource(R.string.conversation_key_changed),
                            "key-changed",
                            alert = true,
                            title = stringResource(R.string.key_changed_title),
                        ) {
                            MainButton(stringResource(R.string.key_changed_check), "key-changed-check") { model.show(Screen.Safety(contactId)) }
                        }
                    }
                }
                if (contact != null && contact.introducedBy != null && !contact.verified) {
                    // Bandeau permanent jusqu'à la vérification par QR : mène à l'écran du numéro de sécurité.
                    Notice(
                        stringResource(R.string.conversation_introduced, contact.introducedBy.orEmpty()),
                        "introduced-banner",
                        alert = true,
                        onClick = { model.show(Screen.Safety(contactId)) },
                    )
                }
                if (contact != null && !contact.connected && !contact.identityChanged) {
                    Notice(stringResource(R.string.conversation_waiting), "waiting", icon = AppIcons.Contacts)
                }
            }
            MessageList(
                model,
                model.history,
                Modifier.weight(1f),
                sender = { null },
                onEdit = { id, text ->
                    replying = null
                    editing = id
                    input.set(text)
                },
                onReply = {
                    if (editing != null) input.clear()
                    editing = null
                    replying = it
                },
                onDelete = { model.deleteForEveryone(contactId, it) },
            )
            if (editing != null) {
                ComposerNote(stringResource(R.string.conversation_editing), "editing") { editing = null; input.clear() }
            }
            ReplyBar(replying, model.history) { replying = null }
            ViewOnceNotice(model)
            RecordingBar(model, group = false) { model.finishRecording(contactId, it) }
            Composer(
                model,
                input,
                stringResource(R.string.conversation_message_hint),
                fieldTag = "message-input",
                sendTag = "send",
                attachLabel = stringResource(R.string.conversation_attach),
                attachTag = "attach-file",
                onAttach = { pick.launch(arrayOf("*/*")) },
                mayRecord = editing == null,
            ) { text ->
                val target = editing
                if (target != null) model.edit(contactId, target, text) else model.send(contactId, text, replying)
                editing = null
                if (target == null && text.isNotBlank()) replying = null
            }
        }
    }
}

@Composable
internal fun GroupScreen(model: AppModel, groupId: String) {
    val group = model.groups.firstOrNull { it.id == groupId }
    val input = remember { FieldHandle() }
    var replying by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        val data = resolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_IMAGE_SOURCE_BYTES + 1) }
        if (data != null) model.sendGroupPhoto(groupId, resolver.getType(uri).orEmpty(), data)
    }
    val senders = remember(model.groupHistory) { model.groupHistory.associate { it.message.id to it.sender } }
    val unnamed = stringResource(R.string.groups_member_default)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val most = maxHeight * 0.25f
        Column(Modifier.fillMaxSize()) {
            TopBar(
                group?.name ?: stringResource(R.string.groups_title_default),
                onBack = { model.back() },
                subtitle = stringResource(R.string.groups_member_count, model.groupMembers.size),
                avatar = group?.name,
            ) {
                ActionIcon(AppIcons.More, stringResource(R.string.groups_menu), "group-menu") { model.show(Screen.GroupSettings(groupId)) }
            }
            MessageList(
                model,
                model.groupHistory.map { it.message },
                Modifier.weight(1f),
                sender = { m -> if (m.outgoing) null else senders[m.id].orEmpty().ifEmpty { unnamed } },
                slowMedia = true,
                head = {
                    Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        KeptBanner(model)
                        if (model.groupEphemeral != 0u) {
                            Notice(
                                stringResource(R.string.groups_ephemeral_on, duration(model.groupEphemeral.toLong())),
                                "group-ephemeral-on",
                                icon = AppIcons.Info,
                            )
                        }
                    }
                },
                onReply = { replying = it },
            )
            // Rappel permanent, là où l'on écrit ; il défile sur un petit écran pour laisser la place à la saisie.
            Text(
                stringResource(R.string.groups_less_discreet),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.heightIn(max = most).verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 6.dp).testTag("groups-less-discreet"),
            )
            ReplyBar(replying, model.groupHistory.map { it.message }) { replying = null }
            ViewOnceNotice(model)
            RecordingBar(model, group = true) { model.finishGroupRecording(groupId, it) }
            Composer(
                model,
                input,
                stringResource(R.string.groups_message_hint),
                fieldTag = "group-input",
                sendTag = "group-send",
                attachLabel = stringResource(R.string.groups_photo),
                attachTag = "group-photo",
                onAttach = { pick.launch(arrayOf("image/jpeg", "image/png")) },
                mayRecord = true,
            ) { text ->
                model.sendGroup(groupId, text, replying)
                if (text.isNotBlank()) replying = null
            }
        }
    }
}

/** Messages, du plus ancien au plus récent, avec la date au changement de jour. */
@Composable
private fun MessageList(
    model: AppModel,
    messages: List<MessageView>,
    modifier: Modifier,
    sender: (MessageView) -> String?,
    slowMedia: Boolean = false,
    head: @Composable () -> Unit = {},
    onReply: (String) -> Unit,
    onEdit: ((String, String) -> Unit)? = null,
    onDelete: ((String) -> Unit)? = null,
) {
    var saving by remember { mutableStateOf<ByteArray?>(null) }
    val context = LocalContext.current
    val unnamed = stringResource(R.string.conversation_attachment_filename)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val data = saving
        saving = null
        if (uri != null && data != null) context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
    }
    val state = rememberLazyListState()
    LaunchedEffect(messages.size) {
        // L'en-tête occupe la première place.
        if (messages.isNotEmpty()) state.scrollToItem(messages.size)
    }
    // Clavier, réponse ou avertissement qui réduit la liste : le dernier message reste visible si l'on y était.
    val count by rememberUpdatedState(messages.size)
    LaunchedEffect(state) {
        var height = 0
        var atEnd = true
        snapshotFlow { state.layoutInfo.viewportSize.height to state.canScrollForward }.collect { (now, more) ->
            if (now == height) atEnd = !more
            else if (atEnd && count > 0) state.scrollToItem(count)
            height = now
        }
    }
    LazyColumn(modifier.fillMaxWidth().background(LocalChatColors.current.ground), state = state) {
        item(key = "head") { head() }
        if (messages.isEmpty()) {
            item(key = "empty") {
                Text(
                    stringResource(R.string.empty_messages),
                    Modifier.fillMaxWidth().padding(24.dp).testTag("empty-messages"),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        }
        itemsIndexed(messages, key = { _, m -> m.id }) { i, message ->
            val day = day(message.at.toLong())
            if (i == 0 || day(messages[i - 1].at.toLong()) != day) {
                Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
                    Text(
                        day,
                        Modifier
                            .background(MaterialTheme.colorScheme.primaryContainer, CircleShape)
                            .padding(horizontal = 12.dp, vertical = 4.dp),
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
            MessageBubble(
                model,
                message,
                sender(message),
                slowMedia,
                onEdit = onEdit?.let { edit -> { text -> edit(message.id, text) } },
                onReply = { onReply(message.id) },
                onDelete = onDelete?.let { delete -> { delete(message.id) } },
                onSave = { data ->
                    saving = data
                    save.launch((message.content as? Content.Attachment)?.name ?: unnamed)
                },
            )
        }
    }
}

@Composable
private fun MessageBubble(
    model: AppModel,
    message: MessageView,
    sender: String?,
    slowMedia: Boolean,
    onEdit: ((String) -> Unit)?,
    onReply: () -> Unit,
    onDelete: (() -> Unit)?,
    onSave: (ByteArray) -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    val chat = LocalChatColors.current
    val hasMenu = replyable(message) || (message.outgoing && onDelete != null)
    val menuLabel = stringResource(R.string.message_menu)
    val opened = model.openedImages[message.id]
    val playing = model.playing == message.id
    Row(
        Modifier.fillMaxWidth().padding(
            start = if (message.outgoing) 44.dp else 10.dp,
            end = if (message.outgoing) 10.dp else 44.dp,
            top = 3.dp,
            bottom = 3.dp,
        ),
        horizontalArrangement = if (message.outgoing) Arrangement.End else Arrangement.Start,
    ) {
        Box {
            Column(
                Modifier
                    .widthIn(min = 72.dp, max = 460.dp)
                    .heightIn(min = 40.dp)
                    .background(
                        if (message.outgoing) chat.sent else chat.received,
                        RoundedCornerShape(16.dp, 16.dp, if (message.outgoing) 4.dp else 16.dp, if (message.outgoing) 16.dp else 4.dp),
                    )
                    .pointerInput(message.id, hasMenu) { detectTapGestures(onLongPress = { menu = hasMenu }) }
                    // Le même menu pour TalkBack, qui ne passe pas par l'appui long.
                    .semantics {
                        if (hasMenu) onLongClick(menuLabel) { menu = true; true }
                    }
                    .padding(horizontal = 12.dp, vertical = 8.dp)
                    .testTag("message"),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (sender != null) {
                    Text(sender, color = colors.primary, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                }
                message.quote?.let { Quote(it) }
                val time: @Composable () -> Unit = {
                    Text(
                        message.expiresAt?.let { stringResource(R.string.conversation_time_expires, clockTime(message.at.toLong()), time(it.toLong())) }
                            ?: clockTime(message.at.toLong()),
                        style = MaterialTheme.typography.labelSmall,
                        // Sur la bulle envoyée, la couleur secondaire manquerait de contraste en mode sombre.
                        color = if (message.outgoing) colors.onSurface else colors.onSurfaceVariant,
                        modifier = Modifier.testTag("message-time"),
                    )
                }
                when (val c = message.content) {
                    is Content.Text -> TimedText(c.text, Modifier.align(Alignment.End), time)
                    is Content.EphemeralTimer -> Text(
                        if (c.seconds == 0u) stringResource(R.string.conversation_ephemeral_disabled)
                        else stringResource(R.string.conversation_ephemeral_set, duration(c.seconds.toLong())),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    is Content.Attachment -> {
                        if (c.viewOnce) {
                            OnceView(c, message.outgoing, opened, playing, { model.openOnce(message.id) }) { model.closeImage(message.id) }
                        } else {
                            val seconds = if (c.kind == AttachmentType.VOICE) remember(message.id) { model.voiceSeconds(c.data) } else null
                            AttachmentView(c, opened, seconds, playing, { menu = hasMenu }, { model.playVoice(message.id) }, { model.openImage(message.id) }, onSave)
                        }
                        if (slowMedia && message.outgoing) {
                            Text(stringResource(R.string.groups_media_slow), style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("group-media-slow"))
                        }
                    }
                }
                if (message.content !is Content.Text) Box(Modifier.align(Alignment.End)) { time() }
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
                    if (text != null && onEdit != null) {
                        DropdownMenuItem(text = { Text(stringResource(R.string.conversation_edit)) }, onClick = { menu = false; onEdit(text) })
                    }
                    if (onDelete != null) {
                        DropdownMenuItem(text = { Text(stringResource(R.string.conversation_delete_for_everyone)) }, onClick = { menu = false; onDelete() })
                    }
                }
            }
        }
    }
}

/** Texte d'un message, puis son heure : au bout de la dernière ligne si elle y tient, sinon dessous, à droite. */
@Composable
private fun TimedText(text: String, modifier: Modifier, time: @Composable () -> Unit) {
    // Rempli pendant la mesure du texte, lu juste après dans la même mesure : pas un état Compose.
    val lines = remember { arrayOfNulls<TextLayoutResult>(1) }
    Layout(
        content = {
            Text(text, Modifier.testTag("message-text"), color = MaterialTheme.colorScheme.onSurface, onTextLayout = { lines[0] = it })
            time()
        },
        modifier = modifier,
    ) { parts, limits ->
        val loose = limits.copy(minWidth = 0, minHeight = 0)
        val body = parts[0].measure(loose)
        val hour = parts[1].measure(loose)
        val last = lines[0]?.takeIf { it.lineCount > 0 }
        val gap = 8.dp.roundToPx()
        // Texte de droite à gauche : la place libre est de l'autre côté, l'heure va dessous.
        val fits = last != null && last.getParagraphDirection(maxOf(0, last.layoutInput.text.length - 1)) == ResolvedTextDirection.Ltr
        val beside = if (fits) ceil(last.getLineRight(last.lineCount - 1)).toInt() + gap + hour.width else Int.MAX_VALUE
        val inline = beside <= limits.maxWidth
        val width = maxOf(limits.minWidth, body.width, if (inline) beside else hour.width)
        val height = if (inline) maxOf(body.height, hour.height) else body.height + hour.height + 4.dp.roundToPx()
        layout(width, height) {
            body.placeRelative(0, 0)
            hour.placeRelative(width - hour.width, height - hour.height)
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
    val colors = MaterialTheme.colorScheme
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
            .background(colors.primaryContainer, RoundedCornerShape(8.dp))
            .padding(horizontal = 10.dp, vertical = 6.dp)
            .testTag("quote"),
    ) {
        if (author != null) Text(author, color = colors.primary, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
        Text(what, color = colors.onPrimaryContainer, style = MaterialTheme.typography.bodySmall)
    }
}

/** Ligne au-dessus de la saisie, avec de quoi l'annuler. */
@Composable
private fun ComposerNote(text: String, tag: String, cancelTag: String = "$tag-cancel", textTag: String = "$tag-text", onCancel: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.primaryContainer).padding(start = 16.dp).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text,
            Modifier.weight(1f).testTag(textTag),
            color = MaterialTheme.colorScheme.onPrimaryContainer,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall,
        )
        ActionIcon(AppIcons.Close, stringResource(R.string.common_cancel), cancelTag, onClick = onCancel)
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
    ComposerNote(stringResource(R.string.conversation_replying, what), "reply-bar", "reply-cancel", "reply-text", onCancel)
}

/**
 * Contenu d'une bulle que l'on touche pour l'ouvrir : icône et texte, au moins 48 dp de haut. L'appui long va
 * au menu du message : il ne doit jamais ouvrir le contenu (une vue unique serait perdue).
 */
@Composable
private fun OpenRow(icon: ImageVector, text: String, tag: String, onMenu: () -> Unit, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.heightIn(min = TOUCH).combinedClickable(onLongClick = onMenu, onClick = onClick).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RoundIcon(icon, 40)
        Text(text, Modifier.padding(start = 10.dp), color = colors.onSurface)
    }
}

/** Photo reçue, pas encore ouverte : une carte à toucher. L'appui long va au menu, comme pour [OpenRow]. */
@Composable
private fun PhotoCard(text: String, onMenu: () -> Unit, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier
            .width(240.dp)
            .heightIn(min = 140.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(colors.primaryContainer)
            .combinedClickable(onLongClick = onMenu, onClick = onClick)
            .testTag("image-open")
            .padding(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterVertically),
    ) {
        Icon(AppIcons.Photo, contentDescription = null, tint = colors.primary, modifier = Modifier.size(32.dp))
        Text(text, color = colors.primary, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center)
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
    seconds: Int?,
    playing: Boolean,
    onMenu: () -> Unit,
    onPlay: () -> Unit,
    onOpen: () -> Unit,
    onSave: (ByteArray) -> Unit,
) {
    when (c.kind) {
        AttachmentType.IMAGE ->
            if (opened != null) {
                Image(
                    opened.asImageBitmap(),
                    contentDescription = stringResource(R.string.conversation_photo),
                    modifier = Modifier.width(240.dp).testTag("image-opened"),
                )
            } else {
                PhotoCard(stringResource(R.string.conversation_photo_open, c.data.size / 1024 + 1), onMenu, onOpen)
            }
        AttachmentType.VOICE -> {
            // Message vocal : rien n'est décodé avant l'appui ; pas d'enregistrement dans un fichier (le
            // conteneur n'est lisible que par l'application).
            if (seconds == null) {
                Text(stringResource(R.string.conversation_voice_unreadable), Modifier.testTag("voice-unreadable"))
            } else {
                OpenRow(
                    if (playing) AppIcons.Stop else AppIcons.Play,
                    if (playing) stringResource(R.string.conversation_voice_stop) else stringResource(R.string.conversation_voice_play, seconds),
                    "voice-play",
                    onMenu,
                    onPlay,
                )
            }
            return
        }
        AttachmentType.FILE -> Row(verticalAlignment = Alignment.CenterVertically) {
            RoundIcon(AppIcons.File, 40)
            Text(stringResource(R.string.conversation_file, c.name ?: c.mime, c.data.size / 1024 + 1), Modifier.padding(start = 10.dp))
        }
    }
    TextButton(onClick = { onSave(c.data) }, Modifier.heightIn(min = TOUCH)) { Text(stringResource(R.string.common_save)) }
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
                modifier = Modifier.width(240.dp).testTag("image-opened"),
            )
            TextButton(onClick = onClose, modifier = Modifier.heightIn(min = TOUCH).testTag("once-close")) { Text(stringResource(R.string.conversation_once_close)) }
        }
        playing -> Text(stringResource(R.string.conversation_once_playing, what), Modifier.testTag("once-playing"))
        c.opened -> Text(stringResource(R.string.conversation_once_opened, what), Modifier.testTag("once-opened"))
        else -> OpenRow(AppIcons.Once, stringResource(R.string.conversation_once_open, what), "once-open", onMenu = {}, onClick = onOpen)
    }
}

/** Rappel tant que la vue unique est demandée pour le prochain envoi. */
@Composable
private fun ViewOnceNotice(model: AppModel) {
    if (!model.viewOnce) return
    Text(
        stringResource(R.string.conversation_view_once_notice),
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag("view-once-on"),
    )
}

/**
 * Saisie : champ incognito avec le trombone dedans, à droite, puis micro ou « Envoyer ». Le micro laisse la place à « Envoyer » dès
 * qu'un texte est écrit ; sans vocaux (réglage ou téléphone), « Envoyer » est toujours là.
 */
@Composable
private fun Composer(
    model: AppModel,
    input: FieldHandle,
    hint: String,
    fieldTag: String,
    sendTag: String,
    attachLabel: String,
    attachTag: String,
    onAttach: () -> Unit,
    mayRecord: Boolean,
    onSend: (String) -> Unit,
) {
    // Seulement « vide ou non » : le texte lui-même reste dans le champ natif.
    var written by remember { mutableStateOf(false) }
    var attaching by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 6.dp), verticalAlignment = Alignment.Bottom) {
        Box(Modifier.weight(1f).testTag("composer-field"), contentAlignment = Alignment.BottomEnd) {
            IncognitoField(input, hint, fieldTag, multiLine = true, roomEnd = 36.dp) { written = it.isNotBlank() }
            Box {
                ActionIcon(AppIcons.Attach, stringResource(R.string.conversation_attach_menu), "attach", enabled = !model.recording) { attaching = true }
                DropdownMenu(expanded = attaching, onDismissRequest = { attaching = false }) {
                    DropdownMenuItem(
                        text = { Text(attachLabel) },
                        leadingIcon = { Icon(AppIcons.File, contentDescription = null) },
                        onClick = { attaching = false; onAttach() },
                        modifier = Modifier.testTag(attachTag),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(if (model.viewOnce) R.string.conversation_view_once_yes else R.string.conversation_view_once_no)) },
                        leadingIcon = { Icon(AppIcons.Once, contentDescription = null) },
                        onClick = { attaching = false; model.toggleViewOnce() },
                        modifier = Modifier.testTag("view-once-toggle"),
                    )
                }
            }
        }
        Box(Modifier.padding(start = 6.dp)) {
            if (model.canRecord && mayRecord && !written) {
                RecordButton(model)
            } else {
                ActionIcon(
                    AppIcons.Send,
                    stringResource(R.string.common_send),
                    sendTag,
                    enabled = !model.busy && !model.recording,
                    filled = true,
                ) { onSend(input.takeText()) }
            }
        }
    }
}

/** Bouton d'enregistrement d'un vocal. */
@Composable
private fun RecordButton(model: AppModel) {
    val context = LocalContext.current
    val microphone = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) model.startRecording() else model.microphoneRefused()
    }
    if (model.recording) return
    ActionIcon(AppIcons.Mic, stringResource(R.string.conversation_record), "voice-record", enabled = !model.busy, filled = true) {
        // Le microphone n'est demandé qu'ici, au moment d'enregistrer.
        if (MicrophonePermission.granted(context)) model.startRecording() else microphone.launch(MicrophonePermission.NAME)
    }
}

/** Enregistrement en cours : rien d'autre que l'arrêt, l'abandon et l'avertissement. */
@Composable
private fun RecordingBar(model: AppModel, group: Boolean, onFinish: (Boolean) -> Unit) {
    if (!model.recording) return
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxWidth().background(colors.primaryContainer).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(stringResource(R.string.conversation_recording), color = colors.error, fontWeight = FontWeight.Bold)
        Text(
            stringResource(R.string.conversation_voice_warning),
            style = MaterialTheme.typography.bodySmall,
            color = colors.onPrimaryContainer,
            modifier = Modifier.testTag("voice-warning"),
        )
        if (group) {
            Text(
                stringResource(R.string.groups_voice_limit, AppModel.GROUP_VOICE_MS / 1000),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onPrimaryContainer,
                modifier = Modifier.testTag("voice-limit"),
            )
        }
        MainButton(stringResource(R.string.common_send), "voice-send") { onFinish(true) }
        SideButton(stringResource(R.string.conversation_discard), "voice-cancel") { onFinish(false) }
    }
}
