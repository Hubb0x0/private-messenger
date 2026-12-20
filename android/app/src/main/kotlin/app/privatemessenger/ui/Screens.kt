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
import androidx.compose.foundation.isSystemInDarkTheme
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.privatemessenger.AppModel
import app.privatemessenger.MicrophonePermission
import app.privatemessenger.QrPolicy
import app.privatemessenger.POW_RUNS
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.Screen
import app.privatemessenger.SecurityPatch
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.CourierMode
import uniffi.pm_ffi.CoverWakes
import uniffi.pm_ffi.QueueExpiry

/** Racine de l'interface. */
@Composable
fun App(model: AppModel) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding()) {
                BackHandler(enabled = model.unlocked && model.screen != Screen.Contacts) { model.back() }
                if (model.busy) LinearProgressIndicator(Modifier.fillMaxWidth().testTag("busy"))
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
            .testTag(if (error) "error" else "notice"),
    )
}

@Composable
private fun Header(title: String, onBack: (() -> Unit)? = null, actions: @Composable () -> Unit = {}) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) TextButton(onClick = onBack) { Text("‹ Retour") }
        Text(
            title,
            style = MaterialTheme.typography.titleLarge,
            modifier = Modifier.weight(1f).padding(horizontal = 8.dp),
        )
        actions()
    }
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
        Text("Messagerie privée", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Aucun numéro, aucun e-mail : votre identité est créée sur cet appareil. " +
                "Choisissez une phrase de passe ; elle ne peut pas être récupérée si vous l'oubliez.",
        )
        ThreatBanner(model)
        IncognitoField(pass, "Phrase de passe (12 caractères au moins)", "passphrase", password = true)
        IncognitoField(confirm, "Confirmez la phrase de passe", "confirm", password = true)
        IncognitoField(relay, "Relais (adresse .onion:port)", "relay")
        Button(
            onClick = { model.createAccount(pass.takeSecret(), confirm.takeSecret(), relay.text()) },
            enabled = !model.busy,
            modifier = Modifier.testTag("create"),
        ) { Text("Créer mon identité") }
    }
}

@Composable
private fun UnlockScreen(model: AppModel) {
    val pass = remember { FieldHandle() }
    Page {
        Text("Application verrouillée", style = MaterialTheme.typography.headlineSmall)
        ThreatBanner(model)
        IncognitoField(pass, "Phrase de passe", "passphrase", password = true)
        Button(
            onClick = { model.unlock(pass.takeSecret()) },
            enabled = !model.busy,
            modifier = Modifier.testTag("unlock"),
        ) { Text("Déverrouiller") }
    }
}

// --- Contacts ---

@Composable
private fun ContactsScreen(model: AppModel) {
    Column(Modifier.fillMaxSize()) {
        Header("Contacts") {
            TextButton(onClick = { model.pollNow() }, Modifier.testTag("poll")) { Text("Relever") }
            TextButton(onClick = { model.show(Screen.Groups) }, Modifier.testTag("groups")) { Text("Groupes") }
            TextButton(onClick = { model.show(Screen.Settings) }, Modifier.testTag("settings")) { Text("Réglages") }
            TextButton(onClick = { model.lock() }, Modifier.testTag("lock")) { Text("Verrouiller") }
        }
        if (SecurityPatch.tooOld(Build.VERSION.SECURITY_PATCH, LocalDate.now())) {
            Text(
                "Le correctif de sécurité du système date de plus de ${SecurityPatch.MAX_AGE_DAYS} jours. " +
                    "Mettez l'appareil à jour (GrapheneOS recommandé).",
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
                null -> "Facteur : démarrage…"
                true -> "Facteur : actif (dépôts et relèves par Tor)"
                false -> "Facteur : injoignable"
            },
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
        Row(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { model.invite() }, enabled = !model.busy, modifier = Modifier.testTag("invite")) {
                Text("Inviter")
            }
            OutlinedButton(onClick = { model.show(Screen.Accept) }, modifier = Modifier.testTag("accept")) {
                Text("Accepter une invitation")
            }
        }
        if (model.pending > 0) {
            Text(
                "Invitations en attente de réponse : ${model.pending}",
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.contacts, key = { it.id }) { contact ->
                ContactRow(contact) { model.show(Screen.Conversation(contact.id)) }
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun ContactRow(contact: ContactView, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(16.dp).testTag("contact-${contact.name}")) {
        Text(contact.name, fontWeight = FontWeight.Bold)
        val states = buildList {
            if (!contact.connected) add("en attente")
            if (contact.identityChanged) add("⚠ clé changée") else if (contact.verified) add("vérifié") else add("non vérifié")
            if (contact.ephemeralSecs > 0u) add("éphémère ${duration(contact.ephemeralSecs.toLong())}")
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
        Header("Invitation", onBack = { model.back() })
        Page {
            Text(
                "Faites scanner ce QR code en personne, ou transmettez le lien par un canal de confiance. " +
                    "Il ne sert qu'une fois et expire dans 7 jours.",
            )
            QrImage(link.toByteArray(Charsets.ISO_8859_1))
            Text(link, fontFamily = FontFamily.Monospace, modifier = Modifier.testTag("invite-link"))
            CopyButton(link)
            if (fingerprint.isNotEmpty()) {
                Text("Votre empreinte (votre contact doit voir la même avant d'accepter) :")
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
    }, modifier = Modifier.testTag("copy-link")) { Text("Copier le lien") }
}

@Composable
private fun AcceptScreen(model: AppModel) {
    val name = remember { FieldHandle() }
    val link = remember { FieldHandle() }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header("Accepter une invitation", onBack = { model.back() })
        Page {
            IncognitoField(name, "Nom du contact (sur cet appareil seulement)", "contact-name")
            IncognitoField(link, "Lien d'invitation", "invite-input")
            if (scanning) {
                QrScanner(expected = QrPolicy.Kind.INVITATION, onResult = {
                    scanning = false
                    model.reviewInvitation(String(it, Charsets.ISO_8859_1), name.text())
                })
            } else {
                OutlinedButton(onClick = { scanning = true }) { Text("Scanner le QR code") }
            }
            Button(
                onClick = { model.reviewInvitation(link.text(), name.text()) },
                enabled = !model.busy,
                modifier = Modifier.testTag("accept-review"),
            ) { Text("Continuer") }
        }
    }
}

@Composable
private fun ConfirmInvitationScreen(model: AppModel, s: Screen.ConfirmInvitation) {
    Column(Modifier.fillMaxSize()) {
        Header("Confirmer le contact", onBack = { model.back() })
        Page {
            Text(
                "Avant d'accepter, comparez cette empreinte avec celle affichée sur le téléphone de " +
                    "${s.name}. Si elles diffèrent, n'acceptez pas.",
            )
            Text("Empreinte de la clé du contact :")
            Text(
                s.fingerprint,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag("confirm-fingerprint"),
            )
            Text("Relais du contact : ${s.relay}", modifier = Modifier.testTag("confirm-relay"))
            Button(
                onClick = { model.confirmInvitation(s) },
                enabled = !model.busy,
                modifier = Modifier.testTag("accept-confirm"),
            ) { Text("Accepter") }
            OutlinedButton(onClick = { model.back() }, modifier = Modifier.testTag("accept-cancel")) {
                Text("Annuler")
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
    var menu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf<ByteArray?>(null) }
    val context = LocalContext.current
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val data = resolver.openInputStream(uri)?.use { it.readNBytesCompat(AppModel.MAX_IMAGE_SOURCE_BYTES + 1) }
        if (data != null) model.sendAttachment(contactId, mime, uri.lastPathSegment?.substringAfterLast('/'), data)
    }
    val microphone = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) model.startRecording() else model.microphoneRefused()
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val data = saving
        saving = null
        if (uri != null && data != null) {
            context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
        }
    }
    Column(Modifier.fillMaxSize()) {
        Header(contact?.name ?: "Conversation", onBack = { model.back() }) {
            TextButton(onClick = { model.show(Screen.Safety(contactId)) }, Modifier.testTag("safety")) { Text("Sécurité") }
            Box {
                TextButton(onClick = { menu = true }, Modifier.testTag("menu")) { Text("⋮") }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    EPHEMERAL_CHOICES.forEach { secs ->
                        DropdownMenuItem(
                            text = { Text(if (secs == 0L) "Messages éphémères : non" else "Éphémères : ${duration(secs)}") },
                            onClick = {
                                menu = false
                                model.setEphemeral(contactId, secs.toUInt())
                            },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(if (model.viewOnce) "Vue unique : oui" else "Vue unique : non") },
                        onClick = {
                            menu = false
                            model.toggleViewOnce()
                        },
                        modifier = Modifier.testTag("view-once-toggle"),
                    )
                    DropdownMenuItem(text = { Text("Joindre un fichier") }, onClick = {
                        menu = false
                        pick.launch(arrayOf("*/*"))
                    })
                    DropdownMenuItem(text = { Text("Renommer") }, onClick = { menu = false; renaming = true })
                    DropdownMenuItem(
                        text = { Text("Autoriser à m'ajouter à un groupe") },
                        onClick = { menu = false; sharing = true },
                        modifier = Modifier.testTag("share-group-key"),
                    )
                    DropdownMenuItem(text = { Text("Repousser l'expiration") }, onClick = {
                        menu = false
                        model.postponeExpiry(contactId)
                    })
                    DropdownMenuItem(text = { Text("Supprimer le contact") }, onClick = { menu = false; deleting = true })
                }
            }
        }
        if (contact?.identityChanged == true) {
            Text(
                "La clé de ce contact a changé. Les envois sont bloqués : comparez le numéro de sécurité.",
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp).clickable { model.show(Screen.Safety(contactId)) },
            )
        } else if (contact != null && !contact.connected) {
            Text("En attente de la réponse du contact.", modifier = Modifier.padding(horizontal = 16.dp))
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
                        editing = message.id
                        input.set(text)
                    },
                    onDelete = { model.deleteForEveryone(contactId, message.id) },
                    onSave = { data ->
                        saving = data
                        save.launch((message.content as? Content.Attachment)?.name ?: "piece-jointe")
                    },
                )
            }
        }
        if (editing != null) {
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Modification d'un message", Modifier.weight(1f))
                TextButton(onClick = { editing = null; input.clear() }) { Text("Annuler") }
            }
        }
        if (model.viewOnce) {
            Text(
                "Vue unique : la prochaine photo ou le prochain message vocal ne pourra être ouvert " +
                    "qu'une fois. Cela n'empêche pas votre contact de photographier son écran.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp).testTag("view-once-on"),
            )
        }
        if (model.recording) {
            // Enregistrement : rien d'autre à l'écran que l'arrêt, l'abandon et l'avertissement.
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                Text(
                    "Votre voix et les bruits autour de vous peuvent permettre de reconnaître une " +
                        "personne ou un lieu.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.testTag("voice-warning"),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("● Enregistrement…", Modifier.weight(1f))
                    TextButton(
                        onClick = { model.finishRecording(contactId, send = false) },
                        modifier = Modifier.testTag("voice-cancel"),
                    ) { Text("Abandonner") }
                    Button(
                        onClick = { model.finishRecording(contactId, send = true) },
                        modifier = Modifier.testTag("voice-send"),
                    ) { Text("Envoyer") }
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { IncognitoField(input, "Message", "message-input", multiLine = true) }
            if (model.canRecord && !model.recording && editing == null) {
                TextButton(
                    onClick = {
                        // Le microphone n'est demandé qu'ici, au moment d'enregistrer.
                        if (MicrophonePermission.granted(context)) model.startRecording()
                        else microphone.launch(MicrophonePermission.NAME)
                    },
                    enabled = !model.busy,
                    modifier = Modifier.testTag("voice-record"),
                ) { Text("🎤") }
            }
            Button(
                onClick = {
                    val target = editing
                    val text = input.takeText()
                    if (target != null) model.edit(contactId, target, text) else model.send(contactId, text)
                    editing = null
                },
                enabled = !model.busy && !model.recording,
                modifier = Modifier.padding(start = 8.dp).testTag("send"),
            ) { Text("Envoyer") }
        }
    }
    if (renaming) {
        val name = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { renaming = false },
            title = { Text("Renommer") },
            text = { IncognitoField(name, "Nom", "rename-input", initial = contact?.name.orEmpty()) },
            confirmButton = {
                TextButton(onClick = { model.rename(contactId, name.takeText()); renaming = false }) { Text("Enregistrer") }
            },
            dismissButton = { TextButton(onClick = { renaming = false }) { Text("Annuler") } },
        )
    }
    if (sharing) {
        val alias = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { sharing = false },
            title = { Text("Autoriser ce contact à vous ajouter à un groupe ?") },
            text = {
                Column {
                    Text(
                        "Il pourra vous ajouter à un groupe qu'il administre. Les membres du groupe verront " +
                            "le nom ci-dessous et sauront que vous en faites partie.",
                    )
                    IncognitoField(alias, "Votre nom dans le groupe", "group-alias", initial = model.settings.groupAlias)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { model.shareGroupKey(contactId, alias.takeText()); sharing = false },
                    modifier = Modifier.testTag("share-group-key-confirm"),
                ) { Text("Autoriser") }
            },
            dismissButton = { TextButton(onClick = { sharing = false }) { Text("Annuler") } },
        )
    }
    if (deleting) {
        AlertDialog(
            onDismissRequest = { deleting = false },
            title = { Text("Supprimer le contact ?") },
            text = { Text("La conversation, les clés et les files de ce contact seront détruites.") },
            confirmButton = {
                TextButton(onClick = { deleting = false; model.deleteContact(contactId) }, Modifier.testTag("delete-confirm")) {
                    Text("Supprimer")
                }
            },
            dismissButton = { TextButton(onClick = { deleting = false }) { Text("Annuler") } },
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
                    .pointerInput(message.id) { detectTapGestures(onLongPress = { menu = message.outgoing }) }
                    .padding(10.dp)
                    .testTag("message"),
            ) {
                when (val c = message.content) {
                    is Content.Text -> Text(c.text)
                    is Content.EphemeralTimer -> Text(
                        if (c.seconds == 0u) "Messages éphémères désactivés"
                        else "Messages éphémères : ${duration(c.seconds.toLong())}",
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
                    time(message.at.toLong()) + (message.expiresAt?.let { " · s'efface à " + time(it.toLong()) } ?: ""),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                )
            }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                val text = (message.content as? Content.Text)?.text
                if (text != null) {
                    DropdownMenuItem(text = { Text("Modifier") }, onClick = { menu = false; onEdit(text) })
                }
                DropdownMenuItem(text = { Text("Supprimer pour tous") }, onClick = { menu = false; onDelete() })
            }
        }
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
                contentDescription = "Photo",
                modifier = Modifier.width(220.dp).testTag("image-opened"),
            )
        } else {
            TextButton(onClick = onOpen, modifier = Modifier.testTag("image-open")) {
                Text("🖼 Photo (${c.data.size / 1024 + 1} Kio) — toucher pour afficher")
            }
        }
    } else if (c.kind == AttachmentType.VOICE) {
        // Message vocal : rien n'est décodé avant l'appui ; pas d'enregistrement dans un fichier (le
        // conteneur n'est lisible que par l'application).
        val seconds = voice.seconds
        if (seconds == null) {
            Text("🎤 Message vocal illisible", Modifier.testTag("voice-unreadable"))
        } else {
            TextButton(onClick = voice.onPlay, modifier = Modifier.testTag("voice-play")) {
                Text(if (voice.playing) "⏹ Arrêter" else "🎤 Message vocal (≈ $seconds s) — toucher pour écouter")
            }
        }
        return
    } else {
        Text("📎 ${c.name ?: c.mime} (${c.data.size / 1024 + 1} Kio)")
    }
    TextButton(onClick = { onSave(c.data) }) { Text("Enregistrer") }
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
    val what = if (c.kind == AttachmentType.VOICE) "Message vocal" else "Photo"
    when {
        outgoing -> Text("$what à vue unique — envoi sans copie", Modifier.testTag("once-sent"))
        opened != null -> {
            Image(
                opened.asImageBitmap(),
                contentDescription = "Photo",
                modifier = Modifier.width(220.dp).testTag("image-opened"),
            )
            TextButton(onClick = onClose, modifier = Modifier.testTag("once-close")) { Text("Fermer (définitif)") }
        }
        playing -> Text("$what à vue unique — écoute en cours", Modifier.testTag("once-playing"))
        c.opened -> Text("$what à vue unique — déjà ouvert", Modifier.testTag("once-opened"))
        else -> TextButton(onClick = onOpen, modifier = Modifier.testTag("once-open")) {
            Text("$what à vue unique — toucher pour ouvrir (une seule fois)")
        }
    }
}

/** Ce qu'il faut pour afficher un message vocal. */
private class VoiceView(val seconds: Int?, val playing: Boolean, val onPlay: () -> Unit)

// --- Groupes ---

/** Rappel affiché partout où l'on écrit dans un groupe, tant que les groupes envoient immédiatement. */
@Composable
private fun GroupsLessDiscreet() {
    Text(
        "Les groupes sont moins discrets que les conversations à deux : un message de groupe part tout " +
            "de suite, sans attendre le rythme du facteur. Le relais ne voit ni le contenu ni la liste " +
            "des membres, mais il voit à quels moments un membre écrit.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag("groups-less-discreet"),
    )
}

@Composable
private fun GroupsScreen(model: AppModel) {
    var creating by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header("Groupes", onBack = { model.back() })
        GroupsLessDiscreet()
        Row(Modifier.padding(16.dp)) {
            Button(onClick = { creating = true }, enabled = !model.busy, modifier = Modifier.testTag("group-create")) {
                Text("Créer un groupe")
            }
        }
        if (model.groups.isEmpty()) {
            Text(
                "Aucun groupe. Pour être ajouté à celui d'un contact, autorisez-le depuis votre " +
                    "conversation avec lui (menu ⋮).",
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
            title = { Text("Créer un groupe") },
            text = {
                Column {
                    IncognitoField(name, "Nom du groupe (visible de vous seul)", "group-name")
                    IncognitoField(
                        alias,
                        "Votre nom dans le groupe (visible des membres)",
                        "group-alias",
                        initial = model.settings.groupAlias,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { model.createGroup(name.takeText(), alias.takeText()); creating = false },
                    modifier = Modifier.testTag("group-create-confirm"),
                ) { Text("Créer") }
            },
            dismissButton = { TextButton(onClick = { creating = false }) { Text("Annuler") } },
        )
    }
}

@Composable
private fun GroupScreen(model: AppModel, groupId: String) {
    val group = model.groups.firstOrNull { it.id == groupId }
    val admin = model.groupMembers.any { it.me && it.admin }
    val input = remember { FieldHandle() }
    var menu by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var leaving by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header(group?.name ?: "Groupe", onBack = { model.back() }) {
            Box {
                TextButton(onClick = { menu = true }, Modifier.testTag("group-menu")) { Text("⋮") }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text("Renommer (sur cet appareil)") },
                        onClick = { menu = false; renaming = true },
                        modifier = Modifier.testTag("group-rename"),
                    )
                    DropdownMenuItem(
                        text = { Text("Quitter le groupe") },
                        onClick = { menu = false; leaving = true },
                        modifier = Modifier.testTag("group-leave"),
                    )
                }
            }
        }
        GroupsLessDiscreet()
        val listState = rememberLazyListState()
        LaunchedEffect(model.groupHistory.size) {
            val last = model.groupMembers.size + model.groupCandidates.size + model.groupHistory.size + 1
            if (model.groupHistory.isNotEmpty()) listState.scrollToItem(last)
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listState) {
            item {
                Text(
                    "Membres (noms choisis par eux, non vérifiés)",
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            items(model.groupMembers, key = { "m" + it.index }) { member ->
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        member.name + (if (member.admin) " · administrateur" else "") + (if (member.me) " · vous" else ""),
                        modifier = Modifier.weight(1f).testTag("member"),
                    )
                    if (admin && !member.me) {
                        TextButton(
                            onClick = { model.removeGroupMember(groupId, member.index) },
                            enabled = !model.busy,
                            modifier = Modifier.testTag("member-remove-${member.index}"),
                        ) { Text("Retirer") }
                    }
                }
            }
            if (admin) {
                items(model.groupCandidates, key = { "c$it" }) { contactId ->
                    val name = model.contacts.firstOrNull { it.id == contactId }?.name ?: "Contact"
                    TextButton(
                        onClick = { model.addGroupMember(groupId, contactId) },
                        enabled = !model.busy,
                        modifier = Modifier.padding(horizontal = 8.dp).testTag("member-add-$contactId"),
                    ) { Text("Ajouter $name") }
                }
                item {
                    Text(
                        "Pour ajouter quelqu'un, il doit d'abord vous y autoriser depuis sa conversation " +
                            "avec vous (menu ⋮, « Autoriser à m'ajouter à un groupe »).",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp),
                    )
                }
            } else {
                item {
                    Text(
                        "Seul l'administrateur ajoute ou retire des membres.",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp),
                    )
                }
            }
            item { HorizontalDivider(Modifier.padding(vertical = 4.dp)) }
            items(model.groupHistory, key = { it.message.id }) { entry ->
                val text = (entry.message.content as? Content.Text)?.text ?: return@items
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag("group-message")) {
                    Text(
                        (if (entry.message.outgoing) "Vous" else entry.sender.ifEmpty { "Membre" }) +
                            " · " + time(entry.message.at.toLong()),
                        style = MaterialTheme.typography.labelSmall,
                    )
                    Text(text)
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { IncognitoField(input, "Message au groupe", "group-input", multiLine = true) }
            Button(
                onClick = { model.sendGroup(groupId, input.takeText()) },
                enabled = !model.busy,
                modifier = Modifier.testTag("group-send"),
            ) { Text("Envoyer") }
        }
    }
    if (renaming) {
        val name = remember { FieldHandle() }
        AlertDialog(
            onDismissRequest = { renaming = false },
            title = { Text("Renommer le groupe") },
            text = { IncognitoField(name, "Nom (visible de vous seul)", "group-rename-input", initial = group?.name.orEmpty()) },
            confirmButton = {
                TextButton(
                    onClick = { model.renameGroup(groupId, name.takeText()); renaming = false },
                    modifier = Modifier.testTag("group-rename-confirm"),
                ) { Text("Enregistrer") }
            },
            dismissButton = { TextButton(onClick = { renaming = false }) { Text("Annuler") } },
        )
    }
    if (leaving) {
        AlertDialog(
            onDismissRequest = { leaving = false },
            title = { Text("Quitter le groupe ?") },
            text = {
                Text(
                    "Les messages et les clés de ce groupe seront effacés de cet appareil. Les autres " +
                        "membres ne sont pas prévenus : demandez à l'administrateur de vous retirer.",
                )
            },
            confirmButton = {
                TextButton(onClick = { leaving = false; model.leaveGroup(groupId) }, Modifier.testTag("group-leave-confirm")) {
                    Text("Quitter")
                }
            },
            dismissButton = { TextButton(onClick = { leaving = false }) { Text("Annuler") } },
        )
    }
}

// --- Vérification ---

@Composable
private fun SafetyScreen(model: AppModel, contactId: String) {
    val contact = model.contacts.firstOrNull { it.id == contactId }
    var scanning by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Header("Numéro de sécurité", onBack = { model.back() })
        Page {
            Text(
                "Comparez ces chiffres avec ceux affichés chez ${contact?.name ?: "le contact"}, " +
                    "en personne ou par un autre canal, ou scannez son QR code.",
            )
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
                    contact?.identityChanged == true -> "⚠ La clé a changé depuis la dernière vérification."
                    contact?.verified == true -> "Vérifié."
                    else -> "Non vérifié."
                },
            )
            val pendingQr = model.pendingVerification
            if (pendingQr != null) {
                Text("QR de vérification lu. Le comparer avec la clé de ${contact?.name ?: "ce contact"} ?")
                Button(onClick = { model.verifyScanned(contactId, pendingQr) }, modifier = Modifier.testTag("verify-confirm")) {
                    Text("Comparer")
                }
                OutlinedButton(onClick = { model.cancelVerification() }) { Text("Annuler") }
            } else if (scanning) {
                QrScanner(expected = QrPolicy.Kind.VERIFICATION, onResult = {
                    scanning = false
                    model.scannedVerification(it)
                })
            } else {
                OutlinedButton(onClick = { scanning = true }) { Text("Scanner le QR du contact") }
            }
            if (contact?.identityChanged == true) {
                Button(onClick = { model.acceptIdentityChange(contactId) }, modifier = Modifier.testTag("accept-key")) {
                    Text("J'ai vérifié : accepter la nouvelle clé")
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
        Header("Réglages", onBack = { model.back() })
        Page {
            Text("Relais des nouvelles invitations", fontWeight = FontWeight.Bold)
            IncognitoField(relay, "Adresse .onion:port", "relay-setting", initial = s.relay)
            OutlinedButton(onClick = { model.setRelay(relay.text()) }) { Text("Enregistrer le relais") }

            Text("Vos relais", fontWeight = FontWeight.Bold)
            Text(
                "Les deux sens de chaque conversation, et les nouvelles files, sont placés sur des relais " +
                    "différents quand vous en avez plusieurs.",
                style = MaterialTheme.typography.bodySmall,
            )
            s.relays.forEachIndexed { i, r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(r, Modifier.weight(1f).testTag("relay-$i"), style = MaterialTheme.typography.bodySmall)
                    if (r != s.relay) {
                        TextButton(onClick = { model.removeRelay(r) }, Modifier.testTag("relay-remove-$i")) {
                            Text("Retirer")
                        }
                    }
                }
            }
            val extra = remember { FieldHandle() }
            IncognitoField(extra, "Autre relais (.onion:port)", "relay-add", initial = "")
            OutlinedButton(onClick = { model.addRelay(extra.text()) }, Modifier.testTag("relay-add-button")) {
                Text("Ajouter le relais")
            }
            if (s.relayWarning) {
                Text(
                    RELAY_WARNING,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.testTag("relay-warning"),
                )
            }

            Text("Verrouillage après passage en arrière-plan", fontWeight = FontWeight.Bold)
            AppModel.LOCK_CHOICES.forEach { secs ->
                Choice(if (secs == 0L) "Immédiat" else duration(secs), s.lockSecs == secs, "lock-$secs") {
                    model.setLockSecs(secs)
                }
            }
            Text(
                "L'application se verrouille aussi après 5 minutes sans interaction.",
                style = MaterialTheme.typography.bodySmall,
            )

            Text("Messages éphémères des nouvelles conversations", fontWeight = FontWeight.Bold)
            EPHEMERAL_CHOICES.forEach { secs ->
                Choice(
                    if (secs == 0L) "Désactivés" else duration(secs),
                    s.defaultEphemeral.toLong() == secs,
                    "default-ephemeral-$secs",
                ) { model.setDefaultEphemeral(secs.toUInt()) }
            }
            Text(
                "Appliqué à chaque nouveau contact. Si votre contact a aussi un réglage, la durée la plus " +
                    "courte l'emporte. Les conversations existantes ne changent pas.",
                style = MaterialTheme.typography.bodySmall,
            )

            Text("Expiration des contacts inactifs", fontWeight = FontWeight.Bold)
            INACTIVITY_CHOICES.forEach { days ->
                Choice(days?.let { "$it jours" } ?: "Désactivée", s.inactivityDays == days, "inactivity-${days ?: 0u}") {
                    model.setInactivityLimit(days)
                }
            }

            Text("Expiration de l'identité (files non relevées)", fontWeight = FontWeight.Bold)
            QueueExpiry.entries.forEach { e ->
                val label = when (e) {
                    QueueExpiry.RELAY -> "Limite du relais"
                    QueueExpiry.WEEK -> "7 jours"
                    QueueExpiry.MONTH -> "30 jours"
                }
                Choice(label, s.queueExpiry == e, "queue-${e.name}") { model.setQueueExpiry(e) }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Bruit de trafic", fontWeight = FontWeight.Bold)
                    Text(
                        "Messages factices à intervalles aléatoires : masque l'activité réelle, consomme plus de batterie.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = s.noise, onCheckedChange = { model.setNoise(it) }, modifier = Modifier.testTag("noise"))
            }
            Text("Rythme du facteur", fontWeight = FontWeight.Bold)
            Text(
                "${modeLabel(s.mode)}. Le facteur dépose et relève vos messages par Tor, même verrouillé, " +
                    "sans jamais pouvoir les lire.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("rhythm-state"),
            )
            OutlinedButton(onClick = { model.show(Screen.Rhythm(first = false)) }, Modifier.testTag("rhythm-open")) {
                Text("Rythme : explication, coût et réglage")
            }

            Text("Files de réception", fontWeight = FontWeight.Bold)
            Text(RENEW_EXPLANATION, style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { model.renewAllQueues() }, Modifier.testTag("renew-queues")) {
                Text("Renouveler toutes mes files")
            }
            Text("Renouvellement automatique des files (période moyenne)", fontWeight = FontWeight.Bold)
            ROTATION_CHOICES.forEach { days ->
                val label = when (days) {
                    null -> "Désactivé"
                    1u -> "Chaque jour (par défaut)"
                    else -> "$days jours"
                }
                Choice(label, s.rotationDays == days, "rotation-${days ?: 0u}") { model.setRotation(days) }
            }
            Text(ROTATION_EXPLANATION, style = MaterialTheme.typography.bodySmall)

            Text("Pauses leurres", fontWeight = FontWeight.Bold)
            AppModel.DECOY_CHOICES.forEach { n ->
                val label = if (n.toInt() == 0) "Désactivées (par défaut)" else "$n par jour et par file"
                Choice(label, s.decoyPauses == n, "decoys-$n") { model.setDecoyPauses(n) }
            }
            Text(
                DECOY_EXPLANATION,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("decoy-explanation"),
            )

            Text("Réveils UnifiedPush", fontWeight = FontWeight.Bold)
            Text(
                when {
                    s.wake -> "Activés (relais de réveil : ${s.wakeRelay})."
                    s.wakePending -> "Inscription en cours auprès du distributeur."
                    else -> "Désactivés (par défaut)."
                },
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("wake-state"),
            )
            OutlinedButton(onClick = { model.show(Screen.Wake) }, Modifier.testTag("wake-open")) {
                Text("Réveils : explication et réglage")
            }
            if (model.debugTools) {
                OutlinedButton(onClick = { model.openMeasures() }, Modifier.testTag("measures-open")) {
                    Text("Mesures (debug)")
                }
            }
            Text(
                "Les groupes et l'export de sauvegarde ne sont pas encore proposés dans l'application.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** Nom affiché d'un rythme. */
internal fun modeLabel(mode: CourierMode): String = when (mode) {
    CourierMode.DISCREET -> "Discret (par défaut)"
    CourierMode.BALANCED -> "Équilibré"
    CourierMode.FAST -> "Rapide"
}

/** Explication du facteur et de ses rythmes, avec leur coût (premier lancement et réglages). */
internal const val RHYTHM_EXPLANATION =
    "Le facteur est une partie séparée de l'application qui dépose et relève vos messages par Tor, même " +
        "téléphone verrouillé. Il ne peut rien lire : il n'a ni votre phrase de passe, ni vos clés. Pour " +
        "que l'heure de vos messages ne trahisse pas quand vous écrivez, il dépose à des moments " +
        "aléatoires et envoie un message factice, impossible à distinguer d'un vrai, quand vous n'avez " +
        "rien à envoyer.\n\n" +
        "Le prix : des données et de la batterie, pour chaque conversation, même sans message. Les " +
        "chiffres de batterie sont estimés (pas encore mesurés sur téléphone)."

/**
 * Description d'un rythme : délai, données et batterie (estimée). Les chiffres de données sont ceux
 * mesurés par `courier/tests/cost.rs` (facteur réel, tailles réelles des blocs, hors surcoût de Tor).
 */
internal fun modeCost(mode: CourierMode): String = when (mode) {
    CourierMode.DISCREET ->
        "Un dépôt toutes les 5 minutes en moyenne par conversation (délai d'envoi : 5 minutes en " +
            "moyenne), relève toutes les 2 min 30. Données : environ 23 Mio par jour et par conversation. " +
            "Batterie : estimée faible à moyenne."
    CourierMode.BALANCED ->
        "Un dépôt toutes les minutes en moyenne par conversation (délai d'envoi : 1 minute en moyenne), " +
            "relève toutes les 30 secondes. Données : environ 117 Mio par jour et par conversation. " +
            "Batterie : estimée moyenne à élevée."
    CourierMode.FAST ->
        "Attention, moins discret : envoi immédiat, sans message factice. Le relais voit à quels moments " +
            "vous écrivez ; s'il héberge aussi les files de votre contact, il peut relier vos deux files, " +
            "donc savoir que vous vous parlez (vérifié par simulation). De plus, quelqu'un qui observe " +
            "votre connexion (opérateur, Wi-Fi, fournisseur d'accès) voit le moment de chaque envoi, " +
            "sans savoir à qui ni ce qu'il contient. Relève " +
            "toutes les 30 secondes. Données : environ 94 Mio par jour et par conversation. Batterie : " +
            "estimée moyenne. Notification « Nouveau message possible » quand l'application est verrouillée."
}

/** Groupes, exemption de batterie et notifications : ce qui accompagne le choix du rythme. */
internal const val RHYTHM_NOTES =
    "Les groupes sont moins discrets que les conversations à deux : leurs messages partent " +
        "immédiatement, quel que soit le rythme.\n\n" +
        "En Discret et Équilibré, l'exemption d'optimisation de la batterie est obligatoire : sans elle, " +
        "Android endort le facteur écran éteint et vos messages ne partent plus. Aucune notification de " +
        "message n'est affichée tant que l'application est verrouillée (le facteur ne sait pas distinguer " +
        "un vrai message d'un factice).\n\n" +
        "Conseil : pour une conversation, des relais d'opérateurs différents dans chaque sens empêchent un " +
        "seul opérateur de voir les deux côtés."

/** Bouton « renouveler toutes mes files ». */
internal const val RENEW_EXPLANATION =
    "Après la saisie ou la perte du téléphone : de nouvelles files sont créées et annoncées, chiffrées, " +
        "à chaque contact, qui remplace aussi la file où vous lui écrivez. Les anciennes sont abandonnées " +
        "(détruites après 3 jours) : ce qu'un tiers aurait copié du facteur ne sert plus à rien. Vos " +
        "boîtes de groupe sont remplacées de la même façon."

@Composable
private fun RhythmScreen(model: AppModel, first: Boolean) {
    val s = model.settings
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    Column(Modifier.fillMaxSize()) {
        Header(if (first) "Bienvenue : le facteur" else "Rythme du facteur", onBack = { model.back() })
        Page {
            Text(RHYTHM_EXPLANATION, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("rhythm-explanation"))
            CourierMode.entries.forEach { m ->
                Choice(modeLabel(m), s.mode == m, "mode-${m.name}") {
                    if (m == CourierMode.FAST && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    }
                    model.setMode(m)
                }
                Text(modeCost(m), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 40.dp))
            }
            Text(RHYTHM_NOTES, style = MaterialTheme.typography.bodySmall)
            BatteryBanner(model)
            if (first) {
                Button(onClick = { model.show(Screen.Contacts) }, Modifier.testTag("rhythm-done")) { Text("Continuer") }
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
        Header("Mesures (debug)", onBack = { model.back() })
        Page {
            Text("Facteur (depuis son dernier démarrage)", fontWeight = FontWeight.Bold)
            Text(
                model.facteurStats?.let { facteurSummary(it) } ?: "Facteur injoignable.",
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.testTag("measures-facteur"),
            )
            OutlinedButton(onClick = { model.refreshFacteurStats() }, Modifier.testTag("measures-refresh")) {
                Text("Actualiser")
            }
            HorizontalDivider()
            Text("Preuve de travail ($POW_RUNS essais par difficulté)", fontWeight = FontWeight.Bold)
            Button(
                onClick = { model.measurePow() },
                enabled = !model.measuring,
                modifier = Modifier.testTag("measures-pow"),
            ) { Text(if (model.measuring) "Mesure en cours…" else "Mesurer 20, 21 et 22 bits") }
            if (model.measuring) LinearProgressIndicator(Modifier.fillMaxWidth())
            model.powResults.forEach { r ->
                Text(
                    "${r.bits} bits : moyenne ${r.meanMs} ms, maximum ${r.maxMs} ms",
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.testTag("measures-pow-${r.bits}"),
                )
            }
            Text(
                "Mesures en mémoire seulement : rien n'est écrit ni envoyé. Voir docs/DEVICE_TESTING.md.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** Résumé des créneaux du facteur : exécutés, attendus, écart maximal. */
internal fun facteurSummary(s: FacteurStats): String {
    val ratio = if (s.expectedSlots > 0) " (${s.slots * 100 / s.expectedSlots} %)" else ""
    return "Durée : ${s.elapsedMs / 60_000} min\n" +
        "Créneaux exécutés : ${s.slots}$ratio\n" +
        "Créneaux attendus : ${s.expectedSlots} (${s.expectedPerHour} par heure)\n" +
        "Écart maximal entre deux créneaux : ${s.maxGapMs / 1000} s"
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
    threats.keyboardWarning()?.let {
        Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("keyboard-warning"))
    }
    threats.accessibilityWarning()?.let {
        Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("accessibility-warning"))
    }
    if (model.unlocked) {
        TextButton(onClick = { model.acknowledgeThreats() }, Modifier.testTag("threat-ack")) {
            Text("J'ai compris, ne plus afficher")
        }
    }
}

@Composable
internal fun BatteryBanner(model: AppModel) {
    if (model.settings.mode == CourierMode.FAST || model.batteryExempt) return
    Text(
        "Exemption d'optimisation de la batterie requise : sans elle, le facteur s'arrête écran éteint.",
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.testTag("battery-required"),
    )
    Button(onClick = { model.requestBatteryExemption() }, Modifier.testTag("battery-request")) {
        Text("Accorder l'exemption")
    }
}

/** Texte de l'écran d'activation des réveils : ce qu'ils révèlent et ce qu'ils ne révèlent pas. */
internal const val WAKE_EXPLANATION =
    "Sans réveils, le facteur relève vos messages à son rythme, par Tor (toutes les 2 min 30 en " +
        "moyenne en Discret, toutes les 30 secondes en Équilibré et Rapide).\n\n" +
        "Avec les réveils, un contact qui vous écrit demande, par Tor et sans s'identifier, à un relais de " +
        "réveil (que vous choisissez, distinct de votre relais de messages) de réveiller votre téléphone. Le " +
        "relais passe par votre distributeur UnifiedPush ; le facteur relève alors aussitôt, par Tor, même " +
        "application verrouillée (rien n'est déchiffré avant le déverrouillage).\n\n" +
        "Ce que cela révèle : le distributeur UnifiedPush (et son serveur) et l'opérateur du relais de " +
        "réveil savent que ce téléphone utilise l'application et à quels moments il est réveillé (à un " +
        "délai aléatoire près, réveils proches regroupés). S'ils s'entendent avec l'opérateur de votre " +
        "relais de messages, ils peuvent rapprocher l'heure d'un message déposé et celle d'un réveil.\n\n" +
        "Ce que cela ne révèle pas : ni le contenu, ni l'expéditeur, ni la conversation, ni le nombre de " +
        "messages. Le réveil ne contient rien : il ne fait que déclencher une relève normale.\n\n" +
        "Les réveils factices (facultatifs) brouillent les instants de réveil, au prix d'un peu de " +
        "batterie. Les messages de groupe ne réveillent pas : ils arrivent à la relève suivante du " +
        "facteur. Un ancien contact peut encore vous réveiller (dans la limite du " +
        "relais, 12 fois par heure par défaut) jusqu'à ce que vous désactiviez puis réactiviez les " +
        "réveils (nouvelle adresse)."

@Composable
private fun WakeScreen(model: AppModel) {
    val relay = remember { FieldHandle() }
    val s = model.settings
    val found = remember { model.distributors() }
    var distributor by remember { mutableStateOf(s.wakeDistributor.takeIf { it in found } ?: found.firstOrNull()) }
    var cover by remember { mutableStateOf(s.wakeCover) }
    Column(Modifier.fillMaxSize()) {
        Header("Réveils", onBack = { model.back() })
        Page {
            Text(WAKE_EXPLANATION, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("wake-explanation"))
            if (s.wake || s.wakePending) {
                Text(if (s.wake) "Réveils activés." else "Inscription en cours…", fontWeight = FontWeight.Bold)
                Button(onClick = { model.disableWake() }, Modifier.testTag("wake-disable")) { Text("Désactiver les réveils") }
                return@Page
            }
            if (found.isEmpty()) {
                Text(
                    "Aucun distributeur UnifiedPush n'est installé (par exemple ntfy, depuis F-Droid).",
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.testTag("wake-no-distributor"),
                )
                return@Page
            }
            Text("Distributeur UnifiedPush", fontWeight = FontWeight.Bold)
            found.forEach { d -> Choice(d, distributor == d, "distributor-$d") { distributor = d } }
            Text("Relais de réveil", fontWeight = FontWeight.Bold)
            IncognitoField(relay, "Adresse .onion:port", "wake-relay", initial = s.wakeRelay)
            Text("Réveils factices", fontWeight = FontWeight.Bold)
            listOf(
                CoverWakes.OFF to "Aucun",
                CoverWakes.LOW to "Environ 6 par jour",
                CoverWakes.HIGH to "Environ 24 par jour",
            ).forEach { (c, label) -> Choice(label, cover == c, "cover-${c.name}") { cover = c } }
            Button(
                onClick = { distributor?.let { model.enableWake(relay.text(), cover, it) } },
                modifier = Modifier.testTag("wake-enable"),
            ) { Text("J'ai compris, activer les réveils") }
        }
    }
}

@Composable
private fun Choice(label: String, selected: Boolean, tag: String, onSelect: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = selected, onClick = onSelect).testTag(tag),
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

/** Avertissement « relais » (red team RT-17). */
internal const val RELAY_WARNING =
    "Un seul relais, ou une conversation dont les deux sens passent par le même relais : quand votre " +
        "téléphone perd le réseau, toutes vos files se taisent en même temps, et ce relais peut " +
        "regrouper vos conversations, voire relier les deux côtés d'une conversation. Ajoutez un second " +
        "relais, chez un autre hébergeur (voir le guide d'installation d'un relais)."

/** Pauses leurres : explication et coût. */
internal const val DECOY_EXPLANATION =
    "Chaque file s'interrompt seule, à des moments aléatoires, de 1 h à 8 h, pour que vos vraies " +
        "coupures (tunnel, batterie vide) se fondent parmi elles. Coût : un message peut arriver jusqu'à " +
        "8 h plus tard. Désactivées par défaut."

/** Renouvellement des files : explication et coût. */
internal const val ROTATION_EXPLANATION =
    "Chaque conversation reçoit une nouvelle file à un moment aléatoire qui lui est propre (le facteur " +
        "la crée, même téléphone verrouillé) ; elle est annoncée au contact à l'ouverture suivante. " +
        "Pendant la transition (en général quelques heures), l'ancienne file est encore relevée : en " +
        "Discret, environ 19 Mio de plus par conversation et par jour de transition."

/** Durée lisible. */
internal fun duration(secs: Long): String = when {
    secs % 604_800L == 0L -> "${secs / 604_800L} sem."
    secs % 86_400L == 0L -> "${secs / 86_400L} j"
    secs % 3_600L == 0L -> "${secs / 3_600L} h"
    secs % 60L == 0L -> "${secs / 60L} min"
    else -> "$secs s"
}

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
