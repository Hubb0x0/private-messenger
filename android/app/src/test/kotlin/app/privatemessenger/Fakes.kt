// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import app.privatemessenger.facteur.FacteurStats
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.IntroductionView
import uniffi.pm_ffi.IntroductionState
import uniffi.pm_ffi.CourierChannel
import uniffi.pm_ffi.CourierMode
import uniffi.pm_ffi.CoverWakes
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.GroupMessageView
import uniffi.pm_ffi.MemberView
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.QuoteView
import uniffi.pm_ffi.QuotedContent
import uniffi.pm_ffi.MessengerEvent
import uniffi.pm_ffi.MessengerException
import uniffi.pm_ffi.PushService
import uniffi.pm_ffi.QueueExpiry
import uniffi.pm_ffi.SafetyNumberView
import uniffi.pm_ffi.RadioStatus
import uniffi.pm_ffi.ScannedQr

/** État persistant du faux cœur (survit au verrouillage, comme le coffre). */
class FakeState {
    /** Époque du coffre (B6). */
    var epoch = 0uL
    val contacts = mutableListOf<ContactView>()
    val histories = mutableMapOf<String, MutableList<MessageView>>()
    val prefs = mutableMapOf<String, String>()
    val events = mutableListOf<MessengerEvent>()
    var inactivity: UInt? = null
    var defaultEphemeral = 0u
    var groupMediaFull = false
    val groupMedia = mutableListOf<ByteArray>()

    /** Contenus à vue unique encore dans le « coffre » (identifiant du message → octets). */
    val once = mutableMapOf<String, ByteArray>()
    var queueExpiry = QueueExpiry.RELAY
    var invitations = 0u

    /** Appelé pendant qu'une invitation est créée (l'action réseau est en cours). */
    var duringInvite: (() -> Unit)? = null

    /** Relais qui ne répondent pas, ou qui refusent de créer une file. */
    val silentRelays = mutableSetOf<String>()
    val refusingRelays = mutableSetOf<String>()

    /** Relais essayés pour créer une invitation, dans l'ordre. */
    val inviteRelays = mutableListOf<String>()
    var noise = 0
    var counter = 0
    /** QR de vérification (forme libsignal : commence par 0x08). */
    val qr = byteArrayOf(8, 0, -1, 42)

    /** Rythme de la dernière table confiée au facteur (`null` : jamais). */
    var courierMode: CourierMode? = null

    /** Période de rotation des files (jours). */
    var rotation: UInt? = null

    /** Relais de l'utilisateur et pauses leurres, comme le cœur les garde. */
    val relays = mutableListOf<String>()
    var decoys: UByte = 0u

    /** Inscription de réveil (relais, service, réveils factices), comme le cœur la garde. */
    var wake: Triple<String, PushService, CoverWakes>? = null

    /** Groupes : membres et historique, comme le cœur et le coffre les gardent. */
    val groups = linkedMapOf<String, FakeGroup>()

    /** Contacts qui ont consenti à être ajoutés (contact → nom qu'ils affichent dans un groupe). */
    val groupKeys = linkedMapOf<String, String>()

    /** Clés de groupe envoyées par l'utilisateur : (contact, relais, nom affiché). */
    val sharedKeys = mutableListOf<Triple<String, String, String>>()

    /** Appels au cœur qui touchent au réseau, dans l'ordre. */
    val calls = mutableListOf<String>()

    /** La relève échoue (facteur injoignable). */
    var pollFails = false

    /** Présentations de contacts en cours. */
    val introductions = mutableListOf<IntroductionView>()

    /** Conversations archivées (restaurées d'une sauvegarde). */
    val archives = mutableListOf<uniffi.pm_ffi.ArchiveView>()

    fun nextId() = "%016x".format(++counter)

    fun update(contact: String, change: (ContactView) -> ContactView) {
        val i = contacts.indexOfFirst { it.id == contact }
        if (i < 0) throw MessengerException.NotFound()
        contacts[i] = change(contacts[i])
    }

    /** Message entrant (livré à la prochaine relève). */
    fun receive(contact: String, text: String, expiresAt: ULong? = null) {
        val m = MessageView(nextId(), false, 1_700_000_000uL, expiresAt, null, null, Content.Text(text))
        histories.getOrPut(contact) { mutableListOf() } += m
        events += MessengerEvent.Message(contact, m)
    }
}

/** Groupe du faux cœur. */
class FakeGroup {
    val members = mutableListOf<MemberView>()
    val history = mutableListOf<GroupMessageView>()
    var ephemeral = 0u
    var nextIndex = 0u
}

/** Faux cœur : mêmes signatures et mêmes erreurs que la liaison Rust, en mémoire. */
/** Phrase de la fausse sauvegarde des tests. */
const val BACKUP_PHRASE = "abacus abdomen abdominal abide abiding ability"

class FakeBackend(private val s: FakeState) : Backend {
    var closed = false

    private fun open(): FakeState {
        check(!closed) { "coffre fermé" }
        return s
    }

    override fun close() {
        closed = true
    }

    override fun invite(relayAddress: String): String {
        if (!relayAddress.endsWith(":5223")) throw MessengerException.InvalidInput()
        open().inviteRelays += relayAddress
        if (relayAddress in s.silentRelays) throw MessengerException.Network()
        if (relayAddress in s.refusingRelays) throw MessengerException.Relay()
        s.invitations++
        s.duringInvite?.invoke()
        return "pm://invite/fake${s.nextId()}"
    }

    override fun ownFingerprint(): String = OWN_FINGERPRINT

    override fun scanQr(data: ByteArray): ScannedQr {
        open().calls += "scanQr"
        val text = String(data, Charsets.ISO_8859_1)
        return when {
            text.startsWith("pm://invite/fake") ->
                ScannedQr.Invitation(text, CONTACT_FINGERPRINT, CONTACT_RELAY, 1_900_000_000uL)
            data.isNotEmpty() && data[0] == 8.toByte() -> ScannedQr.Verification(data)
            else -> ScannedQr.Ignored
        }
    }

    override fun accept(link: String, myRelay: String, name: String): String {
        open().calls += "accept"
        if (!link.startsWith("pm://invite/")) throw MessengerException.Expired()
        val id = open().nextId()
        s.contacts += ContactView(id, name, true, false, false, 0u, false, null, RadioStatus.OFF)
        return id
    }

    override fun acceptIdentityChange(contact: String) =
        open().update(contact) { it.copy(identityChanged = false, verified = false) }

    override fun contacts(): List<ContactView> = open().contacts.toList()

    override fun deleteContact(contact: String) {
        open().contacts.removeAll { it.id == contact }
        s.histories.remove(contact)
        s.epoch += 1uL
    }

    override fun deleteForEveryone(contact: String, target: String) {
        open().histories[contact]?.removeAll { it.id == target }
    }

    override fun editText(contact: String, target: String, text: String) {
        val list = open().histories[contact] ?: throw MessengerException.NotFound()
        val i = list.indexOfFirst { it.id == target && it.outgoing }
        if (i < 0) throw MessengerException.NotFound()
        list[i] = list[i].copy(content = Content.Text(text))
    }

    // Citation recalculée à chaque lecture, comme dans le cœur (texte seulement, ici).
    override fun history(contact: String): List<MessageView> {
        val list = open().histories[contact].orEmpty().toList()
        return list.map { m -> m.copy(quote = m.replyTo?.let { quoteOf(list, "", it) }) }
    }

    private fun quoteOf(list: List<MessageView>, sender: String, target: String): QuoteView {
        val m = list.firstOrNull { it.id == target }
        val text = (m?.content as? Content.Text)?.text
            ?: return QuoteView(false, "", QuotedContent.Unavailable)
        return QuoteView(m.outgoing, sender, QuotedContent.Text(text.take(80)))
    }

    override fun inactivityLimit(): UInt? = open().inactivity

    override fun pendingInvitations(): UInt = open().invitations

    override fun poll(): List<MessengerEvent> {
        open().calls += "poll"
        if (s.pollFails) throw MessengerException.Network()
        return s.events.toList().also { s.events.clear() }
    }

    override fun handleWake(): List<MessengerEvent> {
        open().calls += "handleWake"
        return s.events.toList().also { s.events.clear() }
    }

    override fun enableWake(wakeRelay: String, service: PushService, cover: CoverWakes, defaultRelay: String) {
        if (!wakeRelay.endsWith(":5224") || wakeRelay == defaultRelay) throw MessengerException.InvalidInput()
        open().calls += "enableWake"
        s.wake = Triple(wakeRelay, service, cover)
    }

    override fun disableWake() {
        open().calls += "disableWake"
        s.wake = null
    }

    override fun wakeRelay(): String? = open().wake?.first

    override fun postponeExpiry(contact: String) = open().update(contact) { it }

    override fun rename(contact: String, name: String) = open().update(contact) { it.copy(name = name) }

    override fun safetyNumber(contact: String): SafetyNumberView {
        open().update(contact) { it }
        return SafetyNumberView("0123456789".repeat(6), s.qr)
    }

    override fun sendAttachment(
        contact: String,
        kind: AttachmentType,
        mime: String,
        name: String?,
        data: ByteArray,
        viewOnce: Boolean,
    ): String {
        if (viewOnce && kind == AttachmentType.FILE) throw MessengerException.InvalidInput()
        // Vue unique : l'expéditeur ne garde aucune copie.
        val kept = if (viewOnce) ByteArray(0) else data
        return add(contact, Content.Attachment(kind, mime, name, kept, viewOnce, viewOnce))
    }

    override fun openOnce(contact: String, message: String): ByteArray {
        val list = open().histories[contact] ?: throw MessengerException.NotFound()
        val i = list.indexOfFirst { it.id == message && !it.outgoing }
        val data = s.once.remove(message)
        if (i < 0 || data == null) throw MessengerException.NotFound()
        val c = list[i].content as Content.Attachment
        list[i] = list[i].copy(content = c.copy(opened = true))
        s.calls += "openOnce"
        return data
    }

    override fun defaultEphemeral(): UInt = open().defaultEphemeral

    override fun setDefaultEphemeral(seconds: UInt) {
        open().defaultEphemeral = seconds
    }

    override fun sendNoise(): Boolean {
        open().noise++
        return s.contacts.isNotEmpty()
    }

    override fun sendText(contact: String, text: String, replyTo: String?): String =
        add(contact, Content.Text(text), replyTo)

    private fun add(contact: String, content: Content, replyTo: String? = null): String {
        val c = open().contacts.firstOrNull { it.id == contact } ?: throw MessengerException.NotFound()
        if (c.identityChanged) throw MessengerException.IdentityChanged()
        val id = s.nextId()
        s.histories.getOrPut(contact) { mutableListOf() } += MessageView(id, true, 1_700_000_000uL, null, replyTo, null, content)
        return id
    }

    override fun setEphemeral(contact: String, seconds: UInt) =
        open().update(contact) { it.copy(ephemeralSecs = seconds) }

    override fun exportBackup(withAttachments: Boolean): uniffi.pm_ffi.BackupExport {
        open().calls += "exportBackup:$withAttachments"
        return uniffi.pm_ffi.BackupExport(BACKUP_PHRASE, byteArrayOf(1, 2, 3))
    }

    override fun importBackup(file: ByteArray, phrase: String): UInt {
        open().calls += "importBackup"
        if (phrase != BACKUP_PHRASE) throw MessengerException.WrongCredentials()
        val id = s.nextId()
        s.archives += uniffi.pm_ffi.ArchiveView(id, "Alice")
        s.histories[id] = mutableListOf(MessageView(s.nextId(), false, 1_700_000_000uL, null, null, null, Content.Text("ancien message")))
        return 1u
    }

    override fun archives(): List<uniffi.pm_ffi.ArchiveView> = open().archives.toList()

    override fun deleteArchive(archive: String) {
        if (!open().archives.removeAll { it.id == archive }) throw MessengerException.NotFound()
        s.histories.remove(archive)
    }

    override fun introductions(): List<IntroductionView> = open().introductions.toList()

    override fun introduce(first: String, second: String): String {
        open().calls += "introduce:$first:$second"
        val id = s.nextId()
        s.introductions += IntroductionView(id, IntroductionState.SENT, first, second, "")
        return id
    }

    private fun intro(id: String): IntroductionView =
        open().introductions.firstOrNull { it.id == id } ?: throw MessengerException.NotFound()

    override fun acceptIntroduction(id: String, myRelay: String) {
        val i = intro(id)
        s.calls += "acceptIntroduction:$myRelay"
        s.introductions[s.introductions.indexOf(i)] = i.copy(state = IntroductionState.WAITING)
    }

    override fun declineIntroduction(id: String) {
        s.introductions.remove(intro(id))
        s.calls += "declineIntroduction"
    }

    override fun forwardIntroduction(id: String) {
        s.introductions.remove(intro(id))
        s.calls += "forwardIntroduction"
    }

    override fun finishIntroduction(id: String): String {
        val i = intro(id)
        s.calls += "finishIntroduction"
        s.introductions.remove(i)
        val by = s.contacts.firstOrNull { it.id == i.contact }?.name
        val contact = s.nextId()
        s.contacts += ContactView(contact, i.name, true, false, false, 0u, false, by, RadioStatus.OFF)
        return contact
    }

    override fun setContactFast(contact: String, fast: Boolean) {
        open().calls.add("setContactFast:$fast")
        open().update(contact) { it.copy(fast = fast) }
    }

    override fun allowRadio(contact: String) {
        open().calls += "allowRadio"
        open().update(contact) {
            it.copy(radio = if (it.radio == RadioStatus.PROPOSED) RadioStatus.AGREED else RadioStatus.OFFERED)
        }
    }

    override fun forbidRadio(contact: String) {
        open().calls += "forbidRadio"
        open().update(contact) { it.copy(radio = RadioStatus.OFF) }
    }

    override fun radioPlan(contact: String): ByteArray {
        open().calls += "radioPlan"
        return byteArrayOf(1, 2, 3)
    }

    override fun radioReceive(contact: String, received: ByteArray): List<MessengerEvent> {
        val m = MessageView(open().nextId(), false, 1_700_000_000uL, null, null, null, Content.Text(String(received)))
        s.histories.getOrPut(contact) { mutableListOf() } += m
        return listOf(MessengerEvent.Message(contact, m))
    }

    override fun setInactivityLimit(days: UInt?) {
        open().inactivity = days
    }

    override fun setQueueExpiry(expiry: QueueExpiry) {
        open().queueExpiry = expiry
    }

    override fun verifyScanned(contact: String, scanned: ByteArray): Boolean {
        val ok = scanned.contentEquals(open().qr)
        if (ok) s.update(contact) { it.copy(verified = true) }
        return ok
    }

    override fun syncCourier(mode: CourierMode) {
        open().calls += "syncCourier"
        s.courierMode = mode
    }

    override fun maintain() {
        open().calls += "maintain"
    }

    override fun renewAllQueues(): UInt {
        open().calls += "renewAllQueues"
        return s.contacts.size.toUInt()
    }

    override fun setRotation(days: UInt?) {
        open().rotation = days
    }

    override fun rotation(): UInt? = open().rotation

    override fun relays(): List<String> = open().relays.toList()

    override fun setRelays(relays: List<String>) {
        if (relays.size > 16 || relays.toSet().size != relays.size || relays.any { it.isBlank() }) {
            throw MessengerException.InvalidInput()
        }
        open().relays.apply {
            clear()
            addAll(relays)
        }
    }

    // Comme le cœur : un seul relais suffit à avertir (les conversations factices n'ont pas de relais).
    override fun relayWarning(): Boolean = open().relays.size < 2

    override fun setDecoyPauses(perDay: UByte) {
        if (perDay > 3u) throw MessengerException.InvalidInput()
        open().decoys = perDay
    }

    override fun decoyPauses(): UByte = open().decoys

    override fun vaultEpoch(): ULong = open().epoch

    override fun touchVaultEpoch(): ULong {
        // Comme le cœur : la première ouverture fait toujours avancer l'époque.
        if (open().epoch == 0uL) open().epoch = 1uL
        return open().epoch
    }

    override fun advanceVaultEpoch(floor: ULong): ULong {
        open().epoch = maxOf(open().epoch, floor) + 1uL
        open().calls += "advanceVaultEpoch:$floor"
        return open().epoch
    }

    override fun preference(name: String): String? = open().prefs[name]

    override fun setPreference(name: String, value: String?) {
        if (name.isEmpty()) throw MessengerException.InvalidInput()
        if (value == null) open().prefs.remove(name) else open().prefs[name] = value
    }

    // Groupes.
    private fun group(id: String): FakeGroup = open().groups[id] ?: throw MessengerException.NotFound()

    override fun createGroup(relayAddress: String, displayName: String): String {
        if (!relayAddress.endsWith(":5223") || displayName.isBlank()) throw MessengerException.InvalidInput()
        open().calls += "createGroup"
        val id = "%032x".format(++s.counter)
        val g = FakeGroup()
        g.members += MemberView(g.nextIndex++, displayName, true, true)
        s.groups[id] = g
        return id
    }

    override fun groups(): List<String> = open().groups.keys.toList()

    override fun groupMembers(group: String): List<MemberView> = group(group).members.toList()

    override fun groupHistory(group: String): List<GroupMessageView> = group(group).history.toList()

    override fun groupCandidates(): List<String> = open().groupKeys.keys.toList()

    override fun addMember(group: String, contact: String) {
        val g = group(group)
        // Sans clé de groupe reçue de ce contact (son consentement), l'ajout est refusé.
        val name = s.groupKeys.remove(contact) ?: throw MessengerException.InvalidInput()
        s.calls += "addMember"
        g.members += MemberView(g.nextIndex++, name, false, false)
    }

    override fun removeMember(group: String, index: UInt) {
        val g = group(group)
        if (!g.members.removeAll { it.index == index && !it.me }) throw MessengerException.NotFound()
        s.calls += "removeMember"
    }

    override fun sendGroupText(group: String, text: String, replyTo: String?): String {
        val g = group(group)
        s.calls += "sendGroupText"
        val id = s.nextId()
        g.history += GroupMessageView("", MessageView(id, true, 1_700_000_000uL, null, replyTo, null, Content.Text(text)))
        return id
    }

    override fun sendGroupAttachment(group: String, kind: AttachmentType, data: ByteArray, viewOnce: Boolean): String {
        val g = group(group)
        if (kind == AttachmentType.FILE || data.size > AppModel.GROUP_MEDIA_BYTES) throw MessengerException.InvalidInput()
        if (s.groupMediaFull) throw MessengerException.TooManyPending()
        s.calls += "sendGroupAttachment"
        s.groupMedia += data
        val id = s.nextId()
        // Vue unique : l'expéditeur ne garde aucune copie.
        val kept = if (viewOnce) ByteArray(0) else data
        val mime = if (kind == AttachmentType.VOICE) AppModel.VOICE_MIME else "image/jpeg"
        val content = Content.Attachment(kind, mime, null, kept, viewOnce, viewOnce)
        g.history += GroupMessageView("", MessageView(id, true, 1_700_000_000uL, null, null, null, content))
        return id
    }

    override fun openGroupOnce(group: String, message: String): ByteArray {
        val list = group(group).history
        val i = list.indexOfFirst { it.message.id == message && !it.message.outgoing }
        val data = s.once.remove(message)
        if (i < 0 || data == null) throw MessengerException.NotFound()
        val m = list[i].message
        list[i] = list[i].copy(message = m.copy(content = (m.content as Content.Attachment).copy(opened = true)))
        s.calls += "openGroupOnce"
        return data
    }

    override fun groupEphemeral(group: String): UInt = group(group).ephemeral

    override fun setGroupEphemeral(group: String, seconds: UInt) {
        group(group).ephemeral = seconds
    }

    override fun leaveGroup(group: String) {
        group(group)
        s.calls += "leaveGroup"
        s.groups.remove(group)
    }

    override fun shareGroupKey(contact: String, relayAddress: String, displayName: String) {
        if (open().contacts.none { it.id == contact }) throw MessengerException.NotFound()
        if (!relayAddress.endsWith(":5223") || displayName.isBlank()) throw MessengerException.InvalidInput()
        s.calls += "shareGroupKey"
        s.sharedKeys += Triple(contact, relayAddress, displayName)
    }
}

/** Fausse fabrique : retient les tampons de phrase de passe reçus pour vérifier leur effacement. */
class FakeFactory : BackendFactory {
    val state = FakeState()
    val received = mutableListOf<ByteArray>()
    val opened = mutableListOf<FakeBackend>()
    private var stored: ByteArray? = null

    override fun exists(): Boolean = stored != null

    override fun create(passphrase: ByteArray): Backend {
        if (stored != null) throw MessengerException.Vault()
        received += passphrase
        stored = passphrase.copyOf()
        return FakeBackend(state).also { opened += it }
    }

    override fun open(passphrase: ByteArray): Backend {
        received += passphrase
        if (!passphrase.contentEquals(stored ?: throw MessengerException.Vault())) {
            throw MessengerException.WrongCredentials()
        }
        return FakeBackend(state).also { opened += it }
    }
}

/** Faux distributeurs UnifiedPush : enregistrent les demandes de l'application. */
class FakeDistributors : PushDistributors {
    var installed = listOf("org.example.distributor")
    val sent = mutableListOf<String>()

    override fun available(): List<String> = installed

    override fun register(distributor: String, token: String) {
        sent += "register $distributor $token"
    }

    override fun unregister(distributor: String, token: String) {
        sent += "unregister $distributor $token"
    }

    override fun ack(distributor: String, token: String, id: String) {
        sent += "ack $distributor $token $id"
    }

    /** Jeton de la dernière inscription demandée. */
    fun lastToken(): String = sent.last { it.startsWith("register ") }.substringAfterLast(' ')
}

/** Faux facteur : enregistre ce que le processus principal lui demande. */
class FakeCourier : CourierControl {
    var started = 0
    var released = 0
    val wakes = mutableListOf<String>()
    val tokens = mutableListOf<String?>()
    var stats: FacteurStats? = null

    /** Tor « prêt » ou non, vu par l'application. */
    @Volatile var torReady = true

    override fun torReady() = torReady

    /** Ponts reçus par le faux facteur ; un texte contenant « obfs4 » est refusé, comme le vrai. */
    val bridges = mutableListOf<String>()
    var bridgeCount = 0

    override fun setBridges(text: String): Int? {
        if ("obfs4" in text) return null
        bridges += text
        bridgeCount = text.lines().count { it.isNotBlank() }
        return bridgeCount
    }

    override fun bridgeCount(): Int? = bridgeCount

    /** Option « notification pour les conversations Rapides » du faux facteur. */
    var notifyFast = false

    override fun notifyFast(set: Boolean?): Boolean? {
        if (set != null) notifyFast = set
        return notifyFast
    }

    override fun stats() = stats

    override fun start() {
        started++
    }

    override fun channel(): CourierChannel = throw AssertionError("le faux cœur n'utilise pas de canal")

    override fun release() {
        released++
    }

    override fun wake(token: String) {
        wakes += token
    }

    override fun setWakeToken(token: String?) {
        tokens += token
    }
}

/** Fausse exemption de batterie. */
class FakeBattery : BatteryExemption {
    var exempt = true
    var requests = 0

    override fun granted(): Boolean = exempt

    override fun request() {
        requests++
    }
}

/** Faux bac à sable : compte les demandes et rend l'image prévue (`null` : image illisible). */
class FakeMedia : MediaSandbox {
    val requests = mutableListOf<ByteArray>()
    var result: android.graphics.Bitmap? =
        android.graphics.Bitmap.createBitmap(8, 6, android.graphics.Bitmap.Config.ARGB_8888)

    override fun decodeImage(data: ByteArray): android.graphics.Bitmap? {
        requests += data
        return result
    }

    val voices = mutableListOf<ByteArray>()
    var voiceResult: ByteArray? = ByteArray(64)

    override fun decodeVoice(data: ByteArray): ByteArray? {
        voices += data
        return voiceResult
    }

    var qrOpened = 0
    var qrClosed = 0
    var qrResult: ByteArray? = null

    override fun openQrScan(): QrScan = object : QrScan {
        init {
            qrOpened++
        }

        override fun decode(frame: ByteArray, rowStride: Int, width: Int, height: Int): ByteArray? = qrResult

        override fun close() {
            qrClosed++
        }
    }
}

/** Faux codec vocal : mêmes paliers que le cœur ; conteneur « VOIX » + durée audible. */
class FakeVoiceCodec : VoiceCodec {
    val decoded = mutableListOf<ByteArray>()
    val packed = mutableListOf<Pair<Int, Int>>()
    override val sampleRate = 16_000
    override val maxDurationMs = 300_000

    override fun paddedDurationMs(audibleMs: Int): Int {
        val step = if (audibleMs <= 60_000) 5_000 else 15_000
        return minOf((maxOf(audibleMs, 1) + step - 1) / step * step, maxDurationMs)
    }

    override fun pack(packets: List<ByteArray>, audibleMs: Int): ByteArray? {
        packed += packets.size to audibleMs
        return if (packets.isEmpty()) null else message(audibleMs)
    }

    override fun audibleMs(data: ByteArray): Int? =
        if (data.size == 8 && String(data, 0, 4, Charsets.ISO_8859_1) == "VOIX") {
            java.nio.ByteBuffer.wrap(data, 4, 4).int
        } else {
            null
        }

    override fun decode(data: ByteArray): ByteArray? {
        decoded += data
        return audibleMs(data)?.let { ByteArray(it * 32) }
    }

    companion object {
        fun message(audibleMs: Int): ByteArray =
            "VOIX".toByteArray(Charsets.ISO_8859_1) + java.nio.ByteBuffer.allocate(4).putInt(audibleMs).array()
    }
}

/** Faux enregistreur : note chaque appel et l'état du microphone. */
class FakeRecorder : VoiceRecorder {
    val calls = mutableListOf<String>()
    var microphoneOpen = false
    var startResult = true
    var result: ByteArray? = FakeVoiceCodec.message(2_300)
    override var available = true

    var limitMs = 0

    override fun start(maxMs: Int): Boolean {
        limitMs = maxMs
        calls += "start"
        microphoneOpen = startResult
        return startResult
    }

    override fun halt() {
        calls += "halt"
        microphoneOpen = false
    }

    override fun finish(): ByteArray? {
        calls += if (microphoneOpen) "finish-microphone-open" else "finish"
        return result
    }

    override fun cancel() {
        calls += "cancel"
        microphoneOpen = false
    }
}

/** Faux lecteur : garde ce qui lui est confié ; `end()` simule la fin de la lecture. */
class FakePlayer : VoicePlayer {
    val played = mutableListOf<Pair<Int, Int>>()
    var stops = 0
    private var done: (() -> Unit)? = null

    override fun play(pcm: ByteArray, sampleRate: Int, onDone: () -> Unit) {
        played += pcm.size to sampleRate
        done = onDone
    }

    override fun stop() {
        stops++
        done = null
    }

    fun end() {
        done?.invoke()
        done = null
    }
}

/** Application de test : faux cœur, appels sur le fil principal (déterministe), horloge manuelle. */
/** Keystore de test pour les clés d'époque : clés AES en mémoire. */
class FakeEpochKeys : EpochKeys {
    val keys = mutableMapOf<Long, javax.crypto.SecretKey>()
    var refuse = false

    override fun generate(epoch: Long): javax.crypto.SecretKey {
        if (refuse) throw java.security.ProviderException("refus")
        val raw = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        return javax.crypto.spec.SecretKeySpec(raw, "AES").also { keys[epoch] = it }
    }

    override fun get(epoch: Long) = keys[epoch]

    override fun retainOnly(epoch: Long) {
        keys.keys.retainAll(setOf(epoch))
    }

    override fun deleteAll() = keys.clear()
}

/** Fausse radio : ce que rendrait le processus `:radio`. */
class FakeRadio : RadioControl {
    var able = true
    var starts = true
    var running = false
    var plan: ByteArray? = null
    val reports = ArrayDeque<RadioReport>()

    override fun supported(): Boolean = able

    override fun start(plan: ByteArray): Boolean {
        this.plan = plan.copyOf()
        running = starts
        return starts
    }

    override fun report(): RadioReport =
        reports.removeFirstOrNull() ?: RadioReport(app.privatemessenger.radio.RadioPhase.LOOKING, null)

    override fun stop() {
        running = false
    }
}

class TestApplication : PmApplication() {
    val radio = FakeRadio()

    override fun createRadio(): RadioControl = radio
    val factory = FakeFactory()
    val epochs = EpochGuard(java.io.File.createTempFile("pm-epoch", ".bin").also { it.delete() }, FakeEpochKeys())
    val distributors = FakeDistributors()
    val courier = FakeCourier()
    val battery = FakeBattery()
    val measured = mutableListOf<Int>()
    val media = FakeMedia()
    val voiceCodec = FakeVoiceCodec()
    val recorder = FakeRecorder()
    val player = FakePlayer()
    var microphoneGivenBack = 0
    var clock = 0L

    /** Nombre de fins du processus principal demandées (verrouillage d'urgence). */
    var ended = 0

    override fun endMainProcess() {
        ended++
    }

    /** Clavier et services d'accessibilité « actifs sur le téléphone » (aucun par défaut). */
    var threats = LocalThreats.NONE

    override fun createPowMeter(): PowMeter = PowMeter { bits, runs ->
        measured += bits
        PowResult(bits, runs, meanMs = 1L shl (bits - 18), maxMs = 1L shl (bits - 16))
    }

    override fun createCourier(): CourierControl = courier
    override fun createEpochs(): EpochGuard = epochs
    override fun createThreats(): LocalThreatSource = LocalThreatSource { threats }
    override fun createMedia(): MediaSandbox = media
    override fun createVoice(media: MediaSandbox): VoiceKit = VoiceKit(voiceCodec, recorder, player) { microphoneGivenBack++ }
    override fun mediaDispatcher(): CoroutineDispatcher = Dispatchers.Main
    override fun createFactory(courier: CourierControl): BackendFactory = factory
    override fun createBattery(): BatteryExemption = battery
    override fun createDistributors(): PushDistributors = distributors
    override fun ioDispatcher(): CoroutineDispatcher = Dispatchers.Main
    override fun now(): Long = clock
    override fun timing(): Timing = Timing(pollMs = 0, idleCheckMs = 0, noiseMinMs = 0, noiseMaxMs = 0, radioMs = 0)
}

const val OWN_FINGERPRINT = "0A1B 2C3D 4E5F 6071 8293 A4B5 C6D7 E8F9 0A1B 2C3D 4E5F 6071 8293 A4B5 C6D7 E8F9"
const val CONTACT_FINGERPRINT = "F9E8 D7C6 B5A4 9382 7160 5F4E 3D2C 1B0A F9E8 D7C6 B5A4 9382 7160 5F4E 3D2C 1B0A"
const val CONTACT_RELAY = "contact.onion:5223"
