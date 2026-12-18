// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.MessengerEvent
import uniffi.pm_ffi.MessengerException
import uniffi.pm_ffi.QueueExpiry
import uniffi.pm_ffi.SafetyNumberView

/** Écran affiché. */
sealed interface Screen {
    /** Premier lancement : création du compte local. */
    data object Onboarding : Screen

    /** Application verrouillée. */
    data object Unlock : Screen

    /** Liste des contacts. */
    data object Contacts : Screen

    /** Invitation publiée (lien et QR). */
    data class Invite(val link: String) : Screen

    /** Saisie ou scan d'une invitation reçue. */
    data object Accept : Screen

    /** Conversation avec un contact. */
    data class Conversation(val contact: String) : Screen

    /** Numéro de sécurité d'un contact. */
    data class Safety(val contact: String) : Screen

    /** Réglages. */
    data object Settings : Screen
}

/** Réglages de l'application, conservés chiffrés dans le coffre. */
data class Settings(
    val relay: String = "",
    val lockSecs: Long = DEFAULT_LOCK_SECS,
    val inactivityDays: UInt? = null,
    val queueExpiry: QueueExpiry = QueueExpiry.RELAY,
    val noise: Boolean = false,
    val background: Boolean = false,
) {
    companion object {
        /** Délai de verrouillage par défaut après passage en arrière-plan. */
        const val DEFAULT_LOCK_SECS = 60L
    }
}

/** Cadence des tâches de fond (0 = désactivée, pour les tests). */
data class Timing(
    val pollMs: Long = 10_000,
    val backgroundPollMs: Long = 30_000,
    val idleCheckMs: Long = 15_000,
    val noiseMinMs: Long = 30_000,
    val noiseMaxMs: Long = 300_000,
)

/**
 * État de l'application et actions de l'utilisateur. Le cœur Rust n'est appelé que sur `io` (appels
 * bloquants : coffre, Tor) ; l'état Compose n'est modifié que sur le fil principal.
 */
class AppModel(
    private val factory: BackendFactory,
    private val io: CoroutineDispatcher,
    private val clock: () -> Long,
    private val timing: Timing = Timing(),
    private val notifier: Notifier? = null,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val random = SecureRandom()
    private var backend: Backend? = null
    private var loops: List<Job> = emptyList()
    private var lastInteraction = 0L
    private var backgroundSince: Long? = null

    /**
     * Interface verrouillée alors que le coffre reste ouvert (mode « connecté en arrière-plan »,
     * tâche 21) : la relève continue, rien n'est affiché, la phrase de passe est exigée pour revenir.
     */
    private var uiLocked = false

    var screen by mutableStateOf<Screen>(if (factory.exists()) Screen.Unlock else Screen.Onboarding)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    var notice by mutableStateOf<String?>(null)
        private set
    var contacts by mutableStateOf<List<ContactView>>(emptyList())
        private set
    var pending by mutableIntStateOf(0)
        private set
    var history by mutableStateOf<List<MessageView>>(emptyList())
        private set
    var safety by mutableStateOf<SafetyNumberView?>(null)
        private set
    var online by mutableStateOf<Boolean?>(null)
        private set
    var settings by mutableStateOf(Settings())
        private set

    /** Vrai si l'interface est déverrouillée. */
    val unlocked: Boolean get() = backend != null && !uiLocked

    /** Vrai si le coffre est ouvert (même interface verrouillée). */
    val vaultOpen: Boolean get() = backend != null

    // --- Compte et verrouillage ---

    /** Crée le compte. Les deux phrases de passe sont effacées dans tous les cas. */
    fun createAccount(passphrase: ByteArray, confirm: ByteArray, relay: String) {
        val same = MessageDigest.isEqual(passphrase, confirm)
        confirm.fill(0)
        val problem = when {
            passphrase.size < MIN_PASSPHRASE_LEN ->
                "La phrase de passe doit compter au moins $MIN_PASSPHRASE_LEN caractères."
            !same -> "Les deux phrases de passe diffèrent."
            relay.isBlank() -> "Indiquez l'adresse d'un relais (service onion)."
            else -> null
        }
        if (problem != null) {
            passphrase.fill(0)
            error = problem
            return
        }
        openWith(passphrase) { f, p ->
            f.create(p).also { b -> b.setPreference(PREF_RELAY, relay.trim()) }
        }
    }

    /** Déverrouille. La phrase de passe est effacée dans tous les cas. */
    fun unlock(passphrase: ByteArray) {
        val kept = backend
        if (kept == null) {
            openWith(passphrase) { f, p -> f.open(p) }
            return
        }
        // Coffre resté ouvert : seule la phrase de passe est vérifiée.
        if (busy) {
            passphrase.fill(0)
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                val ok = withContext(io) {
                    try {
                        factory.verify(kept, passphrase)
                    } finally {
                        passphrase.fill(0)
                    }
                }
                if (backend !== kept) return@launch
                if (ok) {
                    uiLocked = false
                    lastInteraction = clock()
                    screen = Screen.Contacts
                    notifier?.clearMessages()
                    refresh(kept)
                } else {
                    error = describe(MessengerException.WrongCredentials())
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = describe(e)
            } finally {
                busy = false
            }
        }
    }

    private fun openWith(passphrase: ByteArray, op: (BackendFactory, ByteArray) -> Backend) {
        if (busy) {
            passphrase.fill(0)
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                val b = withContext(io) {
                    try {
                        op(factory, passphrase)
                    } finally {
                        passphrase.fill(0)
                    }
                }
                onUnlocked(b)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = describe(e)
            } finally {
                busy = false
            }
        }
    }

    private suspend fun onUnlocked(b: Backend) {
        settings = withContext(io) { readSettings(b) }
        backend = b
        uiLocked = false
        lastInteraction = clock()
        backgroundSince = null
        screen = Screen.Contacts
        refresh(b)
        startLoops(b)
        // Démarré au premier plan (Android interdit de démarrer ce service depuis l'arrière-plan).
        if (settings.background) notifier?.keepConnected(true)
    }

    /** Verrouille : ferme le coffre, arrête la connexion en arrière-plan et efface l'état affiché. */
    fun lock() {
        val b = backend ?: return
        backend = null
        uiLocked = false
        loops.forEach { it.cancel() }
        loops = emptyList()
        if (settings.background) notifier?.keepConnected(false)
        hideState()
        // Après les appels déjà en file sur `io`.
        scope.launch(io) { b.close() }
    }

    /**
     * Verrouillage automatique : ferme le coffre, sauf en mode « connecté en arrière-plan » où seule
     * l'interface est verrouillée (la relève et les notifications continuent).
     */
    private fun autoLock() {
        if (backend == null) return
        if (settings.background) {
            uiLocked = true
            hideState()
        } else {
            lock()
        }
    }

    private fun hideState() {
        contacts = emptyList()
        history = emptyList()
        safety = null
        pending = 0
        online = null
        notice = null
        error = null
        screen = Screen.Unlock
    }

    /** Interaction de l'utilisateur (repousse le verrouillage pour inactivité). */
    fun touch() {
        lastInteraction = clock()
    }

    /** L'application passe en arrière-plan. */
    fun onBackground() {
        backgroundSince = clock()
        if (settings.lockSecs == 0L) autoLock()
    }

    /** L'application revient au premier plan : verrouille si l'absence a dépassé le délai. */
    fun onForeground() {
        notifier?.clearMessages()
        val since = backgroundSince ?: return
        backgroundSince = null
        if (clock() - since >= settings.lockSecs * 1000) autoLock() else touch()
    }

    /** Verrouille après [FOREGROUND_IDLE_MS] sans interaction au premier plan. */
    fun checkIdle() {
        if (unlocked && backgroundSince == null && clock() - lastInteraction >= FOREGROUND_IDLE_MS) {
            autoLock()
        }
    }

    // --- Navigation ---

    /** Affiche un écran (et charge ses données). */
    fun show(target: Screen) {
        val b = backend?.takeIf { !uiLocked } ?: return
        error = null
        notice = null
        history = emptyList()
        safety = null
        screen = target
        scope.launch {
            // État des contacts à jour sur chaque écran (alerte de changement de clé, vérification).
            refresh(b)
            when (target) {
                is Screen.Safety -> runCatching { withContext(io) { b.safetyNumber(target.contact) } }
                    .onSuccess { if (backend === b) safety = it }
                    .onFailure { if (it is CancellationException) throw it else error = describe(it) }
                else -> Unit
            }
        }
    }

    /** Retour arrière ; faux si rien à faire (l'activité se ferme alors). */
    fun back(): Boolean = when (val s = screen) {
        is Screen.Safety -> show(Screen.Conversation(s.contact)).let { true }
        is Screen.Invite, Screen.Accept, is Screen.Conversation, Screen.Settings -> show(Screen.Contacts).let { true }
        else -> false
    }

    /** Efface le message d'information affiché. */
    fun dismissNotice() {
        notice = null
        error = null
    }

    // --- Contacts ---

    /** Publie une invitation sur le relais choisi. */
    fun invite() = act({ it.invite(settings.relay) }) { link -> screen = Screen.Invite(link) }

    /** Accepte une invitation reçue (collée ou scannée). */
    fun accept(link: String, name: String) {
        if (name.isBlank() || link.isBlank()) {
            error = "Indiquez un nom et l'invitation."
            return
        }
        act({ it.accept(link.trim(), settings.relay, name.trim()) }) { id ->
            screen = Screen.Conversation(id)
        }
    }

    /** Renomme un contact (nom local). */
    fun rename(contact: String, name: String) {
        if (name.isBlank()) return
        act({ it.rename(contact, name.trim()) })
    }

    /** Supprime un contact, ses clés et ses files. */
    fun deleteContact(contact: String) = act({ it.deleteContact(contact) }) { screen = Screen.Contacts }

    /** Repousse l'expiration d'un contact inactif. */
    fun postponeExpiry(contact: String) = act({ it.postponeExpiry(contact) }) {
        notice = "Expiration repoussée."
    }

    /** Compare le QR scanné chez le contact. */
    fun verifyScanned(contact: String, scanned: ByteArray) =
        act({ it.verifyScanned(contact, scanned) to it.safetyNumber(contact) }) { (ok, number) ->
            safety = number
            if (ok) {
                notice = "Contact vérifié."
            } else {
                error = "Le QR ne correspond pas : ne faites pas confiance à cette conversation."
            }
        }

    /** Accepte la nouvelle clé d'un contact après vérification. */
    fun acceptIdentityChange(contact: String) = act({ it.acceptIdentityChange(contact) }) {
        notice = "Nouvelle clé acceptée."
    }

    // --- Messages ---

    /** Envoie un texte. */
    fun send(contact: String, text: String) {
        if (text.isBlank()) return
        act({ it.sendText(contact, text, null) })
    }

    /** Modifie un message envoyé. */
    fun edit(contact: String, target: String, text: String) {
        if (text.isBlank()) return
        act({ it.editText(contact, target, text) })
    }

    /** Supprime un message envoyé, chez les deux participants. */
    fun deleteForEveryone(contact: String, target: String) =
        act({ it.deleteForEveryone(contact, target) })

    /** Envoie une pièce jointe (métadonnées des images retirées par le cœur). */
    fun sendAttachment(contact: String, mime: String, name: String?, data: ByteArray) {
        if (data.isEmpty() || data.size > MAX_ATTACHMENT_BYTES) {
            error = "Pièce jointe vide ou trop grande (1 Mio au plus)."
            return
        }
        val kind = when {
            mime == "image/jpeg" || mime == "image/png" -> AttachmentType.IMAGE
            mime.startsWith("audio/") -> AttachmentType.VOICE
            else -> AttachmentType.FILE
        }
        act({ it.sendAttachment(contact, kind, mime, name, data) })
    }

    /** Règle la durée des messages éphémères (0 = désactivés). */
    fun setEphemeral(contact: String, seconds: UInt) = act({ it.setEphemeral(contact, seconds) })

    // --- Réglages ---

    /** Relais utilisé pour les nouvelles invitations. */
    fun setRelay(relay: String) {
        if (relay.isBlank()) return
        saveSetting(PREF_RELAY, relay.trim()) { copy(relay = relay.trim()) }
    }

    /** Délai de verrouillage après passage en arrière-plan. */
    fun setLockSecs(secs: Long) = saveSetting(PREF_LOCK, secs.toString()) { copy(lockSecs = secs) }

    /**
     * Mode « connecté en arrière-plan » (tâche 21) : service de premier plan, relève continue et
     * notifications sans contenu ; le verrouillage automatique ne verrouille alors que l'interface.
     */
    fun setBackground(on: Boolean) = saveSetting(PREF_BACKGROUND, if (on) "1" else "0") {
        notifier?.keepConnected(on)
        copy(background = on)
    }

    /** Bruit de trafic (messages factices à intervalles aléatoires). */
    fun setNoise(on: Boolean) = saveSetting(PREF_NOISE, if (on) "1" else "0") { copy(noise = on) }

    /** Expiration des contacts inactifs (`null` = désactivée). */
    fun setInactivityLimit(days: UInt?) = act({ it.setInactivityLimit(days) }) {
        settings = settings.copy(inactivityDays = days)
    }

    /** Durée de vie des files sans relève (expiration de l'identité). */
    fun setQueueExpiry(expiry: QueueExpiry) = act({
        it.setQueueExpiry(expiry)
        it.setPreference(PREF_QUEUE_EXPIRY, expiry.name)
    }) { settings = settings.copy(queueExpiry = expiry) }

    private fun saveSetting(name: String, value: String, update: Settings.() -> Settings) =
        act({ it.setPreference(name, value) }) { settings = settings.update() }

    // --- Relève ---

    /** Relève les files maintenant (bouton « Relever »). */
    fun pollNow() {
        touch()
        scope.launch { pollOnce() }
    }

    /** Relève les files une fois. */
    suspend fun pollOnce() {
        val b = backend ?: return
        val events = try {
            withContext(io) { b.poll() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (backend === b) online = false
            return
        }
        if (backend !== b) return
        online = true
        val incoming = events.any {
            it is MessengerEvent.Message || it is MessengerEvent.ContactConnected ||
                it is MessengerEvent.ContactRequested || it is MessengerEvent.GroupMessage
        }
        if (incoming && (uiLocked || backgroundSince != null)) notifier?.newMessages()
        if (uiLocked) return
        for (event in events) {
            when (event) {
                is MessengerEvent.IdentityChanged ->
                    notice = "La clé d'un contact a changé : envoi bloqué jusqu'à votre vérification."
                is MessengerEvent.InactivityWarning ->
                    notice = "Un contact inactif sera bientôt supprimé (voir la conversation)."
                is MessengerEvent.ContactExpired -> notice = "Un contact inactif a été supprimé."
                else -> Unit
            }
        }
        if (events.isNotEmpty()) refresh(b)
    }

    private fun startLoops(b: Backend) {
        val jobs = mutableListOf<Job>()
        if (timing.pollMs > 0) {
            jobs += scope.launch {
                while (isActive && backend === b) {
                    pollOnce()
                    delay(if (backgroundSince != null) timing.backgroundPollMs else timing.pollMs)
                }
            }
        }
        if (timing.idleCheckMs > 0) {
            jobs += scope.launch {
                while (isActive && backend === b) {
                    delay(timing.idleCheckMs)
                    checkIdle()
                }
            }
        }
        if (timing.noiseMaxMs > 0) {
            jobs += scope.launch {
                while (isActive && backend === b) {
                    val span = timing.noiseMaxMs - timing.noiseMinMs
                    delay(timing.noiseMinMs + (random.nextDouble() * span).toLong())
                    if (settings.noise) {
                        runCatching { withContext(io) { b.sendNoise() } }
                            .onFailure { if (it is CancellationException) throw it }
                    }
                }
            }
        }
        loops = jobs
    }

    // --- Outils ---

    private fun <T> act(op: (Backend) -> T, done: (T) -> Unit = {}) {
        val b = backend?.takeIf { !uiLocked } ?: return
        touch()
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                val result = withContext(io) { op(b) }
                if (backend === b) {
                    done(result)
                    refresh(b)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (backend === b) error = describe(e)
            } finally {
                busy = false
            }
        }
    }

    private suspend fun refresh(b: Backend) {
        if (uiLocked) return
        val current = (screen as? Screen.Conversation)?.contact
        val loaded = try {
            withContext(io) {
                Triple(b.contacts(), b.pendingInvitations().toInt(), current?.let { b.history(it) })
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (backend === b) error = describe(e)
            return
        }
        if (backend !== b || uiLocked) return
        contacts = loaded.first
        pending = loaded.second
        if (current != null && (screen as? Screen.Conversation)?.contact == current) {
            history = loaded.third.orEmpty()
        }
    }

    private fun readSettings(b: Backend): Settings = Settings(
        relay = b.preference(PREF_RELAY).orEmpty(),
        lockSecs = b.preference(PREF_LOCK)?.toLongOrNull()?.takeIf { it in LOCK_CHOICES }
            ?: Settings.DEFAULT_LOCK_SECS,
        inactivityDays = b.inactivityLimit(),
        queueExpiry = b.preference(PREF_QUEUE_EXPIRY)
            ?.let { name -> QueueExpiry.entries.firstOrNull { it.name == name } }
            ?: QueueExpiry.RELAY,
        noise = b.preference(PREF_NOISE) == "1",
        background = b.preference(PREF_BACKGROUND) == "1",
    )

    companion object {
        /** Longueur minimale de la phrase de passe (octets UTF-8). */
        const val MIN_PASSPHRASE_LEN = 12

        /** Inactivité au premier plan avant verrouillage. */
        const val FOREGROUND_IDLE_MS = 5 * 60 * 1000L

        /** Délais de verrouillage proposés (secondes). */
        val LOCK_CHOICES = listOf(0L, 30L, 60L, 300L, 900L)

        /** Taille maximale d'une pièce jointe (limite du cœur). */
        const val MAX_ATTACHMENT_BYTES = 1 shl 20

        private const val PREF_RELAY = "relay"
        private const val PREF_LOCK = "lock_secs"
        private const val PREF_NOISE = "noise"
        private const val PREF_QUEUE_EXPIRY = "queue_expiry"
        private const val PREF_BACKGROUND = "background"

        /** Message d'erreur affichable : jamais de détail technique ni de donnée. */
        fun describe(e: Throwable): String = when (e) {
            is MessengerException.WrongCredentials -> "Phrase de passe incorrecte."
            is MessengerException.Vault -> "Coffre absent ou illisible."
            is MessengerException.NotFound -> "Élément introuvable."
            is MessengerException.InvalidInput -> "Saisie invalide."
            is MessengerException.Expired -> "Invitation expirée ou déjà utilisée."
            is MessengerException.IdentityMismatch ->
                "L'identité ne correspond pas à l'invitation : connexion refusée."
            is MessengerException.IdentityChanged ->
                "La clé de ce contact a changé : vérifiez-la avant d'envoyer."
            is MessengerException.NotReady -> "Le contact n'a pas encore répondu à l'invitation."
            is MessengerException.Network -> "Réseau Tor indisponible ; réessayez plus tard."
            is MessengerException.Relay -> "Le relais a refusé la demande."
            is MessengerException.NotAdmin -> "Réservé à l'administrateur."
            is MessengerException.GroupFull -> "Groupe complet."
            is MessengerException.Corrupted -> "Données locales corrompues."
            is DeviceSecretException -> "Clé de l'appareil indisponible."
            else -> "Erreur interne."
        }
    }
}
