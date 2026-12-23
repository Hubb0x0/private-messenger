// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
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
import android.graphics.Bitmap
import uniffi.pm_ffi.ArchiveView
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.BackupExport
import uniffi.pm_ffi.ContactView
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.CourierMode
import uniffi.pm_ffi.CoverWakes
import uniffi.pm_ffi.GroupMessageView
import uniffi.pm_ffi.MemberView
import uniffi.pm_ffi.MessageView
import uniffi.pm_ffi.IntroductionView
import uniffi.pm_ffi.MessengerEvent
import uniffi.pm_ffi.MessengerException
import uniffi.pm_ffi.PushService
import uniffi.pm_ffi.QueueExpiry
import uniffi.pm_ffi.SafetyNumberView
import uniffi.pm_ffi.ScannedQr

/** Écran affiché. */
sealed interface Screen {
    /** Premier lancement : création du compte local. */
    data object Onboarding : Screen

    /** Application verrouillée. */
    data object Unlock : Screen

    /** Onglet Discussions, écran principal : conversations, groupes et archives. */
    data object Chats : Screen

    /** Onglet Contacts : inviter, accepter, présentations, liste des contacts. */
    data object Contacts : Screen

    /** Tutoriel du premier contact : après la création du compte (`first`), ou relu depuis l'aide. */
    data class Tutorial(val first: Boolean) : Screen

    /** Exemption de batterie, au premier lancement, si le rythme choisi la demande. */
    data object Battery : Screen

    /** Invitation publiée (lien et QR), avec l'empreinte de notre clé à faire comparer. */
    data class Invite(val link: String, val fingerprint: String = "") : Screen

    /** Saisie ou scan d'une invitation reçue. */
    data object Accept : Screen

    /**
     * Confirmation avant d'accepter une invitation (collée ou scannée) : empreinte de la clé du contact
     * et relais. Aucun QR ni lien ne déclenche d'action sans cet écran.
     */
    data class ConfirmInvitation(
        val link: String,
        val name: String,
        val fingerprint: String,
        val relay: String,
        val expiresAt: Long,
    ) : Screen

    /** Conversation avec un contact. */
    data class Conversation(val contact: String) : Screen

    /** Réglages d'une conversation. */
    data class ChatSettings(val contact: String) : Screen

    /** Messages d'un groupe. */
    data class Group(val group: String) : Screen

    /** Réglages d'un groupe : membres, ajout et retrait, durée des messages, nom local, départ. */
    data class GroupSettings(val group: String) : Screen

    /** Numéro de sécurité d'un contact. */
    data class Safety(val contact: String) : Screen

    /** Onglet Réglages : sommaire. */
    data object Settings : Screen

    /** Une partie des réglages. */
    data class SettingsPage(val section: SettingsSection) : Screen

    /** Réveils UnifiedPush : explication et activation (tâches 21/22 bis). */
    data object Wake : Screen

    /**
     * Rythme du facteur : explication en clair (données, batterie estimée), choix et exemption de
     * batterie. Affiché d'office au premier lancement (`first`), puis depuis les réglages.
     */
    data class Rhythm(val first: Boolean) : Screen

    /**
     * « Mesures (debug) », APK de debug seulement : créneaux du facteur (test de 24 h écran éteint) et
     * temps de la preuve de travail (docs/DEVICE_TESTING.md). Rien n'est écrit ni envoyé.
     */
    data object Measures : Screen

    /** Conversation archivée, restaurée d'une sauvegarde : lecture seule. */
    data class Archive(val archive: String) : Screen
}

/** Parties des réglages. */
enum class SettingsSection { SECURITY, RELAYS, MESSAGES, QUEUES, BRIDGES, BACKUP, HELP }

/**
 * Le relais [failed] n'a pas pu créer l'invitation (injoignable, ou refus) : [next] est proposé à sa
 * place. [tried] : relais déjà essayés pour cette invitation, jamais proposés de nouveau.
 */
data class InviteFallback(val failed: String, val next: String, val tried: Set<String>)

/** Groupe tel qu'affiché : son nom est local à cet appareil, jamais envoyé. */
data class GroupSummary(val id: String, val name: String)

/** Réglages de l'application, conservés chiffrés dans le coffre. */
data class Settings(
    val relay: String = "",
    val lockSecs: Long = DEFAULT_LOCK_SECS,
    val inactivityDays: UInt? = null,
    /** Durée éphémère appliquée à toute nouvelle conversation, en secondes (0 : aucune). */
    val defaultEphemeral: UInt = 0u,
    /** Dernier nom utilisé dans un groupe (proposé pour le suivant ; visible des membres du groupe). */
    val groupAlias: String = "",
    val queueExpiry: QueueExpiry = QueueExpiry.RELAY,
    val noise: Boolean = false,
    /** Envoi de messages vocaux désactivé : ni bouton, ni demande de microphone, ni enregistrement. */
    val voiceOff: Boolean = false,
    /** Rythme du facteur (Discret par défaut ; décisions du propriétaire). */
    val mode: CourierMode = CourierMode.DISCREET,
    /** Période moyenne de rotation automatique des files, en jours (`null` : désactivée). */
    val rotationDays: UInt? = DEFAULT_ROTATION_DAYS,
    /** Relais de l'utilisateur (le premier sert aux nouvelles invitations ; red team RT-17). */
    val relays: List<String> = emptyList(),
    /** Un seul relais, ou une conversation dont les deux sens passent par le même relais. */
    val relayWarning: Boolean = false,
    /** Pauses leurres par file et par jour (0 : désactivées, le défaut). */
    val decoyPauses: UByte = 0u,
    /** Réveils actifs (inscription auprès d'un relais de réveil, désactivés par défaut). */
    val wake: Boolean = false,
    /** Inscription demandée au distributeur, point de terminaison pas encore reçu. */
    val wakePending: Boolean = false,
    val wakeRelay: String = "",
    val wakeCover: CoverWakes = CoverWakes.OFF,
    val wakeDistributor: String = "",
    /** Jeton d'inscription UnifiedPush (seule authentification des intentions du distributeur). */
    val wakeToken: String = "",
    /** Point de terminaison inscrit (un même point renvoyé par le distributeur ne change rien). */
    val wakeEndpoint: String = "",
) {
    companion object {
        /** Délai de verrouillage par défaut après passage en arrière-plan. */
        const val DEFAULT_LOCK_SECS = 60L

        /** Rotation automatique des files proposée par défaut (moyenne, jours) : renouvellement quotidien. */
        val DEFAULT_ROTATION_DAYS: UInt = 1u
    }
}

/**
 * Cadence des tâches de fond (0 = désactivée, pour les tests). La relève lit l'entrée du facteur (IPC,
 * aucun réseau dans ce processus) ; elle n'a lieu que coffre ouvert.
 */
data class Timing(
    val pollMs: Long = 10_000,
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
    /** Textes affichés (ressources Android, langue de l'application). */
    val texts: Texts,
    private val timing: Timing = Timing(),
    private val notifier: Notifier? = null,
    private val distributors: PushDistributors? = null,
    private val courier: CourierControl? = null,
    private val battery: BatteryExemption? = null,
    private val pow: PowMeter? = null,
    /** Vrai seulement dans l'APK de debug : écran « Mesures (debug) ». */
    val debugTools: Boolean = false,
    /** Bac à sable des médias (processus isolé) : seul endroit où une image est décodée. */
    private val media: MediaSandbox? = null,
    /** Fil des appels au bac à sable (ils peuvent durer : jamais sur celui du cœur). */
    private val mediaIo: CoroutineDispatcher = io,
    /** Messages vocaux : codec Rust, microphone, lecture. */
    private val voice: VoiceKit? = null,
    /** Clavier et services d'accessibilité actifs sur le téléphone. */
    private val threats: LocalThreatSource? = null,
    /** Termine le processus principal après un verrouillage d'urgence (sa mémoire est rendue au système). */
    private val endProcess: () -> Unit = {},
    /** Mémoire de l'époque du coffre, hors du coffre (détection d'une ancienne copie, RT-14). */
    private val epochs: EpochGuard? = null,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val random = SecureRandom()
    private var backend: Backend? = null
    private var loops: List<Job> = emptyList()
    private var lastInteraction = 0L
    private var backgroundSince: Long? = null

    private fun t(id: Int, vararg args: Any): String = texts.get(id, *args)

    private fun describe(e: Throwable): String = describe(texts, e)

    var screen by mutableStateOf<Screen>(if (factory.exists()) Screen.Unlock else Screen.Onboarding)
        private set

    /**
     * Avertissement à l'ouverture : le coffre est une ancienne copie, ou l'appareil ne sait plus quel
     * état du coffre il avait vu (RT-14). `null` : rien à signaler.
     */
    var rollback by mutableStateOf<EpochVerdict?>(null)
        private set

    /** Dernière époque du coffre retenue par l'appareil pendant cette ouverture. */
    private var knownEpoch = -1L
    var busy by mutableStateOf(false)
        private set
    /** Une action attend que Tor ait fini de démarrer : « Connexion à Tor… » est affiché. */
    var connectingTor by mutableStateOf(false)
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

    /**
     * Des messages envoyés sont encore dans le coffre : le service en arrière-plan n'a pas pu les enregistrer
     * (stockage plein, service arrêté). Ils repartent seuls (RT-38).
     */
    var keptHere by mutableStateOf(false)
        private set
    var settings by mutableStateOf(Settings())
        private set

    /**
     * Images que l'utilisateur a choisi d'ouvrir dans la conversation affichée (identifiant du message →
     * pixels rendus par le bac à sable). Rien n'y entre sans un appui ; vidé à chaque changement d'écran
     * et au verrouillage.
     */
    var openedImages by mutableStateOf<Map<String, Bitmap>>(emptyMap())
        private set

    /** Présentations de contacts en cours (lancées ici, puis reçues). */
    var introductions by mutableStateOf<List<IntroductionView>>(emptyList())
        private set

    /** Conversations archivées (restaurées d'une sauvegarde). */
    var archives by mutableStateOf<List<ArchiveView>>(emptyList())
        private set

    /** Sauvegarde qui vient d'être produite : phrase à montrer une seule fois, fichier à enregistrer. */
    var backup by mutableStateOf<BackupExport?>(null)
        private set

    /** Groupes de l'utilisateur. */
    var groups by mutableStateOf<List<GroupSummary>>(emptyList())
        private set

    /** Membres, messages et contacts ajoutables du groupe affiché. */
    var groupMembers by mutableStateOf<List<MemberView>>(emptyList())
        private set
    /** Durée éphémère de ce que l'utilisateur envoie dans le groupe affiché (0 = aucune). */
    var groupEphemeral by mutableStateOf(0u)
        private set

    var groupHistory by mutableStateOf<List<GroupMessageView>>(emptyList())
        private set
    var groupCandidates by mutableStateOf<List<String>>(emptyList())
        private set

    /** Vue unique demandée pour la prochaine photo ou le prochain message vocal envoyé. */
    var viewOnce by mutableStateOf(false)
        private set

    /** Un enregistrement vocal est en cours (le microphone est ouvert). */
    var recording by mutableStateOf(false)
        private set

    /** Identifiant du message vocal en cours de lecture. */
    var playing by mutableStateOf<String?>(null)
        private set

    /** Ce téléphone sait enregistrer un message vocal. */
    val canRecord: Boolean get() = !settings.voiceOff && voice?.recorder?.available == true

    /**
     * Vrai si l'application est déverrouillée. Verrouillée, le coffre est **fermé** (condition du
     * propriétaire) : seul le facteur travaille, sans aucune clé de coffre, d'identité ni de session.
     */
    val unlocked: Boolean get() = backend != null

    /** Clavier tiers et services d'accessibilité actifs, relus à chaque retour au premier plan. */
    var localThreats by mutableStateOf(threats?.read() ?: LocalThreats.NONE)
        private set

    /** Ce que l'utilisateur a déjà lu (« J'ai compris »), tel que [LocalThreats.signature] le décrit. */
    private var threatsRead by mutableStateOf("")

    /**
     * Avertissement à afficher, ou `null`. Coffre fermé, il s'affiche toujours (la phrase de passe va
     * être tapée) ; coffre ouvert, seulement tant qu'il n'a pas été lu ou si quelque chose a changé.
     */
    val threatWarning: LocalThreats?
        get() = localThreats.takeIf { it.any && (!unlocked || it.signature() != threatsRead) }

    /** Relit le clavier et les services d'accessibilité actifs. */
    fun refreshThreats() {
        localThreats = threats?.read() ?: LocalThreats.NONE
    }

    /** « J'ai compris » : l'avertissement ne revient que si le clavier ou les services changent. */
    fun acknowledgeThreats() {
        val read = localThreats.signature()
        act({ it.setPreference(PREF_THREATS_READ, read) }) { threatsRead = read }
    }

    /** Exemption d'optimisation de la batterie accordée (obligatoire en Discret et Équilibré). */
    val batteryExempt: Boolean get() = battery?.granted() ?: true

    // --- Compte et verrouillage ---

    /**
     * Première étape de la création : longueur et égalité des deux saisies, sans les extraire des champs.
     * Les mêmes règles sont vérifiées de nouveau par [createAccount].
     */
    fun checkPassphrase(bytes: Int, same: Boolean): Boolean {
        error = when {
            bytes < MIN_PASSPHRASE_LEN -> t(R.string.error_passphrase_too_short, MIN_PASSPHRASE_LEN)
            !same -> t(R.string.error_passphrases_differ)
            else -> null
        }
        return error == null
    }

    /** Relais absent : le dire sans toucher à la phrase de passe déjà saisie. */
    fun checkRelay(relay: String): Boolean {
        error = if (relay.isBlank()) t(R.string.error_relay_missing) else null
        return error == null
    }

    /** Crée le compte. Les deux phrases de passe sont effacées dans tous les cas. */
    fun createAccount(passphrase: ByteArray, confirm: ByteArray, relay: String) {
        val same = MessageDigest.isEqual(passphrase, confirm)
        confirm.fill(0)
        val problem = when {
            passphrase.size < MIN_PASSPHRASE_LEN ->
                t(R.string.error_passphrase_too_short, MIN_PASSPHRASE_LEN)
            !same -> t(R.string.error_passphrases_differ)
            relay.isBlank() -> t(R.string.error_relay_missing)
            else -> null
        }
        if (problem != null) {
            passphrase.fill(0)
            error = problem
            return
        }
        openWith(passphrase, first = true) { f, p ->
            // Nouveau compte : la mémoire d'époque d'un compte précédent ne le concerne pas.
            epochs?.reset()
            f.create(p).also { b ->
                b.setPreference(PREF_RELAY, relay.trim())
                b.setRelays(listOf(relay.trim()))
                b.setRotation(Settings.DEFAULT_ROTATION_DAYS)
            }
        }
    }

    /** Déverrouille (rouvre le coffre). La phrase de passe est effacée dans tous les cas. */
    fun unlock(passphrase: ByteArray) = openWith(passphrase) { f, p -> f.open(p) }

    private fun openWith(passphrase: ByteArray, first: Boolean = false, op: (BackendFactory, ByteArray) -> Backend) {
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
                onUnlocked(b, first)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = describe(e)
            } finally {
                busy = false
            }
        }
    }

    private suspend fun onUnlocked(b: Backend, first: Boolean) {
        settings = withContext(io) {
            // Coffre d'avant la liste de relais : le relais des invitations en devient le premier.
            val relay = b.preference(PREF_RELAY).orEmpty()
            if (b.relays().isEmpty() && relay.isNotBlank()) runCatching { b.setRelays(listOf(relay)) }
            readSettings(b)
        }
        threatsRead = withContext(io) { b.preference(PREF_THREATS_READ).orEmpty() }
        refreshThreats()
        backend = b
        lastInteraction = clock()
        backgroundSince = null
        // Démarré au premier plan (Android interdit de démarrer ce service depuis l'arrière-plan sans
        // exemption de batterie). Il tourne ensuite en permanence, coffre fermé.
        courier?.start()
        screen = if (first) Screen.Rhythm(first = true) else Screen.Chats
        checkEpoch(b)
        if (backend !== b) return
        // Ce qui a été relevé pendant le verrouillage est traité maintenant, puis l'entretien des files
        // (signe de vie, rotation, destruction des anciennes files) et la table du facteur.
        pollOnce()
        if (backend !== b) return
        runCatching { withContext(io) { b.maintain() } }.onFailure { if (it is CancellationException) throw it }
        syncCourier(b)
        refresh(b)
        startLoops(b)
    }

    /**
     * Compare l'époque du coffre à celle que l'appareil a retenue. Tout va bien : avance quotidienne,
     * puis l'appareil retient la nouvelle époque. Sinon : avertissement, rien n'est retenu tant que
     * l'utilisateur n'a pas choisi. Une erreur du keystore ou du coffre ne bloque jamais l'ouverture.
     */
    private suspend fun checkEpoch(b: Backend) {
        val guard = epochs ?: return
        knownEpoch = -1L
        val verdict = runCatching {
            withContext(io) {
                val verdict = guard.check(b.vaultEpoch().toLong())
                if (verdict == EpochVerdict.OK) {
                    val epoch = b.touchVaultEpoch().toLong()
                    if (guard.record(epoch)) knownEpoch = epoch
                }
                verdict
            }
        }.onFailure { if (it is CancellationException) throw it }.getOrNull() ?: return
        if (backend === b && verdict != EpochVerdict.OK) rollback = verdict
    }

    /** L'appareil retient l'époque du coffre si elle a avancé (contact supprimé, groupe quitté, files renouvelées). */
    private suspend fun syncEpoch(b: Backend) {
        val guard = epochs ?: return
        if (rollback != null) return
        runCatching {
            withContext(io) {
                val epoch = b.vaultEpoch().toLong()
                if (epoch > knownEpoch && guard.record(epoch)) knownEpoch = epoch
            }
        }.onFailure { if (it is CancellationException) throw it }
    }

    /**
     * L'utilisateur, averti, continue avec le coffre ouvert : son époque passe au-delà de celle que
     * l'appareil avait retenue, et l'appareil retient la nouvelle. L'avertissement ne reviendra que
     * pour une copie plus ancienne que cet instant.
     */
    fun continueAfterRollback() {
        val guard = epochs ?: return
        act({ b ->
            val floor = guard.deviceEpoch()
            val epoch = b.advanceVaultEpoch((floor ?: 0L).toULong()).toLong()
            // Mémoire illisible : on repart d'un fichier et d'une clé neufs.
            if (floor == null) guard.reset()
            if (guard.record(epoch)) knownEpoch = epoch
        }) { rollback = null }
    }

    /** Table du facteur à jour (files, rythme). Sans effet visible ; erreur ignorée (réessayée plus tard). */
    private suspend fun syncCourier(b: Backend) {
        val mode = settings.mode
        runCatching { withContext(io) { b.syncCourier(mode) } }.onFailure { if (it is CancellationException) throw it }
    }

    /**
     * Verrouille : confie la table à jour au facteur, puis ferme le coffre et efface l'état affiché. Le
     * facteur continue seul (dépôts et relèves) sans pouvoir rien déchiffrer.
     */
    fun lock() {
        val b = backend ?: return
        backend = null
        loops.forEach { it.cancel() }
        loops = emptyList()
        hideState()
        val mode = settings.mode
        // Après les appels déjà en file sur `io`.
        scope.launch(io) {
            runCatching { b.syncCourier(mode) }
            b.close()
        }
    }

    /**
     * Verrouillage d'urgence : ferme le coffre **tout de suite** (sans confier la table au facteur ni
     * attendre les appels en cours), efface l'état affiché, retire la notification de message, puis
     * termine le processus principal : les clés ne restent pas en mémoire. Aucune donnée n'est effacée ;
     * la prochaine ouverture demande la phrase de passe. Sans coffre ouvert : termine seulement le
     * processus.
     */
    fun emergencyLock() {
        val b = backend
        if (b != null) {
            backend = null
            loops.forEach { it.cancel() }
            loops = emptyList()
            hideState()
            runCatching { b.close() }
        }
        notifier?.clearMessages()
        endProcess()
    }

    /** Verrouillage automatique : toujours la fermeture du coffre. */
    private fun autoLock() = lock()

    private fun hideState() {
        rollback = null
        inviteFallback = null
        threatsRead = ""
        stopVoice()
        viewOnce = false
        groups = emptyList()
        clearGroup()
        clearSearch()
        summaries = emptyMap()
        stale.clear()
        allStale = true
        filter = ChatFilter.ALL
        contacts = emptyList()
        archives = emptyList()
        backup = null
        history = emptyList()
        openedImages = emptyMap()
        safety = null
        pending = 0
        online = null
        keptHere = false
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
        // Jamais de microphone ouvert ni de son joué quand l'application n'est plus à l'écran.
        stopVoice()
        backgroundSince = clock()
        if (settings.lockSecs == 0L) autoLock()
    }

    /** L'application revient au premier plan : verrouille si l'absence a dépassé le délai. */
    fun onForeground() {
        refreshThreats()
        notifier?.clearMessages()
        val since = backgroundSince ?: return
        backgroundSince = null
        if (clock() - since >= settings.lockSecs * 1000) autoLock() else touch()
        // Conversation restée à l'écran : ce qui est arrivé pendant l'absence est maintenant lu.
        backend?.let { b -> scope.launch { refresh(b) } }
    }

    /** Verrouille après [FOREGROUND_IDLE_MS] sans interaction au premier plan. */
    fun checkIdle() {
        // Parler ou écouter, c'est se servir de l'application (cinq minutes au plus).
        if (recording || playing != null) return touch()
        if (unlocked && backgroundSince == null && clock() - lastInteraction >= FOREGROUND_IDLE_MS) {
            autoLock()
        }
    }

    // --- Navigation ---

    /** Affiche un écran (et charge ses données). */
    fun show(target: Screen) {
        val b = backend ?: return
        error = null
        notice = null
        stopVoice()
        viewOnce = false
        backup = null
        history = emptyList()
        openedImages = emptyMap()
        clearGroup()
        clearSearch()
        safety = null
        screen = target
        scope.launch {
            // État des contacts à jour sur chaque écran (alerte de changement de clé, vérification).
            refresh(b)
            when (target) {
                Screen.Settings, is Screen.SettingsPage -> {
                    refreshBridges()
                    refreshNotifyFast()
                }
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
        is Screen.ChatSettings -> show(Screen.Conversation(s.contact)).let { true }
        is Screen.GroupSettings -> show(Screen.Group(s.group)).let { true }
        is Screen.Conversation, is Screen.Group, is Screen.Archive, Screen.Contacts, Screen.Settings ->
            show(Screen.Chats).let { true }
        is Screen.Invite, Screen.Accept -> show(Screen.Contacts).let { true }
        is Screen.ConfirmInvitation -> show(Screen.Accept).let { true }
        is Screen.SettingsPage, Screen.Wake, Screen.Measures -> show(Screen.Settings).let { true }
        is Screen.Rhythm -> show(if (s.first) Screen.Chats else Screen.Settings).let { true }
        Screen.Battery -> show(Screen.Tutorial(first = true)).let { true }
        is Screen.Tutorial -> show(if (s.first) Screen.Chats else Screen.SettingsPage(SettingsSection.HELP)).let { true }
        else -> false
    }

    /** Efface le message d'information affiché. */
    fun dismissNotice() {
        notice = null
        error = null
    }

    /** Premier lancement, rythme choisi : l'exemption de batterie si elle est nécessaire, puis le tutoriel. */
    fun afterRhythm() =
        show(if (settings.mode != CourierMode.FAST && !batteryExempt) Screen.Battery else Screen.Tutorial(first = true))

    // --- Contacts ---

    /** Autre relais proposé après l'échec d'une invitation (question 16, option B). */
    var inviteFallback by mutableStateOf<InviteFallback?>(null)
        private set

    /** Publie une invitation sur le relais choisi dans les réglages. */
    fun invite() = inviteOn(settings.relay, emptySet())

    /** L'utilisateur accepte le relais proposé, pour cette invitation seulement. */
    fun acceptInviteFallback() {
        val f = inviteFallback ?: return
        inviteOn(f.next, f.tried)
    }

    /** L'utilisateur refuse le relais proposé : rien n'est essayé. */
    fun declineInviteFallback() {
        inviteFallback = null
    }

    /**
     * Crée l'invitation sur [relay]. Relais injoignable ou qui refuse : le suivant de la liste qui n'a
     * pas été essayé est **proposé**, jamais utilisé sans accord (question 16, option B).
     */
    private fun inviteOn(relay: String, tried: Set<String>) {
        inviteFallback = null
        act({ b ->
            try {
                Result.success(b.invite(relay) to b.ownFingerprint())
            } catch (e: MessengerException.Network) {
                Result.failure(e)
            } catch (e: MessengerException.Relay) {
                Result.failure(e)
            }
        }) { result ->
            result.onSuccess { (link, fingerprint) -> screen = Screen.Invite(link, fingerprint) }
                .onFailure { e ->
                    val used = tried + relay
                    val next = settings.relays.firstOrNull { it !in used }
                    if (next == null) error = describe(e) else inviteFallback = InviteFallback(relay, next, used)
                }
        }
    }

    /**
     * Invitation collée ou scannée : classée par le cœur (sans effet), puis montrée pour confirmation
     * ([Screen.ConfirmInvitation]). Rien n'est accepté ici.
     */
    fun reviewInvitation(link: String, name: String) {
        val bytes = link.trim().toByteArray(Charsets.ISO_8859_1)
        if (name.isBlank() || bytes.isEmpty()) {
            error = t(R.string.error_name_and_invitation)
            return
        }
        if (QrPolicy.kind(bytes) != QrPolicy.Kind.INVITATION) {
            error = t(R.string.error_invalid_invitation)
            return
        }
        act({ it.scanQr(bytes) }) { scanned ->
            if (scanned is ScannedQr.Invitation) {
                screen = Screen.ConfirmInvitation(
                    scanned.link,
                    name.trim(),
                    scanned.fingerprint,
                    scanned.relay,
                    scanned.expiresAt.toLong(),
                )
            } else {
                error = t(R.string.error_invalid_invitation)
            }
        }
    }

    /** Accepte l'invitation confirmée par l'utilisateur. */
    fun confirmInvitation(s: Screen.ConfirmInvitation) =
        act({ it.accept(s.link, settings.relay, s.name) }) { id -> screen = Screen.Conversation(id) }

    /** QR de vérification scanné, en attente de confirmation avant la comparaison. */
    var pendingVerification by mutableStateOf<ByteArray?>(null)
        private set

    /** QR scanné sur l'écran du numéro de sécurité : retenu seulement si c'est un QR de vérification. */
    fun scannedVerification(scanned: ByteArray) {
        if (QrPolicy.kind(scanned) != QrPolicy.Kind.VERIFICATION) return
        act({ it.scanQr(scanned) }) { r ->
            if (r is ScannedQr.Verification) pendingVerification = r.code
        }
    }

    /** Abandonne le QR de vérification scanné. */
    fun cancelVerification() {
        pendingVerification = null
    }

    /** Renomme un contact (nom local). */
    fun rename(contact: String, name: String) {
        if (name.isBlank()) return
        act({ it.rename(contact, name.trim()) })
    }

    /** Supprime un contact, ses clés et ses files. */
    fun deleteContact(contact: String) = act({
        it.setPreference(PREF_READ + contact, null)
        it.deleteContact(contact)
    }) { screen = Screen.Chats }

    /** Repousse l'expiration d'un contact inactif. */
    fun postponeExpiry(contact: String) = act({ it.postponeExpiry(contact) }) {
        notice = t(R.string.notice_expiry_postponed)
    }

    /** Compare le QR scanné chez le contact (après confirmation). */
    fun verifyScanned(contact: String, scanned: ByteArray) =
        act({ it.verifyScanned(contact, scanned) to it.safetyNumber(contact) }) { (ok, number) ->
            pendingVerification = null
            safety = number
            if (ok) {
                notice = t(R.string.notice_contact_verified)
            } else {
                error = t(R.string.error_qr_mismatch)
            }
        }

    /** Accepte la nouvelle clé d'un contact après vérification. */
    fun acceptIdentityChange(contact: String) = act({ it.acceptIdentityChange(contact) }) {
        notice = t(R.string.notice_key_accepted)
    }

    // --- Messages ---

    /** Envoie un texte. */
    fun send(contact: String, text: String, replyTo: String? = null) {
        if (text.isBlank()) return
        act({ it.sendText(contact, text, replyTo) })
    }

    /** Modifie un message envoyé. */
    fun edit(contact: String, target: String, text: String) {
        if (text.isBlank()) return
        act({ it.editText(contact, target, text) })
    }

    /** Supprime un message envoyé, chez les deux participants. */
    fun deleteForEveryone(contact: String, target: String) =
        act({ it.deleteForEveryone(contact, target) })

    /**
     * Envoie une pièce jointe. Une photo (JPEG ou PNG) n'est jamais envoyée telle quelle : voir
     * [sendImage]. Les autres formats d'image sont refusés (leurs métadonnées ne seraient pas retirées).
     */
    fun sendAttachment(contact: String, mime: String, name: String?, data: ByteArray) {
        if (mime == "image/jpeg" || mime == "image/png") return sendImage(contact, data)
        if (mime.startsWith("image/")) {
            error = t(R.string.error_image_format)
            return
        }
        if (viewOnce) {
            error = t(R.string.error_view_once_kind)
            return
        }
        if (data.isEmpty() || data.size > MAX_ATTACHMENT_BYTES) {
            error = t(R.string.error_attachment_size)
            return
        }
        // Un fichier audio choisi reste un fichier ordinaire : il n'est jamais décodé par l'application.
        // Seul un enregistrement fait ici est un « message vocal ».
        act({ it.sendAttachment(contact, AttachmentType.FILE, mime, name, data, false) })
    }

    /**
     * Envoie une photo : décodée par le bac à sable, puis **réencodée** à partir des seuls pixels. Aucun
     * octet du fichier choisi ne part (ni EXIF, ni GPS, ni vignette, ni nom de fichier), et le fichier
     * lui-même — peut-être reçu d'ailleurs, donc hostile — n'est jamais analysé dans ce processus.
     */
    private fun sendImage(contact: String, data: ByteArray) =
        sendImage(data, MAX_ATTACHMENT_BYTES) { b, encoded, once ->
            b.sendAttachment(contact, AttachmentType.IMAGE, "image/jpeg", null, encoded, once)
        }

    private fun sendImage(data: ByteArray, limit: Int, send: (Backend, ByteArray, Boolean) -> Unit) {
        val b = backend ?: return
        val sandbox = media
        if (sandbox == null || data.isEmpty() || data.size > MAX_IMAGE_SOURCE_BYTES) {
            error = t(R.string.error_photo_size)
            return
        }
        val once = viewOnce
        touch()
        busy = true
        error = null
        scope.launch {
            val encoded = try {
                withContext(mediaIo) {
                    sandbox.decodeImage(data)?.let { encodeOutgoingImage(it, limit) }
                }
            } finally {
                busy = false
            }
            if (backend !== b) return@launch
            if (encoded == null) {
                error = t(R.string.error_photo_unreadable)
            } else {
                act({ send(it, encoded, once) }) {
                    viewOnce = false
                }
            }
        }
    }

    // --- Messages vocaux (règle 11 : jamais d'appel ; microphone ouvert seulement pendant l'enregistrement) ---

    /** Arrête tout : microphone relâché, enregistrement oublié, lecture coupée. */
    private fun stopVoice() {
        val v = voice ?: return
        if (recording) {
            recording = false
            v.recorder.cancel()
            v.giveBack()
        }
        if (playing != null) {
            playing = null
            v.player.stop()
        }
    }

    /**
     * « Désactiver l'envoi de vocaux » : un enregistrement en cours est abandonné, et la permission du
     * microphone, si elle avait été accordée, est rendue au système. L'écoute des vocaux reçus reste
     * possible (elle ne demande aucune permission).
     */
    fun setVoiceOff(off: Boolean) {
        if (off) {
            stopVoice()
            voice?.giveBack?.invoke()
        }
        saveSetting(PREF_VOICE_OFF, if (off) "1" else "0") { copy(voiceOff = off) }
    }

    /** L'utilisateur a refusé le microphone : rien n'est enregistré. */
    fun microphoneRefused() {
        error = t(R.string.error_microphone_refused)
    }

    /**
     * Commence un enregistrement (l'écran a déjà obtenu la permission du microphone). Dans un groupe il
     * s'arrête de lui-même à [GROUP_VOICE_MS] : au-delà, il ne tiendrait pas dans l'envoi étalé.
     */
    fun startRecording() {
        val v = voice ?: return
        if (backend == null || recording || busy || !canRecord) return
        stopVoice()
        touch()
        error = null
        val limit = if (screen is Screen.Group) GROUP_VOICE_MS else v.codec.maxDurationMs
        if (v.recorder.start(limit)) recording = true else error = t(R.string.error_microphone_unavailable)
    }

    /**
     * Termine l'enregistrement : le microphone est relâché **avant** tout le reste ; `send` faux
     * l'abandonne, sinon le son est encodé puis envoyé.
     */
    fun finishRecording(contact: String, send: Boolean) =
        finishRecording(send, MAX_ATTACHMENT_BYTES) { b, data, once ->
            b.sendAttachment(contact, AttachmentType.VOICE, VOICE_MIME, null, data, once)
        }

    /** Comme [finishRecording], pour un groupe. */
    fun finishGroupRecording(group: String, send: Boolean) =
        finishRecording(send, GROUP_MEDIA_BYTES) { b, data, once ->
            b.sendGroupAttachment(group, AttachmentType.VOICE, data, once)
        }

    private fun finishRecording(send: Boolean, limit: Int, deliver: (Backend, ByteArray, Boolean) -> Unit) {
        val v = voice ?: return
        if (!recording) return
        recording = false
        touch()
        if (!send) {
            v.recorder.cancel()
            v.giveBack()
            return
        }
        v.recorder.halt()
        v.giveBack()
        val b = backend ?: return v.recorder.cancel()
        val once = viewOnce
        busy = true
        scope.launch {
            val data = try {
                withContext(mediaIo) { v.recorder.finish() }
            } finally {
                busy = false
            }
            if (backend !== b) return@launch
            when {
                data == null -> error = t(R.string.error_recording_short)
                data.size > limit -> error = t(R.string.error_recording_long)
                else -> act({ deliver(it, data, once) }) {
                    viewOnce = false
                }
            }
        }
    }

    /** Message affiché (conversation, archive ou groupe) d'identifiant `id`. */
    private fun shownMessage(id: String): MessageView? =
        if (screen is Screen.Group) groupHistory.firstOrNull { it.message.id == id }?.message
        else history.firstOrNull { it.id == id }

    /** Durée à afficher d'un message vocal, arrondie au palier (secondes) ; `null` s'il est mal formé. */
    fun voiceSeconds(data: ByteArray): Int? {
        val codec = voice?.codec ?: return null
        return codec.audibleMs(data)?.let { codec.paddedDurationMs(it) / 1000 }
    }

    /**
     * Écoute un message vocal, à la demande de l'utilisateur ; un second appui l'arrête. Le message est
     * décodé par le cœur Rust, jamais par le lecteur multimédia du système.
     */
    fun playVoice(messageId: String) {
        val v = voice ?: return
        val b = backend ?: return
        if (recording) return
        val wasPlaying = playing == messageId
        stopVoice()
        if (wasPlaying) return
        val data = (shownMessage(messageId)?.content as? Content.Attachment)
            ?.takeIf { it.kind == AttachmentType.VOICE && !it.viewOnce }?.data ?: return
        touch()
        scope.launch {
            val pcm = withContext(mediaIo) { v.codec.decode(data) }
            if (backend !== b || recording || playing != null || shownMessage(messageId) == null) return@launch
            if (pcm == null) {
                error = t(R.string.error_voice_unreadable)
            } else {
                playing = messageId
                v.player.play(pcm, v.codec.sampleRate) { if (playing == messageId) playing = null }
            }
        }
    }

    /**
     * Séance de lecture de QR dans le bac à sable (appel bloquant : fil d'analyse de la caméra). `null`
     * sans bac à sable : aucun QR n'est alors lu, jamais de décodage dans ce processus.
     */
    fun openQrScan(): QrScan? = media?.openQrScan()

    /**
     * Ouvre une image reçue ou envoyée, à la demande de l'utilisateur (rien n'est affiché d'office) :
     * décodage dans le bac à sable, pixels bruts redessinés ici.
     */
    fun openImage(messageId: String) {
        val b = backend ?: return
        val sandbox = media ?: return
        val data = (shownMessage(messageId)?.content as? Content.Attachment)
            ?.takeIf { it.kind == AttachmentType.IMAGE && !it.viewOnce }?.data ?: return
        touch()
        scope.launch {
            val bitmap = withContext(mediaIo) { sandbox.decodeImage(data) }
            if (backend !== b || shownMessage(messageId) == null) return@launch
            if (bitmap == null) error = t(R.string.error_image_unreadable) else openedImages = openedImages + (messageId to bitmap)
        }
    }

    // --- Groupes ---

    private fun clearGroup() {
        groupMembers = emptyList()
        groupEphemeral = 0u
        groupHistory = emptyList()
        groupCandidates = emptyList()
    }

    private fun checkGroupNames(name: String, alias: String): Boolean {
        if (name.isBlank() || name.length > MAX_GROUP_NAME || alias.isBlank() || alias.length > MAX_GROUP_NAME) {
            error = t(R.string.error_group_name, MAX_GROUP_NAME)
            return false
        }
        if (settings.relay.isBlank()) {
            error = t(R.string.error_relay_first)
            return false
        }
        return true
    }

    /**
     * Crée un groupe dont l'utilisateur est l'administrateur. `name` reste sur cet appareil ; `alias` est
     * le nom que les membres verront.
     */
    fun createGroup(name: String, alias: String) {
        if (!checkGroupNames(name, alias)) return
        val relay = settings.relay
        act({
            val id = it.createGroup(relay, alias.trim())
            it.setPreference(PREF_GROUP_NAME + id, name.trim())
            it.setPreference(PREF_GROUP_ALIAS, alias.trim())
            id
        }) { id ->
            settings = settings.copy(groupAlias = alias.trim())
            screen = Screen.Group(id)
        }
    }

    /** Change le nom local d'un groupe (jamais envoyé). */
    fun renameGroup(group: String, name: String) {
        if (name.isBlank() || name.length > MAX_GROUP_NAME) return
        act({ it.setPreference(PREF_GROUP_NAME + group, name.trim()) })
    }

    /**
     * Autorise ce contact à ajouter l'utilisateur à un groupe (consentement explicite) : lui envoie une
     * clé de groupe. `alias` est le nom que les membres du groupe verront.
     */
    fun shareGroupKey(contact: String, alias: String) {
        if (!checkGroupNames(alias, alias)) return
        val relay = settings.relay
        act({
            it.shareGroupKey(contact, relay, alias.trim())
            it.setPreference(PREF_GROUP_ALIAS, alias.trim())
        }) {
            settings = settings.copy(groupAlias = alias.trim())
            notice = t(R.string.notice_group_key_shared)
        }
    }

    /** Ajoute au groupe un contact qui y a consenti (administrateur seulement). */
    fun addGroupMember(group: String, contact: String) = act({ it.addMember(group, contact) })

    /** Retire un membre : les clés du groupe sont renouvelées (administrateur seulement). */
    fun removeGroupMember(group: String, index: UInt) = act({ it.removeMember(group, index) })

    /** Envoie un texte au groupe. */
    fun sendGroup(group: String, text: String, replyTo: String? = null) {
        if (text.isBlank()) return
        act({ it.sendGroupText(group, text, replyTo) })
    }

    /**
     * Envoie une photo au groupe : même chemin que [sendAttachment] (décodée par le bac à sable, réencodée
     * à partir des pixels), en plus petit. L'envoi s'étale ensuite sur une heure environ.
     */
    fun sendGroupPhoto(group: String, mime: String, data: ByteArray) {
        if (mime != "image/jpeg" && mime != "image/png") {
            error = t(R.string.error_image_format)
            return
        }
        sendImage(data, GROUP_MEDIA_BYTES) { b, encoded, once ->
            b.sendGroupAttachment(group, AttachmentType.IMAGE, encoded, once)
        }
    }

    /** Règle la durée éphémère de ce que l'utilisateur envoie dans ce groupe (0 = aucune). */
    fun setGroupEphemeral(group: String, seconds: UInt) = act({ it.setGroupEphemeral(group, seconds) })

    /** Quitte un groupe : son état, sa boîte, son historique et son nom local disparaissent. */
    fun leaveGroup(group: String) = act({
        try {
            it.leaveGroup(group)
        } finally {
            it.setPreference(PREF_READ + group, null)
            it.setPreference(PREF_GROUP_NAME + group, null)
        }
    }) {
        // Les messages du groupe quitté ne restent pas en mémoire.
        clearGroup()
        screen = Screen.Chats
    }

    /** Demande (ou annule) la vue unique pour la prochaine photo ou le prochain message vocal. */
    fun toggleViewOnce() {
        touch()
        viewOnce = !viewOnce
    }

    /**
     * Ouvre une photo ou un message vocal reçu à vue unique. Le contenu est **retiré du coffre avant
     * d'être montré** : il ne s'ouvre qu'une fois, même s'il se révèle illisible. La photo reste à l'écran
     * jusqu'à sa fermeture ([closeImage]), au changement d'écran ou au verrouillage ; le message vocal est
     * joué une fois. Décodage dans le bac à sable, comme pour tout média.
     */
    fun openOnce(messageId: String) {
        val b = backend ?: return
        val from = screen
        if (from !is Screen.Conversation && from !is Screen.Group) return
        val message = shownMessage(messageId)?.takeIf { !it.outgoing } ?: return
        val kind = (message.content as? Content.Attachment)?.takeIf { it.viewOnce && !it.opened }?.kind ?: return
        if (recording || busy) return
        stopVoice()
        touch()
        busy = true
        error = null
        scope.launch {
            val shown: Any? = try {
                withContext(mediaIo) {
                    val data = when (from) {
                        is Screen.Group -> b.openGroupOnce(from.group, messageId)
                        is Screen.Conversation -> b.openOnce(from.contact, messageId)
                    }
                    try {
                        when (kind) {
                            AttachmentType.IMAGE -> media?.decodeImage(data)
                            AttachmentType.VOICE -> voice?.codec?.decode(data)
                            else -> null
                        }
                    } finally {
                        data.fill(0)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            } finally {
                busy = false
            }
            if (backend !== b) return@launch
            refresh(b)
            val v = voice
            when {
                screen != from -> Unit
                shown is Bitmap -> openedImages = openedImages + (messageId to shown)
                shown is ByteArray && v != null && !recording && playing == null -> {
                    playing = messageId
                    v.player.play(shown, v.codec.sampleRate) { if (playing == messageId) playing = null }
                }
                else -> error = t(R.string.error_once_unreadable)
            }
        }
    }

    /** Ferme une photo ouverte (pour une vue unique, elle ne pourra plus être rouverte). */
    fun closeImage(messageId: String) {
        touch()
        openedImages = openedImages - messageId
    }

    /** Règle la durée des messages éphémères (0 = désactivés). */
    fun setEphemeral(contact: String, seconds: UInt) = act({ it.setEphemeral(contact, seconds) })

    /**
     * Rythme de CETTE conversation : Rapide (envoi immédiat, sans message factice) ou
     * rythme général. Le facteur reçoit la nouvelle table juste après ([act]).
     */
    fun setContactFast(contact: String, fast: Boolean) = act({ it.setContactFast(contact, fast) })

    // --- Sauvegarde chiffrée manuelle ---
    // Rien n'est écrit hors du coffre sans un geste : l'export ne produit qu'un fichier en mémoire, que
    // l'utilisateur enregistre lui-même où il veut. La phrase n'est jamais gardée.

    /** Produit une sauvegarde chiffrée ; l'écran montre ensuite la phrase et propose d'enregistrer. */
    fun exportBackup(withAttachments: Boolean) = act({ it.exportBackup(withAttachments) }) { backup = it }

    /** La sauvegarde a été enregistrée ou abandonnée : la phrase et le fichier quittent la mémoire de l'écran. */
    fun backupDone() {
        backup?.file?.fill(0)
        backup = null
    }

    /** Restaure une sauvegarde en conversations archivées (lecture seule). */
    fun importBackup(file: ByteArray, phrase: String) = act({
        try {
            it.importBackup(file, phrase).toInt()
        } catch (e: MessengerException.WrongCredentials) {
            null
        }
    }) { restored ->
        if (restored == null) error = t(R.string.error_backup_phrase) else notice = t(R.string.notice_backup_restored, restored)
    }

    /** Efface définitivement une conversation archivée. */
    fun deleteArchive(archive: String) = act({ it.deleteArchive(archive) }) {
        if ((screen as? Screen.Archive)?.archive == archive) {
            history = emptyList()
            screen = Screen.Chats
        }
    }

    // --- Présentations de contacts ---
    // Chaque étape réseau est un geste de l'utilisateur : rien ne part à la réception d'un message.

    /** Propose à deux contacts d'entrer en contact ; [first] créera l'invitation s'il accepte. */
    fun introduce(first: String, second: String) =
        act({ it.introduce(first, second) }) { notice = t(R.string.notice_introduction_sent) }

    /** Accepte une présentation reçue (invitation ou file de réponse sur le relais des réglages). */
    fun acceptIntroduction(id: String) = act({ it.acceptIntroduction(id, settings.relay) })

    /** Refuse une présentation reçue ou annule une présentation lancée : rien n'est envoyé. */
    fun declineIntroduction(id: String) = act({ it.declineIntroduction(id) })

    /** Transmet l'invitation au second contact, quand les deux ont accepté. */
    fun forwardIntroduction(id: String) =
        act({ it.forwardIntroduction(id) }) { notice = t(R.string.notice_introduction_forwarded) }

    /** Utilise l'invitation transmise : ouvre la conversation avec le contact présenté. */
    fun finishIntroduction(id: String) =
        act({ it.finishIntroduction(id) }) { contact -> screen = Screen.Conversation(contact) }

    // --- Réglages ---

    /** Relais utilisé pour les nouvelles invitations. */
    fun setRelay(relay: String) {
        if (relay.isBlank()) return
        val r = relay.trim()
        val list = listOf(r) + settings.relays.filter { it != r }
        act({
            it.setPreference(PREF_RELAY, r)
            it.setRelays(list.take(MAX_RELAYS))
            it.relayWarning()
        }) { warning -> settings = settings.copy(relay = r, relays = list.take(MAX_RELAYS), relayWarning = warning) }
    }

    /** Ajoute un relais à la liste (sens des conversations et files de réserve sur des relais différents). */
    fun addRelay(relay: String) {
        val r = relay.trim()
        if (r.isBlank() || r in settings.relays) return
        if (settings.relays.size >= MAX_RELAYS) {
            error = t(R.string.error_too_many_relays, MAX_RELAYS)
            return
        }
        setRelays(settings.relays + r)
    }

    /** Retire un relais de la liste (jamais le relais des nouvelles invitations). */
    fun removeRelay(relay: String) {
        if (relay == settings.relay) return
        setRelays(settings.relays - relay)
    }

    private fun setRelays(list: List<String>) = act({
        it.setRelays(list)
        it.relayWarning()
    }) { warning -> settings = settings.copy(relays = list, relayWarning = warning) }

    /** Pauses leurres du facteur (0, 1 ou 3 par jour et par file ; désactivées par défaut). */
    fun setDecoyPauses(perDay: UByte) = act({ it.setDecoyPauses(perDay) }) {
        settings = settings.copy(decoyPauses = perDay)
    }

    /** Délai de verrouillage après passage en arrière-plan. */
    fun setLockSecs(secs: Long) = saveSetting(PREF_LOCK, secs.toString()) { copy(lockSecs = secs) }

    /**
     * Rythme du facteur (Discret, Équilibré, Rapide). Enregistré dans le coffre et confié aussitôt au
     * facteur avec la table des files.
     */
    fun setMode(mode: CourierMode) = act({
        it.setPreference(PREF_MODE, mode.name)
        it.syncCourier(mode)
    }) { settings = settings.copy(mode = mode) }

    /** Demande l'exemption d'optimisation de la batterie (écran système). */
    fun requestBatteryExemption() {
        battery?.request()
    }

    /**
     * « Renouveler toutes mes files » (après saisie ou perte du téléphone) : nouvelles files annoncées
     * chiffrées à chaque contact, demande de remplacement des files où nous écrivons, anciennes files
     * abandonnées (détruites après 3 jours) ; les boîtes de groupe sont remplacées de la même façon.
     * Une table saisie avant devient inutile.
     */
    fun renewAllQueues() = act({
        val n = it.renewAllQueues()
        it.syncCourier(settings.mode)
        n
    }) { n -> notice = t(R.string.notice_queues_renewed, n.toLong()) }

    /** Mesures du facteur (écran de debug), `null` si indisponibles. */
    var facteurStats by mutableStateOf<app.privatemessenger.facteur.FacteurStats?>(null)
        private set

    /** Mesures de preuve de travail (écran de debug). */
    var powResults by mutableStateOf<List<PowResult>>(emptyList())
        private set

    /** Mesure de preuve de travail en cours. */
    var measuring by mutableStateOf(false)
        private set

    /** Ouvre l'écran « Mesures (debug) » (sans effet hors APK de debug). */
    fun openMeasures() {
        if (debugTools) show(Screen.Measures)
    }

    // --- Notification pour les conversations Rapides (option, désactivée par défaut) ---

    /** Option en vigueur dans le facteur ; `null` tant qu'il n'a pas répondu. */
    var notifyFast by mutableStateOf<Boolean?>(null)
        private set

    /** Relit l'option (écran des réglages). */
    fun refreshNotifyFast() {
        val c = courier ?: return
        scope.launch { notifyFast = withContext(io) { runCatching { c.notifyFast(null) }.getOrNull() } }
    }

    /**
     * Active ou non la notification « Nouveau message possible » pour les conversations réglées sur
     * Rapide. Le réglage vit dans le facteur, seul à pouvoir notifier quand l'application est fermée.
     */
    fun setNotifyFast(on: Boolean) {
        val c = courier ?: return
        touch()
        scope.launch { notifyFast = withContext(io) { runCatching { c.notifyFast(on) }.getOrNull() } }
    }

    // --- Ponts Tor (étape 1 : ponts simples) ---

    /** Nombre de ponts en vigueur dans le facteur ; `null` tant qu'il n'a pas répondu. */
    var bridgeCount by mutableStateOf<Int?>(null)
        private set

    /** Relit le nombre de ponts (écran des réglages). */
    fun refreshBridges() {
        val c = courier ?: return
        scope.launch { bridgeCount = withContext(io) { runCatching { c.bridgeCount() }.getOrNull() } }
    }

    /**
     * Fixe les ponts Tor du facteur (texte vide : retour à la connexion ordinaire). Le texte n'est
     * gardé que par le facteur (fichier scellé par le keystore) ; il n'est pas réaffiché.
     */
    fun setBridges(text: String) {
        val c = courier ?: return
        touch()
        error = null
        notice = null
        scope.launch {
            val count = withContext(io) { runCatching { c.setBridges(text) }.getOrNull() }
            if (count == null) {
                error = t(R.string.error_bridges)
                refreshBridges()
            } else {
                bridgeCount = count
                notice = if (count == 0) t(R.string.notice_bridges_off) else t(R.string.notice_bridges_on, count)
            }
        }
    }

    /** Relit les compteurs du facteur (en mémoire dans son processus). */
    fun refreshFacteurStats() {
        if (!debugTools) return
        scope.launch { facteurStats = withContext(io) { courier?.stats() } }
    }

    /** Mesure le temps de la preuve de travail à 20, 21 et 22 bits ([POW_RUNS] essais chacune). */
    fun measurePow() {
        val meter = pow ?: return
        if (!debugTools || measuring) return
        measuring = true
        powResults = emptyList()
        scope.launch {
            try {
                for (bits in POW_BITS) {
                    val r = runCatching { withContext(io) { meter.measure(bits, POW_RUNS) } }
                        .onFailure { if (it is CancellationException) throw it }
                        .getOrNull() ?: break
                    powResults = powResults + r
                }
            } finally {
                measuring = false
            }
        }
    }

    /** Période moyenne de rotation automatique des files (`null` : désactivée). */
    fun setRotation(days: UInt?) = act({ it.setRotation(days) }) { settings = settings.copy(rotationDays = days) }

    /** Bruit de trafic (messages factices à intervalles aléatoires). */
    fun setNoise(on: Boolean) = saveSetting(PREF_NOISE, if (on) "1" else "0") { copy(noise = on) }

    /** Expiration des contacts inactifs (`null` = désactivée). */
    /** Durée éphémère des nouvelles conversations (0 : aucune) ; les conversations existantes ne changent pas. */
    fun setDefaultEphemeral(seconds: UInt) = act({ it.setDefaultEphemeral(seconds) }) {
        settings = settings.copy(defaultEphemeral = seconds)
    }

    fun setInactivityLimit(days: UInt?) = act({ it.setInactivityLimit(days) }) {
        settings = settings.copy(inactivityDays = days)
    }

    /** Durée de vie des files sans relève (expiration de l'identité). */
    fun setQueueExpiry(expiry: QueueExpiry) = act({
        it.setQueueExpiry(expiry)
        it.setPreference(PREF_QUEUE_EXPIRY, expiry.name)
    }) { settings = settings.copy(queueExpiry = expiry) }

    // --- Réveils UnifiedPush (tâches 21/22 bis, désactivés par défaut) ---

    /** Distributeurs UnifiedPush installés sur l'appareil. */
    fun distributors(): List<String> = distributors?.available().orEmpty()

    /**
     * Active les réveils : demande un point de terminaison au distributeur choisi ; l'inscription auprès
     * du relais de réveil suit sa réception ([onPush]). Un réveil fait relever le facteur aussitôt, même
     * application verrouillée (il vérifie le jeton lui-même).
     */
    fun enableWake(wakeRelay: String, cover: CoverWakes, distributor: String) {
        val d = distributors ?: return
        val relay = wakeRelay.trim()
        val problem = when {
            relay.isBlank() -> t(R.string.error_wake_relay_missing)
            relay == settings.relay -> t(R.string.error_wake_relay_same)
            distributor !in d.available() -> t(R.string.error_distributor_missing)
            else -> null
        }
        if (problem != null) {
            error = problem
            return
        }
        val token = UUID.randomUUID().toString()
        act({
            it.setPreference(PREF_WAKE_RELAY, relay)
            it.setPreference(PREF_WAKE_COVER, cover.name)
            it.setPreference(PREF_WAKE_DISTRIBUTOR, distributor)
            it.setPreference(PREF_WAKE_TOKEN, token)
        }) {
            settings = settings.copy(
                wakePending = true,
                wakeRelay = relay,
                wakeCover = cover,
                wakeDistributor = distributor,
                wakeToken = token,
            )
            d.register(distributor, token)
            courier?.setWakeToken(token)
            notice = t(R.string.notice_wake_requested)
        }
    }

    /** Désactive les réveils : supprime l'inscription, prévient les contacts, retire le distributeur. */
    fun disableWake() {
        val s = settings
        act({
            it.disableWake()
            WAKE_PREFS.forEach { name -> it.setPreference(name, null) }
        }) {
            if (s.wakeDistributor.isNotEmpty() && s.wakeToken.isNotEmpty()) {
                distributors?.unregister(s.wakeDistributor, s.wakeToken)
            }
            courier?.setWakeToken(null)
            settings = settings.copy(
                wake = false,
                wakePending = false,
                wakeDistributor = "",
                wakeToken = "",
                wakeEndpoint = "",
            )
        }
    }

    /**
     * Intention du distributeur UnifiedPush. Un réveil est relayé au facteur, coffre ouvert ou fermé : il
     * vérifie le jeton (intention forgée par une autre application : ignorée) et relève une fois chaque
     * file, rien d'autre (règle A4) ; son contenu n'est jamais lu. Les autres intentions exigent le coffre
     * ouvert (inscription auprès du relais de réveil) : coffre fermé, elles sont ignorées.
     */
    fun onPush(signal: PushSignal) {
        if (signal is PushSignal.Wake) courier?.wake(signal.token)
        val b = backend ?: return
        val s = settings
        val token = s.wakeToken.takeIf { it.isNotEmpty() } ?: return
        fun mine(t: String) = MessageDigest.isEqual(t.toByteArray(), token.toByteArray())
        when (signal) {
            is PushSignal.NewEndpoint -> if (mine(signal.token)) {
                signal.ack?.let { distributors?.ack(s.wakeDistributor, token, it) }
                // Point inchangé (distributeur redémarré) : pas de nouvelle inscription ni d'adresse.
                if (s.wake && MessageDigest.isEqual(signal.endpoint.toByteArray(), s.wakeEndpoint.toByteArray())) {
                    return
                }
                quietly(b, {
                    it.enableWake(s.wakeRelay, PushService.UnifiedPush(signal.endpoint), s.wakeCover, s.relay)
                    it.setPreference(PREF_WAKE_ENDPOINT, signal.endpoint)
                }) { ok ->
                    settings = settings.copy(
                        wake = ok,
                        wakePending = false,
                        wakeEndpoint = if (ok) signal.endpoint else settings.wakeEndpoint,
                    )
                    if (ok) notice = t(R.string.notice_wake_enabled) else error = t(R.string.error_wake_relay_refused)
                }
            }
            is PushSignal.Wake -> if (mine(signal.token)) {
                signal.ack?.let { distributors?.ack(s.wakeDistributor, token, it) }
            }
            is PushSignal.Failed -> if (mine(signal.token)) {
                forgetWake(b)
                error = t(R.string.error_distributor_refused)
            }
            is PushSignal.Unregistered -> if (mine(signal.token)) {
                forgetWake(b)
                notice = t(R.string.notice_wake_disabled_by_distributor)
            }
            PushSignal.Ignored -> Unit
        }
    }

    /** Oubli local des réveils (inscription perdue ou retirée par le distributeur). */
    private fun forgetWake(b: Backend) {
        courier?.setWakeToken(null)
        settings = settings.copy(
            wake = false,
            wakePending = false,
            wakeDistributor = "",
            wakeToken = "",
            wakeEndpoint = "",
        )
        quietly(b, {
            it.disableWake()
            WAKE_PREFS.forEach { name -> it.setPreference(name, null) }
        }) {}
    }

    /** Appel au cœur sans exiger l'interface déverrouillée (intentions reçues en arrière-plan). */
    private fun quietly(b: Backend, op: (Backend) -> Unit, done: (Boolean) -> Unit) {
        scope.launch {
            val ok = try {
                withContext(io) { op(b) }
                true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                false
            }
            if (backend === b) done(ok)
        }
    }

    private fun saveSetting(name: String, value: String, update: Settings.() -> Settings) =
        act({ it.setPreference(name, value) }) { settings = settings.update() }

    // --- Relève ---

    /** Relève les files maintenant (bouton « Relever »). */
    fun pollNow() {
        touch()
        scope.launch { pollOnce() }
    }

    /**
     * Traite une fois ce que le facteur a relevé (blobs restés chiffrés jusqu'ici) ; les envois en
     * attente partent aux créneaux du facteur.
     */
    suspend fun pollOnce() {
        val b = backend ?: return
        val events = try {
            withContext(io) { b.poll() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (backend === b) {
                online = false
                checkKept(b)
                dropExpired(b)
            }
            return
        }
        if (backend !== b) return
        online = true
        val incoming = events.any {
            it is MessengerEvent.Message || it is MessengerEvent.ContactConnected ||
                it is MessengerEvent.ContactRequested || it is MessengerEvent.GroupMessage
        }
        // Application déverrouillée mais en arrière-plan : notification sans contenu (verrouillée, le
        // coffre est fermé et seul le facteur décide, décision A1).
        if (incoming && backgroundSince != null) notifier?.newMessages()
        if (events.any { it is MessengerEvent.WakeLost }) {
            // Inscription perdue côté relais de réveil : le cœur l'a oubliée et a prévenu les contacts.
            val s = settings
            if (s.wakeDistributor.isNotEmpty()) distributors?.unregister(s.wakeDistributor, s.wakeToken)
            forgetWake(b)
            notice = t(R.string.notice_wake_lost)
        }
        for (event in events) {
            when (event) {
                is MessengerEvent.IdentityChanged ->
                    notice = t(R.string.notice_identity_changed)
                is MessengerEvent.InactivityWarning ->
                    notice = t(R.string.notice_inactivity_warning)
                is MessengerEvent.ContactExpired -> {
                    notice = t(R.string.notice_contact_expired)
                    forgetPreference(b, PREF_READ + event.contact)
                }
                is MessengerEvent.QueueLost ->
                    notice = t(R.string.notice_queue_lost)
                is MessengerEvent.GroupKeyReceived -> notice = t(R.string.notice_group_key_received)
                is MessengerEvent.GroupJoined -> notice = t(R.string.notice_group_joined)
                is MessengerEvent.GroupRemoved -> {
                    notice = t(R.string.notice_group_removed)
                    forgetPreference(b, PREF_GROUP_NAME + event.group)
                    forgetPreference(b, PREF_READ + event.group)
                }
                is MessengerEvent.QueueRestored ->
                    notice = t(R.string.notice_queue_restored)
                is MessengerEvent.Introduction -> notice = t(R.string.notice_introduction)
                else -> Unit
            }
        }
        markStale(events)
        if (events.isNotEmpty()) {
            // Une file a pu changer (rétablissement, renouvellement demandé par un contact, rotation).
            syncCourier(b)
            refresh(b)
        } else {
            checkKept(b)
            dropExpired(b)
        }
    }

    private suspend fun checkKept(b: Backend) {
        runCatching { withContext(io) { b.hasUnsent() } }
            .onFailure { if (it is CancellationException) throw it }
            .getOrNull()
            ?.let { if (backend === b) keptHere = it }
    }

    private suspend fun forgetPreference(b: Backend, name: String) {
        runCatching { withContext(io) { b.setPreference(name, null) } }
            .onFailure { if (it is CancellationException) throw it }
    }

    /**
     * Un message éphémère quitte l'écran à son échéance même si rien d'autre n'arrive : l'historique
     * affiché est relu à chaque relève, réussie ou non, tant qu'il contient un message à échéance.
     */
    private suspend fun dropExpired(b: Backend) {
        val shown = history + groupHistory.map { it.message }
        val now = System.currentTimeMillis() / 1000
        // Les aperçus de la liste aussi : le début d'un message échu n'y reste pas.
        val previews = summaries.values.any { (it.nextExpiry ?: Long.MAX_VALUE) <= now }
        if (previews || shown.any { it.expiresAt != null }) refresh(b)
    }

    private fun startLoops(b: Backend) {
        val jobs = mutableListOf<Job>()
        if (timing.pollMs > 0) {
            jobs += scope.launch {
                while (isActive && backend === b) {
                    delay(timing.pollMs)
                    pollOnce()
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
        val b = backend ?: return
        touch()
        busy = true
        error = null
        notice = null
        scope.launch {
            // L'action attend elle-même que Tor soit prêt (dans le facteur) ; pendant ce temps,
            // l'écran le dit au lieu de laisser croire à une panne.
            val watch = launch { watchTor() }
            try {
                val result = withContext(io) { op(b) }
                if (backend === b) {
                    done(result)
                    // Invitation, contact accepté ou supprimé : la table du facteur suit.
                    syncCourier(b)
                    refresh(b)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (backend === b) error = describe(e)
            } finally {
                watch.cancel()
                connectingTor = false
                busy = false
            }
        }
    }

    private suspend fun watchTor() {
        val c = courier ?: return
        while (true) {
            connectingTor = !withContext(io) { runCatching { c.torReady() }.getOrDefault(true) }
            delay(TOR_WATCH_MS)
        }
    }

    /** Conversation ou archive dont l'historique est à l'écran. */
    private fun shownHistory(): String? = when (val s = screen) {
        is Screen.Conversation -> s.contact
        is Screen.Archive -> s.archive
        else -> null
    }

    /** Groupe dont les messages ou les réglages sont à l'écran. */
    private fun shownGroup(): String? = when (val s = screen) {
        is Screen.Group -> s.group
        is Screen.GroupSettings -> s.group
        else -> null
    }

    private suspend fun refresh(b: Backend) {
        val current = shownHistory()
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
        if (backend !== b) return
        contacts = loaded.first
        pending = loaded.second
        // Une conversation établie peut changer l'avertissement « relais ».
        runCatching { withContext(io) { b.relayWarning() } }
            .onFailure { if (it is CancellationException) throw it }
            .getOrNull()
            ?.let { if (backend === b) settings = settings.copy(relayWarning = it) }
        runCatching { withContext(io) { b.introductions() } }
            .onFailure { if (it is CancellationException) throw it }
            .getOrNull()
            ?.let { if (backend === b) introductions = it }
        runCatching { withContext(io) { b.archives() } }
            .onFailure { if (it is CancellationException) throw it }
            .getOrNull()
            ?.let { if (backend === b) archives = it }
        checkKept(b)
        syncEpoch(b)
        if (current != null && shownHistory() == current) {
            history = loaded.third.orEmpty()
            dropGone(history)
        }
        refreshGroups(b)
        refreshSummaries(b)
        if (search.isNotEmpty()) searchHistories(b)
    }

    // --- Liste des discussions : aperçus, non lus, recherche (en mémoire, coffre ouvert seulement) ---

    /** Résumé de chaque conversation et de chaque groupe (identifiant → résumé). */
    var summaries by mutableStateOf<Map<String, ChatSummary>>(emptyMap())
        private set

    var filter by mutableStateOf(ChatFilter.ALL)
        private set

    /** Recherche en cours : gardée en mémoire seulement, effacée au changement d'écran et au verrouillage. */
    var search by mutableStateOf("")
        private set

    /** Conversations dont un message contient la recherche (identifiant → extrait). */
    var searchHits by mutableStateOf<Map<String, String>>(emptyMap())
        private set

    private var searching: Job? = null

    /** Conversations dont le résumé est à refaire ; [allStale] : toutes. */
    private val stale = mutableSetOf<String>()
    private var allStale = true

    fun selectFilter(value: ChatFilter) {
        touch()
        filter = value
    }

    /** Texte tapé dans la recherche : noms tout de suite, messages après une courte pause. */
    fun searchFor(text: String) {
        val b = backend ?: return
        touch()
        search = text.trim().take(MAX_SEARCH)
        searchHits = emptyMap()
        searching?.cancel()
        if (search.isEmpty()) return
        searching = scope.launch {
            delay(SEARCH_DELAY_MS)
            searchHistories(b)
        }
    }

    private fun clearSearch() {
        searching?.cancel()
        search = ""
        searchHits = emptyMap()
    }

    /** Historiques lus un par un : aucun index, rien d'écrit. */
    private suspend fun searchHistories(b: Backend) {
        val query = search
        val people = contacts.map { it.id }
        val rooms = groups.map { it.id }
        val hits = runCatching {
            withContext(io) {
                buildMap {
                    for (id in people) ChatList.find(b.history(id), query)?.let { put(id, it) }
                    for (id in rooms) ChatList.find(b.groupHistory(id).map { it.message }, query)?.let { put(id, it) }
                }
            }
        }.onFailure { if (it is CancellationException) throw it }.getOrNull() ?: return
        if (backend === b && search == query) searchHits = hits
    }

    /**
     * Refait les résumés qui ont pu changer, et retient « lu jusqu'ici » pour la conversation affichée au
     * premier plan. Ce repère est une préférence du coffre (SQLCipher), effacée avec la conversation.
     */
    private suspend fun refreshSummaries(b: Backend) {
        val people = contacts.map { it.id }
        val rooms = groups.map { it.id }
        val now = System.currentTimeMillis() / 1000
        val open = when (val s = screen) {
            is Screen.Conversation -> s.contact
            is Screen.Group -> s.group
            else -> null
        }
        val read = open?.takeIf { backgroundSince == null }
        val known = summaries
        val todo = (people + rooms).filterTo(mutableSetOf()) { id ->
            allStale || id in stale || id == open || known[id].let { it == null || (it.nextExpiry ?: Long.MAX_VALUE) <= now }
        }
        stale.clear()
        allStale = false
        val fresh = runCatching {
            withContext(io) {
                todo.associateWith { id ->
                    val messages = if (id in people) b.history(id) else b.groupHistory(id).map { it.message }
                    val saved = b.preference(PREF_READ + id)
                    val marker = if (id == read) ChatList.marker(messages) ?: saved else saved
                    if (marker != saved) b.setPreference(PREF_READ + id, marker)
                    ChatList.summarize(messages, marker)
                }
            }
        }.onFailure {
            stale += todo
            if (it is CancellationException) throw it
        }.getOrNull() ?: return
        if (backend !== b) return
        summaries = (known + fresh).filterKeys { it in people || it in rooms }
    }

    /** Note les conversations touchées par ce que la relève a rapporté. */
    private fun markStale(events: List<MessengerEvent>) {
        for (event in events) {
            when (event) {
                is MessengerEvent.Message -> stale += event.contact
                is MessengerEvent.MessageEdited -> stale += event.contact
                is MessengerEvent.MessageDeleted -> stale += event.contact
                is MessengerEvent.GroupMessage -> stale += event.group
                else -> allStale = true
            }
        }
    }

    /** Une photo ouverte ou un vocal en lecture disparaît avec son message. */
    private fun dropGone(shown: List<MessageView>) {
        val present = shown.mapTo(mutableSetOf()) { it.id }
        openedImages = openedImages.filterKeys { it in present }
        if (playing != null && playing !in present) stopVoice()
    }

    private class GroupDetail(
        val members: List<MemberView>,
        val history: List<GroupMessageView>,
        val candidates: List<String>,
        val ephemeral: UInt,
    )

    private suspend fun refreshGroups(b: Backend) {
        val shown = shownGroup()
        val loaded = try {
            withContext(io) {
                val ids = b.groups()
                val unnamed = t(R.string.groups_unnamed)
                val list = ids.map { GroupSummary(it, b.preference(PREF_GROUP_NAME + it) ?: unnamed) }
                val detail = shown?.takeIf { it in ids }?.let {
                    GroupDetail(b.groupMembers(it), b.groupHistory(it), b.groupCandidates(), b.groupEphemeral(it))
                }
                list to detail
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (backend === b) error = describe(e)
            return
        }
        if (backend !== b) return
        groups = loaded.first
        if (shown == null || shownGroup() != shown) return
        val detail = loaded.second
        if (detail == null) {
            // Retiré du groupe (ou groupe quitté) pendant qu'il était affiché.
            clearGroup()
            screen = Screen.Chats
        } else {
            groupMembers = detail.members
            groupHistory = detail.history
            groupCandidates = detail.candidates
            groupEphemeral = detail.ephemeral
            dropGone(detail.history.map { it.message })
        }
    }

    private fun readSettings(b: Backend): Settings = Settings(
        relay = b.preference(PREF_RELAY).orEmpty(),
        lockSecs = b.preference(PREF_LOCK)?.toLongOrNull()?.takeIf { it in LOCK_CHOICES }
            ?: Settings.DEFAULT_LOCK_SECS,
        inactivityDays = b.inactivityLimit(),
        defaultEphemeral = b.defaultEphemeral(),
        groupAlias = b.preference(PREF_GROUP_ALIAS).orEmpty(),
        queueExpiry = b.preference(PREF_QUEUE_EXPIRY)
            ?.let { name -> QueueExpiry.entries.firstOrNull { it.name == name } }
            ?: QueueExpiry.RELAY,
        noise = b.preference(PREF_NOISE) == "1",
        voiceOff = b.preference(PREF_VOICE_OFF) == "1",
        mode = b.preference(PREF_MODE)
            ?.let { name -> CourierMode.entries.firstOrNull { it.name == name } }
            ?: CourierMode.DISCREET,
        rotationDays = b.rotation(),
        relays = b.relays(),
        relayWarning = b.relayWarning(),
        decoyPauses = b.decoyPauses(),
        wake = b.wakeRelay() != null,
        wakePending = b.wakeRelay() == null && !b.preference(PREF_WAKE_TOKEN).isNullOrEmpty(),
        wakeRelay = b.preference(PREF_WAKE_RELAY).orEmpty(),
        wakeCover = b.preference(PREF_WAKE_COVER)
            ?.let { name -> CoverWakes.entries.firstOrNull { it.name == name } }
            ?: CoverWakes.OFF,
        wakeDistributor = b.preference(PREF_WAKE_DISTRIBUTOR).orEmpty(),
        wakeToken = b.preference(PREF_WAKE_TOKEN).orEmpty(),
        wakeEndpoint = b.preference(PREF_WAKE_ENDPOINT).orEmpty(),
    )

    companion object {
        /** Nombre maximal de relais dans la liste (comme le cœur). */
        const val MAX_RELAYS = 16

        /** Intervalle entre deux questions « Tor est-il prêt ? » pendant qu'une action attend. */
        const val TOR_WATCH_MS = 500L

        /** Pauses leurres proposées, par jour et par file. */
        val DECOY_CHOICES: List<UByte> = listOf(0u, 1u, 3u)

        /** Longueur minimale de la phrase de passe (octets UTF-8). */
        const val MIN_PASSPHRASE_LEN = 12

        /** Inactivité au premier plan avant verrouillage. */
        const val FOREGROUND_IDLE_MS = 5 * 60 * 1000L

        /** Délais de verrouillage proposés (secondes). */
        val LOCK_CHOICES = listOf(0L, 30L, 60L, 300L, 900L)

        /** Type annoncé d'un message vocal (le cœur l'impose de toute façon). */
        const val VOICE_MIME = "audio/x-pm-voice"

        /** Taille maximale d'une pièce jointe (limite du cœur). */
        const val MAX_ATTACHMENT_BYTES = 1 shl 20

        /** Photo ou vocal de groupe : sous la limite du cœur (`MAX_GROUP_MEDIA_LEN`, vérifié là-bas). */
        const val GROUP_MEDIA_BYTES = 240 * 1024

        /** Vocal de groupe : à 16 kbit/s, tient dans [GROUP_MEDIA_BYTES] avec un tiers de marge. */
        const val GROUP_VOICE_MS = 90_000

        /** Taille maximale d'une photo choisie pour l'envoi (elle est réencodée sous 1 Mio). */
        /** Taille maximale d'un fichier de sauvegarde lu pour une restauration (celle du cœur, arrondie). */
        const val MAX_BACKUP_BYTES = 33 * 1024 * 1024

        const val MAX_IMAGE_SOURCE_BYTES = app.privatemessenger.sandbox.ImageSandbox.MAX_INPUT

        private const val PREF_RELAY = "relay"
        private const val PREF_THREATS_READ = "local_threats_read"
        private const val PREF_GROUP_NAME = "group_name_"
        /** Suivi de l'identifiant du contact ou du groupe : dernier message lu. */
        private const val PREF_READ = "read_"
        private const val MAX_SEARCH = 100
        const val SEARCH_DELAY_MS = 250L
        private const val PREF_GROUP_ALIAS = "group_alias"

        /** Longueur maximale d'un nom de groupe ou d'un nom affiché dans un groupe. */
        const val MAX_GROUP_NAME = 40
        private const val PREF_LOCK = "lock_secs"
        private const val PREF_NOISE = "noise"
        private const val PREF_VOICE_OFF = "voice_off"
        private const val PREF_QUEUE_EXPIRY = "queue_expiry"
        private const val PREF_MODE = "courier_mode"
        private const val PREF_WAKE_RELAY = "wake_relay"
        private const val PREF_WAKE_COVER = "wake_cover"
        private const val PREF_WAKE_DISTRIBUTOR = "wake_distributor"
        private const val PREF_WAKE_TOKEN = "wake_token"
        private const val PREF_WAKE_ENDPOINT = "wake_endpoint"
        private val WAKE_PREFS = listOf(PREF_WAKE_COVER, PREF_WAKE_DISTRIBUTOR, PREF_WAKE_TOKEN, PREF_WAKE_ENDPOINT)

        /** Message d'erreur affichable : jamais de détail technique ni de donnée. */
        fun describe(texts: Texts, e: Throwable): String = texts.get(
            when (e) {
                is MessengerException.WrongCredentials -> R.string.error_wrong_passphrase
                is MessengerException.Vault -> R.string.error_vault
                is MessengerException.NotFound -> R.string.error_not_found
                is MessengerException.InvalidInput -> R.string.error_invalid_input
                is MessengerException.Expired -> R.string.error_expired
                is MessengerException.IdentityMismatch -> R.string.error_identity_mismatch
                is MessengerException.IdentityChanged -> R.string.error_identity_changed
                is MessengerException.NotReady -> R.string.error_not_ready
                is MessengerException.Network -> R.string.error_network
                is MessengerException.Relay -> R.string.error_relay
                is MessengerException.NotAdmin -> R.string.error_not_admin
                is MessengerException.GroupFull -> R.string.error_group_full
                is MessengerException.TooManyPending -> R.string.error_too_many_pending
                is MessengerException.Corrupted -> R.string.error_corrupted
                is ScreenLockRequiredException -> R.string.error_screen_lock_required
                is ScreenLockRemovedException -> R.string.error_screen_lock_removed
                is DeviceSecretException -> R.string.error_device_secret
                else -> R.string.error_internal
            },
        )
    }
}
