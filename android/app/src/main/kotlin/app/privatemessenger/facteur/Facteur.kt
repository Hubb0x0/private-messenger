// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.facteur

import android.os.Binder
import android.os.Parcel
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

/**
 * Le facteur (processus `:facteur`) : seul processus de l'application qui parle au réseau (Tor), et qui
 * ne peut jamais ouvrir le coffre. Il ne connaît que la table des files (relais, identifiants, graines
 * d'authentification), les blobs chiffrés en attente de dépôt et les blobs relevés, encore chiffrés.
 * Ce paquet ne référence ni le coffre, ni le cœur, ni le secret de l'appareil, ni le modèle de
 * l'application (règle semgrep `facteur-never-touches-the-vault`).
 */
interface CourierEngine {
    /** Message IPC du processus principal (format strict `pm_courier::ipc`) ; renvoie la réponse. */
    fun handle(request: ByteArray, nowMs: Long): ByteArray

    /** Exécute au plus un créneau échu ; renvoie le délai avant le prochain et le nombre de blobs reçus. */
    fun tick(nowMs: Long): Tick

    /** Délai avant le prochain créneau (`null` : aucune file). */
    fun nextInMs(nowMs: Long): Long?

    /** Réveil UnifiedPush : relève une fois chaque file ; renvoie les blobs reçus (pas de créneau). */
    fun collectNow(): Tick

    /** État à enregistrer (après chaque créneau et chaque requête), `null` s'il n'y a rien à écrire. */
    fun takeState(): ByteArray?

    /** L'état rendu par le dernier [takeState] est écrit, ou non (il sera alors rendu de nouveau). */
    fun stateSaved(done: Boolean) = Unit

    /**
     * Tranche la réponse de la dernière demande : un message confié mais pas [written] est rendu à
     * l'application, qui en garde la copie (RT-38).
     */
    fun settle(answer: ByteArray, written: Boolean): ByteArray

    /** Rythme « Rapide » (sans factices) : seul cas où une notification sans contenu est permise (A1). */
    fun fast(): Boolean

    /** Créneaux attendus par heure pour la table et le rythme actuels (mesures de debug). */
    fun expectedPerHour(): Long

    /** Vrai quand Tor peut transporter du trafic. Ne bloque jamais. */
    fun networkReady(): Boolean = true

    /** Lance le démarrage de Tor s'il n'est pas prêt, sans attendre. */
    fun warmUp() = Unit

    /**
     * Fixe les ponts Tor simples (texte vide : aucun). Renvoie le nombre de ponts retenus, ou `null`
     * si le texte est refusé (rien ne change alors).
     */
    fun setBridges(text: String): Int? = null

    /** Nombre de ponts en vigueur (0 : connexion ordinaire à Tor ; [SavedBridges.BLOCKED] : bloqué). */
    fun bridgeCount(): Int = 0

    /** Interdit tout usage du réseau jusqu'au prochain [setBridges] accepté. */
    fun blockNetwork() = Unit
}

/**
 * Écrit l'état du facteur et dit au moteur si l'écriture a réussi : un message n'est acquitté auprès du
 * relais qu'une fois l'état qui le contient sur le stockage. Écriture manquée (stockage plein, keystore) :
 * rien n'est acquitté, et l'état est redemandé au passage suivant (RT-37). Renvoie `true` si le stockage
 * est à jour.
 */
fun persistState(engine: CourierEngine, write: (ByteArray) -> Boolean): Boolean {
    val bytes = engine.takeState() ?: return true
    var done = false
    try {
        done = write(bytes)
    } finally {
        bytes.fill(0)
        engine.stateSaved(done)
    }
    return done
}

/**
 * Traite une demande de l'application : l'état est écrit **avant** la réponse, qui dit la vérité. Un message
 * envoyé n'est « pris » qu'une fois sur le stockage (RT-38).
 */
fun serve(engine: CourierEngine, request: ByteArray, nowMs: Long, persist: () -> Boolean): ByteArray {
    val answer = engine.handle(request, nowMs)
    return engine.settle(answer, persist())
}

/**
 * Remplace le contenu de [file], et ne renvoie `true` qu'une fois les octets sur le stockage (`fsync`).
 * `false` : l'écriture a échoué et l'ancien contenu est intact.
 */
fun replaceFile(file: File, bytes: ByteArray): Boolean {
    val tmp = File(file.path + ".tmp")
    try {
        file.parentFile?.mkdirs()
        FileOutputStream(tmp).use {
            it.write(bytes)
            it.fd.sync()
        }
    } catch (e: IOException) {
        // Stockage plein : la place prise par l'écriture inachevée est rendue.
        tmp.delete()
        return false
    }
    if (!tmp.renameTo(file)) {
        tmp.delete()
        return false
    }
    // Le renommage lui-même, au mieux : certains systèmes de fichiers refusent de synchroniser un dossier.
    file.parentFile?.let { dir ->
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (e: IOException) {
            // Le contenu, lui, est déjà sur le stockage.
        }
    }
    return true
}

/**
 * Attente entre deux essais de démarrage de Tor : double à chaque essai, de [STARTUP_WAIT_MIN_MS] à
 * [STARTUP_WAIT_MAX_MS] (hors réseau, le facteur ne se réveille pas plus d'une fois par minute).
 */
fun nextStartupWait(previousMs: Long): Long =
    if (previousMs <= 0) STARTUP_WAIT_MIN_MS else minOf(previousMs * 2, STARTUP_WAIT_MAX_MS)

const val STARTUP_WAIT_MIN_MS = 2_000L
const val STARTUP_WAIT_MAX_MS = 60_000L

/**
 * Résultat d'un créneau ; [fired] : un créneau a été exécuté ; [receivedFast] : parmi les blobs reçus,
 * ceux d'une file au rythme effectif Rapide (rythme général, ou conversation réglée sur Rapide).
 */
data class Tick(val nextInMs: Long?, val received: Int, val fired: Boolean = false, val receivedFast: Int = 0)

/** Mesures du facteur pour l'écran « Mesures (debug) » (test de 24 h, docs/DEVICE_TESTING.md). */
data class FacteurStats(val elapsedMs: Long, val slots: Long, val maxGapMs: Long, val expectedPerHour: Long) {
    /** Créneaux attendus depuis le démarrage du facteur, au rythme actuel. */
    val expectedSlots: Long get() = elapsedMs * expectedPerHour / HOUR_MS

    private companion object {
        const val HOUR_MS = 3_600_000L
    }
}

/**
 * Compteurs de créneaux, **en mémoire seulement** (ajout 4 du propriétaire : aucun journal ni horodatage
 * de dépôt écrit dans un fichier) ; remis à zéro à chaque démarrage du processus. L'écart maximal tient
 * compte de l'attente en cours : un facteur arrêté par le système se voit.
 */
class SlotStats(private val startMs: Long) {
    private var slots = 0L
    private var lastMs = startMs
    private var maxGapMs = 0L

    @Synchronized
    fun fired(nowMs: Long) {
        maxGapMs = maxOf(maxGapMs, nowMs - lastMs)
        lastMs = nowMs
        slots++
    }

    @Synchronized
    fun snapshot(nowMs: Long, expectedPerHour: Long): FacteurStats =
        FacteurStats(nowMs - startMs, slots, maxOf(maxGapMs, nowMs - lastMs), expectedPerHour)
}

/**
 * Notification « nouveau message possible » (décision A1 du propriétaire) : jamais en Discret ni en
 * Équilibré (le facteur ne distingue pas un vrai message d'un factice, et ne doit pas le pouvoir) ; en
 * Rapide, seulement si quelque chose est arrivé et que l'application est verrouillée (aucun client lié).
 *
 * Option [fastConversations] (désactivée par défaut, réponse du propriétaire) : même notification, sans
 * aucun contenu ni nom, quand le rythme général n'est pas Rapide mais qu'un blob est arrivé sur la file
 * d'une conversation réglée sur Rapide ([receivedFast]). Les autres files ne notifient jamais.
 */
fun shouldNotify(
    fast: Boolean,
    received: Int,
    appBound: Boolean,
    receivedFast: Int = 0,
    fastConversations: Boolean = false,
): Boolean = !appBound && ((fast && received > 0) || (fastConversations && receivedFast > 0))

/**
 * Point d'entrée du processus principal (service lié **non exporté**). Défense en profondeur : chaque
 * transaction vérifie l'UID appelant ; un autre UID est refusé sans que rien ne soit lu ni exécuté.
 * Formats bornés : requête IPC ≤ [MAX_FRAME] octets, jeton UnifiedPush ≤ [MAX_TOKEN] caractères, ponts
 * Tor ≤ [MAX_BRIDGES_TEXT] caractères.
 */
class FacteurBinder(
    private val ownUid: Int,
    private val handler: Handler,
    /** Vrai seulement dans l'APK de debug : active [STATS] (mesures, aucune donnée de l'utilisateur). */
    private val debug: Boolean = false,
) : Binder() {
    /** Ce que le binder fait faire au service. */
    interface Handler {
        /** Requête IPC (déjà bornée) ; renvoie la réponse. */
        fun call(request: ByteArray): ByteArray

        /** Réveil UnifiedPush relayé par le processus principal (jeton à vérifier). */
        fun wake(token: String)

        /** Jeton UnifiedPush en vigueur (`null` : réveils désactivés). */
        fun setWakeToken(token: String?)

        /** Mesures en mémoire (APK de debug seulement). */
        fun stats(): FacteurStats

        /** Vrai quand Tor peut transporter du trafic (aucune donnée de l'utilisateur). */
        fun networkReady(): Boolean = true

        /** Fixe les ponts Tor ; renvoie leur nombre, ou -1 si le texte est refusé (rien ne change). */
        fun setBridges(text: String): Int = -1

        /** Nombre de ponts en vigueur. */
        fun bridgeCount(): Int = 0

        /**
         * Option « notification pour les conversations Rapides » : la fixe ([set] non nul) ou la lit ;
         * renvoie la valeur en vigueur.
         */
        fun notifyFast(set: Boolean?): Boolean = false
    }

    /** Vrai si l'appelant est notre application ; à appeler en tête de chaque transaction. */
    fun callerAllowed(): Boolean = getCallingUid() == ownUid

    override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
        if (code == INTERFACE_TRANSACTION || code == DUMP_TRANSACTION) return super.onTransact(code, data, reply, flags)
        if (!callerAllowed()) throw SecurityException("appelant refusé")
        when (code) {
            CALL -> {
                val len = data.readInt()
                if (len < 0 || len > MAX_FRAME || reply == null) return false
                val request = ByteArray(len)
                data.readByteArray(request)
                try {
                    val answer = handler.call(request)
                    reply.writeInt(answer.size)
                    reply.writeByteArray(answer)
                } finally {
                    request.fill(0)
                }
            }
            WAKE -> {
                val token = data.readString()?.takeIf { it.isNotEmpty() && it.length <= MAX_TOKEN } ?: return false
                handler.wake(token)
            }
            TOKEN -> {
                val token = data.readString()
                if (token != null && (token.isEmpty() || token.length > MAX_TOKEN)) return false
                handler.setWakeToken(token)
            }
            STATS -> {
                if (!debug || reply == null) return false
                val s = handler.stats()
                reply.writeLong(s.elapsedMs)
                reply.writeLong(s.slots)
                reply.writeLong(s.maxGapMs)
                reply.writeLong(s.expectedPerHour)
            }
            READY -> {
                if (reply == null) return false
                reply.writeInt(if (handler.networkReady()) 1 else 0)
            }
            BRIDGES -> {
                if (reply == null) return false
                // Texte absent : simple lecture du nombre de ponts.
                val text = data.readString()
                if (text != null && text.length > MAX_BRIDGES_TEXT) return false
                reply.writeInt(if (text == null) handler.bridgeCount() else handler.setBridges(text))
            }
            NOTIFY_FAST -> {
                if (reply == null) return false
                // -1 : simple lecture ; 0 ou 1 : nouvelle valeur ; toute autre valeur est refusée.
                val set = when (data.readInt()) {
                    -1 -> null
                    0 -> false
                    1 -> true
                    else -> return false
                }
                reply.writeInt(if (handler.notifyFast(set)) 1 else 0)
            }
            else -> return false
        }
        return true
    }

    companion object {
        /** Requête IPC vers le facteur. */
        const val CALL = FIRST_CALL_TRANSACTION

        /** Réveil UnifiedPush. */
        const val WAKE = FIRST_CALL_TRANSACTION + 1

        /** Jeton UnifiedPush. */
        const val TOKEN = FIRST_CALL_TRANSACTION + 2

        /** Tor est-il prêt ? (réponse : 0 ou 1). */
        const val READY = FIRST_CALL_TRANSACTION + 4

        /** Mesures du facteur (APK de debug seulement ; refusé sinon). */
        const val STATS = FIRST_CALL_TRANSACTION + 3

        /**
         * Ponts Tor : fixe (texte) ou lit (texte absent) ; réponse : nombre de ponts, -1 si refusé,
         * -2 si le réseau est bloqué ([SavedBridges.BLOCKED]).
         */
        const val BRIDGES = FIRST_CALL_TRANSACTION + 5

        /** Notification des conversations Rapides : -1 lit, 0 ou 1 fixe ; réponse : valeur en vigueur. */
        const val NOTIFY_FAST = FIRST_CALL_TRANSACTION + 6

        /** Taille maximale du texte des ponts (`pm_transport::tor::MAX_BRIDGES_TEXT`). */
        const val MAX_BRIDGES_TEXT = 4096

        /** Taille maximale d'une requête IPC (`pm_courier::ipc::MAX_FRAME`). */
        const val MAX_FRAME = 512 * 1024

        /** Taille maximale d'un jeton UnifiedPush (spécification AND_3). */
        const val MAX_TOKEN = 100
    }
}

/** Comparaison en temps constant de deux jetons. */
fun sameToken(a: String, b: String): Boolean = MessageDigest.isEqual(a.toByteArray(), b.toByteArray())
