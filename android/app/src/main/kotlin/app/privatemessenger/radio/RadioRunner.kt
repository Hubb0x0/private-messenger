// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.radio

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import uniffi.pm_ffi.RadioExchangeInterface
import uniffi.pm_ffi.RadioFound
import uniffi.pm_ffi.RadioSessionInterface
import uniffi.pm_ffi.RadioStep

/** Où en est une activation ; l'ordre est celui des entiers échangés avec le processus principal. */
enum class RadioPhase {
    /** Le téléphone émet ou cherche. */
    LOOKING,

    /** Un appareil est relié : échange en cours. */
    TALKING,

    /** Terminé : tout a été échangé, la radio est éteinte. */
    DONE,

    /** Le contact n'a pas été trouvé dans le temps prévu ; la radio est éteinte. */
    NOT_FOUND,

    /** Bluetooth éteint, refusé ou absent : l'application ne l'allume jamais elle-même. */
    UNAVAILABLE,
    ;

    /** Vrai : plus rien n'est émis. */
    val over: Boolean get() = this != LOOKING && this != TALKING
}

/** Liaison Bluetooth avec un appareil dont on ne sait encore rien. */
interface RadioLink : Closeable {
    val input: InputStream
    val output: OutputStream
}

/** Attente d'une connexion. */
interface RadioDoor : Closeable {
    /** Port Bluetooth (PSM) attribué par le système. */
    val port: Int

    /** Attend un appareil, au plus [ms] millisecondes ; `null` : personne. */
    fun accept(ms: Int): RadioLink?
}

/** La radio du téléphone. Remplacée dans les tests. */
interface RadioAir {
    /** Vrai si le Bluetooth est allumé et permis. */
    fun ready(): Boolean

    /** Ouvre une attente de connexion, avec un nouveau port. */
    fun listen(): RadioDoor?

    /** Émet ces 16 octets, et rien d'autre, jusqu'à la fermeture. */
    fun advertise(bytes: ByteArray): Closeable?

    /** Cherche une annonce que [recognise] accepte, au plus [ms] millisecondes. */
    fun find(wanted: List<ByteArray>, ms: Long, recognise: (ByteArray) -> RadioFound?): Pair<RadioFound, () -> RadioLink?>?
}

/**
 * Une activation : un seul essai de cinq minutes au plus, sur un seul fil. S'arrête à la fin de l'échange,
 * au bout du temps prévu, ou dès [stop]. N'écrit rien et ne garde que les blobs reçus, chiffrés.
 */
class RadioRunner(
    private val session: RadioSessionInterface,
    private val air: RadioAir,
    private val maxMs: Long,
    /** Horloge monotone, en millisecondes. */
    private val elapsed: () -> Long,
    /** Heure, en secondes Unix. */
    private val time: () -> Long,
    private val pause: (Long) -> Unit = { Thread.sleep(it) },
    /** Ferme la liaison si l'échange dépasse sa durée ; renvoie de quoi annuler. */
    private val watchdog: (Long, () -> Unit) -> Closeable,
) {
    @Volatile
    var phase = RadioPhase.LOOKING
        private set

    @Volatile
    private var stopped = false
    private val open = mutableSetOf<Closeable>()
    private val received = ArrayDeque<ByteArray>()
    private var attempts = 0

    /** Liste de blobs reçus (format du cœur) depuis le dernier appel ; `null` : rien. */
    @Synchronized
    fun take(): ByteArray? = received.removeFirstOrNull()

    /** Éteint tout de suite. Peut être appelé de n'importe quel fil. */
    fun stop() {
        stopped = true
        val all = synchronized(open) { open.toList().also { open.clear() } }
        all.forEach { runCatching { it.close() } }
    }

    /** Bloquant : à lancer sur un fil dédié. */
    fun run() {
        val start = elapsed()
        val end = try {
            if (!air.ready()) RadioPhase.UNAVAILABLE
            else if (session.advertises()) advertise(start)
            else seek(start)
        } catch (e: Exception) {
            // Permission retirée ou Bluetooth coupé en cours de route.
            RadioPhase.UNAVAILABLE
        } finally {
            stop()
        }
        phase = end
    }

    private fun left(start: Long): Long = if (stopped) 0 else maxMs - (elapsed() - start)

    private fun <T : Closeable> keep(c: T): T {
        synchronized(open) { open += c }
        // Arrêt demandé entre l'ouverture et l'enregistrement.
        if (stopped) runCatching { c.close() }
        return c
    }

    private fun drop(c: Closeable?) {
        if (c == null) return
        synchronized(open) { open -= c }
        runCatching { c.close() }
    }

    /** Émet et attend ; identifiant, port et attente neufs à chaque fenêtre. */
    private fun advertise(start: Long): RadioPhase {
        while (left(start) > 0) {
            val door = keep(air.listen() ?: return RadioPhase.UNAVAILABLE)
            var sign: Closeable? = null
            try {
                val port = door.port
                if (port !in 1..MAX_PORT) return RadioPhase.UNAVAILABLE
                val advert = session.advert(time().toULong(), port.toUByte()) ?: return RadioPhase.NOT_FOUND
                val window = elapsed() + advert.secondsLeft.toLong() * 1000
                sign = keep(air.advertise(advert.bytes) ?: return RadioPhase.UNAVAILABLE)
                while (true) {
                    val wait = minOf(window - elapsed(), left(start))
                    if (wait <= 0) break
                    val link = door.accept(wait.toInt()) ?: break
                    // Pendant l'échange, plus aucune annonce.
                    drop(sign)
                    if (talk(link, session.exchange(advert.slot), start)) return RadioPhase.DONE
                    if (++attempts >= MAX_ATTEMPTS) return RadioPhase.NOT_FOUND
                    sign = keep(air.advertise(advert.bytes) ?: return RadioPhase.UNAVAILABLE)
                }
            } finally {
                drop(sign)
                drop(door)
            }
            // Attente finie trop tôt (erreur du système) : jamais de boucle serrée.
            if (left(start) > 0) pause(RETRY_MS)
        }
        return RadioPhase.NOT_FOUND
    }

    private fun seek(start: Long): RadioPhase {
        val wanted = session.wanted()
        while (left(start) > 0 && attempts < MAX_ATTEMPTS) {
            val ms = minOf(left(start), SCAN_MS)
            val hit = air.find(wanted, ms) { session.recognise(it) }
            if (hit != null) {
                attempts++
                val link = hit.second()
                if (link != null && talk(link, session.exchange(hit.first.slot), start)) return RadioPhase.DONE
            }
            // Android refuse plus de cinq recherches en trente secondes.
            if (left(start) > 0) pause(SCAN_PAUSE_MS)
        }
        return RadioPhase.NOT_FOUND
    }

    /** Vrai si l'échange est allé au bout avec le contact ; sinon la liaison est fermée sans suite. */
    private fun talk(link: RadioLink, exchange: RadioExchangeInterface, start: Long): Boolean {
        keep(link)
        phase = RadioPhase.TALKING
        val guard = watchdog(minOf(TALK_MS, maxOf(left(start), 1))) { runCatching { link.close() } }
        try {
            var input = ByteArray(0)
            while (true) {
                when (val step = exchange.step(input)) {
                    is RadioStep.Write -> {
                        link.output.write(step.bytes)
                        link.output.flush()
                        input = ByteArray(0)
                    }
                    is RadioStep.Read -> input = readFully(link.input, step.len.toInt())
                    is RadioStep.Done -> {
                        // Celui qui émet écrit en dernier : fermer aussitôt pourrait perdre la fin de sa série. Il
                        // attend que l'autre, qui a tout lu, ferme (durée bornée par `watchdog`).
                        if (session.advertises()) runCatching { link.input.read() }
                        return true
                    }
                }
            }
        } catch (e: Exception) {
            // Inconnu, données modifiées, ou liaison perdue : rien d'autre à en dire.
            return false
        } finally {
            guard.close()
            // Même interrompu : ce qui est déjà reçu et vérifié n'est pas perdu.
            runCatching { exchange.takeReceived() }.getOrNull()?.let { synchronized(this) { received += it } }
            drop(link)
            phase = RadioPhase.LOOKING
        }
    }

    private fun readFully(input: InputStream, len: Int): ByteArray {
        require(len in 1..MAX_READ)
        val out = ByteArray(len)
        var at = 0
        while (at < len) {
            val n = input.read(out, at, len - at)
            if (n <= 0) throw java.io.EOFException()
            at += n
        }
        return out
    }

    companion object {
        /** Connexions tentées ou reçues au plus par activation (un inconnu ne peut pas nous occuper). */
        const val MAX_ATTEMPTS = 8

        /** Durée maximale d'un échange. */
        const val TALK_MS = 90_000L
        const val SCAN_MS = 30_000L
        const val SCAN_PAUSE_MS = 7_000L
        const val RETRY_MS = 1_000L

        /** Le port tient sur un octet dans l'annonce. */
        const val MAX_PORT = 255
        const val MAX_READ = 1 shl 20
    }
}
