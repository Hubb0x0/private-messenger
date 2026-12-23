// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.radio

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.os.SystemClock
import java.io.Closeable
import java.util.Timer
import kotlin.concurrent.schedule
import uniffi.pm_ffi.RadioSession
import uniffi.pm_ffi.radioActiveSeconds

/**
 * Commandes du processus `:radio`, bornées et réservées à notre UID : démarrer avec un plan, demander où
 * en est l'activation, arrêter. Aucune ne donne accès à autre chose que des blobs chiffrés.
 */
class RadioBinder(private val ownUid: Int, private val handler: Handler) : Binder() {
    /** Ce que le binder fait faire au service. */
    interface Handler {
        /** Faux si le plan est refusé ou si une activation a déjà eu lieu dans ce processus. */
        fun start(plan: ByteArray): Boolean
        fun phase(): RadioPhase
        fun take(): ByteArray?
        fun stop()
    }

    override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
        if (code == INTERFACE_TRANSACTION || code == DUMP_TRANSACTION) return super.onTransact(code, data, reply, flags)
        if (getCallingUid() != ownUid) throw SecurityException("appelant refusé")
        when (code) {
            START -> {
                val len = data.readInt()
                if (len !in 1..MAX_FRAME || reply == null) return false
                val plan = ByteArray(len)
                data.readByteArray(plan)
                try {
                    reply.writeInt(if (handler.start(plan)) 1 else 0)
                } finally {
                    plan.fill(0)
                }
            }
            STATUS -> {
                if (reply == null) return false
                // Lue avant les blobs : « terminé » n'est annoncé qu'une fois tout rendu.
                val phase = handler.phase()
                val blobs = handler.take()
                reply.writeInt(phase.ordinal)
                reply.writeInt(blobs?.size ?: 0)
                if (blobs != null) reply.writeByteArray(blobs)
            }
            STOP -> handler.stop()
            else -> return false
        }
        return true
    }

    companion object {
        const val START = FIRST_CALL_TRANSACTION
        const val STATUS = FIRST_CALL_TRANSACTION + 1
        const val STOP = FIRST_CALL_TRANSACTION + 2

        /** Un plan complet (24 blobs) ou une réception complète y tiennent ; limite de Binder : 1 Mo. */
        const val MAX_FRAME = 256 * 1024
    }
}

/**
 * Service lié non exporté du processus `:radio` (partie 2, module 5). Il ne vit que le temps d'une
 * activation : dès que l'application s'en délie (fin, bouton, écran quitté, verrouillage, plantage), la
 * radio s'éteint et le processus se termine. Jamais de service de premier plan : rien ne continue écran
 * quitté.
 */
class RadioService : Service(), RadioBinder.Handler {
    private var runner: RadioRunner? = null
    private val timer = Timer(true)

    override fun onBind(intent: Intent?): IBinder = RadioBinder(Process.myUid(), this)

    override fun onUnbind(intent: Intent?): Boolean {
        stop()
        stopSelf()
        return false
    }

    override fun onDestroy() {
        stop()
        super.onDestroy()
        // Clés et blobs ne restent pas en mémoire.
        Process.killProcess(Process.myPid())
    }

    @Synchronized
    override fun start(plan: ByteArray): Boolean {
        if (runner != null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return false
        val session = runCatching { RadioSession(plan) }.getOrNull() ?: return false
        val r = RadioRunner(
            session = session,
            air = AndroidAir(this),
            maxMs = radioActiveSeconds().toLong() * 1000,
            elapsed = SystemClock::elapsedRealtime,
            time = { System.currentTimeMillis() / 1000 },
            watchdog = { ms, action ->
                val task = timer.schedule(ms) { action() }
                Closeable { task.cancel() }
            },
        )
        runner = r
        Thread(r::run).start()
        return true
    }

    override fun phase(): RadioPhase = runner?.phase ?: RadioPhase.LOOKING

    override fun take(): ByteArray? = runner?.take()

    override fun stop() {
        runner?.stop()
    }
}
