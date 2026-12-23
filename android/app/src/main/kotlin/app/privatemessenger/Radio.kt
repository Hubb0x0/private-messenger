// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.Parcel
import app.privatemessenger.radio.RadioBinder
import app.privatemessenger.radio.RadioPermissions
import app.privatemessenger.radio.RadioPhase
import app.privatemessenger.radio.RadioService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Où en est l'activation, et la liste de blobs reçus depuis la dernière demande (`null` : rien). */
class RadioReport(val phase: RadioPhase, val received: ByteArray?)

/** Le processus `:radio` vu du processus principal. Remplacé dans les tests. */
interface RadioControl {
    /** Ce téléphone sait faire (Android 12 au moins, Bluetooth basse consommation). */
    fun supported(): Boolean

    /** Lance une activation ; faux si c'est impossible. Bloquant : jamais sur le fil principal. */
    fun start(plan: ByteArray): Boolean

    /** Bloquant mais bref. Processus disparu : [RadioPhase.UNAVAILABLE]. */
    fun report(): RadioReport

    /** Éteint la radio et met fin au processus. Non bloquant, sans effet si rien ne tourne. */
    fun stop()
}

class AndroidRadio(context: Context) : RadioControl {
    private val context = context.applicationContext
    private var connection: ServiceConnection? = null

    @Volatile
    private var binder: IBinder? = null

    override fun supported(): Boolean = RadioPermissions.supported(context)

    override fun start(plan: ByteArray): Boolean {
        stop()
        val ready = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                binder = service
                ready.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                binder = null
            }
        }
        synchronized(this) {
            connection = conn
            if (!context.bindService(Intent(context, RadioService::class.java), conn, Context.BIND_AUTO_CREATE)) return false
        }
        if (!ready.await(BIND_TIMEOUT_S, TimeUnit.SECONDS)) return false
        return transact(RadioBinder.START, { it.writeInt(plan.size); it.writeByteArray(plan) }) { it.readInt() == 1 } ?: false
    }

    override fun report(): RadioReport = transact(RadioBinder.STATUS, {}) { reply ->
        val phase = RadioPhase.entries.getOrNull(reply.readInt()) ?: RadioPhase.UNAVAILABLE
        val len = reply.readInt()
        val received = if (len in 1..RadioBinder.MAX_FRAME) ByteArray(len).also { reply.readByteArray(it) } else null
        RadioReport(phase, received)
    } ?: RadioReport(RadioPhase.UNAVAILABLE, null)

    /** La déliaison suffit : le service s'éteint dès qu'il n'a plus de client. */
    @Synchronized
    override fun stop() {
        val c = connection ?: return
        connection = null
        binder = null
        runCatching { context.unbindService(c) }
        RadioPermissions.giveBack(context)
    }

    private fun <T> transact(code: Int, write: (Parcel) -> Unit, read: (Parcel) -> T): T? {
        val b = binder ?: return null
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            write(data)
            if (b.transact(code, data, reply, 0)) read(reply) else null
        } catch (e: android.os.RemoteException) {
            null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    private companion object {
        const val BIND_TIMEOUT_S = 10L
    }
}
