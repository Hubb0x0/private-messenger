// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.Parcel
import app.privatemessenger.facteur.FacteurBinder
import app.privatemessenger.facteur.FacteurService
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.facteur.SavedBridges
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import uniffi.pm_ffi.CourierChannel
import uniffi.pm_ffi.MessengerException

/**
 * Le facteur vu du processus principal, qui n'a **aucun accès réseau** (décision D) : tout passe par le
 * service lié non exporté du processus `:facteur`. Remplacé dans les tests.
 */
interface CourierControl {
    /** Démarre le facteur en service de premier plan (depuis l'application au premier plan). */
    fun start()

    /** Se lie au facteur et renvoie le canal IPC (bloquant : jamais sur le fil principal). */
    fun channel(): CourierChannel

    /** Rompt la liaison (verrouillage : le coffre est fermé, le facteur continue seul). */
    fun release()

    /** Mesures du facteur (APK de debug seulement, `null` sinon). Bloquant : jamais sur le fil principal. */
    fun stats(): FacteurStats?

    /** Relaie un réveil UnifiedPush (le facteur vérifie le jeton). Non bloquant. */
    fun wake(token: String)

    /** Transmet le jeton UnifiedPush en vigueur (`null` : réveils désactivés). Non bloquant. */
    fun setWakeToken(token: String?)

    /**
     * Vrai quand Tor peut transporter du trafic. Bloquant mais bref (jamais sur le fil principal) ;
     * facteur injoignable : vrai (rien à annoncer, l'opération dira l'erreur).
     */
    fun torReady(): Boolean = true

    /**
     * Fixe les ponts Tor simples du facteur (texte vide : aucun). Renvoie le nombre de ponts retenus,
     * ou `null` si le texte est refusé ou le facteur injoignable. Bloquant : jamais sur le fil principal.
     */
    fun setBridges(text: String): Int? = null

    /** Nombre de ponts en vigueur ; `null` si le facteur est injoignable. Bloquant. */
    fun bridgeCount(): Int? = null

    /**
     * Option « notification pour les conversations Rapides » du facteur : la fixe ([set] non nul) ou la
     * lit ; renvoie la valeur en vigueur, `null` si le facteur est injoignable. Bloquant.
     */
    fun notifyFast(set: Boolean?): Boolean? = null
}

/** Canal IPC par Binder : une transaction par requête, réponse bornée. */
class BinderChannel(private val binder: IBinder) : CourierChannel {
    override fun call(request: ByteArray): ByteArray {
        if (request.size > FacteurBinder.MAX_FRAME) throw MessengerException.InvalidInput()
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInt(request.size)
            data.writeByteArray(request)
            if (!binder.transact(FacteurBinder.CALL, data, reply, 0)) throw MessengerException.Network()
            val len = reply.readInt()
            if (len < 0 || len > FacteurBinder.MAX_FRAME) throw MessengerException.Network()
            return ByteArray(len).also { reply.readByteArray(it) }
        } catch (e: android.os.RemoteException) {
            throw MessengerException.Network()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    /** Tor est-il prêt ? Facteur injoignable : vrai. */
    fun ready(): Boolean {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            !binder.transact(FacteurBinder.READY, data, reply, 0) || reply.readInt() != 0
        } catch (e: android.os.RemoteException) {
            true
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    /** Ponts Tor : fixe ([text]) ou lit (`null`) ; nombre de ponts, `null` si refusé ou injoignable. */
    fun bridges(text: String?): Int? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeString(text)
            if (!binder.transact(FacteurBinder.BRIDGES, data, reply, 0)) return null
            reply.readInt().takeIf { it >= 0 || it == SavedBridges.BLOCKED }
        } catch (e: android.os.RemoteException) {
            null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    /** Notification des conversations Rapides : fixe ou lit (`null`) ; `null` si injoignable. */
    fun notifyFast(set: Boolean?): Boolean? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInt(if (set == null) -1 else if (set) 1 else 0)
            if (!binder.transact(FacteurBinder.NOTIFY_FAST, data, reply, 0)) return null
            reply.readInt() == 1
        } catch (e: android.os.RemoteException) {
            null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    /** Mesures du facteur ; `null` hors APK de debug ou facteur injoignable. */
    fun stats(): FacteurStats? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            if (!binder.transact(FacteurBinder.STATS, data, reply, 0)) return null
            FacteurStats(reply.readLong(), reply.readLong(), reply.readLong(), reply.readLong())
        } catch (e: android.os.RemoteException) {
            null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }
}

/** Facteur réel (processus `:facteur`). */
class AndroidCourier(context: Context) : CourierControl {
    private val context = context.applicationContext
    private val intent get() = Intent(context, FacteurService::class.java)
    private var connection: ServiceConnection? = null
    private var binder: IBinder? = null

    override fun start() {
        context.startForegroundService(intent)
    }

    @Synchronized
    override fun channel(): CourierChannel {
        binder?.takeIf { it.isBinderAlive }?.let { return BinderChannel(it) }
        release()
        val ready = CountDownLatch(1)
        var got: IBinder? = null
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                got = service
                ready.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                binder = null
            }
        }
        if (!context.bindService(intent, conn, Context.BIND_AUTO_CREATE)) throw MessengerException.Network()
        connection = conn
        if (!ready.await(BIND_TIMEOUT_S, TimeUnit.SECONDS)) {
            release()
            throw MessengerException.Network()
        }
        val b = got ?: throw MessengerException.Network()
        binder = b
        return BinderChannel(b)
    }

    override fun stats(): FacteurStats? =
        runCatching { (channel() as BinderChannel).stats() }.getOrNull()

    override fun torReady(): Boolean =
        runCatching { (channel() as BinderChannel).ready() }.getOrDefault(true)

    override fun setBridges(text: String): Int? =
        runCatching { (channel() as BinderChannel).bridges(text) }.getOrNull()

    override fun bridgeCount(): Int? =
        runCatching { (channel() as BinderChannel).bridges(null) }.getOrNull()

    override fun notifyFast(set: Boolean?): Boolean? =
        runCatching { (channel() as BinderChannel).notifyFast(set) }.getOrNull()

    @Synchronized
    override fun release() {
        connection?.let { runCatching { context.unbindService(it) } }
        connection = null
        binder = null
    }

    override fun wake(token: String) = oneShot(FacteurBinder.WAKE) { it.writeString(token) }

    override fun setWakeToken(token: String?) = oneShot(FacteurBinder.TOKEN) { it.writeString(token) }

    /** Liaison brève, transaction unique hors du fil principal, puis déliaison. */
    private fun oneShot(code: Int, write: (Parcel) -> Unit) {
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val self = this
                Thread {
                    val data = Parcel.obtain()
                    try {
                        write(data)
                        service?.transact(code, data, null, 0)
                    } catch (e: android.os.RemoteException) {
                        // Facteur indisponible : le réveil est perdu, la relève régulière continue.
                    } finally {
                        data.recycle()
                        runCatching { context.unbindService(self) }
                    }
                }.start()
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
        }
        context.bindService(intent, conn, Context.BIND_AUTO_CREATE)
    }

    private companion object {
        const val BIND_TIMEOUT_S = 20L
    }
}
