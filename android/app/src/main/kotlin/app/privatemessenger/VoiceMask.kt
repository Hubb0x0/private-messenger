// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.IBinder
import android.os.Parcel
import android.os.SharedMemory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/*
 * Voix anonymisée (module, désactivé par défaut). L'enregistrement est transcrit sur le téléphone, le texte
 * est montré à l'utilisateur, puis lu par une voix de synthèse, la même pour tous. Le travail est fait par
 * une application compagnon sans permission Internet, signée par la même clé.
 *
 * Règle unique : quand le réglage est actif, la vraie voix n'est jamais envoyée. Toute erreur (compagnon
 * absent, autre signature, processus mort, réponse aberrante) donne `null`, et rien ne part.
 */

/** État du compagnon. */
enum class MaskState { MISSING, UNTRUSTED, READY }

/** Accès au compagnon ; remplacé dans les tests. Appels bloquants, jamais sur le fil principal. */
interface VoiceMask {
    fun state(): MaskState

    /** Texte reconnu, ou `null`. `pcm` (mono, 16 bits, 16 kHz) est effacé dans tous les cas. */
    fun transcribe(pcm: ByteArray, language: MaskLanguage): String?

    /** `text` lu par la voix unique (mono, 16 bits, 16 kHz), ou `null`. */
    fun speak(text: String, language: MaskLanguage): ByteArray?

    /** Abandonne la conversion en cours. */
    fun cancel()
}

/** Langue parlée : choisie par l'utilisateur, jamais devinée. `code` est la valeur transmise au compagnon. */
enum class MaskLanguage(val code: Int, val preference: String) {
    FRENCH(0, "fr"),
    ENGLISH(1, "en"),
}

/** Protocole du compagnon (mêmes valeurs que `ConvertBinder` ; un test les compare). */
object MaskProtocol {
    const val TRANSCRIBE = IBinder.FIRST_CALL_TRANSACTION
    const val SPEAK = IBinder.FIRST_CALL_TRANSACTION + 1
    const val OK = 0
    const val MAX_SAMPLES = 300 * 16_000
    const val MAX_TEXT = 8_000
}

/** Remplace par du silence la voix contenue dans la mémoire partagée. */
private fun wipe(memory: SharedMemory) {
    runCatching {
        val buffer = memory.mapReadWrite()
        buffer.put(ByteArray(memory.size))
        SharedMemory.unmap(buffer)
    }
}

fun transcribeThroughBinder(binder: IBinder, pcm: ByteArray, language: MaskLanguage): String? {
    val samples = pcm.size / 2
    if (samples !in 1..MaskProtocol.MAX_SAMPLES) {
        pcm.fill(0)
        return null
    }
    val data = Parcel.obtain()
    val reply = Parcel.obtain()
    var memory: SharedMemory? = null
    try {
        // Écriture permise : le compagnon efface la voix dès qu'il l'a transcrite.
        memory = SharedMemory.create(null, samples * 2)
        val buffer = memory.mapReadWrite()
        buffer.put(pcm, 0, samples * 2)
        SharedMemory.unmap(buffer)
        pcm.fill(0)
        data.writeInt(language.code)
        data.writeInt(samples)
        memory.writeToParcel(data, 0)
        if (!binder.transact(MaskProtocol.TRANSCRIBE, data, reply, 0)) return null
        if (reply.readInt() != MaskProtocol.OK) return null
        return reply.readString()?.takeIf { it.isNotBlank() && it.toByteArray().size <= MaskProtocol.MAX_TEXT }
    } catch (_: Exception) {
        return null
    } finally {
        pcm.fill(0)
        memory?.let {
            wipe(it)
            it.close()
        }
        data.recycle()
        reply.recycle()
    }
}

fun speakThroughBinder(binder: IBinder, text: String, language: MaskLanguage): ByteArray? {
    if (text.isBlank() || text.toByteArray().size > MaskProtocol.MAX_TEXT) return null
    val data = Parcel.obtain()
    val reply = Parcel.obtain()
    try {
        data.writeInt(language.code)
        data.writeString(text)
        if (!binder.transact(MaskProtocol.SPEAK, data, reply, 0)) return null
        if (reply.readInt() != MaskProtocol.OK) return null
        val samples = reply.readInt()
        if (samples !in 1..MaskProtocol.MAX_SAMPLES) return null
        val memory = SharedMemory.CREATOR.createFromParcel(reply)
        try {
            if (memory.size < samples * 2) return null
            val buffer = memory.mapReadOnly()
            try {
                return ByteArray(samples * 2).also { buffer.get(it) }
            } finally {
                SharedMemory.unmap(buffer)
            }
        } finally {
            memory.close()
        }
    } catch (_: Exception) {
        return null
    } finally {
        data.recycle()
        reply.recycle()
    }
}

/** Le compagnon installé, vérifié avant **chaque** conversion : il a pu être remplacé entre-temps. */
object MaskTrust {
    const val SERVICE = "app.privatemessenger.voix.VoixService"

    fun state(context: Context, companion: String): MaskState {
        val manager = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
        val info = try {
            manager.getPackageInfo(companion, flags)
        } catch (_: PackageManager.NameNotFoundException) {
            return MaskState.MISSING
        }
        val sameKey = manager.checkSignatures(context.packageName, companion) == PackageManager.SIGNATURE_MATCH
        return if (sameKey && harmless(info)) MaskState.READY else MaskState.UNTRUSTED
    }

    /** Aucune permission demandée, pas d'identifiant partagé, un service isolé. */
    @Suppress("DEPRECATION") // sharedUserId : on vérifie justement qu'il n'y en a pas
    private fun harmless(info: PackageInfo): Boolean {
        val service = info.services?.singleOrNull() ?: return false
        return info.requestedPermissions.isNullOrEmpty() &&
            info.sharedUserId == null &&
            service.name == SERVICE &&
            service.flags and ServiceInfo.FLAG_ISOLATED_PROCESS != 0
    }
}

/** Le vrai compagnon : lié pour une seule conversion, puis délié (son processus meurt alors). */
class AndroidVoiceMask(
    private val context: Context,
    private val companion: String = BuildConfig.VOICE_COMPANION,
) : VoiceMask {
    private val worker = Executors.newCachedThreadPool()
    private val current = AtomicReference<ServiceConnection?>()

    override fun state(): MaskState = MaskTrust.state(context, companion)

    override fun transcribe(pcm: ByteArray, language: MaskLanguage): String? = try {
        once { transcribeThroughBinder(it, pcm, language) }
    } finally {
        pcm.fill(0)
    }

    override fun speak(text: String, language: MaskLanguage): ByteArray? = once { speakThroughBinder(it, text, language) }

    override fun cancel() {
        current.getAndSet(null)?.let { runCatching { context.unbindService(it) } }
    }

    private fun <T : Any> once(call: (IBinder) -> T?): T? {
        if (state() != MaskState.READY) return null
        val bound = AtomicReference<IBinder?>()
        val ready = CountDownLatch(1)
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                bound.set(service)
                ready.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
            override fun onNullBinding(name: ComponentName?) = ready.countDown()
        }
        if (!current.compareAndSet(null, connection)) return null
        try {
            val intent = Intent().setClassName(companion, MaskTrust.SERVICE)
            val started = runCatching { context.bindService(intent, connection, Context.BIND_AUTO_CREATE) }.getOrDefault(false)
            if (!started || !ready.await(BIND_TIMEOUT_S, TimeUnit.SECONDS)) return null
            val binder = bound.get() ?: return null
            val job = worker.submit<T?> { call(binder) }
            return runCatching { job.get(TIMEOUT_S, TimeUnit.SECONDS) }.getOrElse {
                job.cancel(true)
                null
            }
        } finally {
            current.compareAndSet(connection, null)
            runCatching { context.unbindService(connection) }
        }
    }

    private companion object {
        const val BIND_TIMEOUT_S = 10L

        /** Cinq minutes de parole sur un téléphone lent ; l'utilisateur peut abandonner avant. */
        const val TIMEOUT_S = 900L
    }
}
