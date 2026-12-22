// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.voix

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.os.SharedMemory
import android.system.OsConstants
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** Parole → texte, texte → voix de synthèse ; remplacé dans les tests. `null` en cas d'échec. */
interface Engine {
    /** Transcrit les `samples` premiers échantillons de `pcm` (mono, 16 bits, 16 kHz), puis les efface. */
    fun transcribe(pcm: ByteBuffer, samples: Int, french: Boolean): String?

    /** Lit `text` avec la voix unique (mono, 16 bits, 16 kHz). */
    fun speak(text: String, french: Boolean): ShortArray?
}

/**
 * Une conversion par processus : le service est isolé, il ne fait qu'une opération, puis son processus
 * meurt. Rien ne passe donc d'un message au suivant, et la mémoire est rendue au système.
 */
class ConvertBinder(
    private val engine: Engine,
    private val isolated: () -> Boolean = { Process.isIsolated() },
) : Binder() {
    private val used = AtomicBoolean()

    override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
        if (reply == null || (code != TRANSCRIBE && code != SPEAK)) return super.onTransact(code, data, reply, flags)
        val done = isolated() && used.compareAndSet(false, true) && runCatching {
            if (code == TRANSCRIBE) transcribe(data, reply) else speak(data, reply)
        }.getOrDefault(false)
        if (!done) {
            reply.setDataSize(0)
            reply.setDataPosition(0)
            reply.writeInt(REFUSED)
        }
        return true
    }

    private fun transcribe(data: Parcel, reply: Parcel): Boolean {
        val french = data.readInt() == FRENCH
        val samples = data.readInt()
        val memory = SharedMemory.CREATOR.createFromParcel(data)
        try {
            if (samples <= 0 || samples > MAX_SAMPLES || memory.size < samples * 2) return false
            // Accès en écriture : la voix est effacée ici même, dans la mémoire partagée.
            val pcm = memory.mapReadWrite()
            val text = try {
                engine.transcribe(pcm, samples, french)
            } finally {
                SharedMemory.unmap(pcm)
            }
            if (text.isNullOrBlank() || text.toByteArray().size > MAX_TEXT) return false
            reply.writeInt(OK)
            reply.writeString(text)
            return true
        } finally {
            memory.close()
        }
    }

    private fun speak(data: Parcel, reply: Parcel): Boolean {
        val french = data.readInt() == FRENCH
        val text = data.readString() ?: return false
        if (text.isBlank() || text.toByteArray().size > MAX_TEXT) return false
        val pcm = engine.speak(text, french) ?: return false
        if (pcm.isEmpty() || pcm.size > MAX_SAMPLES) return false
        val out = SharedMemory.create(null, pcm.size * 2)
        try {
            val buffer = out.mapReadWrite()
            buffer.order(java.nio.ByteOrder.LITTLE_ENDIAN).asShortBuffer().put(pcm)
            SharedMemory.unmap(buffer)
            out.setProtect(OsConstants.PROT_READ)
            reply.writeInt(OK)
            reply.writeInt(pcm.size)
            out.writeToParcel(reply, 0)
        } finally {
            out.close()
        }
        return true
    }

    /** Mêmes valeurs dans l'application principale (`VoiceMask.kt`) ; un test les compare. */
    companion object {
        /** Langue, nombre d'échantillons, mémoire partagée → état, texte. */
        const val TRANSCRIBE = FIRST_CALL_TRANSACTION

        /** Langue, texte → état, nombre d'échantillons, mémoire partagée. */
        const val SPEAK = FIRST_CALL_TRANSACTION + 1
        const val FRENCH = 0
        const val OK = 0
        const val REFUSED = 1
        const val MAX_SAMPLES = 300 * 16_000
        const val MAX_TEXT = 8_000
    }
}

/** whisper.cpp et espeak-ng (`libpm_voix.so`). */
class NativeEngine(private val context: Context) : Engine {
    override fun transcribe(pcm: ByteBuffer, samples: Int, french: Boolean): String? {
        val model = model() ?: return null
        return transcribe(model, pcm, samples, french)?.toString(Charsets.UTF_8)
    }

    override fun speak(text: String, french: Boolean): ShortArray? = speak(text.toByteArray(), french)

    /** Le modèle inclus dans l'APK, lu sans copie ; `null` si son empreinte n'est pas celle attendue. */
    private fun model(): ByteBuffer? = context.assets.openFd(MODEL).use { fd ->
        FileInputStream(fd.fileDescriptor).channel.use { channel ->
            val buffer = channel.map(FileChannel.MapMode.READ_ONLY, fd.startOffset, fd.declaredLength)
            buffer.takeIf { ModelCheck.matches(it.duplicate()) }
        }
    }

    companion object {
        private const val MODEL = "model.bin"

        init {
            System.loadLibrary("pm_voix")
        }

        @JvmStatic
        private external fun transcribe(model: ByteBuffer, pcm: ByteBuffer, samples: Int, french: Boolean): ByteArray?

        @JvmStatic
        private external fun speak(text: ByteArray, french: Boolean): ShortArray?
    }
}

object ModelCheck {
    /** Empreinte SHA-256 du modèle (la même que dans scripts/voix-build.sh). */
    const val SHA256 = "422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898"

    fun matches(model: ByteBuffer, expected: String = SHA256): Boolean {
        val digest = MessageDigest.getInstance("SHA-256").apply { update(model) }.digest()
        return digest.joinToString("") { "%02x".format(it) } == expected
    }
}

/** Service isolé (voir le manifeste). Le processus meurt dès que l'application se détache. */
class VoixService : Service() {
    override fun onBind(intent: Intent?): IBinder = ConvertBinder(NativeEngine(this))

    override fun onUnbind(intent: Intent?): Boolean {
        end()
        return false
    }

    /** Remplacé dans les tests. */
    internal var end: () -> Unit = { Process.killProcess(Process.myPid()) }
}
