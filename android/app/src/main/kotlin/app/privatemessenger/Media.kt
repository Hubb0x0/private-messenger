// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.SharedMemory
import android.system.OsConstants
import app.privatemessenger.sandbox.ImageSandbox
import app.privatemessenger.sandbox.MediaSandboxService
import app.privatemessenger.sandbox.QrSandbox
import app.privatemessenger.sandbox.SandboxBinder
import app.privatemessenger.sandbox.VoiceSandbox
import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Accès du processus principal au bac à sable des médias (processus isolé `:medias`). Le processus
 * principal ne décode jamais une image : il confie les octets au bac à sable et reçoit des pixels bruts,
 * qu'il redessine dans une image neuve. Appels bloquants : jamais sur le fil principal.
 */
interface MediaSandbox {
    /** Pixels de l'image, ou `null` (format refusé, image illisible, bac à sable mort ou muet). */
    fun decodeImage(data: ByteArray): Bitmap?

    /** Échantillons bruts (mono, 16 bits) du message vocal, ou `null` (mêmes cas). */
    fun decodeVoice(data: ByteArray): ByteArray?

    /**
     * Ouvre une séance de lecture de QR : un processus isolé neuf, gardé le temps du scan puis détruit
     * ([QrScan.close]). `null` si le bac à sable ne démarre pas.
     */
    fun openQrScan(): QrScan?
}

/** Séance de lecture de QR dans le bac à sable (une par ouverture de la caméra). */
interface QrScan : AutoCloseable {
    /** Contenu du QR visible dans cette image de caméra (plan de luminance), ou `null`. */
    fun decode(frame: ByteArray, rowStride: Int, width: Int, height: Int): ByteArray?
}

/**
 * Lecture d'un QR par Binder. La réponse est tenue pour hostile : seule une suite d'octets bornée est
 * acceptée ; elle sera encore filtrée ([QrPolicy]) puis reclassée strictement par le cœur.
 */
fun decodeQrThroughBinder(binder: IBinder, frame: ByteArray, rowStride: Int, width: Int, height: Int): ByteArray? {
    if (!QrSandbox.sound(frame.size, rowStride, width, height)) return null
    val data = Parcel.obtain()
    val reply = Parcel.obtain()
    val input = SharedMemory.create(null, frame.size)
    try {
        val buffer = input.mapReadWrite()
        buffer.put(frame)
        SharedMemory.unmap(buffer)
        input.setProtect(OsConstants.PROT_READ)
        input.writeToParcel(data, 0)
        data.writeInt(frame.size)
        data.writeInt(rowStride)
        data.writeInt(width)
        data.writeInt(height)
        if (!binder.transact(SandboxBinder.DECODE_QR, data, reply, 0)) return null
        if (reply.readInt() != SandboxBinder.OK) return null
        // Une transaction Binder est bornée par le système (1 Mo) ; le contenu l'est ici à 4 096 octets.
        return reply.createByteArray()?.takeIf { it.size in 1..QrSandbox.MAX_QR_BYTES }
    } catch (_: Exception) {
        return null
    } finally {
        input.close()
        data.recycle()
        reply.recycle()
    }
}

/**
 * Une demande de décodage par Binder. La réponse est traitée comme hostile (le bac à sable a pu être
 * compromis par l'image) : état, dimensions et taille de la mémoire partagée sont revérifiés, et seuls
 * des pixels sont copiés. Toute erreur — processus mort compris — donne `null`.
 */
fun decodeThroughBinder(binder: IBinder, image: ByteArray): Bitmap? {
    if (image.isEmpty() || image.size > ImageSandbox.MAX_INPUT) return null
    val data = Parcel.obtain()
    val reply = Parcel.obtain()
    val input = SharedMemory.create(null, image.size)
    try {
        val buffer = input.mapReadWrite()
        buffer.put(image)
        SharedMemory.unmap(buffer)
        input.setProtect(OsConstants.PROT_READ)
        input.writeToParcel(data, 0)
        data.writeInt(image.size)
        if (!binder.transact(SandboxBinder.DECODE_IMAGE, data, reply, 0)) return null
        if (reply.readInt() != SandboxBinder.OK) return null
        val width = reply.readInt()
        val height = reply.readInt()
        if (width !in 1..ImageSandbox.MAX_SIDE || height !in 1..ImageSandbox.MAX_SIDE) return null
        val output = SharedMemory.CREATOR.createFromParcel(reply)
        try {
            val bytes = width * height * BYTES_PER_PIXEL
            if (output.size < bytes) return null
            val pixels = output.mapReadOnly()
            try {
                pixels.limit(bytes)
                return Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                    .apply { copyPixelsFromBuffer(pixels) }
            } finally {
                SharedMemory.unmap(pixels)
            }
        } finally {
            output.close()
        }
    } catch (_: Exception) {
        // Processus isolé tué par l'image, réponse tronquée, mémoire refusée : l'image est illisible.
        return null
    } finally {
        input.close()
        data.recycle()
        reply.recycle()
    }
}

private const val BYTES_PER_PIXEL = 4

/**
 * Décodage d'un message vocal par Binder. Mêmes précautions que pour une image : la réponse est tenue
 * pour hostile, seule une suite bornée d'échantillons (longueur paire) est recopiée.
 */
fun decodeVoiceThroughBinder(binder: IBinder, voice: ByteArray): ByteArray? {
    if (voice.isEmpty() || voice.size > VoiceSandbox.MAX_INPUT) return null
    val data = Parcel.obtain()
    val reply = Parcel.obtain()
    val input = SharedMemory.create(null, voice.size)
    try {
        val buffer = input.mapReadWrite()
        buffer.put(voice)
        SharedMemory.unmap(buffer)
        input.setProtect(OsConstants.PROT_READ)
        input.writeToParcel(data, 0)
        data.writeInt(voice.size)
        if (!binder.transact(SandboxBinder.DECODE_VOICE, data, reply, 0)) return null
        if (reply.readInt() != SandboxBinder.OK) return null
        val length = reply.readInt()
        if (length <= 0 || length > VoiceSandbox.MAX_OUTPUT || length % 2 != 0) return null
        val output = SharedMemory.CREATOR.createFromParcel(reply)
        try {
            if (output.size < length) return null
            val samples = output.mapReadOnly()
            try {
                return ByteArray(length).also { samples.get(it) }
            } finally {
                SharedMemory.unmap(samples)
            }
        } finally {
            output.close()
        }
    } catch (_: Exception) {
        return null
    } finally {
        input.close()
        data.recycle()
        reply.recycle()
    }
}

/**
 * Bac à sable réel : **un processus isolé neuf par image ou par message vocal** (Android 10 et plus : instance nommée ;
 * Android 9 : le service est délié après chaque image), pour qu'une image qui aurait compromis le
 * décodeur ne puisse pas toucher les suivantes. Un décodage qui ne répond pas est abandonné.
 */
class AndroidMediaSandbox(private val context: Context) : MediaSandbox {
    private val counter = AtomicLong()
    private val worker = Executors.newCachedThreadPool()

    override fun decodeImage(data: ByteArray): Bitmap? = inFreshProcess("image") { decodeThroughBinder(it, data) }

    override fun decodeVoice(data: ByteArray): ByteArray? =
        inFreshProcess("voix") { decodeVoiceThroughBinder(it, data) }

    /**
     * Séance de scan : un processus isolé neuf pour toute la durée d'ouverture de la caméra (des
     * dizaines d'images par seconde), détruit à la fermeture. Appel bloquant (liaison au service).
     */
    override fun openQrScan(): QrScan? {
        val (binder, connection) = bindFresh("qr") ?: return null
        return object : QrScan {
            override fun decode(frame: ByteArray, rowStride: Int, width: Int, height: Int): ByteArray? =
                decodeQrThroughBinder(binder, frame, rowStride, width, height)

            override fun close() {
                runCatching { context.unbindService(connection) }
            }
        }
    }

    /** Lie un processus isolé neuf ; `null` (et rien de lié) s'il ne répond pas à temps. */
    private fun bindFresh(kind: String): Pair<IBinder, ServiceConnection>? {
        val bound = AtomicReference<IBinder?>()
        val ready = CountDownLatch(1)
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                bound.set(service)
                ready.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
        }
        val intent = Intent(context, MediaSandboxService::class.java)
        val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            context.bindIsolatedService(
                intent,
                Context.BIND_AUTO_CREATE,
                "$kind${counter.incrementAndGet()}",
                worker,
                connection,
            )
        } else {
            context.bindService(intent, connection, Context.BIND_AUTO_CREATE)
        }
        val binder = if (started && ready.await(BIND_TIMEOUT_S, TimeUnit.SECONDS)) bound.get() else null
        if (binder == null) {
            runCatching { context.unbindService(connection) }
            return null
        }
        return binder to connection
    }

    private fun <T : Any> inFreshProcess(kind: String, call: (IBinder) -> T?): T? {
        val (binder, connection) = bindFresh(kind) ?: return null
        try {
            val job = worker.submit<T?> { call(binder) }
            return runCatching { job.get(DECODE_TIMEOUT_S, TimeUnit.SECONDS) }.getOrElse {
                job.cancel(true)
                null
            }
        } finally {
            // Délié : le système détruit le processus isolé, qui ne sert donc qu'une image.
            runCatching { context.unbindService(connection) }
        }
    }

    private companion object {
        const val BIND_TIMEOUT_S = 10L
        const val DECODE_TIMEOUT_S = 20L
    }
}

/**
 * Photo à envoyer : réencodée à partir des seuls pixels rendus par le bac à sable. Aucun octet du
 * fichier d'origine n'est envoyé : métadonnées (EXIF, GPS, appareil, vignette), données cachées et nom
 * du fichier disparaissent par construction. Qualité puis dimensions réduites jusqu'à tenir dans [limit].
 */
fun encodeOutgoingImage(pixels: Bitmap, limit: Int): ByteArray? {
    var bitmap = pixels
    repeat(MAX_SHRINKS) {
        for (quality in QUALITIES) {
            val out = ByteArrayOutputStream()
            if (!bitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)) return null
            if (out.size() <= limit) return out.toByteArray()
        }
        val width = bitmap.width * 3 / 4
        val height = bitmap.height * 3 / 4
        if (width < 1 || height < 1) return null
        bitmap = Bitmap.createScaledBitmap(bitmap, width, height, true)
    }
    return null
}

private val QUALITIES = intArrayOf(85, 70, 55)
private const val MAX_SHRINKS = 8
