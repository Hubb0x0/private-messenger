// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.sandbox

import android.app.Service
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.os.SharedMemory
import android.system.OsConstants
import java.io.ByteArrayInputStream

/**
 * Décodage des images (les QR codes : `QrSandbox`), **uniquement** dans le processus isolé `:medias` (`android:isolatedProcess`) :
 * aucune permission, aucun réseau, aucun accès au stockage ni au coffre. Une image est une donnée hostile
 * (elle vient d'un contact, ou d'un fichier que l'utilisateur a reçu ailleurs) : son décodeur est le
 * code le plus exposé de l'application, il ne tourne donc jamais dans le processus qui détient les clés.
 * Ce paquet ne référence ni le cœur, ni le coffre, ni le modèle (règle semgrep `sandbox-is-self-contained`),
 * et aucun décodeur d'image n'existe hors de ce paquet (règle `image-decoders-only-in-sandbox`).
 */
object ImageSandbox {
    /** Taille maximale d'une image confiée au bac à sable (photo d'appareil à réencoder avant l'envoi). */
    const val MAX_INPUT = 24 * 1024 * 1024

    /** Plus grand côté rendu, en pixels. */
    const val MAX_SIDE = 2048

    /** Plus grand côté accepté dans l'en-tête de l'image (bombe de décompression). */
    const val MAX_DECLARED_SIDE = 16_384

    private val JPEG = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())
    private val PNG = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)

    private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
        size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }

    /** Format d'après le contenu : `true` JPEG, `false` PNG, `null` tout le reste (refusé). */
    fun isJpeg(data: ByteArray): Boolean? = when {
        data.startsWith(JPEG) -> true
        data.startsWith(PNG) -> false
        else -> null
    }

    /** Puissance de deux qui ramène `side` à [MAX_SIDE] au plus. */
    fun sampleSize(side: Int): Int {
        var sample = 1
        while (side / sample > MAX_SIDE) sample *= 2
        return sample
    }

    /**
     * Décode une image JPEG ou PNG en pixels ARGB, plus grand côté ramené à [MAX_SIDE], orientation
     * EXIF appliquée (les métadonnées ne sortent pas du bac à sable). `null` pour tout autre format, une
     * image illisible, vide, trop grande ou aux dimensions aberrantes.
     */
    fun decode(data: ByteArray): Bitmap? {
        if (data.isEmpty() || data.size > MAX_INPUT) return null
        val jpeg = isJpeg(data) ?: return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, 0, data.size, bounds)
        val side = maxOf(bounds.outWidth, bounds.outHeight)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0 || side > MAX_DECLARED_SIDE) return null
        if (bounds.outMimeType != (if (jpeg) "image/jpeg" else "image/png")) return null
        val options = BitmapFactory.Options().apply {
            inSampleSize = sampleSize(side)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        var bitmap = BitmapFactory.decodeByteArray(data, 0, data.size, options) ?: return null
        if (jpeg) bitmap = rotated(bitmap, orientation(data))
        if (bitmap.config != Bitmap.Config.ARGB_8888) {
            bitmap = bitmap.copy(Bitmap.Config.ARGB_8888, false) ?: return null
        }
        if (bitmap.width !in 1..MAX_SIDE || bitmap.height !in 1..MAX_SIDE) return null
        return bitmap
    }

    private fun orientation(data: ByteArray): Int = runCatching {
        ExifInterface(ByteArrayInputStream(data))
            .getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
    }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)

    private fun rotated(bitmap: Bitmap, orientation: Int): Bitmap {
        val m = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> m.setScale(-1f, 1f)
            ExifInterface.ORIENTATION_ROTATE_180 -> m.setRotate(180f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> m.setScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> { m.setRotate(90f); m.postScale(-1f, 1f) }
            ExifInterface.ORIENTATION_ROTATE_90 -> m.setRotate(90f)
            ExifInterface.ORIENTATION_TRANSVERSE -> { m.setRotate(270f); m.postScale(-1f, 1f) }
            ExifInterface.ORIENTATION_ROTATE_270 -> m.setRotate(270f)
            else -> return bitmap
        }
        return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, m, true)
    }
}

/**
 * Interface Binder du bac à sable : une seule opération, « décoder cette image ». Entrée et sortie
 * passent par de la mémoire partagée anonyme (une transaction Binder est limitée à 1 Mio). Le service
 * **refuse de travailler s'il ne tourne pas dans un processus isolé** : une erreur de manifeste ne peut
 * pas ramener le décodage dans un processus qui a des droits.
 */
class SandboxBinder(
    private val isolated: () -> Boolean = { Process.isIsolated() },
    private val decode: (ByteArray) -> Bitmap? = ImageSandbox::decode,
    private val voice: (ByteArray) -> ByteArray? = VoiceSandbox::decode,
    private val qr: (ByteArray, Int, Int, Int) -> ByteArray? = QrSandbox::decode,
) : Binder() {
    override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
        if (reply == null) return super.onTransact(code, data, reply, flags)
        if (code == DECODE_VOICE) return decodeVoice(data, reply)
        if (code == DECODE_QR) return decodeQr(data, reply)
        if (code != DECODE_IMAGE) return super.onTransact(code, data, reply, flags)
        val bitmap = runCatching { read(data, ImageSandbox.MAX_INPUT)?.let(decode) }.getOrNull()
        if (bitmap == null) {
            reply.writeInt(REFUSED)
            return true
        }
        val out = SharedMemory.create(null, bitmap.byteCount)
        try {
            val buffer = out.mapReadWrite()
            bitmap.copyPixelsToBuffer(buffer)
            SharedMemory.unmap(buffer)
            out.setProtect(OsConstants.PROT_READ)
            reply.writeInt(OK)
            reply.writeInt(bitmap.width)
            reply.writeInt(bitmap.height)
            out.writeToParcel(reply, 0)
        } finally {
            out.close()
            bitmap.recycle()
        }
        return true
    }

    /** Message vocal → échantillons bruts (16 bits) dans une mémoire partagée en lecture seule. */
    private fun decodeVoice(data: Parcel, reply: Parcel): Boolean {
        val pcm = runCatching { read(data, VoiceSandbox.MAX_INPUT)?.let(voice) }.getOrNull()
        if (pcm == null || pcm.isEmpty() || pcm.size > VoiceSandbox.MAX_OUTPUT) {
            reply.writeInt(REFUSED)
            return true
        }
        val out = SharedMemory.create(null, pcm.size)
        try {
            val buffer = out.mapReadWrite()
            buffer.put(pcm)
            SharedMemory.unmap(buffer)
            out.setProtect(OsConstants.PROT_READ)
            reply.writeInt(OK)
            reply.writeInt(pcm.size)
            out.writeToParcel(reply, 0)
        } finally {
            out.close()
            pcm.fill(0)
        }
        return true
    }

    /**
     * Image de caméra (plan de luminance) → contenu du QR qu'elle montre. La copie de l'image est
     * effacée aussitôt ; la réponse, bornée, tient dans la transaction.
     */
    private fun decodeQr(data: Parcel, reply: Parcel): Boolean {
        val content = runCatching {
            val frame = read(data, QrSandbox.MAX_FRAME) ?: return@runCatching null
            try {
                qr(frame, data.readInt(), data.readInt(), data.readInt())
            } finally {
                frame.fill(0)
            }
        }.getOrNull()
        if (content == null || content.isEmpty() || content.size > QrSandbox.MAX_QR_BYTES) {
            reply.writeInt(REFUSED)
            return true
        }
        reply.writeInt(OK)
        reply.writeByteArray(content)
        return true
    }

    /** Copie les octets reçus hors de la mémoire partagée ; `null` si la demande est mal formée. */
    private fun read(data: Parcel, max: Int): ByteArray? {
        if (!isolated()) return null
        val memory = SharedMemory.CREATOR.createFromParcel(data)
        try {
            val length = data.readInt()
            if (length <= 0 || length > max || length > memory.size) return null
            val buffer = memory.mapReadOnly()
            try {
                return ByteArray(length).also { buffer.get(it) }
            } finally {
                SharedMemory.unmap(buffer)
            }
        } finally {
            memory.close()
        }
    }

    companion object {
        /** Transaction « décoder une image » : mémoire partagée, longueur → état, largeur, hauteur, pixels. */
        const val DECODE_IMAGE = FIRST_CALL_TRANSACTION

        /** Transaction « décoder un message vocal » : mémoire partagée, longueur → état, longueur, son. */
        const val DECODE_VOICE = FIRST_CALL_TRANSACTION + 1

        /** Transaction « lire un QR » : mémoire partagée, longueur, pas de ligne, largeur, hauteur → état, contenu. */
        const val DECODE_QR = FIRST_CALL_TRANSACTION + 2
        const val OK = 0
        const val REFUSED = 1
    }
}

/**
 * Décodage des messages vocaux dans le bac à sable : le décodeur Opus (Rust, sans `unsafe`) du cœur,
 * appelé ici et nulle part ailleurs. S'il panique sur un message piégé, seul ce processus jetable meurt.
 * C'est la seule fonction du cœur que le bac à sable appelle ; elle ne touche ni coffre ni réseau.
 */
object VoiceSandbox {
    /** Taille maximale d'un message vocal (celle d'une pièce jointe). */
    const val MAX_INPUT = 1 shl 20

    /** Cinq minutes de son mono 16 bits à 16 kHz. */
    const val MAX_OUTPUT = 300 * 16_000 * 2

    fun decode(data: ByteArray): ByteArray? = runCatching { uniffi.pm_ffi.voiceDecode(data) }.getOrNull()
}

/** Service isolé (voir le manifeste) : ne fait que servir [SandboxBinder]. */
class MediaSandboxService : Service() {
    override fun onBind(intent: Intent?): IBinder = SandboxBinder()
}
