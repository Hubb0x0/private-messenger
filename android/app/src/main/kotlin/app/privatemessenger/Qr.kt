// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.ChecksumException
import com.google.zxing.FormatException
import com.google.zxing.ResultMetadataType
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.concurrent.atomic.AtomicBoolean

/**
 * QR codes (zxing, traitement local uniquement) : liens d'invitation et QR de vérification. Les octets
 * sont encodés en mode binaire (ISO-8859-1 : un caractère par octet) pour être relus à l'identique.
 */
object Qr {
    /** Matrice du QR de `bytes`. */
    fun encode(bytes: ByteArray, size: Int = 512): BitMatrix =
        QRCodeWriter().encode(
            String(bytes, Charsets.ISO_8859_1),
            BarcodeFormat.QR_CODE,
            size,
            size,
            mapOf(
                EncodeHintType.CHARACTER_SET to "ISO-8859-1",
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
                EncodeHintType.MARGIN to 2,
            ),
        )

    /** Octets du QR présent dans l'image, ou `null`. */
    fun decode(source: LuminanceSource): ByteArray? {
        val result = try {
            QRCodeReader().decode(
                BinaryBitmap(HybridBinarizer(source)),
                mapOf(
                    DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                    DecodeHintType.CHARACTER_SET to "ISO-8859-1",
                ),
            )
        } catch (e: NotFoundException) {
            return null
        } catch (e: ChecksumException) {
            return null
        } catch (e: FormatException) {
            return null
        }
        @Suppress("UNCHECKED_CAST")
        val segments = result.resultMetadata?.get(ResultMetadataType.BYTE_SEGMENTS) as? List<ByteArray>
        // Taille bornée avant toute copie ou tout envoi au cœur.
        val size = segments?.sumOf { it.size } ?: result.text.length
        if (size > QrPolicy.MAX_QR_BYTES) return null
        return segments?.fold(ByteArray(0)) { acc, s -> acc + s }
            ?: result.text.toByteArray(Charsets.ISO_8859_1)
    }
}

/**
 * Filtre des QR scannés, appliqué **avant** le cœur (qui reclasse strictement, `scanQr`) : deux formes
 * seulement, taille bornée ; tout le reste est ignoré sans détail et le scan continue.
 */
object QrPolicy {
    /** Taille maximale du contenu d'un QR (= `pm_ffi::MAX_QR_BYTES`, longueur maximale d'un lien). */
    const val MAX_QR_BYTES = 4096

    /** Taille maximale d'un QR de vérification (`pm_core::session::MAX_SCANNED_LEN`). */
    const val MAX_VERIFICATION_BYTES = 1024

    private val INVITE_PREFIX = "pm://invite/".toByteArray(Charsets.US_ASCII)

    /** Les deux types de QR acceptés. */
    enum class Kind { INVITATION, VERIFICATION }

    /** Forme du contenu, ou `null` (ignoré). */
    fun kind(bytes: ByteArray): Kind? {
        if (bytes.isEmpty() || bytes.size > MAX_QR_BYTES) return null
        if (bytes.size > INVITE_PREFIX.size &&
            bytes.copyOfRange(0, INVITE_PREFIX.size).contentEquals(INVITE_PREFIX) &&
            bytes.all { it in 0x21..0x7E }
        ) {
            return Kind.INVITATION
        }
        // QR de vérification libsignal : message protobuf dont le premier champ est la version (0x08).
        if (bytes.size <= MAX_VERIFICATION_BYTES && bytes[0] == 0x08.toByte()) return Kind.VERIFICATION
        return null
    }
}

/**
 * Traitement des images de la caméra pendant un scan : chaque image est décodée puis **effacée**
 * (jamais conservée ni écrite) ; au premier QR du type attendu, la caméra est coupée **avant** que le
 * résultat ne soit remis, et les images suivantes sont ignorées. Un QR d'un autre type ne fait rien.
 */
class QrFrameHandler(
    private val expected: QrPolicy.Kind,
    private val stopCamera: () -> Unit,
    private val deliver: (ByteArray) -> Unit,
) {
    private val done = AtomicBoolean(false)

    /** Vrai une fois le QR attendu remis (caméra coupée). */
    val finished: Boolean get() = done.get()

    /** Traite une image (luminance) ; `decode` rend le contenu du QR présent, ou `null`. */
    fun onFrame(frame: ByteArray, decode: (ByteArray) -> ByteArray?) {
        val bytes = try {
            if (done.get()) null else decode(frame)
        } finally {
            frame.fill(0)
        }
        if (bytes == null || QrPolicy.kind(bytes) != expected) return
        if (done.compareAndSet(false, true)) {
            stopCamera()
            deliver(bytes)
        }
    }
}
