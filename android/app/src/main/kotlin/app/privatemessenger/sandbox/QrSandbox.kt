// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.sandbox

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.ChecksumException
import com.google.zxing.DecodeHintType
import com.google.zxing.FormatException
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ResultMetadataType
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Décodage des QR codes, **uniquement** dans le processus isolé `:medias`. Une image de la caméra est
 * une donnée hostile comme une autre : n'importe qui peut présenter un QR fabriqué pour viser le
 * décodeur (zxing). Ce décodeur ne tourne donc jamais dans le processus qui détient le coffre ; le
 * processus principal ne reçoit que le contenu du QR, borné, qu'il filtre ensuite (`QrPolicy`) avant de
 * le confier au cœur. Aucun décodeur de QR n'existe hors de ce paquet (règle semgrep
 * `qr-decoder-only-in-sandbox`).
 */
object QrSandbox {
    /** Taille maximale d'une image de caméra (plan de luminance) confiée au bac à sable. */
    const val MAX_FRAME = 8 * 1024 * 1024

    /** Plus grand côté accepté pour une image de caméra. */
    const val MAX_SIDE = 4096

    /** Taille maximale du contenu d'un QR (longueur maximale d'un lien d'invitation). */
    const val MAX_QR_BYTES = 4096

    /** Dimensions cohérentes avec la taille du plan de luminance reçu. */
    fun sound(size: Int, rowStride: Int, width: Int, height: Int): Boolean {
        if (width !in 1..MAX_SIDE || height !in 1..MAX_SIDE || rowStride !in width..MAX_SIDE) return false
        // La dernière ligne du plan peut s'arrêter à `width` (pas de bourrage final).
        val needed = (height - 1).toLong() * rowStride + width
        return size in 1..MAX_FRAME && needed <= size
    }

    /**
     * Octets du QR présent dans le plan de luminance `frame` (lignes de `rowStride` octets), ou `null` :
     * pas de QR, QR illisible, dimensions incohérentes ou contenu trop long.
     */
    fun decode(frame: ByteArray, rowStride: Int, width: Int, height: Int): ByteArray? {
        if (!sound(frame.size, rowStride, width, height)) return null
        // zxing exige `rowStride * height` octets : la dernière ligne est complétée si besoin.
        val plane = if (frame.size >= rowStride * height) frame else frame.copyOf(rowStride * height)
        val source = PlanarYUVLuminanceSource(plane, rowStride, height, 0, 0, width, height, false)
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
        } finally {
            if (plane !== frame) plane.fill(0)
        }
        @Suppress("UNCHECKED_CAST")
        val segments = result.resultMetadata?.get(ResultMetadataType.BYTE_SEGMENTS) as? List<ByteArray>
        // Taille bornée avant toute copie.
        val size = segments?.sumOf { it.size } ?: result.text.length
        if (size !in 1..MAX_QR_BYTES) return null
        return segments?.fold(ByteArray(0)) { acc, s -> acc + s }
            ?: result.text.toByteArray(Charsets.ISO_8859_1)
    }
}
