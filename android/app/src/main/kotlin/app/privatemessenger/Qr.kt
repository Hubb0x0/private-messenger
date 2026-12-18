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
        return segments?.fold(ByteArray(0)) { acc, s -> acc + s }
            ?: result.text.toByteArray(Charsets.ISO_8859_1)
    }
}
