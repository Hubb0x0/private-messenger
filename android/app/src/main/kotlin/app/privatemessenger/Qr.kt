// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.concurrent.atomic.AtomicBoolean

/**
 * QR codes affichés (zxing, traitement local uniquement) : liens d'invitation et QR de vérification. Les
 * octets sont encodés en mode binaire (ISO-8859-1 : un caractère par octet) pour être relus à l'identique.
 * La **lecture** d'un QR se fait dans le processus isolé des médias (`sandbox.QrSandbox`), jamais ici.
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
}

/**
 * Filtre des QR scannés, appliqué **avant** le cœur (qui reclasse strictement, `scanQr`) : trois formes
 * seulement, taille bornée ; tout le reste est ignoré sans détail et le scan continue.
 */
object QrPolicy {
    /** Taille maximale du contenu d'un QR (= `pm_ffi::MAX_QR_BYTES`, longueur maximale d'un lien). */
    const val MAX_QR_BYTES = app.privatemessenger.sandbox.QrSandbox.MAX_QR_BYTES

    /** Taille maximale d'un QR de vérification (`pm_core::session::MAX_SCANNED_LEN`). */
    const val MAX_VERIFICATION_BYTES = 1024

    private val INVITE_PREFIX = "pm://invite/".toByteArray(Charsets.US_ASCII)

    /** Adresse de relais : service onion v3 et port, sans rien autour. */
    private val RELAY = Regex("[a-z2-7]{56}\\.onion:([1-9][0-9]{0,4})")

    /** Les types de QR acceptés. */
    enum class Kind { INVITATION, VERIFICATION, RELAY }

    /** Forme du contenu, ou `null` (ignoré). */
    fun kind(bytes: ByteArray): Kind? {
        if (bytes.isEmpty() || bytes.size > MAX_QR_BYTES) return null
        if (bytes.size > INVITE_PREFIX.size &&
            bytes.copyOfRange(0, INVITE_PREFIX.size).contentEquals(INVITE_PREFIX) &&
            bytes.all { it in 0x21..0x7E }
        ) {
            return Kind.INVITATION
        }
        if (relay(bytes) != null) return Kind.RELAY
        // QR de vérification libsignal : message protobuf dont le premier champ est la version (0x08).
        if (bytes.size <= MAX_VERIFICATION_BYTES && bytes[0] == 0x08.toByte()) return Kind.VERIFICATION
        return null
    }

    /** Adresse de relais contenue dans un QR, ou `null`. Elle est montrée dans le champ, jamais utilisée d'office. */
    fun relay(bytes: ByteArray): String? {
        if (bytes.size > MAX_RELAY_BYTES) return null
        val text = String(bytes, Charsets.ISO_8859_1)
        val port = RELAY.matchEntire(text)?.groupValues?.get(1)?.toInt() ?: return null
        return text.takeIf { port <= MAX_PORT }
    }

    private const val MAX_RELAY_BYTES = 68
    private const val MAX_PORT = 65535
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
