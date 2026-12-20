// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.graphics.Bitmap
import android.graphics.Color
import android.os.Binder
import android.os.DeadObjectException
import android.os.Parcel
import android.os.SharedMemory
import app.privatemessenger.sandbox.ImageSandbox
import app.privatemessenger.sandbox.SandboxBinder
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Partie 3, point 1 : décodage des images dans le bac à sable. Vrai décodeur (mode graphique natif).
 * L'isolement lui-même (processus sans permission) est une garantie d'Android, vérifiée ici par ce qui
 * dépend de nous : le manifeste (scripts/apk-audit.py), le refus de travailler hors d'un processus isolé,
 * et la tenue du processus principal quand le bac à sable meurt ou ment.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class MediaTest {
    private fun image(width: Int, height: Int, format: Bitmap.CompressFormat, quality: Int = 90): ByteArray {
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(Color.rgb(200, 30, 60))
        return ByteArrayOutputStream().also { bitmap.compress(format, quality, it) }.toByteArray()
    }

    @Test
    fun only_jpeg_and_png_are_decoded_with_bounded_size() {
        val png = requireNotNull(ImageSandbox.decode(image(5000, 100, Bitmap.CompressFormat.PNG)))
        assertTrue(png.width <= ImageSandbox.MAX_SIDE)
        val jpeg = requireNotNull(ImageSandbox.decode(image(64, 48, Bitmap.CompressFormat.JPEG)))
        assertEquals(64 to 48, jpeg.width to jpeg.height)
        assertEquals(Bitmap.Config.ARGB_8888, jpeg.config)

        // Tout autre format est refusé d'après son contenu, même si le système saurait le décoder.
        @Suppress("DEPRECATION")
        assertNull(ImageSandbox.decode(image(64, 48, Bitmap.CompressFormat.WEBP)))
        assertNull(ImageSandbox.decode("GIF89a".toByteArray() + ByteArray(64)))
        assertNull(ImageSandbox.decode(byteArrayOf(1, 2, 3)))
        assertNull(ImageSandbox.decode(ByteArray(0)))
        // En-tête JPEG valide puis n'importe quoi : image illisible, pas d'exception.
        assertNull(ImageSandbox.decode(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(500) { 7 }))
        // Dimensions déclarées aberrantes (bombe de décompression).
        assertNull(ImageSandbox.decode(image(ImageSandbox.MAX_DECLARED_SIDE + 1, 1, Bitmap.CompressFormat.PNG)))
        // Trop gros.
        assertNull(ImageSandbox.decode(ByteArray(ImageSandbox.MAX_INPUT + 1)))
    }

    @Test
    fun pixels_cross_the_binder_and_are_redrawn_in_a_new_image() {
        val source = image(40, 30, Bitmap.CompressFormat.PNG)
        val out = requireNotNull(decodeThroughBinder(SandboxBinder(isolated = { true }), source))
        assertEquals(40 to 30, out.width to out.height)
        assertEquals(Color.rgb(200, 30, 60), out.getPixel(20, 15))
    }

    @Test
    fun the_sandbox_refuses_to_work_outside_an_isolated_process() {
        var decoded = 0
        val binder = SandboxBinder(isolated = { false }, decode = { decoded++; null })
        assertNull(decodeThroughBinder(binder, image(8, 8, Bitmap.CompressFormat.PNG)))
        assertEquals("rien n'est décodé dans un processus qui a des droits", 0, decoded)
        // Sous Robolectric le processus n'est pas isolé : le service réel refuse donc aussi.
        assertNull(decodeThroughBinder(SandboxBinder(), image(8, 8, Bitmap.CompressFormat.PNG)))
    }

    /** Bac à sable compromis ou mort : chaque réponse est jouée par [reply]. */
    private fun hostile(reply: (Parcel) -> Unit) = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            reply(requireNotNull(reply))
            return true
        }
    }

    @Test
    fun a_dead_or_lying_sandbox_never_brings_the_main_process_down() {
        val png = image(8, 8, Bitmap.CompressFormat.PNG)
        // Processus isolé tué pendant le décodage (image piégée).
        assertNull(decodeThroughBinder(hostile { throw DeadObjectException() }, png))
        assertNull(decodeThroughBinder(hostile { throw IllegalStateException("réponse tronquée") }, png))
        // Réponse vide, état inconnu.
        assertNull(decodeThroughBinder(hostile { }, png))
        assertNull(decodeThroughBinder(hostile { it.writeInt(7) }, png))
        // Dimensions hors bornes.
        for ((w, h) in listOf(0 to 8, 8 to -1, ImageSandbox.MAX_SIDE + 1 to 8, Int.MAX_VALUE to Int.MAX_VALUE)) {
            assertNull(decodeThroughBinder(hostile {
                it.writeInt(SandboxBinder.OK); it.writeInt(w); it.writeInt(h)
                SharedMemory.create(null, 64).writeToParcel(it, 0)
            }, png))
        }
        // Dimensions annoncées plus grandes que la mémoire fournie.
        assertNull(decodeThroughBinder(hostile {
            it.writeInt(SandboxBinder.OK); it.writeInt(100); it.writeInt(100)
            SharedMemory.create(null, 64).writeToParcel(it, 0)
        }, png))
        // Pas de mémoire partagée du tout.
        assertNull(decodeThroughBinder(hostile {
            it.writeInt(SandboxBinder.OK); it.writeInt(4); it.writeInt(4)
        }, png))
        // Le client refuse aussi d'envoyer une image vide ou trop grosse.
        assertNull(decodeThroughBinder(SandboxBinder(isolated = { true }), ByteArray(0)))
    }

    @Test
    fun an_outgoing_photo_is_re_encoded_under_the_size_limit() {
        // Image bruitée (incompressible) : il faut réduire qualité puis dimensions.
        val noisy = Bitmap.createBitmap(1024, 1024, Bitmap.Config.ARGB_8888)
        val random = java.util.Random(1)
        val pixels = IntArray(1024 * 1024) { random.nextInt() or (0xFF shl 24) }
        noisy.setPixels(pixels, 0, 1024, 0, 0, 1024, 1024)
        val limit = 100 * 1024
        val out = requireNotNull(encodeOutgoingImage(noisy, limit))
        assertTrue(out.size <= limit)
        assertEquals("JPEG", true, ImageSandbox.isJpeg(out))
        assertNotNull(ImageSandbox.decode(out))
        // Une petite image passe sans réduction ; une limite impossible donne « illisible », pas une boucle.
        val small = Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)
        assertNotNull(encodeOutgoingImage(small, limit))
        assertNull(encodeOutgoingImage(noisy, 10))
        assertFalse(noisy.isRecycled)
    }

    // --- Messages vocaux : le décodeur tourne dans le bac à sable (partie 3, point 2) ---

    @Test
    fun a_voice_message_is_decoded_in_the_sandbox_and_only_samples_come_back() {
        val seen = mutableListOf<ByteArray>()
        val binder = SandboxBinder(isolated = { true }, voice = { seen += it; ByteArray(3_200) { 7 } })
        val message = ByteArray(500) { it.toByte() }
        val pcm = requireNotNull(decodeVoiceThroughBinder(binder, message))
        assertEquals(3_200, pcm.size)
        assertTrue(pcm.all { it == 7.toByte() })
        assertTrue(seen.single().contentEquals(message))
        // Hors d'un processus isolé : refus, le décodeur n'est pas appelé.
        var calls = 0
        val exposed = SandboxBinder(isolated = { false }, voice = { calls++; ByteArray(2) })
        assertNull(decodeVoiceThroughBinder(exposed, message))
        assertEquals(0, calls)
    }

    @Test
    fun a_voice_decoder_that_fails_dies_or_lies_only_yields_an_unreadable_message() {
        val message = ByteArray(64) { 1 }
        // Décodeur qui refuse, qui lève une exception (en version livrée, une panique Rust tue le
        // processus isolé : c'est le cas « processus mort »), ou qui rend trop.
        assertNull(decodeVoiceThroughBinder(SandboxBinder(isolated = { true }, voice = { null }), message))
        assertNull(decodeVoiceThroughBinder(SandboxBinder(isolated = { true }, voice = { error("panique") }), message))
        assertNull(decodeVoiceThroughBinder(SandboxBinder(isolated = { true }, voice = { ByteArray(0) }), message))
        assertNull(decodeVoiceThroughBinder(hostile { throw DeadObjectException() }, message))
        assertNull(decodeVoiceThroughBinder(hostile { }, message))
        // Longueur impaire, nulle, négative, démesurée ; mémoire plus petite qu'annoncé ; mémoire absente.
        for (length in listOf(3, 0, -2, Int.MAX_VALUE - 1, 300 * 16_000 * 2 + 2, 4_096)) {
            assertNull(decodeVoiceThroughBinder(hostile {
                it.writeInt(SandboxBinder.OK); it.writeInt(length)
                SharedMemory.create(null, 64).writeToParcel(it, 0)
            }, message))
        }
        assertNull(decodeVoiceThroughBinder(hostile { it.writeInt(SandboxBinder.OK); it.writeInt(64) }, message))
        // Le client refuse d'envoyer un message vide ou plus gros qu'une pièce jointe.
        val echo = SandboxBinder(isolated = { true }, voice = { ByteArray(2) })
        assertNull(decodeVoiceThroughBinder(echo, ByteArray(0)))
        assertNull(decodeVoiceThroughBinder(echo, ByteArray((1 shl 20) + 1)))
    }

    // --- QR codes : le décodeur tourne dans le bac à sable (suite du plan, B5) ---

    private fun qrFrame(content: ByteArray): Triple<ByteArray, Int, Int> {
        val m = Qr.encode(content, 320)
        return Triple(ByteArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) 0 else -1 }, m.width, m.height)
    }

    @Test
    fun a_qr_code_is_decoded_in_the_sandbox_and_only_its_content_comes_back() {
        val content = ByteArray(120) { (it * 7).toByte() }
        val (frame, w, h) = qrFrame(content)
        // Décodeur réel, à travers la transaction Binder.
        val real = SandboxBinder(isolated = { true })
        assertTrue(content.contentEquals(decodeQrThroughBinder(real, frame, w, w, h)))
        assertNull(decodeQrThroughBinder(real, ByteArray(w * h) { -1 }, w, w, h))
        // Hors d'un processus isolé : refus, le décodeur n'est pas appelé.
        var calls = 0
        val exposed = SandboxBinder(isolated = { false }, qr = { _, _, _, _ -> calls++; ByteArray(2) })
        assertNull(decodeQrThroughBinder(exposed, frame, w, w, h))
        assertEquals(0, calls)
    }

    @Test
    fun a_qr_decoder_that_fails_dies_or_lies_yields_no_qr_code() {
        val (frame, w, h) = qrFrame(ByteArray(16) { 1 })
        fun lying(answer: (ByteArray, Int, Int, Int) -> ByteArray?) = SandboxBinder(isolated = { true }, qr = answer)
        assertNull(decodeQrThroughBinder(lying { _, _, _, _ -> null }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(lying { _, _, _, _ -> error("panique") }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(lying { _, _, _, _ -> ByteArray(0) }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(lying { _, _, _, _ -> ByteArray(4097) }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(hostile { throw DeadObjectException() }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(hostile { }, frame, w, w, h))
        // Processus isolé compromis : contenu vide, démesuré ou absent malgré « OK ».
        assertNull(decodeQrThroughBinder(hostile { it.writeInt(SandboxBinder.OK); it.writeByteArray(ByteArray(0)) }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(hostile { it.writeInt(SandboxBinder.OK); it.writeByteArray(ByteArray(4097)) }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(hostile { it.writeInt(SandboxBinder.OK); it.writeByteArray(null) }, frame, w, w, h))
        assertNull(decodeQrThroughBinder(hostile { it.writeInt(SandboxBinder.OK) }, frame, w, w, h))
        // Le client refuse d'envoyer des dimensions incohérentes : le bac à sable n'est pas sollicité.
        var calls = 0
        val counting = lying { _, _, _, _ -> calls++; ByteArray(2) }
        assertNull(decodeQrThroughBinder(counting, frame, w, w, h + 1))
        assertNull(decodeQrThroughBinder(counting, ByteArray(0), w, w, h))
        assertEquals(0, calls)
        // Le bac à sable, lui, reçoit bien les dimensions annoncées.
        var seen: List<Int>? = null
        decodeQrThroughBinder(lying { f, s, x, y -> seen = listOf(f.size, s, x, y); null }, frame, w, w, h)
        assertEquals(listOf(frame.size, w, w, h), seen)
    }

    @Test
    fun the_main_process_codec_hands_decoding_to_the_sandbox() {
        val sandbox = FakeMedia()
        val message = byteArrayOf(9, 8, 7)
        // `decode` ne touche pas à la bibliothèque native : tout part au bac à sable.
        assertTrue(RustVoiceCodec(sandbox).decode(message).contentEquals(sandbox.voiceResult))
        assertTrue(sandbox.voices.single().contentEquals(message))
        sandbox.voiceResult = null
        assertNull(RustVoiceCodec(sandbox).decode(message))
    }
}
