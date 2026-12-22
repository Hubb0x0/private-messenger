// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.pm.PackageInfo
import android.content.pm.ServiceInfo
import android.content.pm.Signature
import android.os.Binder
import android.os.DeadObjectException
import android.os.Parcel
import android.os.SharedMemory
import androidx.test.core.app.ApplicationProvider
import app.privatemessenger.voix.ConvertBinder
import app.privatemessenger.voix.Engine
import app.privatemessenger.voix.ModelCheck
import app.privatemessenger.voix.VoixService
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

/** Voix anonymisée : dialogue avec le compagnon (son vrai code, moteur remplacé) et contrôle de confiance. */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36])
class MaskTest {
    private class FakeEngine : Engine {
        val heard = mutableListOf<Pair<Int, Boolean>>()
        var seen = ByteArray(0)
        var text: String? = "où êtes-vous ?"
        var pcm: ShortArray? = shortArrayOf(1, -2, 300)

        override fun transcribe(pcm: ByteBuffer, samples: Int, french: Boolean): String? {
            heard += samples to french
            seen = ByteArray(samples * 2).also { pcm.duplicate().get(it) }
            return text
        }

        override fun speak(text: String, french: Boolean): ShortArray? = pcm
    }

    private fun companion(engine: Engine) = ConvertBinder(engine) { true }
    private fun voice() = ByteArray(3_200) { (it % 100 + 1).toByte() }

    private fun hostile(answer: (Parcel) -> Unit) = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            answer(requireNotNull(reply))
            return true
        }
    }

    @Test
    fun the_companion_hears_the_voice_and_only_text_comes_back() {
        val engine = FakeEngine()
        val pcm = voice()
        assertEquals("où êtes-vous ?", transcribeThroughBinder(companion(engine), pcm, MaskLanguage.FRENCH))
        assertEquals(listOf(1_600 to true), engine.heard)
        assertArrayEquals(voice(), engine.seen)
        assertTrue("la voix est effacée", pcm.all { it == 0.toByte() })
        transcribeThroughBinder(companion(engine), voice(), MaskLanguage.ENGLISH)
        assertEquals(1_600 to false, engine.heard.last())
        assertArrayEquals(
            byteArrayOf(1, 0, -2, -1, 44, 1),
            speakThroughBinder(companion(engine), "bonjour", MaskLanguage.FRENCH),
        )
    }

    @Test
    fun one_process_serves_one_conversion() {
        val binder = companion(FakeEngine())
        assertTrue(speakThroughBinder(binder, "bonjour", MaskLanguage.FRENCH) != null)
        assertNull(speakThroughBinder(binder, "bonjour", MaskLanguage.FRENCH))
        assertNull(transcribeThroughBinder(binder, voice(), MaskLanguage.FRENCH))
        // Hors d'un processus isolé, le compagnon refuse de travailler.
        val engine = FakeEngine()
        assertNull(transcribeThroughBinder(ConvertBinder(engine) { false }, voice(), MaskLanguage.FRENCH))
        assertTrue(engine.heard.isEmpty())
    }

    @Test
    fun a_companion_that_fails_dies_or_lies_gives_nothing_and_the_voice_is_erased() {
        val failing = listOf<Binder>(
            companion(FakeEngine().apply { text = null }),
            companion(FakeEngine().apply { text = " " }),
            companion(FakeEngine().apply { text = "a".repeat(MaskProtocol.MAX_TEXT + 1) }),
            companion(object : Engine {
                override fun transcribe(pcm: ByteBuffer, samples: Int, french: Boolean): String = error("panne")
                override fun speak(text: String, french: Boolean): ShortArray = error("panne")
            }),
            hostile { throw DeadObjectException() },
            hostile { },
            hostile { it.writeInt(1); it.writeString("x") },
            hostile { it.writeInt(0); it.writeString("a".repeat(MaskProtocol.MAX_TEXT + 1)) },
        )
        for ((i, binder) in failing.withIndex()) {
            val pcm = voice()
            assertNull("cas $i", transcribeThroughBinder(binder, pcm, MaskLanguage.FRENCH))
            assertTrue("cas $i", pcm.all { it == 0.toByte() })
        }
        for (samples in listOf(0, -1, MaskProtocol.MAX_SAMPLES + 1, 4_096, Int.MAX_VALUE)) {
            assertNull(
                speakThroughBinder(
                    hostile {
                        it.writeInt(0); it.writeInt(samples)
                        SharedMemory.create(null, 64).writeToParcel(it, 0)
                    },
                    "bonjour",
                    MaskLanguage.FRENCH,
                ),
            )
        }
        assertNull(speakThroughBinder(companion(FakeEngine().apply { pcm = null }), "x", MaskLanguage.FRENCH))
        assertNull(speakThroughBinder(companion(FakeEngine().apply { pcm = ShortArray(0) }), "x", MaskLanguage.FRENCH))
        assertNull(speakThroughBinder(companion(FakeEngine()), " ", MaskLanguage.FRENCH))
        assertNull(speakThroughBinder(companion(FakeEngine()), "é".repeat(MaskProtocol.MAX_TEXT), MaskLanguage.FRENCH))
        // Trop long : jamais envoyé au compagnon, effacé quand même.
        val engine = FakeEngine()
        val long = ByteArray(MaskProtocol.MAX_SAMPLES * 2 + 2) { 1 }
        assertNull(transcribeThroughBinder(companion(engine), long, MaskLanguage.FRENCH))
        assertTrue(engine.heard.isEmpty() && long.all { it == 0.toByte() })
        assertNull(transcribeThroughBinder(companion(engine), ByteArray(0), MaskLanguage.FRENCH))
    }

    @Test
    fun an_altered_model_is_refused() {
        val hello = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        assertTrue(ModelCheck.matches(ByteBuffer.wrap("hello".toByteArray()), hello))
        assertFalse(ModelCheck.matches(ByteBuffer.wrap("hellp".toByteArray()), hello))
        assertFalse(ModelCheck.matches(ByteBuffer.wrap("hello".toByteArray())))
    }

    @Test
    fun the_process_ends_when_the_application_unbinds() {
        val service = Robolectric.buildService(VoixService::class.java).get()
        var ended = 0
        service.end = { ended++ }
        assertFalse(service.onUnbind(null))
        assertEquals(1, ended)
    }

    @Test
    fun both_sides_speak_the_same_protocol() {
        assertEquals(ConvertBinder.TRANSCRIBE, MaskProtocol.TRANSCRIBE)
        assertEquals(ConvertBinder.SPEAK, MaskProtocol.SPEAK)
        assertEquals(ConvertBinder.OK, MaskProtocol.OK)
        assertEquals(ConvertBinder.MAX_SAMPLES, MaskProtocol.MAX_SAMPLES)
        assertEquals(ConvertBinder.MAX_TEXT, MaskProtocol.MAX_TEXT)
        assertEquals(ConvertBinder.FRENCH, MaskLanguage.FRENCH.code)
    }

    // --- Attaque : une autre application prend la place du compagnon pour écouter la vraie voix ---

    private fun install(
        key: String,
        permissions: Array<String>? = null,
        isolated: Boolean = true,
        service: String = MaskTrust.SERVICE,
        shared: String? = null,
    ) {
        val context = ApplicationProvider.getApplicationContext<TestApplication>()
        val shadow = Shadows.shadowOf(context.packageManager)
        fun info(name: String, k: String) = PackageInfo().apply {
            packageName = name
            applicationInfo = android.content.pm.ApplicationInfo().apply { packageName = name }
            @Suppress("DEPRECATION")
            signatures = arrayOf(Signature(k))
        }
        shadow.installPackage(info(context.packageName, "aa"))
        shadow.installPackage(
            info(COMPANION, key).apply {
                requestedPermissions = permissions
                @Suppress("DEPRECATION")
                sharedUserId = shared
                services = arrayOf(
                    ServiceInfo().apply {
                        packageName = COMPANION
                        name = service
                        flags = if (isolated) ServiceInfo.FLAG_ISOLATED_PROCESS else 0
                    },
                )
            },
        )
    }

    private fun state() = MaskTrust.state(ApplicationProvider.getApplicationContext(), COMPANION)

    @Test
    fun only_a_companion_signed_by_us_without_any_permission_is_trusted() {
        assertEquals(MaskState.MISSING, state())
        install("aa")
        assertEquals(MaskState.READY, state())
        install("bb")
        assertEquals("autre clé", MaskState.UNTRUSTED, state())
        install("aa", permissions = arrayOf("android.permission.INTERNET"))
        assertEquals("Internet", MaskState.UNTRUSTED, state())
        install("aa", permissions = arrayOf("android.permission.VIBRATE"))
        assertEquals("toute permission", MaskState.UNTRUSTED, state())
        install("aa", isolated = false)
        assertEquals("service non isolé", MaskState.UNTRUSTED, state())
        install("aa", service = "app.privatemessenger.voix.Autre")
        assertEquals("autre service", MaskState.UNTRUSTED, state())
        install("aa", shared = "x")
        assertEquals("identifiant partagé", MaskState.UNTRUSTED, state())
    }

    @Test
    fun an_untrusted_companion_is_never_bound_and_the_voice_is_erased() {
        install("bb")
        val context = ApplicationProvider.getApplicationContext<TestApplication>()
        val mask = AndroidVoiceMask(context, COMPANION)
        val pcm = voice()
        assertNull(mask.transcribe(pcm, MaskLanguage.FRENCH))
        assertTrue(pcm.all { it == 0.toByte() })
        assertNull(mask.speak("bonjour", MaskLanguage.FRENCH))
        assertTrue(Shadows.shadowOf(context).boundServiceConnections.isEmpty())
        assertNull(Shadows.shadowOf(context).nextStartedService)
    }

    private companion object {
        const val COMPANION = "app.privatemessenger.voix.debug"
    }
}
