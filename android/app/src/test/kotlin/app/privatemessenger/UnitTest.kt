// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import app.privatemessenger.sandbox.QrSandbox
import java.time.LocalDate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PanicGestureTest {
    @org.junit.Test
    fun only_five_presses_inside_the_window_complete_the_gesture() {
        org.junit.Assert.assertEquals(5, PanicGesture.PRESSES)
        var now = 0L
        val g = PanicGesture { now }
        // Quatre appuis, même très rapides, ne suffisent pas (trois suffisaient avant : trop facile
        // à déclencher en baissant simplement le son).
        repeat(4) {
            org.junit.Assert.assertFalse(g.press())
            now += 100
        }
        now += 2_150 // 2 550 ms depuis le premier : trop lent
        org.junit.Assert.assertFalse(g.press())
        // Les cinq derniers appuis (100, 200, 300, 2 550 et 2 590 ms) tiennent en 2 490 ms.
        now += 40
        org.junit.Assert.assertTrue(g.press())
        // Le compteur repart de zéro.
        repeat(4) { org.junit.Assert.assertFalse(g.press()) }
        org.junit.Assert.assertTrue(g.press())
    }
}

class UnitTest {
    /** Keystore de test : clé AES en mémoire, ou refus de création comme Android 14 sans verrouillage d'écran. */
    private class FakeWrapKeys(private val refuse: Boolean) : WrapKeys {
        var key: javax.crypto.SecretKey? = null
        var generated = 0

        override fun generate(): javax.crypto.SecretKey {
            generated += 1
            if (refuse) throw java.security.ProviderException("Keystore key generation failed")
            return javax.crypto.spec.SecretKeySpec(ByteArray(32) { 7 }, "AES").also { key = it }
        }

        override fun get() = key

        override fun delete() {
            key = null
        }
    }

    /**
     * Non-régression (essais sur émulateur, Android 14 sans verrouillage d'écran) : le refus du keystore
     * devient une erreur dédiée, qui dit quoi faire ; aucun fichier n'est laissé, et l'application ne
     * retente pas avec une clé moins protégée.
     */
    @Test
    fun a_keystore_refusal_without_screen_lock_asks_for_a_screen_lock_and_never_falls_back() {
        val file = java.io.File.createTempFile("pm-secret", ".bin").also { it.delete() }
        val keys = FakeWrapKeys(refuse = true)
        // Le verrouillage d'écran disparaît entre la vérification et la création de la clé (ou le
        // système répond « sécurisé » à tort) : le refus du keystore dit quand même quoi faire.
        var asked = 0
        val store = KeystoreDeviceSecret(file, { asked++ == 0 }, keys)
        assertTrue(runCatching { store.create() }.exceptionOrNull() is ScreenLockRequiredException)
        assertEquals(1, keys.generated)
        assertFalse(store.exists())
        // Avec un verrouillage d'écran, le même refus reste une erreur de clé d'appareil ordinaire.
        val other = runCatching { KeystoreDeviceSecret(file, { true }, keys).create() }.exceptionOrNull()
        assertTrue(other is DeviceSecretException && other !is ScreenLockRequiredException)
        assertFalse(file.exists())
    }

    /**
     * Décision du propriétaire : un verrouillage d'écran est exigé sur toutes les versions d'Android,
     * même celles dont le keystore accepterait de créer la clé sans lui (Android 15 et plus).
     */
    @Test
    fun without_a_screen_lock_no_key_is_even_requested_and_an_existing_vault_stays_closed() {
        val file = java.io.File.createTempFile("pm-secret", ".bin").also { it.delete() }
        val keys = FakeWrapKeys(refuse = false)
        var secure = false
        val store = KeystoreDeviceSecret(file, { secure }, keys)
        assertTrue(runCatching { store.create() }.exceptionOrNull() is ScreenLockRequiredException)
        assertEquals("aucune clé demandée au keystore", 0, keys.generated)
        assertFalse(store.exists())
        // Avec un verrouillage d'écran : le coffre se crée et s'ouvre.
        secure = true
        val secret = store.create()
        assertArrayEquals(secret, store.load())
        // Verrouillage retiré ensuite : le coffre reste fermé, avec une erreur qui le dit ; rien n'est
        // effacé, et il s'ouvre à nouveau une fois le verrouillage redéfini (si la clé existe encore).
        secure = false
        assertTrue(runCatching { store.load() }.exceptionOrNull() is ScreenLockRemovedException)
        assertTrue(store.exists())
        secure = true
        assertArrayEquals(secret, store.load())
    }

    @Test
    fun the_device_secret_round_trips_and_a_tampered_file_is_refused() {
        val file = java.io.File.createTempFile("pm-secret", ".bin").also { it.delete() }
        val store = KeystoreDeviceSecret(file, { true }, FakeWrapKeys(refuse = false))
        val secret = store.create()
        assertEquals(32, secret.size)
        assertArrayEquals(secret, store.load())
        val bytes = file.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1] + 1).toByte()
        file.writeBytes(bytes)
        assertTrue(runCatching { store.load() }.isFailure)
        store.delete()
        assertFalse(store.exists())
    }

    private fun luminance(m: com.google.zxing.common.BitMatrix) =
        ByteArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) 0 else -1 }

    private fun roundTrip(bytes: ByteArray): ByteArray? {
        val m = Qr.encode(bytes, 400)
        return QrSandbox.decode(luminance(m), m.width, m.width, m.height)
    }

    @Test
    fun qr_codes_carry_binary_data_unchanged() {
        val all = ByteArray(256) { it.toByte() }
        assertArrayEquals(all, roundTrip(all))
        val link = "pm1:Zm9vYmFy-_0123456789".toByteArray(Charsets.ISO_8859_1)
        assertArrayEquals(link, roundTrip(link))
    }

    @Test
    fun an_image_without_qr_code_decodes_to_nothing() {
        assertNull(QrSandbox.decode(ByteArray(100 * 100) { -1 }, 100, 100, 100))
    }

    /** Le décodeur du bac à sable refuse des dimensions qui ne tiennent pas dans l'image reçue. */
    @Test
    fun the_qr_decoder_refuses_inconsistent_frame_dimensions() {
        val m = Qr.encode(ByteArray(40) { 3 }, 300)
        val frame = luminance(m)
        assertArrayEquals(ByteArray(40) { 3 }, QrSandbox.decode(frame, m.width, m.width, m.height))
        // Dernière ligne sans bourrage (cas réel des plans de caméra) : acceptée.
        val padded = ByteArray((m.height - 1) * (m.width + 8) + m.width)
        for (y in 0 until m.height) frame.copyInto(padded, y * (m.width + 8), y * m.width, (y + 1) * m.width)
        assertArrayEquals(ByteArray(40) { 3 }, QrSandbox.decode(padded, m.width + 8, m.width, m.height))
        for ((stride, w, h) in listOf(
            Triple(m.width, m.width, m.height + 1), // plus haut que les données
            Triple(m.width - 1, m.width, m.height), // ligne plus courte que la largeur
            Triple(m.width, 0, m.height), Triple(m.width, m.width, 0), Triple(m.width, -4, m.height),
            Triple(Int.MAX_VALUE, m.width, m.height), Triple(5000, 5000, 1), Triple(60_000, 4, 60_000),
        )) assertNull(QrSandbox.decode(frame, stride, w, h))
        assertNull(QrSandbox.decode(ByteArray(0), 1, 1, 1))
    }

    /** Scan QR : deux formes seulement, taille bornée avant le cœur ; le reste est ignoré. */
    @Test
    fun only_two_kinds_of_qr_code_are_recognised_and_their_size_is_bounded() {
        val invite = "pm://invite/AbC-_09".toByteArray(Charsets.ISO_8859_1)
        assertEquals(QrPolicy.Kind.INVITATION, QrPolicy.kind(invite))
        assertEquals(QrPolicy.Kind.VERIFICATION, QrPolicy.kind(byteArrayOf(8, 1, 18, 32)))
        for (junk in listOf(
            ByteArray(0),
            "https://exemple.org/".toByteArray(),
            "pm://invite/".toByteArray(),
            "pm://invite/a b".toByteArray(),
            "pm://invite/é".toByteArray(),
            "WIFI:S:reseau;P:secret;;".toByteArray(),
            ByteArray(QrPolicy.MAX_VERIFICATION_BYTES + 1) { 8 },
            ("pm://invite/" + "A".repeat(QrPolicy.MAX_QR_BYTES)).toByteArray(),
        )) {
            assertNull(String(junk, Charsets.ISO_8859_1), QrPolicy.kind(junk))
        }
    }

    /**
     * Scan QR : chaque image est effacée après décodage (même sans QR, même si le décodage échoue) ;
     * la caméra est coupée au premier QR attendu, avant la remise du résultat ; un QR d'un autre type
     * ne fait rien ; les images suivantes ne sont plus décodées.
     */
    @Test
    fun camera_frames_are_wiped_and_the_camera_stops_at_the_first_expected_qr() {
        val events = mutableListOf<String>()
        val handler = QrFrameHandler(
            QrPolicy.Kind.INVITATION,
            stopCamera = { events += "stop" },
            deliver = { events += "deliver:" + String(it, Charsets.ISO_8859_1) },
        )
        var decoded = 0
        fun frame(content: String?): ByteArray {
            val f = ByteArray(64) { 0x55 }
            handler.onFrame(f) { decoded++; content?.toByteArray(Charsets.ISO_8859_1) }
            assertTrue("image effacée", f.all { it == 0.toByte() })
            return f
        }
        frame(null)
        frame("https://exemple.org/")
        frame("\u0008verification")
        assertTrue("rien avant le QR attendu", events.isEmpty())
        val failing = ByteArray(64) { 0x55 }
        try {
            handler.onFrame(failing) { throw IllegalStateException("décodeur") }
        } catch (e: IllegalStateException) {
            // attendu
        }
        assertTrue("image effacée même en cas d'erreur", failing.all { it == 0.toByte() })
        frame("pm://invite/abc")
        assertEquals(listOf("stop", "deliver:pm://invite/abc"), events)
        assertTrue(handler.finished)
        val before = decoded
        frame("pm://invite/def")
        assertEquals("plus aucun décodage une fois la caméra coupée", before, decoded)
        assertEquals(2, events.size)
    }

    @Test
    fun an_old_security_patch_is_reported() {
        val today = LocalDate.of(2026, 12, 18)
        assertFalse(SecurityPatch.tooOld("2026-12-01", today))
        assertFalse(SecurityPatch.tooOld("2026-09-19", today))
        assertTrue(SecurityPatch.tooOld("2026-09-01", today))
        assertTrue(SecurityPatch.tooOld("", today))
        assertTrue(SecurityPatch.tooOld(null, today))
        assertTrue(SecurityPatch.tooOld("n'importe quoi", today))
    }

    @Test
    fun image_sample_size_bounds_the_largest_side() {
        val sandbox = app.privatemessenger.sandbox.ImageSandbox
        assertEquals(1, sandbox.sampleSize(2048))
        assertEquals(2, sandbox.sampleSize(2049))
        assertEquals(8, sandbox.sampleSize(16_384))
    }

    @Test
    fun only_the_process_without_a_suffix_is_the_main_process() {
        // Le facteur et le bac à sable des médias ne créent jamais le modèle ni le coffre.
        assertTrue(PmApplication.isMainProcessName("app.privatemessenger"))
        assertFalse(PmApplication.isMainProcessName("app.privatemessenger:facteur"))
        assertFalse(PmApplication.isMainProcessName("app.privatemessenger:medias"))
        assertFalse(PmApplication.isMainProcessName("app.privatemessenger:medias:image7"))
    }

    @Test
    fun unified_push_intents_are_parsed_strictly_and_never_carry_a_payload() {
        val t = "0f1e2d3c-4b5a-4968-8776-655443322110"
        assertEquals(PushSignal.Wake(t, null), UnifiedPush.parse(UnifiedPush.ACTION_MESSAGE, t, null, null))
        assertEquals(PushSignal.Wake(t, "42"), UnifiedPush.parse(UnifiedPush.ACTION_MESSAGE, t, null, "42"))
        assertEquals(
            PushSignal.NewEndpoint(t, "https://push.example/up", null),
            UnifiedPush.parse(UnifiedPush.ACTION_NEW_ENDPOINT, t, "https://push.example/up", null),
        )
        // Point de terminaison absent, non https ou trop long : échec d'inscription.
        assertEquals(PushSignal.Failed(t), UnifiedPush.parse(UnifiedPush.ACTION_NEW_ENDPOINT, t, null, null))
        assertEquals(PushSignal.Failed(t), UnifiedPush.parse(UnifiedPush.ACTION_NEW_ENDPOINT, t, "http://x", null))
        assertEquals(
            PushSignal.Failed(t),
            UnifiedPush.parse(UnifiedPush.ACTION_NEW_ENDPOINT, t, "https://" + "a".repeat(1000), null),
        )
        assertEquals(PushSignal.Unregistered(t), UnifiedPush.parse(UnifiedPush.ACTION_UNREGISTERED, t, null, null))
        // Sans jeton, jeton trop long, action inconnue ou indisponibilité temporaire : ignorée.
        assertEquals(PushSignal.Ignored, UnifiedPush.parse(UnifiedPush.ACTION_MESSAGE, null, null, null))
        assertEquals(PushSignal.Ignored, UnifiedPush.parse(UnifiedPush.ACTION_MESSAGE, "x".repeat(101), null, null))
        assertEquals(PushSignal.Ignored, UnifiedPush.parse("org.example.OTHER", t, null, null))
        assertEquals(PushSignal.Ignored, UnifiedPush.parse(UnifiedPush.ACTION_TEMP_UNAVAILABLE, t, null, null))
        // Identifiant d'accusé hors bornes : réveil sans accusé.
        assertEquals(PushSignal.Wake(t, null), UnifiedPush.parse(UnifiedPush.ACTION_MESSAGE, t, null, "i".repeat(101)))
    }

    // --- Messages vocaux : l'enregistreur (partie 3, point 2) ---

    /** Faux microphone : fournit `supply` octets puis attend d'être relâché, comme un vrai. */
    private class TestMicrophone(private var supply: Int, private val openable: Boolean = true) : Microphone {
        private val lock = java.util.concurrent.locks.ReentrantLock()
        private val changed = lock.newCondition()
        private fun <T> locked(block: () -> T): T {
            lock.lock()
            try {
                return block()
            } finally {
                lock.unlock()
            }
        }
        private fun await(done: () -> Boolean) = locked {
            while (!done()) check(changed.await(10, java.util.concurrent.TimeUnit.SECONDS)) { "attente trop longue" }
        }

        var opened = 0
        var open = false
        var releases = 0
        var drained = false

        override fun open(sampleRate: Int): Boolean = locked {
            opened++
            open = openable
            openable
        }

        override fun read(buffer: ByteArray): Int = locked {
            if (supply <= 0) {
                drained = true
                changed.signalAll()
                while (open) changed.await()
                -1
            } else {
                val n = minOf(buffer.size, supply)
                buffer.fill(0x11, 0, n)
                supply -= n
                n
            }
        }

        override fun release() = locked {
            releases++
            open = false
            changed.signalAll()
        }

        fun awaitDrained() = await { drained }
        fun awaitReleased() = await { !open }
    }

    @Test
    fun the_recorder_releases_the_microphone_pads_to_a_step_and_encodes() {
        val codec = FakeVoiceCodec()
        val seconds = { bytes: Int -> bytes / 32_000.0 }
        // 2,3 s de son : 73 600 octets à 16 kHz, 16 bits.
        val mic = TestMicrophone(73_600)
        var encoded: ByteArray? = null
        val recorder = VoiceCapture(codec, mic, { pcm, rate ->
            assertEquals(16_000, rate)
            assertFalse("microphone encore ouvert pendant l'encodage", mic.open)
            encoded = pcm.copyOf()
            List(pcm.size / 640) { byteArrayOf(0x48) }
        })
        assertTrue(recorder.start(codec.maxDurationMs))
        assertFalse("un seul enregistrement à la fois", recorder.start(codec.maxDurationMs))
        mic.awaitDrained()
        assertTrue(mic.open)
        recorder.halt()
        assertFalse("relâché dès l'arrêt", mic.open)

        val message = recorder.finish()
        assertArrayEquals(FakeVoiceCodec.message(2_300), message)
        // Complété par du silence jusqu'au palier de 5 s : 250 trames de 20 ms.
        val pcm = requireNotNull(encoded)
        assertEquals(5.0, seconds(pcm.size), 0.0)
        assertTrue(pcm.take(73_600).all { it == 0x11.toByte() })
        assertTrue(pcm.drop(73_600).all { it == 0.toByte() })
        assertEquals(listOf(250 to 2_300), codec.packed)
        // Rien ne reste pour un second `finish`.
        assertNull(recorder.finish())
    }

    @Test
    fun the_recorder_stops_alone_at_the_maximum_duration_and_gives_the_microphone_back() {
        val codec = FakeVoiceCodec()
        val limit = VoiceCapture.bytesFor(codec.maxDurationMs, codec.sampleRate)
        val mic = TestMicrophone(limit + 100_000)
        var size = 0
        val recorder = VoiceCapture(codec, mic, { pcm, _ -> size = pcm.size; listOf(byteArrayOf(1)) })
        assertTrue(recorder.start(codec.maxDurationMs))
        // Personne n'appuie sur « arrêter » : à cinq minutes, le microphone est rendu.
        mic.awaitReleased()
        assertFalse(mic.open)
        assertArrayEquals(FakeVoiceCodec.message(300_000), recorder.finish())
        assertEquals(limit, size)
    }

    @Test
    fun a_group_recording_stops_alone_earlier_and_its_message_fits() {
        val codec = FakeVoiceCodec()
        val limit = VoiceCapture.bytesFor(AppModel.GROUP_VOICE_MS, codec.sampleRate)
        val mic = TestMicrophone(limit + 100_000)
        var size = 0
        val recorder = VoiceCapture(codec, mic, { pcm, _ -> size = pcm.size; listOf(byteArrayOf(1)) })
        assertTrue(recorder.start(AppModel.GROUP_VOICE_MS))
        mic.awaitReleased()
        recorder.finish()
        assertEquals(limit, size)
        // 16 kbit/s et 3 octets par paquet de 20 ms : un tiers de marge sous la limite d'un groupe.
        val expected = AppModel.GROUP_VOICE_MS / 1000 * (2_000 + 150)
        assertTrue(expected * 5 / 4 <= AppModel.GROUP_MEDIA_BYTES)
    }

    @Test
    fun a_cancelled_too_short_or_failed_recording_yields_nothing() {
        val codec = FakeVoiceCodec()
        var encodings = 0
        val encoder = OpusEncoder { _, _ -> encodings++; null }

        // Abandon : microphone relâché, rien à encoder.
        val cancelled = TestMicrophone(64_000)
        VoiceCapture(codec, cancelled, encoder).run {
            assertTrue(start(codec.maxDurationMs))
            cancelled.awaitDrained()
            cancel()
            assertFalse(cancelled.open)
            assertNull(finish())
        }
        // Trop court (0,2 s) : pas d'encodage.
        val short = TestMicrophone(6_400)
        VoiceCapture(codec, short, encoder).run {
            assertTrue(start(codec.maxDurationMs))
            short.awaitDrained()
            assertNull(finish())
            assertFalse(short.open)
        }
        assertEquals(0, encodings)
        // Encodeur en échec : rien à envoyer.
        val failing = TestMicrophone(64_000)
        VoiceCapture(codec, failing, encoder).run {
            assertTrue(start(codec.maxDurationMs))
            failing.awaitDrained()
            assertNull(finish())
        }
        assertEquals(1, encodings)
        // Microphone refusé : rien ne démarre, et il n'est pas laissé ouvert.
        val refused = TestMicrophone(64_000, openable = false)
        assertFalse(VoiceCapture(codec, refused, encoder).start(codec.maxDurationMs))
        assertFalse(refused.open)
        // Téléphone sans encodeur : le microphone n'est même pas ouvert.
        val unused = TestMicrophone(64_000)
        assertFalse(VoiceCapture(codec, unused, encoder, available = false).start(codec.maxDurationMs))
        assertEquals(0, unused.opened)
    }

    /** Coffre réduit à ce que la mémoire d'époque en voit. */
    private class TestVault(override val slot: Int, override var epoch: Long, override var noted: Boolean = true) : EpochVault {
        private val key = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }

        override fun entry(): ByteArray =
            java.nio.ByteBuffer.allocate(EpochGuard.ENTRY_LEN).put(key).putLong(epoch).array()

        override fun read(entry: ByteArray): Long? {
            assertEquals(EpochGuard.ENTRY_LEN, entry.size)
            return if (entry.copyOf(32).contentEquals(key)) java.nio.ByteBuffer.wrap(entry, 32, 8).long else null
        }
    }

    private fun epochFile() = java.io.File.createTempFile("pm-epoch", ".bin").also { it.delete() }

    /** B6 (RT-14) : ancien coffre remis seul — son époque est plus ancienne que celle de l'appareil. */
    @Test
    fun an_old_vault_alone_is_detected_by_its_epoch() {
        val g = EpochGuard(epochFile(), FakeEpochKeys())
        val v = TestVault(0, 3, noted = false)
        assertEquals("première ouverture : rien à comparer", EpochVerdict.OK, g.check(v))
        assertTrue(g.record(v))
        v.noted = true
        assertEquals(EpochVerdict.OK, g.check(v))
        v.epoch = 4
        assertEquals("arrêt brutal après l'avance du coffre : accepté", EpochVerdict.OK, g.check(v))
        v.epoch = 2
        assertEquals(EpochVerdict.OLD_COPY, g.check(v))
        // L'époque de l'appareil ne recule jamais, même pour une copie d'avant la première ouverture.
        g.record(v)
        assertEquals(3L, g.deviceEpoch(v))
        v.noted = false
        assertEquals(EpochVerdict.OLD_COPY, g.check(v))
    }

    /**
     * B6 : ancien coffre **et** ancien fichier d'époque remis ensemble — la clé du keystore de ce fichier a
     * été détruite à l'écriture suivante, il ne se lit plus : avertissement.
     */
    @Test
    fun an_old_vault_with_its_old_epoch_file_is_detected_because_the_key_is_gone() {
        val keys = FakeEpochKeys()
        val file = epochFile()
        val g = EpochGuard(file, keys)
        val v = TestVault(1, 1)
        g.record(v)
        val old = file.readBytes()
        v.epoch = 2
        g.record(v)
        assertEquals("une seule clé à la fois", 1, keys.keys.size)
        file.writeBytes(old)
        assertNull(g.deviceEpoch(v))
        assertEquals(EpochVerdict.MEMORY_LOST, g.check(v))
        // Fichier supprimé, altéré ou tronqué : même avertissement dès que l'appareil avait retenu une époque.
        file.delete()
        assertEquals(EpochVerdict.MEMORY_LOST, g.check(v))
        g.record(v)
        val good = file.readBytes()
        file.writeBytes(good.copyOf(good.size - 1))
        assertEquals(EpochVerdict.MEMORY_LOST, g.check(v))
        for (at in listOf(0, 5, 20, 40, good.size - 1)) {
            file.writeBytes(good.copyOf().also { it[at] = (it[at] + 1).toByte() })
            assertEquals("octet $at", EpochVerdict.MEMORY_LOST, g.check(v))
        }
    }

    /** B6 : un keystore qui refuse de créer la clé ne bloque rien et ne laisse aucun fichier à moitié écrit. */
    @Test
    fun a_keystore_refusal_leaves_the_epoch_memory_unchanged() {
        val keys = FakeEpochKeys()
        val g = EpochGuard(epochFile(), keys)
        val v = TestVault(0, 1)
        g.record(v)
        keys.refuse = true
        v.epoch = 2
        assertFalse(g.record(v))
        assertEquals(1L, g.deviceEpoch(v))
        assertEquals(1, keys.keys.size)
    }

    /**
     * Module « coffre leurre » : le fichier a la même taille avec un ou deux coffres ; ouvrir l'un n'efface
     * pas ce que l'appareil sait de l'autre ; et le perdre est annoncé par les deux.
     */
    @Test
    fun two_vaults_share_one_epoch_file_without_disturbing_each_other() {
        val file = epochFile()
        val g = EpochGuard(file, FakeEpochKeys())
        val a = TestVault(0, 10)
        val b = TestVault(1, 5, noted = false)
        g.record(a)
        val size = file.length()
        assertNull("rien de lisible pour l'autre", g.deviceEpoch(b))
        assertEquals(EpochVerdict.OK, g.check(b))
        g.record(b)
        b.noted = true
        assertEquals(size, file.length())
        assertEquals(10L, g.deviceEpoch(a))
        assertEquals(5L, g.deviceEpoch(b))
        file.delete()
        g.record(b)
        assertEquals(EpochVerdict.MEMORY_LOST, g.check(a))
        assertEquals(EpochVerdict.OK, g.check(b))
    }

    /** Le service du facteur n'oublie qu'au changement de coffre, et ses compteurs repartent de zéro. */
    @Test
    fun the_courier_service_forgets_only_when_the_vault_changes() {
        var forgotten = 0
        val watch = app.privatemessenger.facteur.VaultWatch { forgotten++ }
        for (n in listOf(0, 0, 1, 1, 2, 2)) watch.after(n)
        assertEquals(2, forgotten)
        val stats = app.privatemessenger.facteur.SlotStats(startMs = 0)
        stats.fired(50_000)
        stats.reset(60_000)
        val s = stats.snapshot(61_000, 0)
        assertEquals(listOf(1_000L, 0L, 1_000L), listOf(s.elapsedMs, s.slots, s.maxGapMs))
    }

    // --- Relecture indépendante du second coffre (RT-36) : ces tests échouaient avant la correction ---

    /**
     * L'époque avance au plus une fois par jour ; `vault_epochs` n'est réécrit qu'à une avance, et sa date
     * n'est jamais neutralisée. Avec un seul coffre, elle suit donc toujours `vault.epoch_at` de ce coffre.
     * Leurre le matin, vrai coffre à midi, leurre le soir : la date est celle de midi.
     */
    @Test
    fun rt36_the_epoch_file_date_does_not_betray_the_other_vault() {
        /** Écart, en ms, entre la date du fichier et la dernière avance connue du coffre montré. */
        fun gap(hidden: Boolean): Long {
            val file = epochFile()
            val g = EpochGuard(file, FakeEpochKeys())
            val shown = TestVault(0, 1_000, noted = false)
            val other = TestVault(1, 2_000, noted = false)
            val at = mutableMapOf<TestVault, Long>()
            // `AppModel.checkEpoch`, avec la règle « une fois par jour » de `touch_vault_epoch`.
            fun open(v: TestVault) {
                assertEquals(EpochVerdict.OK, g.check(v))
                if (v !in at) {
                    v.epoch += 1
                    v.noted = true
                    at[v] = System.currentTimeMillis()
                }
                assertTrue(g.record(v))
            }
            open(shown)
            Thread.sleep(1_500)
            if (hidden) open(other)
            Thread.sleep(1_500)
            open(shown)
            return file.lastModified() - at.getValue(shown)
        }
        val (alone, two) = (1..5).map { gap(false) } to (1..5).map { gap(true) }
        println("écart sans autre coffre : $alone ms ; avec : $two ms")
        assertTrue("sans autre coffre $alone, avec $two", two.max() - alone.min() < 1_000)
    }

    /**
     * Application tuée pendant la création : le secret d'appareil est écrit avant les deux bases, l'en-tête en
     * dernier. L'application se croit alors créée, demande une phrase et répond toujours une erreur.
     */
    @Test
    fun rt36_an_interrupted_creation_can_be_started_again() {
        val dir = java.nio.file.Files.createTempDirectory("pm-coffre").toFile()
        val secrets = object : DeviceSecretStore {
            var made = false
            override fun exists() = made
            override fun create() = ByteArray(32).also { made = true }
            override fun load() = ByteArray(32)
            override fun delete() {
                made = false
            }
        }
        secrets.create()
        java.io.File(dir, "vault").mkdirs()
        java.io.File(dir, "vault/a.db").writeBytes(ByteArray(4096))
        val factory = RustBackendFactory(dir, secrets, FakeCourier())
        assertFalse(factory.exists())
        // Un vrai coffre, de l'une ou l'autre disposition, n'est jamais pris pour une création interrompue.
        for (header in listOf("vault.slots", "vault.params")) {
            val f = java.io.File(dir, "vault/$header").apply { writeBytes(ByteArray(48)) }
            assertTrue(header, factory.exists())
            f.delete()
        }
    }
}
