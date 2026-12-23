// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.ComponentName
import android.content.pm.PackageManager
import android.os.Parcel
import android.os.Process
import androidx.test.core.app.ApplicationProvider
import app.privatemessenger.facteur.BootReceiver
import app.privatemessenger.facteur.CourierEngine
import app.privatemessenger.facteur.persistState
import app.privatemessenger.facteur.serve
import app.privatemessenger.facteur.replaceFile
import app.privatemessenger.facteur.FacteurBinder
import app.privatemessenger.facteur.FacteurService
import app.privatemessenger.facteur.FacteurStats
import app.privatemessenger.facteur.SavedBridges
import app.privatemessenger.facteur.SlotStats
import app.privatemessenger.facteur.Tick
import app.privatemessenger.facteur.nextStartupWait
import app.privatemessenger.facteur.shouldNotify
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowBinder

/**
 * Le facteur et son unique point d'entrée (ajout obligatoire 1 du propriétaire) : service lié non
 * exporté, dans son propre processus, et vérification de l'UID appelant à chaque transaction.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class FacteurTest {
    private class Recorder : FacteurBinder.Handler {
        val calls = mutableListOf<String>()

        override fun call(request: ByteArray): ByteArray {
            calls += "call ${request.size}"
            return byteArrayOf(0x81.toByte())
        }

        override fun wake(token: String) {
            calls += "wake $token"
        }

        override fun stats(): FacteurStats {
            calls += "stats"
            return FacteurStats(3_600_000, 55, 400_000, 60)
        }

        override fun setWakeToken(token: String?) {
            calls += "token $token"
        }

        var bridges = 0

        override fun setBridges(text: String): Int {
            calls += "bridges ${text.length}"
            if ("obfs4" in text) return -1
            bridges = text.lines().count { it.isNotBlank() }
            return bridges
        }

        override fun bridgeCount(): Int = bridges

        var notifyFast = false

        override fun notifyFast(set: Boolean?): Boolean {
            calls += "notifyFast $set"
            if (set != null) notifyFast = set
            return notifyFast
        }

        var ready = true

        override fun networkReady(): Boolean {
            calls += "ready"
            return ready
        }
    }

    private fun transact(binder: FacteurBinder, code: Int, write: (Parcel) -> Unit): Pair<Boolean, ByteArray?> {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            write(data)
            data.setDataPosition(0)
            val ok = binder.transact(code, data, reply, 0)
            reply.setDataPosition(0)
            // Une exception levée par onTransact est écrite dans la réponse par Binder (code négatif,
            // EX_SECURITY = -1) : aucune réponse dans ce cas.
            val size = if (ok && code == FacteurBinder.CALL && reply.dataAvail() >= 4) reply.readInt() else -1
            val answer = if (size >= 0) ByteArray(size).also { reply.readByteArray(it) } else null
            return ok to answer
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    private fun request(bytes: ByteArray): (Parcel) -> Unit = {
        it.writeInt(bytes.size)
        it.writeByteArray(bytes)
    }

    @Test
    fun the_courier_runs_in_its_own_process_and_is_not_exported() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val info = context.packageManager.getServiceInfo(
            ComponentName(context, FacteurService::class.java),
            PackageManager.GET_META_DATA,
        )
        assertFalse("aucune autre application ne peut se lier au facteur", info.exported)
        assertTrue(info.processName.endsWith(":facteur"))
        assertEquals(null, info.permission)
        // Deux services en tout : le facteur (seul lié au réseau) et le bac à sable des médias, qui
        // tourne dans un processus isolé (aucune permission, donc aucun réseau), non exporté.
        val services = context.packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_SERVICES)
            .services.orEmpty()
        val sandbox = app.privatemessenger.sandbox.MediaSandboxService::class.java.name
        assertEquals(setOf(FacteurService::class.java.name, sandbox), services.map { it.name }.toSet())
        val media = services.single { it.name == sandbox }
        assertTrue(media.flags and android.content.pm.ServiceInfo.FLAG_ISOLATED_PROCESS != 0)
        assertFalse(media.exported)
        assertTrue(media.processName.endsWith(":medias"))
        assertEquals(0, info.flags and android.content.pm.ServiceInfo.FLAG_ISOLATED_PROCESS)
    }

    /** Transaction NOTIFY_FAST : renvoie (acceptée, entier de la réponse). */
    private fun notifyFast(binder: FacteurBinder, value: Int): Pair<Boolean, Int?> {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInt(value)
            data.setDataPosition(0)
            val ok = binder.transact(FacteurBinder.NOTIFY_FAST, data, reply, 0)
            reply.setDataPosition(0)
            return ok to if (ok) reply.readInt() else null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    @Test
    fun the_fast_conversation_notification_option_is_off_by_default_and_set_by_a_bounded_transaction() {
        val handler = Recorder()
        val binder = FacteurBinder(android.os.Process.myUid(), handler)
        ShadowBinder.setCallingUid(android.os.Process.myUid())
        try {
            assertEquals(true to 0, notifyFast(binder, -1))
            assertEquals(true to 1, notifyFast(binder, 1))
            assertEquals(true to 1, notifyFast(binder, -1))
            assertEquals(true to 0, notifyFast(binder, 0))
            // Toute autre valeur est refusée sans effet.
            handler.calls.clear()
            assertEquals(false to null, notifyFast(binder, 2))
            assertTrue(handler.calls.isEmpty())
            // Un autre UID est refusé avant toute lecture.
            ShadowBinder.setCallingUid(android.os.Process.myUid() + 1)
            runCatching { notifyFast(binder, 1) }
            assertTrue("autre UID : rien n'est lu ni exécuté", handler.calls.isEmpty())
            assertFalse(handler.notifyFast)
        } finally {
            ShadowBinder.reset()
        }
    }

    /** Transaction BRIDGES : renvoie (acceptée, entier de la réponse). */
    private fun bridges(binder: FacteurBinder, text: String?): Pair<Boolean, Int?> {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeString(text)
            data.setDataPosition(0)
            val ok = binder.transact(FacteurBinder.BRIDGES, data, reply, 0)
            reply.setDataPosition(0)
            return ok to if (ok) reply.readInt() else null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    @Test
    fun tor_bridges_reach_the_courier_bounded_and_a_refusal_is_reported() {
        val handler = Recorder()
        ShadowBinder.setCallingUid(Process.myUid())
        try {
            val binder = FacteurBinder(Process.myUid(), handler)
            assertEquals(true to 0, bridges(binder, null))
            assertEquals(true to 2, bridges(binder, "192.0.2.1:443 A\n192.0.2.2:443 B"))
            assertEquals(true to 2, bridges(binder, null))
            // Refus du facteur (transport enfichable) : -1, rien ne change.
            assertEquals(true to -1, bridges(binder, "obfs4 192.0.2.1:443 A"))
            assertEquals(true to 2, bridges(binder, null))
            // Texte trop long : la transaction est refusée avant d'atteindre le facteur.
            val before = handler.calls.size
            assertEquals(false to null, bridges(binder, "x".repeat(FacteurBinder.MAX_BRIDGES_TEXT + 1)))
            assertEquals(before, handler.calls.size)
            assertEquals(true to 0, bridges(binder, ""))
        } finally {
            ShadowBinder.reset()
        }
    }

    /** Moteur et stockage de ponts des tests ; [network] : par où le facteur joint Tor. */
    private class BridgeWorld(dir: File) {
        val file = File(dir, "facteur/bridges")
        var sealed: ByteArray? = null
        var broken = false
        var network = "direct"
        val engine = object : CourierEngine {
            override fun handle(request: ByteArray, nowMs: Long) = ByteArray(0)
            override fun tick(nowMs: Long) = Tick(null, 0)
            override fun nextInMs(nowMs: Long): Long? = null
            override fun collectNow() = Tick(null, 0)
            override fun settle(answer: ByteArray, written: Boolean) = answer
            override fun takeState(): ByteArray? = null
            override fun fast() = false
            override fun expectedPerHour() = 0L
            override fun setBridges(text: String): Int? {
                if ("refus" in text) return null
                network = text.ifEmpty { "direct" }
                return text.lines().count { it.isNotBlank() }
            }
            override fun blockNetwork() {
                network = "aucun"
            }
        }
        val saved = SavedBridges(
            file,
            { if (broken) error("keystore") else sealed },
            { if (broken) error("keystore") else sealed = it },
            engine,
        )

        /** Le service redémarre : moteur neuf, seul le fichier reste. */
        fun restart(): String {
            network = "direct"
            saved.restore()
            return network
        }
    }

    @Test
    fun rt26_unreadable_bridges_block_the_network_instead_of_opening_it() {
        val dir = java.nio.file.Files.createTempDirectory("ponts").toFile()
        val w = BridgeWorld(dir)
        assertEquals("sans pont, rien ne change", "direct", w.restart())
        assertEquals(1, w.saved.set("pont"))
        assertEquals("pont", w.restart())

        // Clé du keystore perdue, fichier abîmé, ou texte que l'application ne comprend plus.
        w.broken = true
        assertEquals("aucun", w.restart())
        w.broken = false
        w.sealed = null
        assertEquals("aucun", w.restart())
        w.sealed = "refus".toByteArray()
        assertEquals("aucun", w.restart())
        w.sealed = ByteArray(0)
        assertEquals("aucun", w.restart())

        // L'utilisateur les saisit de nouveau, puis les retire : c'est lui qui choisit.
        assertEquals(1, w.saved.set("autre"))
        assertEquals("autre", w.restart())
        assertEquals(0, w.saved.set(""))
        assertEquals("direct", w.restart())
    }

    @Test
    fun rt26_bridges_that_cannot_be_saved_are_reported_and_never_forgotten() {
        val dir = java.nio.file.Files.createTempDirectory("ponts").toFile()
        val w = BridgeWorld(dir)
        // Texte refusé sans pont auparavant : aucune trace, rien ne change.
        assertEquals(-1, w.saved.set("refus"))
        assertEquals("direct", w.restart())
        // Écriture impossible : dit à l'utilisateur, et pas de connexion directe au redémarrage.
        w.broken = true
        assertEquals(-1, w.saved.set("pont"))
        assertEquals("pont", w.network)
        assertEquals("aucun", w.restart())
        w.broken = false
        assertEquals(1, w.saved.set("pont"))
        // Texte refusé avec des ponts en service : les anciens restent.
        assertEquals(-1, w.saved.set("refus"))
        assertEquals("pont", w.restart())
        // Dossier impossible à écrire : refusé avant d'être appliqué.
        val other = BridgeWorld(File(dir, "facteur/bridges"))
        assertEquals(-1, other.saved.set("pont"))
        assertEquals("direct", other.network)
    }

    /** RT-37 : le moteur n'apprend « écrit » que si l'écriture a réussi. */
    @Test
    fun rt37_the_courier_is_told_whether_its_state_reached_the_storage() {
        val told = mutableListOf<Boolean>()
        val states = mutableListOf<ByteArray>()
        val engine = object : CourierEngine {
            override fun handle(request: ByteArray, nowMs: Long) = ByteArray(0)
            override fun tick(nowMs: Long) = Tick(null, 0)
            override fun nextInMs(nowMs: Long): Long? = null
            override fun collectNow() = Tick(null, 0)
            override fun settle(answer: ByteArray, written: Boolean) = answer
            override fun takeState(): ByteArray = byteArrayOf(1, 2, 3).also { states += it }
            override fun stateSaved(done: Boolean) {
                told += done
            }
            override fun fast() = false
            override fun expectedPerHour() = 0L
        }
        val dir = java.nio.file.Files.createTempDirectory("etat").toFile()
        val file = File(dir, "facteur/state")
        persistState(engine) { replaceFile(file, it) }
        assertArrayEquals(byteArrayOf(1, 2, 3), file.readBytes())
        // Écriture impossible (ici : le fichier provisoire ne peut pas être créé) : dit, et l'ancien reste.
        assertTrue(File(file.path + ".tmp").mkdir())
        assertTrue(File(file.path + ".tmp/occupe").createNewFile())
        persistState(engine) { replaceFile(file, byteArrayOf(9)) }
        assertArrayEquals(byteArrayOf(1, 2, 3), file.readBytes())
        // Panne imprévue pendant l'écriture : dite aussi.
        runCatching { persistState(engine) { error("keystore") } }
        assertEquals(listOf(true, false, false), told)
        assertTrue("copies effacées", states.all { s -> s.all { it == 0.toByte() } })
    }

    /** RT-38 : la réponse ne part qu'une fois l'écriture tentée, et le moteur sait si elle a réussi. */
    @Test
    fun rt38_the_answer_waits_for_the_storage_and_says_what_happened() {
        val steps = mutableListOf<String>()
        val engine = object : CourierEngine {
            override fun handle(request: ByteArray, nowMs: Long) = request.also { steps += "traite" }
            override fun tick(nowMs: Long) = Tick(null, 0)
            override fun nextInMs(nowMs: Long): Long? = null
            override fun collectNow() = Tick(null, 0)
            override fun takeState(): ByteArray? = state
            var state: ByteArray? = byteArrayOf(1)
            override fun stateSaved(done: Boolean) {
                steps += "dit $done"
            }
            override fun settle(answer: ByteArray, written: Boolean): ByteArray {
                steps += "tranche $written"
                return if (written) answer else byteArrayOf(0)
            }
            override fun fast() = false
            override fun expectedPerHour() = 0L
        }
        val ask = { done: Boolean ->
            serve(engine, byteArrayOf(7), 0) {
                persistState(engine) {
                    steps += "écrit"
                    done
                }
            }
        }
        assertArrayEquals(byteArrayOf(7), ask(true))
        assertArrayEquals(byteArrayOf(0), ask(false))
        // Rien à écrire : le stockage est déjà à jour.
        engine.state = null
        assertArrayEquals(byteArrayOf(7), ask(false))
        val expected = "traite,écrit,dit true,tranche true,traite,écrit,dit false,tranche false,traite,tranche true"
        assertEquals(expected, steps.joinToString(","))
    }

    @Test
    fun a_third_party_app_can_neither_bind_nor_command_the_courier() {
        val handler = Recorder()
        val binder = FacteurBinder(Process.myUid(), handler)
        val stranger = Process.myUid() + 1
        for ((code, write) in listOf<Pair<Int, (Parcel) -> Unit>>(
            FacteurBinder.CALL to request(byteArrayOf(1, 7, 7)),
            FacteurBinder.WAKE to { p -> p.writeString("jeton") },
            FacteurBinder.TOKEN to { p -> p.writeString("jeton-de-l-attaquant") },
            FacteurBinder.BRIDGES to { p -> p.writeString("192.0.2.9:443 8C00000DFE0046ABCDFAD191144399CB520C29E8") },
            FacteurBinder.NOTIFY_FAST to { p -> p.writeInt(1) },
        )) {
            ShadowBinder.setCallingUid(stranger)
            try {
                val (_, answer) = transact(binder, code, write)
                assertEquals("commande $code : aucune réponse pour un autre UID", null, answer)
            } catch (e: SecurityException) {
                // Refus attendu (exception propagée directement).
            } finally {
                ShadowBinder.reset()
            }
        }
        assertTrue("rien n'a été lu ni exécuté", handler.calls.isEmpty())

        // Notre propre UID : accepté.
        ShadowBinder.setCallingUid(Process.myUid())
        val (ok, answer) = transact(binder, FacteurBinder.CALL, request(byteArrayOf(1, 7, 7)))
        assertTrue(ok)
        assertArrayEquals(byteArrayOf(0x81.toByte()), answer)
        assertEquals(listOf("call 3"), handler.calls)
        ShadowBinder.reset()
    }

    @Test
    fun the_app_can_ask_whether_tor_is_ready_and_startup_retries_back_off() {
        val handler = Recorder()
        ShadowBinder.setCallingUid(Process.myUid())
        try {
            val binder = FacteurBinder(Process.myUid(), handler)
            for (ready in listOf(false, true)) {
                handler.ready = ready
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    assertTrue(binder.transact(FacteurBinder.READY, data, reply, 0))
                    reply.setDataPosition(0)
                    assertEquals(if (ready) 1 else 0, reply.readInt())
                } finally {
                    data.recycle()
                    reply.recycle()
                }
            }
            // Autre UID : refusé, comme toute transaction.
            ShadowBinder.setCallingUid(Process.myUid() + 1)
            handler.calls.clear()
            runCatching { transact(binder, FacteurBinder.READY) { } }
            assertTrue("autre UID : refusé", handler.calls.isEmpty())
        } finally {
            ShadowBinder.reset()
        }
        // Essais de démarrage espacés : 2 s, 4 s, … plafonnés à une minute.
        val waits = generateSequence(0L) { nextStartupWait(it) }.drop(1).take(8).toList()
        assertEquals(listOf(2_000L, 4_000L, 8_000L, 16_000L, 32_000L, 60_000L, 60_000L, 60_000L), waits)
    }

    @Test
    fun courier_measures_exist_only_in_the_debug_apk_and_stay_in_memory() {
        val handler = Recorder()
        ShadowBinder.setCallingUid(Process.myUid())
        try {
            assertFalse("release : code refusé", transact(FacteurBinder(Process.myUid(), handler), FacteurBinder.STATS) { }.first)
            assertTrue(handler.calls.isEmpty())
            val debug = FacteurBinder(Process.myUid(), handler, debug = true)
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            try {
                assertTrue(debug.transact(FacteurBinder.STATS, data, reply, 0))
                reply.setDataPosition(0)
                assertEquals(listOf(3_600_000L, 55L, 400_000L, 60L), List(4) { reply.readLong() })
            } finally {
                data.recycle()
                reply.recycle()
            }
            ShadowBinder.setCallingUid(Process.myUid() + 1)
            handler.calls.clear()
            // Autre UID : exception (propagée ou écrite dans la réponse), rien n'est lu.
            runCatching { transact(debug, FacteurBinder.STATS) { } }
            assertTrue("autre UID : refusé", handler.calls.isEmpty())
        } finally {
            ShadowBinder.reset()
        }

        // Compteurs : écart maximal, y compris l'attente en cours (facteur arrêté par le système).
        val stats = SlotStats(startMs = 1_000)
        stats.fired(61_000)
        stats.fired(91_000)
        val s = stats.snapshot(nowMs = 100_000, expectedPerHour = 60)
        assertEquals(2L, s.slots)
        assertEquals(60_000L, s.maxGapMs)
        assertEquals(99_000L, s.elapsedMs)
        assertEquals(1L, s.expectedSlots)
        assertEquals(1_909_000L, stats.snapshot(nowMs = 2_000_000, expectedPerHour = 60).maxGapMs)
    }

    @Test
    fun malformed_or_oversized_transactions_are_refused_without_effect() {
        val handler = Recorder()
        val binder = FacteurBinder(Process.myUid(), handler)
        ShadowBinder.setCallingUid(Process.myUid())
        try {
            assertFalse(transact(binder, FacteurBinder.CALL) { it.writeInt(FacteurBinder.MAX_FRAME + 1) }.first)
            assertFalse(transact(binder, FacteurBinder.CALL) { it.writeInt(-1) }.first)
            assertFalse(transact(binder, FacteurBinder.WAKE) { it.writeString("x".repeat(FacteurBinder.MAX_TOKEN + 1)) }.first)
            assertFalse(transact(binder, FacteurBinder.WAKE) { it.writeString("") }.first)
            assertFalse(transact(binder, FacteurBinder.TOKEN) { it.writeString("") }.first)
            assertFalse("code inconnu", transact(binder, FacteurBinder.CALL + 40) { }.first)
            assertTrue(handler.calls.isEmpty())
            assertTrue(transact(binder, FacteurBinder.TOKEN) { it.writeString(null) }.first)
            assertEquals(listOf("token null"), handler.calls)
        } finally {
            ShadowBinder.reset()
        }
    }

    @Test
    fun notifications_only_in_fast_mode_while_the_app_is_locked() {
        // Décision A1 : jamais en Discret ni en Équilibré (le facteur ne distingue pas vrai et factice).
        assertFalse(shouldNotify(fast = false, received = 3, appBound = false))
        assertFalse(shouldNotify(fast = true, received = 0, appBound = false))
        assertFalse("application déverrouillée : elle notifie elle-même", shouldNotify(fast = true, received = 1, appBound = true))
        assertTrue(shouldNotify(fast = true, received = 1, appBound = false))
    }

    @Test
    fun a_fast_conversation_notifies_only_when_the_option_is_on_and_the_app_is_locked() {
        // Rythme général Discret ou Équilibré, un blob arrivé sur la file d'une conversation Rapide.
        assertFalse(
            "option désactivée (défaut) : rien",
            shouldNotify(fast = false, received = 3, appBound = false, receivedFast = 1, fastConversations = false),
        )
        assertTrue(shouldNotify(fast = false, received = 3, appBound = false, receivedFast = 1, fastConversations = true))
        assertFalse(
            "rien sur une file Rapide : les autres files ne notifient jamais",
            shouldNotify(fast = false, received = 3, appBound = false, receivedFast = 0, fastConversations = true),
        )
        assertFalse(shouldNotify(fast = false, received = 3, appBound = true, receivedFast = 1, fastConversations = true))
    }

    /**
     * RT-17 : relance du facteur au démarrage du téléphone, dans son propre processus, sans le processus
     * principal ; seulement s'il a déjà servi, et seulement sur BOOT_COMPLETED.
     */
    @Test
    fun the_courier_restarts_at_boot_only_if_it_was_already_in_use() {
        val app = ApplicationProvider.getApplicationContext<android.app.Application>()
        val shadow = shadowOf(app)
        val info = app.packageManager.getReceiverInfo(ComponentName(app, BootReceiver::class.java), 0)
        assertFalse("non exporté", info.exported)
        assertEquals("${app.packageName}:facteur", info.processName)
        val boot = android.content.Intent(android.content.Intent.ACTION_BOOT_COMPLETED)

        val state = java.io.File(java.io.File(app.noBackupFilesDir, "facteur"), "state")
        state.delete()
        BootReceiver().onReceive(app, boot)
        assertEquals("jamais servi : rien", null, shadow.nextStartedService)

        state.parentFile!!.mkdirs()
        state.writeBytes(byteArrayOf(1))
        BootReceiver().onReceive(app, android.content.Intent("autre.action"))
        assertEquals("autre intention : rien", null, shadow.nextStartedService)
        BootReceiver().onReceive(app, boot)
        assertEquals(FacteurService::class.java.name, shadow.nextStartedService?.component?.className)
        state.delete()
    }
}
