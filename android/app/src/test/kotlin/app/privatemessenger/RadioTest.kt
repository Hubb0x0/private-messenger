// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Parcel
import android.os.Process
import androidx.test.core.app.ApplicationProvider
import app.privatemessenger.radio.RadioAir
import app.privatemessenger.radio.RadioBinder
import app.privatemessenger.radio.RadioDoor
import app.privatemessenger.radio.RadioFrames
import app.privatemessenger.radio.RadioLink
import app.privatemessenger.radio.RadioPhase
import app.privatemessenger.radio.RadioRunner
import app.privatemessenger.radio.RadioService
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowBinder
import uniffi.pm_ffi.MessengerException
import uniffi.pm_ffi.RadioAdvert
import uniffi.pm_ffi.RadioExchange
import uniffi.pm_ffi.RadioFound
import uniffi.pm_ffi.RadioSessionInterface
import uniffi.pm_ffi.RadioStep
import uniffi.pm_ffi.NoHandle

/** Bluetooth sans Internet (partie 2, module 5) : ce qui est émis, quand, et qui peut le commander. */
@RunWith(RobolectricTestRunner::class)
@Config(application = TestApplication::class, sdk = [36], qualifiers = "fr")
class RadioTest {
    /** Temps simulé : les attentes de la fausse radio le font avancer. */
    private var clock = 0L

    private inner class Air : RadioAir {
        var on = true
        val adverts = mutableListOf<ByteArray>()
        var live = 0
        var doors = 0
        var openDoors = 0
        var scans = 0
        /** Appareils qui se présentent, dans l'ordre ; vide : personne. */
        val visitors = ArrayDeque<Link>()
        /** Adverts en cours pendant un échange. */
        val duringTalk = mutableListOf<Int>()

        override fun ready() = on

        override fun listen(): RadioDoor {
            doors++
            openDoors++
            val mine = 0x80 + doors
            return object : RadioDoor {
                override val port = mine
                override fun accept(ms: Int): RadioLink? {
                    visitors.removeFirstOrNull()?.let { return it }
                    clock += ms
                    return null
                }
                override fun close() { openDoors-- }
            }
        }

        override fun advertise(bytes: ByteArray): Closeable {
            adverts += bytes
            live++
            var closed = false
            return Closeable { if (!closed) { closed = true; live-- } }
        }

        override fun find(wanted: List<ByteArray>, ms: Long, recognise: (ByteArray) -> RadioFound?): Pair<RadioFound, () -> RadioLink?>? {
            scans++
            val v = visitors.removeFirstOrNull()
            if (v == null) {
                clock += ms
                return null
            }
            return RadioFound(0u, 0x90u) to { v }
        }
    }

    private inner class Link(data: ByteArray, private val air: Air) : RadioLink {
        var closed = false
        var sawEnd = false
        override val input = object : ByteArrayInputStream(data) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                air.duringTalk += air.live
                return super.read(b, off, minOf(len, 2))
            }

            override fun read(): Int = super.read().also { if (it < 0) sawEnd = true }
        }
        override val output = ByteArrayOutputStream()
        override fun close() { closed = true }
    }

    /** Session : fenêtres de 120 s, cinq minutes ; un échange lit 5 octets, « BON » les accepte. */
    private class Session(private val advertiser: Boolean) : RadioSessionInterface {
        override fun advertises() = advertiser
        override fun advert(now: ULong, port: UByte): RadioAdvert {
            val bytes = ByteArray(16) { (now / 120uL).toByte() }
            bytes[15] = port.toByte()
            return RadioAdvert((now / 120uL).toUInt(), bytes, (120uL - now % 120uL).toUInt())
        }
        override fun wanted() = listOf(ByteArray(16))
        override fun recognise(advert: ByteArray): RadioFound? = null
        override fun exchange(slot: UInt): RadioExchange = object : RadioExchange(NoHandle) {
            private var state = 0
            private var good = false
            override fun step(input: ByteArray): RadioStep = when (state++) {
                0 -> RadioStep.Write(byteArrayOf(7, 7))
                1 -> RadioStep.Read(5u)
                2 -> {
                    if (!String(input).startsWith("BON")) throw MessengerException.Network()
                    good = true
                    RadioStep.Done
                }
                else -> error("appel après la fin")
            }
            override fun takeReceived(): ByteArray = if (good) byteArrayOf(9) else byteArrayOf()
        }
    }

    private fun runner(session: Session, air: Air) = RadioRunner(
        session, air, 300_000, { clock }, { 1_000_000L + clock / 1000 }, { clock += it }, { _, _ -> Closeable { } },
    )

    @Test
    fun it_stops_by_itself_after_five_minutes_and_changes_everything_at_each_window() {
        val air = Air()
        val r = runner(Session(true), air)
        r.run()
        assertEquals(RadioPhase.NOT_FOUND, r.phase)
        assertTrue("arrêt automatique : $clock ms", clock in 295_000..302_000)
        assertEquals("plus rien n'est émis", 0, air.live)
        assertEquals(0, air.openDoors)
        // Trois ou quatre fenêtres touchées : identifiant et port différents à chaque fois.
        assertTrue(air.adverts.size in 3..4)
        assertEquals(air.adverts.size, air.adverts.map { it.take(15) }.toSet().size)
        assertEquals(air.adverts.size, air.adverts.map { it[15] }.toSet().size)

        clock = 0
        val quiet = Air()
        val seeker = runner(Session(false), quiet)
        seeker.run()
        assertEquals(RadioPhase.NOT_FOUND, seeker.phase)
        assertTrue(clock in 290_000..310_000)
        assertTrue("celui qui cherche n'émet aucune annonce", quiet.adverts.isEmpty())
        assertTrue("limite d'Android", quiet.scans <= 10)
    }

    @Test
    fun it_goes_off_as_soon_as_the_exchange_is_over() {
        for (advertiser in listOf(true, false)) {
            clock = 0
            val air = Air()
            val good = Link("BON!!".toByteArray(), air)
            air.visitors += good
            val r = runner(Session(advertiser), air)
            r.run()
            assertEquals(RadioPhase.DONE, r.phase)
            assertArrayEquals(byteArrayOf(9), r.take())
            assertEquals(null, r.take())
            assertTrue(good.closed)
            assertEquals("le dernier à écrire attend que l'autre ferme", advertiser, good.sawEnd)
            assertEquals(0, air.live)
            assertEquals(0, air.openDoors)
            assertTrue("aucune annonce pendant l'échange", air.duringTalk.isNotEmpty() && air.duringTalk.all { it == 0 })
            assertTrue(clock < 1_000)
        }
    }

    @Test
    fun a_stranger_gets_nothing_and_cannot_keep_the_radio_busy() {
        val air = Air()
        val strangers = List(50) { Link("FAUX!".toByteArray(), air) }
        air.visitors += strangers
        val r = runner(Session(true), air)
        r.run()
        assertEquals(RadioPhase.NOT_FOUND, r.phase)
        assertEquals(RadioRunner.MAX_ATTEMPTS, strangers.count { it.closed })
        assertEquals(0, air.live)

        // Quelques inconnus ne privent pas le contact de sa place.
        clock = 0
        val mixed = Air()
        mixed.visitors += List(3) { Link("FAUX!".toByteArray(), mixed) } + Link(ByteArray(2), mixed) + Link("BON!!".toByteArray(), mixed)
        val ok = runner(Session(true), mixed)
        ok.run()
        assertEquals(RadioPhase.DONE, ok.phase)
    }

    @Test
    fun nothing_is_transmitted_when_bluetooth_is_off_or_once_stopped() {
        val off = Air().apply { on = false }
        val r = runner(Session(true), off)
        r.run()
        assertEquals(RadioPhase.UNAVAILABLE, r.phase)
        assertTrue(off.adverts.isEmpty())
        assertEquals(0, off.doors)

        val air = Air()
        val stopped = runner(Session(true), air)
        stopped.stop()
        stopped.run()
        assertTrue(stopped.phase.over)
        assertTrue(air.adverts.isEmpty())
    }

    @Test
    fun the_advert_carries_the_changing_identifier_and_nothing_else() {
        val bytes = ByteArray(16) { (it * 17).toByte() }
        val ad = RadioFrames.advert(bytes)
        assertFalse("nom du téléphone", ad.includeDeviceName)
        assertFalse("puissance", ad.includeTxPowerLevel)
        assertTrue(ad.serviceData.isEmpty())
        assertEquals(0, ad.manufacturerSpecificData.size())
        assertTrue(ad.serviceSolicitationUuids.isEmpty())
        assertArrayEquals(bytes, RadioFrames.bytes(ad.serviceUuids.single()))
        val settings = RadioFrames.settings()
        assertFalse("jamais dans la liste Bluetooth des autres", settings.isDiscoverable)
        assertEquals(android.bluetooth.le.AdvertiseSettings.ADVERTISE_TX_POWER_LOW, settings.txPowerLevel)
        // Le filtre laisse passer le port, et lui seul.
        val f = RadioFrames.filter(bytes)
        val mask = RadioFrames.bytes(requireNotNull(f.serviceUuidMask))
        assertTrue(mask.take(15).all { it == 0xff.toByte() } && mask[15] == 0.toByte())
    }

    private class Handler : RadioBinder.Handler {
        val calls = mutableListOf<String>()
        override fun start(plan: ByteArray): Boolean { calls += "start ${plan.size}"; return true }
        override fun phase(): RadioPhase { calls += "phase"; return RadioPhase.TALKING }
        override fun take(): ByteArray { calls += "take"; return byteArrayOf(4, 5) }
        override fun stop() { calls += "stop" }
    }

    private fun call(binder: RadioBinder, code: Int, write: (Parcel) -> Unit = {}): Parcel? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        write(data)
        data.setDataPosition(0)
        val ok = binder.transact(code, data, reply, 0)
        reply.setDataPosition(0)
        return reply.takeIf { ok }
    }

    @Test
    fun only_our_own_app_can_command_the_radio_and_frames_are_bounded() {
        val handler = Handler()
        val binder = RadioBinder(Process.myUid(), handler)
        try {
            ShadowBinder.setCallingUid(Process.myUid() + 1)
            for (code in listOf(RadioBinder.START, RadioBinder.STATUS, RadioBinder.STOP)) {
                runCatching { call(binder, code) { it.writeInt(1); it.writeByteArray(byteArrayOf(1)) } }
            }
            assertTrue("autre UID : rien n'est exécuté", handler.calls.isEmpty())
            ShadowBinder.setCallingUid(Process.myUid())
            for (len in listOf(-1, 0, RadioBinder.MAX_FRAME + 1)) {
                assertEquals(null, call(binder, RadioBinder.START) { it.writeInt(len) })
            }
            assertTrue(handler.calls.isEmpty())
            val ok = requireNotNull(call(binder, RadioBinder.START) { it.writeInt(3); it.writeByteArray(ByteArray(3)) })
            assertEquals(1, ok.readInt())
            val status = requireNotNull(call(binder, RadioBinder.STATUS))
            assertEquals(RadioPhase.TALKING.ordinal, status.readInt())
            assertEquals(2, status.readInt())
            assertArrayEquals(byteArrayOf(4, 5), ByteArray(2).also { status.readByteArray(it) })
            assertEquals(listOf("start 3", "phase", "take"), handler.calls)
            assertEquals(null, call(binder, RadioBinder.STOP + 1))
        } finally {
            ShadowBinder.reset()
        }
    }

    @Test
    fun the_radio_process_is_separate_private_and_has_no_location_permission() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val info = context.packageManager.getPackageInfo(
            context.packageName, PackageManager.GET_SERVICES or PackageManager.GET_PERMISSIONS,
        )
        val service = info.services.orEmpty().single { it.name == RadioService::class.java.name }
        assertFalse(service.exported)
        assertTrue(service.processName.endsWith(":radio"))
        assertEquals("jamais de premier plan : s'éteint avec l'écran", ServiceInfo.FOREGROUND_SERVICE_TYPE_NONE, service.foregroundServiceType)
        assertFalse(PmApplication.isMainProcessName(service.processName))
        val permissions = info.requestedPermissions.orEmpty()
        assertFalse(permissions.any { it.contains("LOCATION") || it == "android.permission.BLUETOOTH" || it.contains("BLUETOOTH_ADMIN") })
    }
}
