// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.radio

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.annotation.RequiresApi
import java.io.Closeable
import java.io.IOException
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import uniffi.pm_ffi.RadioFound

/** Permissions Bluetooth : demandées au moment d'un échange, rendues ensuite (Android 13 et plus). */
object RadioPermissions {
    @RequiresApi(Build.VERSION_CODES.S)
    val NAMES = arrayOf(
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_SCAN,
    )

    /** Android 12 au moins (avant, chercher en Bluetooth exigerait la permission de position), et la puce. */
    fun supported(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

    @RequiresApi(Build.VERSION_CODES.S)
    fun granted(context: Context): Boolean =
        NAMES.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    fun giveBack(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching { context.revokeSelfPermissionsOnKill(NAMES.toList()) }
        }
    }
}

/** Contenu exact des annonces et des recherches (seule source, vérifiée par les tests). */
object RadioFrames {
    fun uuid(bytes: ByteArray): ParcelUuid {
        require(bytes.size == 16)
        val b = ByteBuffer.wrap(bytes)
        return ParcelUuid(UUID(b.long, b.long))
    }

    fun bytes(uuid: ParcelUuid): ByteArray =
        ByteBuffer.allocate(16).putLong(uuid.uuid.mostSignificantBits).putLong(uuid.uuid.leastSignificantBits).array()

    /** Une annonce : l'identifiant du moment. Ni nom du téléphone, ni puissance, ni donnée de fabricant. */
    fun advert(bytes: ByteArray): AdvertiseData = AdvertiseData.Builder()
        .setIncludeDeviceName(false)
        .setIncludeTxPowerLevel(false)
        .addServiceUuid(uuid(bytes))
        .build()

    /** Courte portée ; jamais « visible » dans la liste Bluetooth des autres téléphones (Android 14+). */
    fun settings(): AdvertiseSettings = AdvertiseSettings.Builder()
        .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
        .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_LOW)
        .setConnectable(true)
        .apply { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) setDiscoverable(false) }
        .build()

    /** Le dernier octet (port masqué) n'est pas connu d'avance : il n'est pas comparé. */
    fun filter(wanted: ByteArray): ScanFilter {
        val mask = ByteArray(16) { if (it < 15) 0xff.toByte() else 0 }
        return ScanFilter.Builder().setServiceUuid(uuid(wanted), uuid(mask)).build()
    }
}

/**
 * La vraie radio. Aucun appairage (rien n'est retenu par le système), aucun nom lu ni donné, aucune adresse
 * gardée. N'allume jamais le Bluetooth. Les permissions sont vérifiées par [ready] ; une permission retirée
 * en route lève une exception, qui met fin à l'activation.
 */
@RequiresApi(Build.VERSION_CODES.S)
@SuppressLint("MissingPermission")
class AndroidAir(private val context: Context) : RadioAir {
    private val adapter: BluetoothAdapter? = context.getSystemService(BluetoothManager::class.java)?.adapter

    override fun ready(): Boolean = RadioPermissions.granted(context) && adapter?.isEnabled == true

    override fun listen(): RadioDoor? {
        val server = adapter?.listenUsingInsecureL2capChannel() ?: return null
        return object : RadioDoor {
            override val port: Int get() = server.psm

            override fun accept(ms: Int): RadioLink? = try {
                SocketLink(server.accept(ms))
            } catch (e: IOException) {
                null
            }

            override fun close() = server.close()
        }
    }

    override fun advertise(bytes: ByteArray): Closeable? {
        val advertiser = adapter?.bluetoothLeAdvertiser ?: return null
        val started = CountDownLatch(1)
        var failed = false
        val callback = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) = started.countDown()

            override fun onStartFailure(errorCode: Int) {
                failed = true
                started.countDown()
            }
        }
        advertiser.startAdvertising(RadioFrames.settings(), RadioFrames.advert(bytes), callback)
        val ok = started.await(START_S, TimeUnit.SECONDS) && !failed
        if (!ok) {
            runCatching { advertiser.stopAdvertising(callback) }
            return null
        }
        return Closeable { advertiser.stopAdvertising(callback) }
    }

    override fun find(
        wanted: List<ByteArray>,
        ms: Long,
        recognise: (ByteArray) -> RadioFound?,
    ): Pair<RadioFound, () -> RadioLink?>? {
        val scanner = adapter?.bluetoothLeScanner ?: throw IOException()
        val hits = LinkedBlockingQueue<Pair<RadioFound, BluetoothDevice>>(1)
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val uuids = result.scanRecord?.serviceUuids.orEmpty()
                val found = uuids.firstNotNullOfOrNull { recognise(RadioFrames.bytes(it)) } ?: return
                hits.offer(found to result.device)
            }
        }
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        scanner.startScan(wanted.map(RadioFrames::filter), settings, callback)
        val hit = try {
            hits.poll(ms, TimeUnit.MILLISECONDS)
        } finally {
            runCatching { scanner.stopScan(callback) }
        } ?: return null
        return hit.first to {
            try {
                val socket = hit.second.createInsecureL2capChannel(hit.first.port.toInt())
                try {
                    socket.connect()
                    SocketLink(socket)
                } catch (e: IOException) {
                    socket.close()
                    null
                }
            } catch (e: IOException) {
                null
            }
        }
    }

    private class SocketLink(private val socket: BluetoothSocket) : RadioLink {
        override val input = socket.inputStream
        override val output = socket.outputStream
        override fun close() = socket.close()
    }

    private companion object {
        const val START_S = 5L
    }
}
