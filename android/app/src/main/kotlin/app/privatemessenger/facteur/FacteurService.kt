// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.facteur

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import app.privatemessenger.BuildConfig
import app.privatemessenger.R
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.concurrent.withLock
import uniffi.pm_ffi.CourierMode
import uniffi.pm_ffi.CourierService

/** Moteur réel : le facteur Rust (`pm_courier`) et son unique client Tor. */
class RustCourierEngine(private val inner: CourierService) : CourierEngine {
    override fun handle(request: ByteArray, nowMs: Long): ByteArray = inner.handle(request, nowMs.toULong())

    override fun networkReady(): Boolean = inner.networkReady()

    override fun warmUp() = inner.warmUp()

    override fun setBridges(text: String): Int? = try {
        inner.setBridges(text).toInt()
    } catch (e: uniffi.pm_ffi.MessengerException) {
        null
    }

    override fun vaultChanges(): Int = inner.vaultChanges().toInt()

    override fun bridgeCount(): Int =
        if (inner.networkBlocked()) SavedBridges.BLOCKED else inner.bridgeCount().toInt()

    override fun blockNetwork() = inner.blockNetwork()

    override fun tick(nowMs: Long): Tick {
        val t = inner.tick(nowMs.toULong())
        return Tick(t.nextInMs?.toLong(), t.received.toInt(), t.fired, t.receivedFast.toInt())
    }

    override fun nextInMs(nowMs: Long): Long? = inner.nextInMs(nowMs.toULong())?.toLong()

    override fun collectNow(): Tick {
        val t = inner.collectNow()
        return Tick(null, t.received.toInt(), false, t.receivedFast.toInt())
    }

    override fun takeState(): ByteArray? = inner.takeState()

    override fun stateSaved(done: Boolean) = inner.stateSaved(done)

    override fun fast(): Boolean = inner.mode() == CourierMode.FAST

    override fun expectedPerHour(): Long = inner.expectedSlotsPerHour().toLong()
}

/**
 * Fichier chiffré du facteur (AES-256-GCM, clé du keystore matériel, StrongBox si possible). La clé est
 * utilisable téléphone verrouillé (le facteur travaille écran éteint) mais ne sort jamais du matériel ;
 * le fichier ne contient que ce que le facteur détient déjà (graines d'authentification, blobs chiffrés,
 * jeton UnifiedPush), **aucun horodatage**, et sa date de modification est remise à zéro après chaque
 * écriture (écritures à chaque créneau, réel ou factice : elles ne trahissent pas les vrais dépôts).
 */
class SealedFile(private val file: File, private val alias: String) {
    fun read(): ByteArray? {
        if (!file.isFile) return null
        val bytes = file.readBytes()
        if (bytes.size < 1 + IV_LEN + TAG_LEN || bytes[0] != VERSION) return null
        val key = keyStore().getKey(alias, null) as? SecretKey ?: return null
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_LEN * 8, bytes, 1, IV_LEN))
            cipher.doFinal(bytes, 1 + IV_LEN, bytes.size - 1 - IV_LEN)
        }.getOrNull()
    }

    /** Remplace le contenu ; `false` si le stockage ou le keystore a refusé (l'ancien contenu est alors intact). */
    fun write(plain: ByteArray): Boolean = try {
        replace(plain)
    } catch (e: IOException) {
        false
    } catch (e: GeneralSecurityException) {
        false
    } catch (e: ProviderException) {
        false
    }

    private fun replace(plain: ByteArray): Boolean {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val sealed = byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(plain)
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(sealed)
            it.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            tmp.delete()
            return false
        }
        file.setLastModified(0)
        return true
    }

    fun delete() {
        file.delete()
    }

    private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun key(): SecretKey =
        keyStore().getKey(alias, null) as? SecretKey
            ?: try {
                generate(strongBox = true)
            } catch (e: StrongBoxUnavailableException) {
                generate(strongBox = false)
            }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(spec)
        return generator.generateKey()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val IV_LEN = 12
        const val TAG_LEN = 16
    }
}

/**
 * Service du facteur (processus `:facteur`, non exporté, type « messagerie à distance » : aucune limite
 * de durée sur Android 15 à 17, voir DECISIONS). Tient l'unique client Tor de l'application, exécute les
 * créneaux de dépôt et de relève dans son propre fil (verrou de réveil partiel : en Doze, les alarmes sont
 * différées mais une application exemptée garde le réseau) et répond au processus principal. N'écrit
 * aucun journal.
 */
class FacteurService : Service() {
    private lateinit var engine: CourierEngine
    private lateinit var state: SealedFile
    private lateinit var tokenFile: SealedFile
    private lateinit var savedBridges: SavedBridges

    /** Option « notification pour les conversations Rapides » : présence du fichier (aucun secret). */
    private lateinit var notifyFastFile: File

    @Volatile private var notifyFast = false
    private lateinit var wakeLock: PowerManager.WakeLock
    // Réveil de la boucle (requête du processus principal, arrêt) : verrou et condition explicites.
    private val signalLock = ReentrantLock()
    private val signal = signalLock.newCondition()
    private val writeLock = Any()
    private var wakeToken: String? = null
    private val stats = SlotStats(now())
    private val vaults = VaultWatch(::forgetPreviousVault)

    @Volatile private var running = true

    @Volatile private var bound = 0

    private val binder by lazy {
        FacteurBinder(
            Process.myUid(),
            object : FacteurBinder.Handler {
                override fun call(request: ByteArray): ByteArray {
                    val answer = engine.handle(request, now())
                    vaults.after(engine.vaultChanges())
                    persist()
                    signalLock.withLock { signal.signalAll() }
                    return answer
                }

                override fun wake(token: String) {
                    val expected = wakeToken ?: return
                    if (!sameToken(token, expected)) return
                    val got = synchronized(writeLock) { engine.collectNow() }
                    persist()
                    // La suite de la relève (second échange de chaque file) est exécutée par la boucle,
                    // après cet enregistrement.
                    signalLock.withLock { signal.signalAll() }
                    if (shouldNotify(engine.fast(), got.received, bound > 0, got.receivedFast, notifyFast)) {
                        notifyPossibleMessage()
                    }
                }

                override fun setWakeToken(token: String?) {
                    wakeToken = token
                    if (token == null) tokenFile.delete() else tokenFile.write(token.toByteArray())
                }

                override fun stats(): FacteurStats = stats.snapshot(now(), engine.expectedPerHour())

                override fun networkReady(): Boolean = engine.networkReady()

                override fun setBridges(text: String): Int {
                    val count = savedBridges.set(text)
                    if (count < 0) return count
                    // Le client Tor est recréé avec les nouveaux ponts ; la boucle reprend ses essais.
                    engine.warmUp()
                    signalLock.withLock { signal.signalAll() }
                    return count
                }

                override fun bridgeCount(): Int = engine.bridgeCount()

                override fun notifyFast(set: Boolean?): Boolean {
                    if (set != null) {
                        if (set) runCatching {
                            notifyFastFile.createNewFile()
                            // Remis à chaque ouverture : sa date dirait quand on a changé de coffre.
                            notifyFastFile.setLastModified(0)
                        } else notifyFastFile.delete()
                        notifyFast = notifyFastFile.exists()
                    }
                    return notifyFast
                }
            },
            debug = BuildConfig.DEBUG,
        )
    }

    override fun onCreate() {
        super.onCreate()
        val dir = File(noBackupFilesDir, "facteur")
        state = SealedFile(File(dir, "state"), STATE_ALIAS)
        tokenFile = SealedFile(File(dir, "wake"), STATE_ALIAS)
        wakeToken = tokenFile.read()?.let { String(it) }
        val saved = state.read()
        engine = RustCourierEngine(CourierService(File(noBackupFilesDir, "tor").path, File(dir, "boxes").path, saved, now().toULong()))
        saved?.fill(0)
        // Ponts enregistrés : appliqués avant tout démarrage de Tor. Fichier illisible ou refusé : aucun
        // réseau (red team RT-26), jamais une connexion directe quand des ponts sont demandés.
        val file = File(dir, "bridges")
        val sealed = SealedFile(file, STATE_ALIAS)
        savedBridges = SavedBridges(file, sealed::read, sealed::write, engine)
        savedBridges.restore()
        notifyFastFile = File(dir, "notify_fast")
        notifyFast = notifyFastFile.exists()
        createChannels()
        wakeLock = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "pm:facteur")
            .apply { setReferenceCounted(false) }
        Thread(::loop, "facteur").apply { isDaemon = true }.start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = Notification.Builder(this, CHANNEL_COURIER)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle(getString(R.string.notif_courier_title))
            .setContentText(getString(R.string.notif_courier_text))
            .setOngoing(true)
            // Verrouillage d'urgence depuis le volet de notifications (aucune donnée dans l'intention).
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.notif_emergency_lock),
                    app.privatemessenger.EmergencyLockReceiver.pending(this),
                ).build(),
            )
            .build()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(ID_COURIER, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
            } else {
                startForeground(ID_COURIER, notification)
            }
        } catch (e: IllegalStateException) {
            // Démarrage refusé par le système (arrière-plan sans exemption de batterie) : rien à faire.
            stopSelf()
        }
        // Tué par le système : relancé avec son état (il n'a besoin d'aucune phrase de passe).
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder {
        bound++
        return binder
    }

    override fun onUnbind(intent: Intent?): Boolean {
        bound = 0
        return true
    }

    override fun onRebind(intent: Intent?) {
        bound++
    }

    override fun onDestroy() {
        running = false
        signalLock.withLock { signal.signalAll() }
        if (wakeLock.isHeld) wakeLock.release()
        super.onDestroy()
    }

    private fun loop() {
        var startupWait = 0L
        while (running) {
            wakeLock.acquire(WAKE_LOCK_MS)
            // Tor d'abord : démarré dès le lancement du service, sans tenir le facteur occupé pendant
            // ce temps (une demande de l'application attend alors le démarrage elle-même, avec son
            // propre délai). Hors réseau, les essais s'espacent.
            if (!engine.networkReady()) {
                runCatching { engine.warmUp() }
                startupWait = nextStartupWait(startupWait)
                signalLock.withLock { signal.await(startupWait, TimeUnit.MILLISECONDS) }
                continue
            }
            startupWait = 0L
            val wait = engine.nextInMs(now()) ?: IDLE_MS
            if (wait > 0) {
                signalLock.withLock { signal.await(minOf(wait, IDLE_MS), TimeUnit.MILLISECONDS) }
                continue
            }
            // Un échange par tour, jamais pendant une écriture de l'état : un blob n'est acquitté auprès
            // du relais (à l'échange suivant) qu'une fois l'état qui le contient écrit sur le stockage.
            val t = synchronized(writeLock) { engine.tick(now()) }
            if (t.fired) stats.fired(now())
            persist()
            if (shouldNotify(engine.fast(), t.received, bound > 0, t.receivedFast, notifyFast)) notifyPossibleMessage()
        }
    }

    private fun persist() {
        synchronized(writeLock) {
            val bytes = engine.takeState() ?: return
            var done = false
            try {
                done = state.write(bytes)
            } finally {
                bytes.fill(0)
                // Non écrit : redemandé au prochain passage, et rien de ce qui est de côté n'est effacé (RT-36).
                engine.stateSaved(done)
            }
        }
    }

    /** Un autre coffre s'est ouvert. Les ponts Tor restent : jamais de connexion directe par surprise. */
    private fun forgetPreviousVault() {
        stats.reset(now())
        wakeToken = null
        tokenFile.delete()
        notifyFast = false
        notifyFastFile.delete()
        getSystemService(NotificationManager::class.java).cancel(ID_MESSAGES)
    }

    private fun createChannels() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_COURIER,
                getString(R.string.notif_channel_courier),
                NotificationManager.IMPORTANCE_MIN,
            )
                .apply { setShowBadge(false) },
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_MESSAGES,
                getString(R.string.notif_channel_messages),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setShowBadge(false)
            },
        )
    }

    /** Mode Rapide uniquement : texte fixe, sans contact, contenu ni nombre. */
    private fun notifyPossibleMessage() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val builder = Notification.Builder(this, CHANNEL_MESSAGES)
            .setSmallIcon(R.drawable.ic_launcher)
            // Seul texte de notification du facteur (mode Rapide, application verrouillée).
            .setContentTitle(getString(R.string.notif_possible_message))
            .setAutoCancel(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
        if (launch != null) {
            builder.setContentIntent(
                android.app.PendingIntent.getActivity(this, 0, launch, android.app.PendingIntent.FLAG_IMMUTABLE),
            )
        }
        getSystemService(NotificationManager::class.java).notify(ID_MESSAGES, builder.build())
    }

    private fun now(): Long = SystemClock.elapsedRealtime()

    companion object {
        internal const val CHANNEL_COURIER = "facteur"
        internal const val CHANNEL_MESSAGES = "messages"
        internal const val ID_MESSAGES = 1
        internal const val ID_COURIER = 3
        private const val STATE_ALIAS = "pm_facteur_state"
        private const val IDLE_MS = 60_000L
        private const val WAKE_LOCK_MS = 10 * 60_000L
    }
}
