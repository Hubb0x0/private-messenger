// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.app.Application
import android.os.SystemClock
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi

/**
 * Application : porte le modèle (il survit aux rotations d'écran, pas au processus). Dans le processus
 * `:facteur`, rien n'est créé : ce processus ne touche ni au coffre ni au secret d'appareil.
 */
open class PmApplication : Application() {
    /** Modèle unique de l'application (processus principal seulement). */
    lateinit var model: AppModel
        private set

    /** Vrai dans le processus principal (faux dans `:facteur` et dans le bac à sable `:medias`). */
    val isMainProcess: Boolean get() = isMainProcessName(Application.getProcessName())

    override fun onCreate() {
        super.onCreate()
        if (!isMainProcess) return
        val courier = createCourier()
        val media = createMedia()
        model = AppModel(
            createFactory(courier),
            ioDispatcher(),
            { now() },
            createTexts(),
            timing(),
            createNotifier(),
            createDistributors(),
            courier,
            createBattery(),
            createPowMeter(),
            BuildConfig.DEBUG,
            media,
            mediaDispatcher(),
            createVoice(media),
            createThreats(),
            { endMainProcess() },
            createEpochs(),
            createRadio(),
        )
    }

    /**
     * Fin du processus principal (verrouillage d'urgence) : la tâche quitte les applications récentes,
     * puis le processus est tué — sa mémoire est rendue au système. Le facteur et le bac à sable sont
     * d'autres processus : ils ne sont pas touchés. Remplacé dans les tests.
     */
    protected open fun endMainProcess() {
        runCatching {
            getSystemService(android.app.ActivityManager::class.java).appTasks.forEach { it.finishAndRemoveTask() }
        }
        android.os.Process.killProcess(android.os.Process.myPid())
    }

    /** Textes affichés : ressources de l'application, dans sa langue (y compris dans les tests). */
    protected open fun createTexts(): Texts =
        Texts { id, args -> if (args.isEmpty()) getString(id) else getString(id, *args) }

    /** Le facteur (processus `:facteur`) ; remplacé dans les tests. */
    protected open fun createCourier(): CourierControl = AndroidCourier(this)

    /** Bluetooth sans Internet (processus `:radio`) ; remplacé dans les tests. */
    protected open fun createRadio(): RadioControl = AndroidRadio(this)

    /** Clavier et services d'accessibilité actifs ; remplacé dans les tests. */
    protected open fun createThreats(): LocalThreatSource = AndroidLocalThreats(this)

    /** Bac à sable des médias (processus isolé) ; remplacé dans les tests. */
    protected open fun createMedia(): MediaSandbox = AndroidMediaSandbox(this)

    /** Messages vocaux : codec Rust, microphone et lecture du téléphone ; remplacé dans les tests. */
    protected open fun createVoice(media: MediaSandbox): VoiceKit {
        val codec = RustVoiceCodec(media)
        val recorder = VoiceCapture(codec, AndroidMicrophone(), AndroidOpusEncoder(), AndroidOpusEncoder.exists())
        return VoiceKit(codec, recorder, AndroidVoicePlayer()) { MicrophonePermission.giveBack(this) }
    }

    /** Fil des appels au bac à sable. */
    protected open fun mediaDispatcher(): CoroutineDispatcher = Dispatchers.IO

    /** Accès au cœur Rust ; remplacé dans les tests. */
    protected open fun createFactory(courier: CourierControl): BackendFactory =
        RustBackendFactory(
            noBackupFilesDir,
            KeystoreDeviceSecret(
                File(noBackupFilesDir, "device_secret"),
                { getSystemService(android.app.KeyguardManager::class.java).isDeviceSecure },
            ),
            courier,
        )

    /** Mémoire de l'époque du coffre (détection d'une ancienne copie, RT-14) ; remplacée dans les tests. */
    protected open fun createEpochs(): EpochGuard =
        EpochGuard(File(noBackupFilesDir, "vault_epoch"), AndroidEpochKeys)

    /** Notifications (application déverrouillée en arrière-plan). */
    protected open fun createNotifier(): Notifier = AndroidNotifier(this)

    /** Distributeurs UnifiedPush (réveils, désactivés par défaut). */
    protected open fun createDistributors(): PushDistributors = AndroidDistributors(this)

    /** Exemption d'optimisation de la batterie (obligatoire en Discret et Équilibré). */
    protected open fun createBattery(): BatteryExemption = AndroidBatteryExemption(this)

    /** Mesure de la preuve de travail (écran de debug). */
    protected open fun createPowMeter(): PowMeter = RustPowMeter()

    /** Un seul appel au cœur à la fois, hors du fil principal. */
    @OptIn(ExperimentalCoroutinesApi::class)
    protected open fun ioDispatcher(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1)

    /** Horloge monotone (millisecondes) des délais de verrouillage. */
    protected open fun now(): Long = SystemClock.elapsedRealtime()

    /** Cadence des tâches de fond. */
    protected open fun timing(): Timing = Timing()

    companion object {
        /**
         * Le processus principal porte le nom du paquet, sans suffixe : tout processus secondaire
         * (`:facteur`, `:medias`) a un nom qui contient « : » et ne crée jamais le modèle ni le coffre.
         */
        fun isMainProcessName(name: String): Boolean = ':' !in name
    }
}
