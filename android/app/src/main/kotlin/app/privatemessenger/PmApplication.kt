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

    /** Vrai dans le processus principal (faux dans `:facteur`). */
    val isMainProcess: Boolean get() = !Application.getProcessName().endsWith(FACTEUR_SUFFIX)

    override fun onCreate() {
        super.onCreate()
        if (!isMainProcess) return
        val courier = createCourier()
        model = AppModel(
            createFactory(courier),
            ioDispatcher(),
            { now() },
            timing(),
            createNotifier(),
            createDistributors(),
            courier,
            createBattery(),
            createPowMeter(),
            BuildConfig.DEBUG,
        )
    }

    /** Le facteur (processus `:facteur`) ; remplacé dans les tests. */
    protected open fun createCourier(): CourierControl = AndroidCourier(this)

    /** Accès au cœur Rust ; remplacé dans les tests. */
    protected open fun createFactory(courier: CourierControl): BackendFactory =
        RustBackendFactory(noBackupFilesDir, KeystoreDeviceSecret(File(noBackupFilesDir, "device_secret")), courier)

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

    private companion object {
        const val FACTEUR_SUFFIX = ":facteur"
    }
}
