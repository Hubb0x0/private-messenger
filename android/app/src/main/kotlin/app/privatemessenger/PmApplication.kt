// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.app.Application
import android.os.SystemClock
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi

/** Application : porte le modèle (il survit aux rotations d'écran, pas au processus). */
open class PmApplication : Application() {
    /** Modèle unique de l'application. */
    lateinit var model: AppModel
        private set

    override fun onCreate() {
        super.onCreate()
        model = AppModel(createFactory(), ioDispatcher(), { now() }, timing(), createNotifier(), createDistributors())
    }

    /** Accès au cœur Rust ; remplacé dans les tests. */
    protected open fun createFactory(): BackendFactory =
        RustBackendFactory(noBackupFilesDir, KeystoreDeviceSecret(File(noBackupFilesDir, "device_secret")))

    /** Notifications et service de connexion. */
    protected open fun createNotifier(): Notifier = AndroidNotifier(this)

    /** Distributeurs UnifiedPush (réveils, désactivés par défaut). */
    protected open fun createDistributors(): PushDistributors = AndroidDistributors(this)

    /** Un seul appel au cœur à la fois, hors du fil principal. */
    @OptIn(ExperimentalCoroutinesApi::class)
    protected open fun ioDispatcher(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1)

    /** Horloge monotone (millisecondes) des délais de verrouillage. */
    protected open fun now(): Long = SystemClock.elapsedRealtime()

    /** Cadence des tâches de fond. */
    protected open fun timing(): Timing = Timing()
}
