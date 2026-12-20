// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.facteur

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import java.io.File

/**
 * Relance du facteur au démarrage du téléphone (red team RT-17) : sans elle, le facteur restait arrêté
 * jusqu'à l'ouverture de l'application, et toutes les files de l'appareil se taisaient ensemble. Reçoit
 * `BOOT_COMPLETED` (après le premier déverrouillage du téléphone, stockage chiffré disponible) dans le
 * processus `:facteur` : le processus principal, qui ouvre le coffre, n'est pas lancé. Ne fait rien si le
 * facteur n'a jamais servi (aucun état enregistré) ; ne lit ni n'écrit rien d'autre.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!shouldStart(context.noBackupFilesDir)) return
        // `remoteMessaging` peut être démarré depuis BOOT_COMPLETED (Android 15+) ; un refus du système
        // laisse le facteur arrêté jusqu'à l'ouverture de l'application, comme avant.
        runCatching { context.startForegroundService(Intent(context, FacteurService::class.java)) }
    }

    companion object {
        /** Vrai si le facteur a déjà un état (table confiée par l'application au moins une fois). */
        fun shouldStart(noBackupDir: File): Boolean = File(File(noBackupDir, "facteur"), "state").isFile
    }
}
