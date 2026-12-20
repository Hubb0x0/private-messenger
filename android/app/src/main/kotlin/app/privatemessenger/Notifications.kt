// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings

/**
 * Notifications du processus principal (application déverrouillée, en arrière-plan). Application
 * verrouillée : coffre fermé, c'est le facteur qui décide (décision A1 : jamais en Discret ni en
 * Équilibré, « nouveau message possible » en Rapide).
 */
interface Notifier {
    /** Signale de nouveaux messages, sans aucun contenu ni nom de contact. */
    fun newMessages()

    /** Retire la notification de nouveaux messages. */
    fun clearMessages()
}

/**
 * Exemption d'optimisation de la batterie, obligatoire en Discret et Équilibré (décision C) : sans elle,
 * Android suspend le facteur en Doze et les créneaux s'arrêtent écran éteint.
 */
interface BatteryExemption {
    /** L'application est exemptée. */
    fun granted(): Boolean

    /** Ouvre la demande système (l'utilisateur accepte ou refuse). */
    fun request()
}

/** Exemption réelle (`PowerManager`, demande système directe). */
class AndroidBatteryExemption(private val context: Context) : BatteryExemption {
    override fun granted(): Boolean =
        context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)

    override fun request() {
        context.startActivity(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${context.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
}

/**
 * Notifications Android (tâche 21), processus principal. Le texte est fixe (« Nouveau message ») : ni contact, ni contenu,
 * ni nombre ; rien n'est confié à un service de notification tiers.
 */
class AndroidNotifier(private val context: Context) : Notifier {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_MESSAGES,
                context.getString(R.string.notif_channel_messages),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setShowBadge(false)
            },
        )
    }

    override fun newMessages() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        // Seul texte jamais affiché dans une notification de message.
        val text = context.getString(R.string.notif_new_message)
        val generic = builder(CHANNEL_MESSAGES).setContentTitle(text).build()
        manager.notify(
            ID_MESSAGES,
            builder(CHANNEL_MESSAGES)
                .setContentTitle(text)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(generic)
                .build(),
        )
    }

    override fun clearMessages() = manager.cancel(ID_MESSAGES)

    companion object {
        internal const val CHANNEL_MESSAGES = "messages"
        internal const val ID_MESSAGES = 1

        internal fun builder(context: Context, channel: String): Notification.Builder =
            Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.ic_launcher)
                .setContentIntent(
                    PendingIntent.getActivity(
                        context,
                        0,
                        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    ),
                )
    }

    private fun builder(channel: String) = builder(context, channel)
}
