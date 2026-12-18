// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/** Ce que le modèle demande au système : notifications et service de connexion. */
interface Notifier {
    /** Signale de nouveaux messages, sans aucun contenu ni nom de contact. */
    fun newMessages()

    /** Retire la notification de nouveaux messages. */
    fun clearMessages()

    /** Démarre ou arrête le service qui garde l'application connectée en arrière-plan. */
    fun keepConnected(on: Boolean)
}

/**
 * Notifications Android (tâche 21). Le texte est fixe (« Nouveau message ») : ni contact, ni contenu,
 * ni nombre ; rien n'est confié à un service de notification tiers.
 */
class AndroidNotifier(private val context: Context) : Notifier {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_MESSAGES, "Messages", NotificationManager.IMPORTANCE_DEFAULT).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setShowBadge(false)
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_CONNECTION, "Connexion en arrière-plan", NotificationManager.IMPORTANCE_MIN)
                .apply { setShowBadge(false) },
        )
    }

    override fun newMessages() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val generic = builder(CHANNEL_MESSAGES).setContentTitle(MESSAGE_TEXT).build()
        manager.notify(
            ID_MESSAGES,
            builder(CHANNEL_MESSAGES)
                .setContentTitle(MESSAGE_TEXT)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(generic)
                .build(),
        )
    }

    override fun clearMessages() = manager.cancel(ID_MESSAGES)

    override fun keepConnected(on: Boolean) {
        val intent = Intent(context, ConnectionService::class.java)
        if (on) context.startForegroundService(intent) else context.stopService(intent)
    }

    companion object {
        /** Seul texte jamais affiché dans une notification de message. */
        const val MESSAGE_TEXT = "Nouveau message"
        internal const val CHANNEL_MESSAGES = "messages"
        internal const val CHANNEL_CONNECTION = "connection"
        internal const val ID_MESSAGES = 1
        internal const val ID_CONNECTION = 2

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

/**
 * Service de premier plan (« messagerie à distance ») qui garde le processus vivant pendant que
 * l'application relève ses files sur Tor en arrière-plan. Il ne fait rien d'autre : la relève est faite
 * par [AppModel]. Non exporté ; démarré seulement depuis l'application au premier plan.
 */
class ConnectionService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = AndroidNotifier.builder(this, AndroidNotifier.CHANNEL_CONNECTION)
            .setContentTitle("Connecté en arrière-plan")
            .setContentText("Relève des messages par Tor")
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(AndroidNotifier.ID_CONNECTION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
        } else {
            startForeground(AndroidNotifier.ID_CONNECTION, notification)
        }
        // Processus tué = coffre fermé : rien à relancer.
        return START_NOT_STICKY
    }
}
