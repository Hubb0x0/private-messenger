// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.app.BroadcastOptions
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

/**
 * Connecteur UnifiedPush (spécification AND_3), écrit ici sans bibliothèque tierce (règle 3) : il ne fait
 * qu'échanger des intentions avec le distributeur choisi par l'utilisateur (ntfy, NextPush…).
 *
 * Le réveil ne transporte rien (règle A4) : le corps d'un message (`bytesMessage`) n'est **jamais lu** ;
 * seuls le jeton d'inscription, l'URL du point de terminaison et l'identifiant d'accusé le sont.
 */
object UnifiedPush {
    const val ACTION_REGISTER = "org.unifiedpush.android.distributor.REGISTER"
    const val ACTION_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER"
    const val ACTION_MESSAGE_ACK = "org.unifiedpush.android.distributor.MESSAGE_ACK"
    const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
    const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
    const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
    const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
    const val ACTION_TEMP_UNAVAILABLE = "org.unifiedpush.android.connector.TEMP_UNAVAILABLE"

    const val EXTRA_TOKEN = "token"
    const val EXTRA_ENDPOINT = "endpoint"
    const val EXTRA_ID = "id"
    const val EXTRA_PI = "pi"
    const val EXTRA_MESSAGE = "message"

    /** Bornes de la spécification : jeton ≤ 100 octets, point de terminaison ≤ 1000 octets. */
    private const val MAX_TOKEN = 100
    private const val MAX_ENDPOINT = 1000
    private const val MAX_ID = 100

    /**
     * Interprète une intention reçue du distributeur. Ne lit que `token`, `endpoint` et `id` : le corps
     * du message n'est pas un paramètre, il ne peut donc rien influencer.
     */
    fun parse(action: String?, token: String?, endpoint: String?, id: String?): PushSignal {
        val t = token?.takeIf { it.isNotEmpty() && it.length <= MAX_TOKEN } ?: return PushSignal.Ignored
        return when (action) {
            ACTION_NEW_ENDPOINT ->
                endpoint?.takeIf { it.length <= MAX_ENDPOINT && it.startsWith("https://") }
                    ?.let { PushSignal.NewEndpoint(t, it, id?.takeIf { s -> s.length <= MAX_ID }) }
                    ?: PushSignal.Failed(t)
            ACTION_MESSAGE -> PushSignal.Wake(t, id?.takeIf { it.isNotEmpty() && it.length <= MAX_ID })
            ACTION_REGISTRATION_FAILED -> PushSignal.Failed(t)
            ACTION_UNREGISTERED -> PushSignal.Unregistered(t)
            // Indisponibilité temporaire du distributeur : la relève de secours suffit.
            else -> PushSignal.Ignored
        }
    }
}

/** Ce que le distributeur signale. */
sealed interface PushSignal {
    /** Nouveau point de terminaison (inscription ou changement) ; `ack` à confirmer s'il est présent. */
    data class NewEndpoint(val token: String, val endpoint: String, val ack: String?) : PushSignal

    /** Réveil : une relève, rien d'autre. `ack` à confirmer s'il est présent. */
    data class Wake(val token: String, val ack: String?) : PushSignal

    /** Inscription refusée par le distributeur. */
    data class Failed(val token: String) : PushSignal

    /** Inscription retirée par le distributeur (désinstallé, changé, refus de l'utilisateur). */
    data class Unregistered(val token: String) : PushSignal

    /** Intention inconnue, incomplète ou hors bornes. */
    data object Ignored : PushSignal
}

/** Ce que le modèle demande au distributeur UnifiedPush ; remplacé dans les tests. */
interface PushDistributors {
    /** Paquets des distributeurs installés. */
    fun available(): List<String>

    /** Demande un point de terminaison pour `token`. */
    fun register(distributor: String, token: String)

    /** Retire l'inscription `token`. */
    fun unregister(distributor: String, token: String)

    /** Accuse réception d'un message ou d'un point de terminaison. */
    fun ack(distributor: String, token: String, id: String)
}

/** Distributeurs réels (diffusions explicites vers le seul paquet choisi). */
class AndroidDistributors(private val context: Context) : PushDistributors {
    override fun available(): List<String> =
        context.packageManager
            .queryBroadcastReceivers(Intent(UnifiedPush.ACTION_REGISTER), PackageManager.MATCH_ALL)
            .mapNotNull { it.activityInfo?.packageName }
            .filter { it != context.packageName }
            .distinct()
            .sorted()

    override fun register(distributor: String, token: String) =
        send(distributor, Intent(UnifiedPush.ACTION_REGISTER).putExtra(UnifiedPush.EXTRA_TOKEN, token))

    override fun unregister(distributor: String, token: String) =
        send(distributor, Intent(UnifiedPush.ACTION_UNREGISTER).putExtra(UnifiedPush.EXTRA_TOKEN, token))

    override fun ack(distributor: String, token: String, id: String) = send(
        distributor,
        Intent(UnifiedPush.ACTION_MESSAGE_ACK)
            .putExtra(UnifiedPush.EXTRA_TOKEN, token)
            .putExtra(UnifiedPush.EXTRA_ID, id),
    )

    private fun send(distributor: String, intent: Intent) {
        intent.setPackage(distributor)
        // Identification de l'application auprès du distributeur : intention en attente immuable vers une
        // action factice (Android < 14), ou partage d'identité de la diffusion (Android 14+).
        intent.putExtra(
            UnifiedPush.EXTRA_PI,
            PendingIntent.getBroadcast(context, 0, Intent("org.unifiedpush.dummy_app"), PendingIntent.FLAG_IMMUTABLE),
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            context.sendBroadcast(intent, null, BroadcastOptions.makeBasic().setShareIdentityEnabled(true).toBundle())
        } else {
            context.sendBroadcast(intent)
        }
    }
}

/**
 * Récepteur des intentions du distributeur. Exporté (le distributeur est une autre application) : toute
 * application peut lui envoyer une intention, d'où la vérification du jeton par le modèle, et le pire
 * qu'une intention forgée puisse provoquer est une relève (règle A4). Coffre fermé : tout est ignoré.
 */
class WakeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val signal = UnifiedPush.parse(
            intent.action,
            intent.getStringExtra(UnifiedPush.EXTRA_TOKEN),
            intent.getStringExtra(UnifiedPush.EXTRA_ENDPOINT),
            intent.getStringExtra(UnifiedPush.EXTRA_ID),
        )
        val app = context.applicationContext as? PmApplication ?: return
        app.model.onPush(signal)
    }
}
