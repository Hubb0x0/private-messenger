// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Verrouillage d'urgence : un geste ferme le coffre tout de suite et termine le processus principal,
 * dont toute la mémoire (clés comprises) est rendue au système. **Rien n'est effacé** : à la prochaine
 * ouverture, l'application demande la phrase de passe et retrouve tout. Le facteur (autre processus,
 * sans aucune clé de message) continue.
 *
 * Geste dans l'application : [PRESSES] appuis sur « volume bas » en moins de [WINDOW_MS] millisecondes,
 * sur n'importe quel écran. Les appuis ne sont pas consommés : le volume baisse normalement.
 */
class PanicGesture(private val clock: () -> Long) {
    private val presses = ArrayDeque<Long>()

    /** Enregistre un appui ; vrai si le geste est complet (le compteur repart alors de zéro). */
    fun press(): Boolean {
        val now = clock()
        presses.addLast(now)
        while (presses.size > PRESSES) presses.removeFirst()
        val complete = presses.size == PRESSES && now - presses.first() <= WINDOW_MS
        if (complete) presses.clear()
        return complete
    }

    companion object {
        /** Cinq appuis (décision du propriétaire) : trois se produisaient en baissant simplement le son. */
        const val PRESSES = 5
        const val WINDOW_MS = 2_500L
    }
}

/**
 * Verrouillage d'urgence hors de l'application : bouton de la notification permanente du facteur. Non
 * exporté (seule notre application peut l'atteindre) ; l'intention ne porte aucune donnée et ne peut que
 * verrouiller.
 */
class EmergencyLockReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION) return
        val app = context.applicationContext as? PmApplication ?: return
        if (app.isMainProcess) app.model.emergencyLock()
    }

    companion object {
        const val ACTION = "app.privatemessenger.EMERGENCY_LOCK"

        /** Intention explicite et immuable, pour le bouton de la notification. */
        fun pending(context: Context): PendingIntent =
            PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, EmergencyLockReceiver::class.java).setAction(ACTION),
                PendingIntent.FLAG_IMMUTABLE,
            )
    }
}
