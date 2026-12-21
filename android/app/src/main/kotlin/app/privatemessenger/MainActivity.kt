// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import app.privatemessenger.ui.App

/**
 * Activité unique. `FLAG_SECURE` : pas de capture d'écran, d'enregistrement ni d'aperçu dans le
 * sélecteur d'applications. Les appuis reçus à travers une fenêtre qui masque l'application sont
 * ignorés (tapjacking, red team RT-08).
 */
class MainActivity : ComponentActivity() {
    private val model: AppModel get() = (application as PmApplication).model
    private val panic = PanicGesture { SystemClock.elapsedRealtime() }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        super.onCreate(savedInstanceState)
        setContent { App(model) }
    }

    override fun onStart() {
        super.onStart()
        model.onForeground()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) model.onBackground()
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean =
        if (isObscured(ev)) true else super.dispatchTouchEvent(ev)

    /** Verrouillage d'urgence : trois appuis rapides sur « volume bas » (jamais consommés). */
    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (keyCode == KeyEvent.KEYCODE_VOLUME_DOWN && event.repeatCount == 0 && panic.press()) {
            model.emergencyLock()
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        model.touch()
    }

    companion object {
        /** `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (API 29), valeur reprise pour l'API 28. */
        private const val PARTIALLY_OBSCURED = 0x2

        /** Vrai si l'appui a traversé une fenêtre d'une autre application qui masque la nôtre. */
        fun isObscured(ev: MotionEvent): Boolean =
            ev.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or PARTIALLY_OBSCURED) != 0
    }
}
