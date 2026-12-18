// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import app.privatemessenger.ui.App

/**
 * Activité unique. `FLAG_SECURE` : pas de capture d'écran, d'enregistrement ni d'aperçu dans le
 * sélecteur d'applications.
 */
class MainActivity : ComponentActivity() {
    private val model: AppModel get() = (application as PmApplication).model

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

    override fun onUserInteraction() {
        super.onUserInteraction()
        model.touch()
    }
}
