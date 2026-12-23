// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/** Couleurs des conversations, qui n'ont pas d'équivalent dans [ColorScheme]. */
@Immutable
data class ChatColors(val ground: Color, val received: Color, val sent: Color)

/** Couleurs de l'interface. Les champs natifs ([IncognitoField]) prennent les mêmes. */
fun appColors(dark: Boolean): ColorScheme = if (dark) {
    val ground = Color(0xFF10191E)
    val text = Color(0xFFEAF0F2)
    val soft = Color(0xFF9FB0B8)
    val main = Color(0xFF7CCBD8)
    val onMain = Color(0xFF0B2A31)
    val tint = Color(0xFF1D3C44)
    val field = Color(0xFF1D2A31)
    val raised = Color(0xFF1F2C33)
    darkColorScheme(
        primary = main, onPrimary = onMain, primaryContainer = tint, onPrimaryContainer = text,
        secondary = main, onSecondary = onMain, secondaryContainer = tint, onSecondaryContainer = text,
        tertiary = main, onTertiary = onMain, tertiaryContainer = tint, onTertiaryContainer = text,
        background = ground, onBackground = text, surface = ground, onSurface = text,
        surfaceVariant = field, onSurfaceVariant = soft, surfaceTint = main,
        surfaceContainerLowest = ground, surfaceContainerLow = ground, surfaceContainer = raised,
        surfaceContainerHigh = raised, surfaceContainerHighest = field,
        error = Color(0xFFF2B8B5), onError = Color(0xFF5F1410),
        errorContainer = Color(0xFF5C1B18), onErrorContainer = Color(0xFFF9DEDC),
        outline = Color(0xFF7F9199), outlineVariant = Color(0xFF2B3A42),
    )
} else {
    val ground = Color(0xFFFFFFFF)
    val text = Color(0xFF14212A)
    val soft = Color(0xFF53646D)
    val main = Color(0xFF17697A)
    val tint = Color(0xFFE2F0F2)
    val field = Color(0xFFF1F5F6)
    lightColorScheme(
        primary = main, onPrimary = ground, primaryContainer = tint, onPrimaryContainer = text,
        secondary = main, onSecondary = ground, secondaryContainer = tint, onSecondaryContainer = text,
        tertiary = main, onTertiary = ground, tertiaryContainer = tint, onTertiaryContainer = text,
        background = ground, onBackground = text, surface = ground, onSurface = text,
        surfaceVariant = field, onSurfaceVariant = soft, surfaceTint = main,
        surfaceContainerLowest = ground, surfaceContainerLow = ground, surfaceContainer = ground,
        surfaceContainerHigh = ground, surfaceContainerHighest = field,
        error = Color(0xFFB3261E), onError = ground,
        errorContainer = Color(0xFFF9DEDC), onErrorContainer = Color(0xFF5F1410),
        outline = Color(0xFF6B7C85), outlineVariant = Color(0xFFD3DCDF),
    )
}

/** Fond et bulles des conversations. */
fun chatColors(dark: Boolean): ChatColors = if (dark) {
    ChatColors(ground = Color(0xFF0B1216), received = Color(0xFF1F2C33), sent = Color(0xFF17505D))
} else {
    ChatColors(ground = Color(0xFFE9EFF0), received = Color(0xFFFFFFFF), sent = Color(0xFFCFEAEE))
}

internal val LocalChatColors = staticCompositionLocalOf { chatColors(dark = false) }

/** Suit le thème du téléphone ; police du système. */
@Composable
internal fun AppTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    CompositionLocalProvider(LocalChatColors provides chatColors(dark)) {
        MaterialTheme(colorScheme = appColors(dark), content = content)
    }
}
