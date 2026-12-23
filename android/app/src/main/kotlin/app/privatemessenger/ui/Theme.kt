// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme

/** Couleurs de l'interface. Les champs natifs ([IncognitoField]) prennent les mêmes. */
fun appColors(dark: Boolean): ColorScheme = if (dark) darkColorScheme() else lightColorScheme()
