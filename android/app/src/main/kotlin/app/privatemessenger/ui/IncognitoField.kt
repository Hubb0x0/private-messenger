// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.viewinterop.AndroidView
import java.nio.CharBuffer

/**
 * Accès au texte d'un [IncognitoField]. Le texte reste dans le champ natif (jamais dans l'état Compose
 * ni dans l'état sauvegardé de l'activité) ; [takeSecret] le convertit en octets et vide le champ.
 */
class FieldHandle {
    internal var view: EditText? = null

    /** Texte saisi, sans vider le champ. */
    fun text(): String = view?.text?.toString().orEmpty()

    /** Texte saisi ; le champ est vidé. */
    fun takeText(): String = text().also { clear() }

    /** Remplace le texte. */
    fun set(text: String) {
        view?.setText(text)
        view?.setSelection(text.length)
    }

    /** Vide le champ. */
    fun clear() {
        view?.text?.clear()
    }

    /** Octets UTF-8 du texte, sans passer par une `String` ; tampons intermédiaires effacés, champ vidé. */
    fun takeSecret(): ByteArray {
        val editable = view?.text ?: return ByteArray(0)
        val chars = CharArray(editable.length)
        // Copie directe dans un tableau effaçable (jamais de `String`, immuable et non effaçable).
        android.text.TextUtils.getChars(editable, 0, editable.length, chars, 0)
        editable.clear()
        val encoded = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(chars))
        chars.fill('\u0000')
        val out = ByteArray(encoded.remaining())
        encoded.get(out)
        if (encoded.hasArray()) encoded.array().fill(0)
        return out
    }
}

/**
 * Champ de saisie « incognito » : le clavier ne doit ni apprendre ni suggérer
 * (`IME_FLAG_NO_PERSONALIZED_LEARNING`, pas de suggestions), pas de saisie automatique, et le texte
 * n'est pas sauvegardé dans l'état de l'activité.
 */
@Composable
fun IncognitoField(
    handle: FieldHandle,
    hint: String,
    tag: String,
    modifier: Modifier = Modifier,
    password: Boolean = false,
    multiLine: Boolean = false,
    initial: String = "",
) {
    val first = remember { initial }
    // Le champ est natif : sans ces couleurs, il suivrait le thème Android et non celui de l'interface.
    val colors = MaterialTheme.colorScheme
    AndroidView(
        modifier = modifier.fillMaxWidth(),
        factory = { context ->
            EditText(context).apply {
                this.tag = tag
                this.hint = hint
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or when {
                    password -> InputType.TYPE_TEXT_VARIATION_PASSWORD
                    multiLine -> InputType.TYPE_TEXT_FLAG_MULTI_LINE
                    else -> 0
                }
                imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                isSaveEnabled = false
                if (!password) maxLines = if (multiLine) 5 else 1
                setText(first)
                handle.view = this
            }
        },
        update = { field ->
            field.setTextColor(colors.onSurface.toArgb())
            field.setHintTextColor(colors.onSurfaceVariant.toArgb())
            field.highlightColor = colors.primary.copy(alpha = SELECTION_ALPHA).toArgb()
        },
        onRelease = { if (handle.view === it) handle.view = null },
    )
}

/** Fond de la sélection : assez marqué pour se voir, assez léger pour que le texte reste lisible. */
private const val SELECTION_ALPHA = 0.3f
