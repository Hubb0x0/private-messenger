// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.graphics.Typeface
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.TypedValue
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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

    /** Longueur du texte en octets UTF-8, sans l'extraire du champ. */
    fun utf8Length(): Int {
        val text = view?.text ?: return 0
        var bytes = 0
        for (c in text) {
            bytes += when {
                c.code < 0x80 -> 1
                c.code < 0x800 -> 2
                // Deux moitiés d'une paire : quatre octets en tout.
                c.isSurrogate() -> 2
                else -> 3
            }
        }
        return bytes
    }

    /** Vrai si les deux champs contiennent le même texte, sans l'extraire. */
    fun sameAs(other: FieldHandle): Boolean {
        val a = view?.text ?: return false
        val b = other.view?.text ?: return false
        return a.length == b.length && a.indices.count { a[it] != b[it] } == 0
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
    /** Le nom du champ est écrit au-dessus, et non dedans (TalkBack le lit toujours avec le champ). */
    above: Boolean = false,
    /** Icône dans le champ, à gauche. */
    icon: ImageVector? = null,
    /** Place gardée dans le champ, à droite, pour un bouton posé dessus. */
    roomEnd: Dp = 0.dp,
    round: Boolean = false,
    /** Faux : le champ garde son texte mais n'est ni affiché, ni lu par TalkBack, ni atteignable. */
    visible: Boolean = true,
    /** Appelé à chaque frappe avec le contenu du champ. Jamais utilisé pour une phrase de passe. */
    onChange: ((CharSequence) -> Unit)? = null,
) {
    val first = remember { initial }
    val roomStart = if (icon == null) 0.dp else 32.dp
    // Le champ est natif : sans ces couleurs, il suivrait le thème Android et non celui de l'interface.
    val colors = MaterialTheme.colorScheme
    val changed by rememberUpdatedState(onChange)
    val shape = RoundedCornerShape(if (multiLine || round) 24.dp else 14.dp)
    // Largeur du texte dans le champ, marges déduites ; 0 tant qu'il n'est pas placé.
    var room by remember { mutableIntStateOf(0) }
    val density = LocalDensity.current
    val measurer = rememberTextMeasurer()
    val cut = remember(hint, room, density) {
        room > 0 && measurer.measure(hint, TextStyle(fontSize = 16.sp), maxLines = 1, softWrap = false).size.width > room
    }
    if (visible && !multiLine && (above || cut)) {
        // L'indication ne tient pas dans le champ, ou l'écran la veut au-dessus : elle y est écrite en entier.
        Text(
            hint,
            Modifier.clearAndSetSemantics { testTag = "$tag-label" },
            color = if (above) colors.onSurface else colors.onSurfaceVariant,
            fontWeight = if (above) FontWeight.Bold else null,
            style = MaterialTheme.typography.bodySmall,
        )
    }
    Box(if (visible) modifier.fillMaxWidth() else Modifier.size(0.dp), contentAlignment = Alignment.CenterStart) {
        AndroidView(
            modifier = if (visible) {
                Modifier.fillMaxWidth()
                    .onSizeChanged { room = it.width - with(density) { (32.dp + roomStart + roomEnd).roundToPx() } }
                    .background(colors.surfaceVariant, shape)
                    .border(1.dp, colors.outline, shape)
            } else {
                Modifier.size(0.dp)
            },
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
                    // Un champ de mot de passe serait sinon en chasse fixe, indication comprise.
                    typeface = Typeface.DEFAULT
                    if (!password) maxLines = if (multiLine) 5 else 1
                    // Le fond et le contour sont ceux de l'interface, pas ceux du thème Android.
                    background = null
                    val density = resources.displayMetrics.density
                    minHeight = (48 * density).toInt()
                    setPadding(((16 + roomStart.value) * density).toInt(), (10 * density).toInt(), ((16 + roomEnd.value) * density).toInt(), (10 * density).toInt())
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
                    setText(first)
                    if (onChange != null) {
                        addTextChangedListener(object : TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                            override fun afterTextChanged(s: Editable?) {
                                changed?.invoke(s ?: "")
                            }
                        })
                    }
                    handle.view = this
                }
            },
            update = { field ->
                field.visibility = if (visible) View.VISIBLE else View.GONE
                field.setTextColor(colors.onSurface.toArgb())
                field.setHintTextColor(if (above) android.graphics.Color.TRANSPARENT else colors.onSurfaceVariant.toArgb())
                field.highlightColor = colors.primary.copy(alpha = SELECTION_ALPHA).toArgb()
            },
            onRelease = { if (handle.view === it) handle.view = null },
        )
        if (visible && icon != null) Icon(icon, contentDescription = null, tint = colors.onSurfaceVariant, modifier = Modifier.padding(start = 14.dp))
    }
}

/** Fond de la sélection : assez marqué pour se voir, assez léger pour que le texte reste lisible. */
private const val SELECTION_ALPHA = 0.3f
