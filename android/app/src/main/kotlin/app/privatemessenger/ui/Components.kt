// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.privatemessenger.R

/** Hauteur minimale de tout ce qui se touche. */
internal val TOUCH = 48.dp

/** Largeur de lecture maximale (tablette). */
internal val READING = 640.dp

/** Bouton réduit à une icône : le lecteur d'écran lit `description`. */
@Composable
internal fun ActionIcon(
    icon: ImageVector,
    description: String,
    tag: String,
    enabled: Boolean = true,
    filled: Boolean = false,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    IconButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier
            .size(TOUCH)
            .then(if (filled && enabled) Modifier.background(colors.primary, CircleShape) else Modifier)
            .testTag(tag)
            .semantics { contentDescription = description },
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = when {
                !enabled -> colors.outline
                filled -> colors.onPrimary
                else -> colors.onSurface
            },
        )
    }
}

/** Barre du haut : retour, avatar éventuel, titre (annoncé comme titre), sous-titre, actions. */
@Composable
internal fun TopBar(
    title: String,
    onBack: (() -> Unit)? = null,
    subtitle: String? = null,
    subtitleError: Boolean = false,
    avatar: String? = null,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val large = largeFont()
    val state: @Composable () -> Unit = {
        if (subtitle != null) {
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = if (subtitleError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("subtitle"),
            )
        }
    }
    Column(Modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 4.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBack != null) ActionIcon(AppIcons.Back, stringResource(R.string.common_back), "back", onClick = onBack)
            if (avatar != null && !large) Avatar(avatar, 36)
            Column(Modifier.weight(1f).padding(horizontal = if (large) 6.dp else 12.dp)) {
                val style = if (onBack == null) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.titleMedium
                Text(
                    title,
                    style = style,
                    fontWeight = FontWeight.Bold,
                    // Rétrécit plutôt que de couper un mot en deux.
                    autoSize = TextAutoSize.StepBased(minFontSize = style.fontSize * 0.6f, maxFontSize = style.fontSize, stepSize = 1.sp),
                    maxLines = if (onBack == null) 1 else 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.semantics { heading() },
                )
                if (!large) state()
            }
            actions()
        }
        // Grande police : le sous-titre a toute la largeur.
        if (large && subtitle != null) Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 6.dp)) { state() }
    }
}

/** Vrai si l'utilisateur a beaucoup agrandi le texte (réglage d'Android). */
@Composable
internal fun largeFont(): Boolean = LocalDensity.current.fontScale >= 1.5f

/** Contenu défilable, limité en largeur sur une tablette. */
@Composable
internal fun Page(content: @Composable ColumnScope.() -> Unit) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            Modifier.widthIn(max = READING).fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            content = content,
        )
    }
}

/** Avatar rond : l'initiale du nom, sans image. Le nom est toujours écrit à côté : rien à lire. */
@Composable
internal fun Avatar(name: String, size: Int = 48) {
    val colors = MaterialTheme.colorScheme
    Box(
        Modifier.size(size.dp).background(colors.primaryContainer, CircleShape).clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        val initial = name.trim().let { if (it.isEmpty()) "?" else it.substring(0, it.offsetByCodePoints(0, 1)).uppercase() }
        Text(initial, color = colors.primary, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium, maxLines = 1)
    }
}

/** Pastille ronde qui porte une icône. */
@Composable
internal fun RoundIcon(icon: ImageVector, size: Int = 44) {
    Box(
        Modifier.size(size.dp).background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size((size / 2).dp))
    }
}

@Composable
internal fun MainButton(text: String, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag(tag)) {
        Text(text, textAlign = TextAlign.Center)
    }
}

@Composable
internal fun SideButton(text: String, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = TOUCH).testTag(tag)) {
        Text(text, textAlign = TextAlign.Center, color = if (enabled) MaterialTheme.colorScheme.primary else Color.Unspecified)
    }
}

/** Titre d'une partie de page. */
@Composable
internal fun Section(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 8.dp).semantics { heading() },
    )
}

/** Texte d'explication, plus discret. */
@Composable
internal fun Hint(text: String, tag: String? = null) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = if (tag == null) Modifier else Modifier.testTag(tag),
    )
}

/** Encadré : information, ou avertissement (`alert`), avec une action éventuelle. */
@Composable
internal fun Notice(
    text: String,
    tag: String,
    alert: Boolean = false,
    title: String? = null,
    icon: ImageVector? = if (alert) AppIcons.Warning else null,
    onClick: (() -> Unit)? = null,
    action: (@Composable () -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    val ink = if (alert) colors.onErrorContainer else colors.onPrimaryContainer
    val shape = RoundedCornerShape(14.dp)
    Column(
        Modifier
            .fillMaxWidth()
            .background(if (alert) colors.errorContainer else colors.primaryContainer, shape)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick).testTag(tag) else Modifier)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.Top) {
            if (icon != null) {
                Icon(icon, contentDescription = null, tint = ink)
                Spacer(Modifier.width(10.dp))
            }
            Column(Modifier.weight(1f)) {
                if (title != null) Text(title, color = ink, fontWeight = FontWeight.Bold)
                Text(text, color = ink, style = MaterialTheme.typography.bodyMedium, modifier = if (onClick == null) Modifier.testTag(tag) else Modifier)
            }
        }
        action?.invoke()
    }
}

/** Message d'erreur ou d'information en haut de l'écran ; un appui le ferme. */
@Composable
internal fun Banner(text: String, error: Boolean, onDismiss: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val ink = if (error) colors.onErrorContainer else colors.onSecondaryContainer
    Row(
        Modifier
            .fillMaxWidth()
            .background(if (error) colors.errorContainer else colors.secondaryContainer)
            .clickable(onClickLabel = stringResource(R.string.common_close), onClick = onDismiss)
            .heightIn(min = TOUCH)
            .padding(horizontal = 16.dp, vertical = 10.dp)
            // Lecteur d'écran : le message est annoncé dès qu'il apparaît.
            .semantics { liveRegion = LiveRegionMode.Polite }
            .testTag(if (error) "error" else "notice"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(if (error) AppIcons.Warning else AppIcons.Info, contentDescription = null, tint = ink)
        Text(text, color = ink, modifier = Modifier.weight(1f).padding(horizontal = 12.dp))
        Icon(AppIcons.Close, contentDescription = null, tint = ink, modifier = Modifier.size(18.dp))
    }
}

/** Choix exclusif, avec une explication éventuelle. */
@Composable
internal fun Choice(label: String, selected: Boolean, tag: String, onSelect: () -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = TOUCH)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(label, Modifier.padding(start = 12.dp))
    }
}

/** Interrupteur : toute la ligne se touche. */
@Composable
internal fun SwitchRow(
    title: String,
    text: String?,
    checked: Boolean,
    tag: String,
    enabled: Boolean = true,
    textTag: String? = null,
    onChange: (Boolean) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = TOUCH)
                .toggleable(value = checked, enabled = enabled, role = Role.Switch, onValueChange = onChange)
                .testTag(tag),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(title, Modifier.weight(1f), fontWeight = FontWeight.Bold)
            Spacer(Modifier.width(12.dp))
            Switch(checked = checked, onCheckedChange = null, enabled = enabled)
        }
        if (text != null) Hint(text, textTag)
    }
}

/** Ligne d'un sommaire : icône, titre, état, flèche. */
@Composable
internal fun MenuRow(
    icon: ImageVector,
    title: String,
    tag: String,
    text: String? = null,
    textTag: String? = null,
    alert: Boolean = false,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp).clickable(onClick = onClick).testTag(tag).padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RoundIcon(icon, 40)
        Column(Modifier.weight(1f).padding(horizontal = 14.dp)) {
            Text(title, fontWeight = FontWeight.Medium)
            if (text != null) {
                Text(
                    text,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (alert) colors.error else colors.onSurfaceVariant,
                    modifier = if (textTag == null) Modifier else Modifier.testTag(textTag),
                )
            }
        }
        Icon(AppIcons.Next, contentDescription = null, tint = colors.onSurfaceVariant, modifier = Modifier.size(18.dp))
    }
}

/** Liste vide : ce qui manque, et quoi faire. */
@Composable
internal fun Empty(icon: ImageVector, title: String, text: String, tag: String, action: @Composable ColumnScope.() -> Unit = {}) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 24.dp).testTag(tag),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        RoundIcon(icon, 72)
        Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        action()
    }
}

/** Étape d'un avancement : faite, ou numérotée. L'état est dit au lecteur d'écran. */
@Composable
internal fun StepRow(number: Int, title: String, text: String, done: Boolean, tag: String) {
    val colors = MaterialTheme.colorScheme
    val state = stringResource(if (done) R.string.step_done else R.string.step_todo)
    Row(
        Modifier.fillMaxWidth().semantics(mergeDescendants = true) { contentDescription = "$title. $state. $text" }.testTag(tag),
        verticalAlignment = Alignment.Top,
    ) {
        Box(
            Modifier.size(32.dp).background(if (done) colors.primary else colors.primaryContainer, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (done) {
                Icon(AppIcons.Check, contentDescription = null, tint = colors.onPrimary, modifier = Modifier.size(18.dp))
            } else {
                Text(number.toString(), color = colors.primary, fontWeight = FontWeight.Bold, maxLines = 1)
            }
        }
        Column(Modifier.weight(1f).padding(start = 12.dp)) {
            Text(title, fontWeight = FontWeight.Bold)
            Text(text, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
        }
    }
}

/** Pastille : nombre de messages non lus, ou de gestes attendus. */
@Composable
internal fun CountBadge(count: Int, description: String, tag: String) {
    if (count <= 0) return
    Box(
        Modifier
            .heightIn(min = 22.dp)
            .widthIn(min = 22.dp)
            .background(MaterialTheme.colorScheme.primary, CircleShape)
            .padding(horizontal = 6.dp)
            .semantics(mergeDescendants = true) { contentDescription = description }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            if (count > 99) "99+" else count.toString(),
            color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.clearAndSetSemantics { },
        )
    }
}

/** Bande transparente sous une liste, pour que le bouton + ne cache pas la dernière ligne. */
@Composable
internal fun ListEnd() = Spacer(Modifier.heightIn(min = 88.dp).background(Color.Transparent))
