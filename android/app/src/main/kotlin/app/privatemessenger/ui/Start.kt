// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.privatemessenger.AppModel
import app.privatemessenger.QrPolicy
import app.privatemessenger.R
import app.privatemessenger.Screen
import uniffi.pm_ffi.CourierMode

/** Étapes de la création du compte. */
private enum class Step { WELCOME, RELAY_INTRO, PASSPHRASE, RELAY }

/**
 * Création du compte, une étape par écran. La phrase de passe reste dans ses champs natifs (cachés) pendant
 * l'étape du relais : elle n'est jamais copiée dans l'état de l'interface, et n'est extraite qu'à la création.
 */
@Composable
internal fun OnboardingScreen(model: AppModel) {
    val pass = remember { FieldHandle() }
    val confirm = remember { FieldHandle() }
    val relay = remember { FieldHandle() }
    var step by remember { mutableStateOf(Step.WELCOME) }
    fun wipe() {
        pass.clear()
        confirm.clear()
    }
    // Création refusée (verrouillage d'écran absent…) : la phrase a été effacée, il faut la retaper.
    LaunchedEffect(model.error, model.busy) {
        if (step == Step.RELAY && model.error != null && !model.busy && pass.utf8Length() == 0) step = Step.PASSPHRASE
    }
    fun previous() {
        model.dismissNotice()
        if (step == Step.PASSPHRASE) wipe()
        step = Step.entries[step.ordinal - 1]
    }
    BackHandler(enabled = step != Step.WELCOME) { previous() }
    Column(Modifier.fillMaxSize()) {
        if (step != Step.WELCOME) {
            StepBar(
                { previous() },
                when (step) {
                    Step.PASSPHRASE -> 1
                    Step.RELAY -> 2
                    else -> null
                },
            )
        }
        Page(
            center = step == Step.WELCOME,
            bottom = {
                when (step) {
                    Step.WELCOME -> MainButton(stringResource(R.string.welcome_start), "welcome-next") { step = Step.RELAY_INTRO }
                    Step.RELAY_INTRO -> MainButton(stringResource(R.string.common_continue), "relay-intro-next") { step = Step.PASSPHRASE }
                    Step.PASSPHRASE -> MainButton(stringResource(R.string.common_continue), "passphrase-next") {
                        if (model.checkPassphrase(pass.utf8Length(), pass.sameAs(confirm))) step = Step.RELAY else wipe()
                    }
                    Step.RELAY -> MainButton(stringResource(R.string.onboarding_create), "create", enabled = !model.busy) {
                        if (model.checkRelay(relay.text())) model.createAccount(pass.takeSecret(), confirm.takeSecret(), relay.text())
                    }
                }
            },
        ) {
            when (step) {
                Step.WELCOME -> {
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) { RoundIcon(AppIcons.Lock, 144) }
                    BigTitle(stringResource(R.string.onboarding_title))
                    Text(stringResource(R.string.welcome_text), Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
                    Point(AppIcons.Contacts, stringResource(R.string.welcome_no_number))
                    Point(AppIcons.Shield, stringResource(R.string.welcome_encrypted))
                    Point(AppIcons.Network, stringResource(R.string.welcome_tor))
                }
                Step.RELAY_INTRO -> {
                    BigTitle(stringResource(R.string.relay_intro_title))
                    RelayDrawings()
                }
                Step.PASSPHRASE -> {
                    BigTitle(stringResource(R.string.passphrase_title))
                    CenteredText(stringResource(R.string.onboarding_intro))
                    ThreatBanner(model)
                }
                Step.RELAY -> {
                    BigTitle(stringResource(R.string.relay_title))
                    CenteredText(stringResource(R.string.onboarding_relay_help))
                    RelayField(model, relay, stringResource(R.string.onboarding_relay_hint), "relay")
                }
            }
            if (step >= Step.PASSPHRASE) {
                // Les deux champs restent en place pendant l'étape du relais, invisibles : la phrase n'est pas copiée.
                val shown = step == Step.PASSPHRASE
                IncognitoField(pass, stringResource(R.string.onboarding_passphrase_hint), "passphrase", password = true, visible = shown, above = true)
                IncognitoField(confirm, stringResource(R.string.onboarding_confirm_hint), "confirm", password = true, visible = shown, above = true)
                if (shown) Notice(stringResource(R.string.onboarding_screen_lock_warning), "screen-lock-warning", icon = AppIcons.Lock)
            }
        }
    }
}

/** Explication centrée sous un grand titre. */
@Composable
private fun CenteredText(text: String) {
    Text(text, Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
}

@Composable
private fun Point(icon: ImageVector, text: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        RoundIcon(icon, 40)
        Text(text, Modifier.weight(1f).padding(start = 14.dp))
    }
}

/** Ce qu'est un relais, en trois dessins. Les dessins sont décoratifs : le texte dit tout. */
@Composable
internal fun RelayDrawings() {
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        Drawing(1, R.string.relay_intro_1, AppIcons.Lock)
        Drawing(2, R.string.relay_intro_2, AppIcons.Relay)
        Drawing(3, R.string.relay_intro_3, AppIcons.Phone)
    }
}

@Composable
private fun Drawing(number: Int, text: Int, icon: ImageVector) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().testTag("relay-drawing-$number"), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(84.dp).background(colors.surfaceVariant, RoundedCornerShape(16.dp)), contentAlignment = Alignment.Center) {
            Icon(icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(44.dp))
        }
        Text("$number. " + stringResource(text), Modifier.weight(1f).padding(start = 16.dp))
    }
}

@Composable
internal fun UnlockScreen(model: AppModel) {
    val pass = remember { FieldHandle() }
    Page(
        center = true,
        bottom = { MainButton(stringResource(R.string.unlock_button), "unlock", enabled = !model.busy) { model.unlock(pass.takeSecret()) } },
    ) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) { RoundIcon(AppIcons.Lock, 88) }
        BigTitle(stringResource(R.string.unlock_title))
        CenteredText(stringResource(R.string.unlock_text))
        ThreatBanner(model)
        IncognitoField(pass, stringResource(R.string.unlock_passphrase_hint), "passphrase", password = true, above = true)
    }
}

/**
 * Adresse d'un relais : saisie, collée ou scannée (`<tag>-scan`). L'adresse scannée est seulement écrite dans
 * le champ : l'utilisateur la voit, puis valide lui-même.
 */
@Composable
internal fun RelayField(model: AppModel, handle: FieldHandle, hint: String, tag: String, initial: String = "") {
    var scanning by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (scanning) {
            QrScanner(expected = QrPolicy.Kind.RELAY, open = { model.openQrScan() }, onResult = { bytes ->
                scanning = false
                QrPolicy.relay(bytes)?.let(handle::set)
            })
        }
        ActionCard(AppIcons.Qr, stringResource(if (scanning) R.string.relay_scan_stop else R.string.relay_scan), "$tag-scan") { scanning = !scanning }
        Card {
            IncognitoField(handle, hint, tag, initial = initial)
            Hint(stringResource(R.string.relay_field_help), "$tag-help")
        }
    }
}

/** Nom affiché d'un rythme. */
@Composable
internal fun modeLabel(mode: CourierMode): String = stringResource(
    when (mode) {
        CourierMode.DISCREET -> R.string.rhythm_discreet
        CourierMode.BALANCED -> R.string.rhythm_balanced
        CourierMode.FAST -> R.string.rhythm_fast
    },
)

/**
 * Description d'un rythme : délai, données et batterie (estimée). Les chiffres de données sont ceux
 * mesurés par `courier/tests/cost.rs` (facteur réel, tailles réelles des blocs, hors surcoût de Tor).
 */
@Composable
internal fun modeCost(mode: CourierMode): String = stringResource(
    when (mode) {
        CourierMode.DISCREET -> R.string.rhythm_cost_discreet
        CourierMode.BALANCED -> R.string.rhythm_cost_balanced
        CourierMode.FAST -> R.string.rhythm_cost_fast
    },
)

@Composable
internal fun RhythmScreen(model: AppModel, first: Boolean) {
    val s = model.settings
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    Column(Modifier.fillMaxSize()) {
        if (first) StepBar({ model.back() }, 3) else TopBar(stringResource(R.string.settings_rhythm_title), onBack = { model.back() })
        Page(
            bottom = if (first) { { MainButton(stringResource(R.string.common_continue), "rhythm-done") { model.afterRhythm() } } } else null,
        ) {
            if (first) BigTitle(stringResource(R.string.rhythm_welcome_title))
            Text(stringResource(R.string.rhythm_explanation), Modifier.testTag("rhythm-explanation"))
            CourierMode.entries.forEach { m ->
                ModeCard(m, s.mode == m) {
                    if (m == CourierMode.FAST && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    }
                    model.setMode(m)
                }
            }
            Hint(stringResource(R.string.rhythm_notes))
            // RT-17 : le mode Discret ne tient sa promesse qu'avec deux relais, un par sens.
            if (s.mode == CourierMode.DISCREET && s.relayWarning) {
                Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                    Notice(stringResource(R.string.rhythm_relay_warning), "rhythm-relay-warning", alert = true)
                }
            }
            if (!first) BatteryBanner(model)
        }
    }
}

/** Carte d'un rythme : titre, prix, et le bouton rond à droite ; celle qui est choisie est entourée. Toute la carte se touche. */
@Composable
private fun ModeCard(mode: CourierMode, selected: Boolean, onSelect: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(16.dp)
    Column(
        Modifier
            .fillMaxWidth()
            .background(colors.surfaceVariant, shape)
            .border(2.dp, if (selected) colors.primary else colors.surfaceVariant, shape)
            .clip(shape)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .testTag("mode-${mode.name}")
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(modeLabel(mode), Modifier.weight(1f), fontWeight = FontWeight.Bold)
            RadioButton(selected = selected, onClick = null)
        }
        Hint(modeCost(mode))
    }
}

/** État de l'exemption, relu à chaque retour dans l'application (elle s'accorde dans un écran d'Android). */
@Composable
private fun batteryGranted(model: AppModel): Boolean {
    var resumed by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        resumed++
        onPauseOrDispose { }
    }
    return remember(resumed) { model.batteryExempt }
}

/** Exemption de batterie, au premier lancement. L'écran avance dès qu'elle est accordée. */
@Composable
internal fun BatteryScreen(model: AppModel) {
    val granted = batteryGranted(model)
    Column(Modifier.fillMaxSize()) {
        StepBar({ model.back() }, 3)
        Page(
            bottom = {
                if (granted) {
                    MainButton(stringResource(R.string.common_continue), "battery-done") { model.show(Screen.Tutorial(first = true)) }
                } else {
                    MainButton(stringResource(R.string.rhythm_battery_grant), "battery-request") { model.requestBatteryExemption() }
                    LinkButton(stringResource(R.string.battery_later), "battery-later") { model.show(Screen.Tutorial(first = true)) }
                }
            },
        ) {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) { RoundIcon(AppIcons.Battery, 72) }
            BigTitle(stringResource(R.string.battery_title))
            CenteredText(stringResource(R.string.battery_text))
            if (granted) {
                Notice(stringResource(R.string.battery_granted), "battery-granted", icon = AppIcons.Check)
            } else {
                Notice(stringResource(R.string.rhythm_battery_required), "battery-required", alert = true)
            }
        }
    }
}

/** Tutoriel du premier contact : trois pages, que l'on peut passer. */
@Composable
internal fun TutorialScreen(model: AppModel, first: Boolean) {
    var page by remember { mutableIntStateOf(0) }
    BackHandler(enabled = page > 0) { page-- }
    Column(Modifier.fillMaxSize()) {
        StepBar({ if (page > 0) page-- else model.back() }, if (first) 4 else null)
        Page(
            bottom = {
                if (page == 0) {
                    LinkButton(stringResource(R.string.tutorial_next), "tutorial-next") { page++ }
                } else if (page == 1) {
                    MainButton(stringResource(R.string.tutorial_next), "tutorial-next") { page++ }
                } else {
                    MainButton(stringResource(R.string.tutorial_done), "tutorial-done") { model.back() }
                }
                if (page < 2) LinkButton(stringResource(if (first) R.string.tutorial_skip else R.string.common_close), "tutorial-skip") { model.back() }
            },
        ) {
            when (page) {
                0 -> TwoPhones()
                1 -> Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) { RoundIcon(AppIcons.Shield, 88) }
                else -> PhoneRelayPhone()
            }
            BigTitle(
                stringResource(
                    when (page) {
                        0 -> R.string.tutorial_code_title
                        1 -> R.string.tutorial_compare_title
                        else -> R.string.tutorial_steps_title
                    },
                ),
            )
            Text(
                stringResource(R.string.tutorial_page, page + 1, 3),
                Modifier.fillMaxWidth().testTag("tutorial-page"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            when (page) {
                0 -> {
                    CenteredText(stringResource(R.string.tutorial_code_text))
                    ActionCard(AppIcons.Qr, stringResource(R.string.tutorial_show), "tutorial-show", enabled = !model.busy, main = true) { model.invite() }
                    ActionCard(AppIcons.Scan, stringResource(R.string.tutorial_scan), "tutorial-scan") { model.show(Screen.Accept) }
                }
                1 -> {
                    CenteredText(stringResource(R.string.tutorial_compare_text))
                    Notice(stringResource(R.string.tutorial_compare_warning), "tutorial-warning", icon = AppIcons.Warning)
                }
                else -> {
                    CenteredText(stringResource(R.string.tutorial_steps_text))
                    Card { FirstContactSteps(model) }
                }
            }
        }
    }
}

/** Dessin : deux téléphones, l'un montre un code, l'autre le scanne. Décoratif. */
@Composable
private fun TwoPhones() {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().background(colors.primary, RoundedCornerShape(16.dp)).padding(vertical = 22.dp),
        horizontalArrangement = Arrangement.spacedBy(32.dp, Alignment.CenterHorizontally),
    ) {
        for ((icon, turn) in listOf(AppIcons.Qr to -8f, AppIcons.Scan to 8f)) {
            Box(
                Modifier.rotate(turn).size(84.dp, 132.dp).background(if (turn < 0) colors.surface else colors.primaryContainer, RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center,
            ) { Icon(icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(56.dp)) }
        }
    }
}

/** Dessin : un téléphone, le relais, l'autre téléphone, reliés en pointillés. Décoratif. */
@Composable
private fun PhoneRelayPhone() {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        Icon(AppIcons.Phone, contentDescription = null, tint = colors.primary, modifier = Modifier.size(72.dp))
        Dots()
        SquareIcon(AppIcons.Relay, 72)
        Dots()
        Icon(AppIcons.Phone, contentDescription = null, tint = colors.primary, modifier = Modifier.size(72.dp))
    }
}

@Composable
private fun Dots() {
    Row(Modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        repeat(3) { Spacer(Modifier.size(4.dp).background(MaterialTheme.colorScheme.primary, CircleShape)) }
    }
}

/** Avancement réel du premier contact, lu dans l'état de l'application (rien n'est estimé). */
@Composable
internal fun FirstContactSteps(model: AppModel) {
    val exchanged = model.pending > 0 || model.contacts.isNotEmpty()
    val connected = model.contacts.any { it.connected }
    val verified = model.contacts.any { it.verified }
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        StepRow(1, stringResource(R.string.step_code), stringResource(R.string.step_code_text), exchanged, "step-code")
        StepRow(2, stringResource(R.string.step_answer), stringResource(R.string.step_answer_text), connected, "step-answer")
        StepRow(3, stringResource(R.string.step_compare), stringResource(R.string.step_compare_text), verified, "step-compare")
    }
}

/**
 * Clavier installé par une application, service d'accessibilité actif : l'application ne peut pas les
 * empêcher de voir ce qui est tapé ou affiché, elle avertit. Coffre ouvert, « J'ai compris » masque
 * l'avertissement jusqu'au prochain changement.
 */
@Composable
internal fun ThreatBanner(model: AppModel) {
    val threats = model.threatWarning ?: return
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        threats.keyboardWarning(model.texts)?.let { Notice(it, "keyboard-warning", alert = true) }
        threats.accessibilityWarning(model.texts)?.let { Notice(it, "accessibility-warning", alert = true) }
        if (model.unlocked) SideButton(stringResource(R.string.threats_ack), "threat-ack") { model.acknowledgeThreats() }
    }
}

/** Exemption de batterie manquante alors qu'elle est obligatoire (Discret, Équilibré). */
@Composable
internal fun BatteryBanner(model: AppModel) {
    val granted = batteryGranted(model)
    if (model.settings.mode == CourierMode.FAST || granted) return
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Notice(stringResource(R.string.rhythm_battery_required), "battery-required", alert = true)
        SideButton(stringResource(R.string.rhythm_battery_grant), "battery-request") { model.requestBatteryExemption() }
    }
}
