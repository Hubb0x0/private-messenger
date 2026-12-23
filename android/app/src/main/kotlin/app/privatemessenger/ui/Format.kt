// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import app.privatemessenger.R
import app.privatemessenger.Texts
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

internal val EPHEMERAL_CHOICES = listOf(0L, 300L, 3_600L, 86_400L, 604_800L, 2_419_200L)
internal val INACTIVITY_CHOICES: List<UInt?> = listOf(null, 30u, 90u, 180u, 365u)
internal val ROTATION_CHOICES: List<UInt?> = listOf(1u, 7u, 30u, 90u, 365u, null)

/** Durée lisible : la plus grande unité entière (ressource de l'unité, nombre d'unités). */
private fun durationParts(secs: Long): Pair<Int, Long> = when {
    secs % 604_800L == 0L -> R.string.duration_weeks to secs / 604_800L
    secs % 86_400L == 0L -> R.string.duration_days to secs / 86_400L
    secs % 3_600L == 0L -> R.string.duration_hours to secs / 3_600L
    secs % 60L == 0L -> R.string.duration_minutes to secs / 60L
    else -> R.string.duration_seconds to secs
}

/** Durée lisible, hors de Compose. */
internal fun duration(texts: Texts, secs: Long): String = durationParts(secs).let { (id, n) -> texts.get(id, n) }

/** Durée lisible. */
@Composable
internal fun duration(secs: Long): String = durationParts(secs).let { (id, n) -> stringResource(id, n) }

private val TIME = DateTimeFormatter.ofPattern("dd/MM HH:mm")

internal fun time(secs: Long): String =
    TIME.format(Instant.ofEpochSecond(secs).atZone(ZoneId.systemDefault()))

private val DAY = DateTimeFormatter.ofPattern("dd/MM/yyyy")
private val CLOCK = DateTimeFormatter.ofPattern("HH:mm")

private fun local(secs: Long) = Instant.ofEpochSecond(secs).atZone(ZoneId.systemDefault())

/** Heure d'un message ; le jour est écrit au-dessus du premier message de la journée. */
internal fun clockTime(secs: Long): String = CLOCK.format(local(secs))

/** Jour d'un message : aujourd'hui, hier, ou la date. */
@Composable
internal fun day(secs: Long): String {
    val date = local(secs).toLocalDate()
    val today = LocalDate.now()
    return when (date) {
        today -> stringResource(R.string.day_today)
        today.minusDays(1) -> stringResource(R.string.day_yesterday)
        else -> DAY.format(date)
    }
}

/** Dans une liste : l'heure si c'est aujourd'hui, sinon le jour. */
@Composable
internal fun shortTime(secs: Long): String =
    if (local(secs).toLocalDate() == LocalDate.now()) clockTime(secs) else day(secs)

/** Lit au plus `limit` octets. */
internal fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (out.size() < limit) {
        val n = read(buf, 0, minOf(buf.size, limit - out.size()))
        if (n < 0) break
        out.write(buf, 0, n)
    }
    return out.toByteArray()
}
