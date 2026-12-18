// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit

/** Règle F17 : avertir quand le correctif de sécurité du système est trop ancien. */
object SecurityPatch {
    /** Âge au-delà duquel l'application avertit. */
    const val MAX_AGE_DAYS = 90L

    /** Vrai si `patch` (format AAAA-MM-JJ de `Build.VERSION.SECURITY_PATCH`) est trop ancien ou illisible. */
    fun tooOld(patch: String?, today: LocalDate): Boolean {
        val date = try {
            LocalDate.parse(patch ?: return true)
        } catch (e: DateTimeParseException) {
            return true
        }
        return ChronoUnit.DAYS.between(date, today) > MAX_AGE_DAYS
    }
}
