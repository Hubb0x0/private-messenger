// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import uniffi.pm_ffi.measurePow

/** Une mesure de preuve de travail (temps moyen et maximal d'une preuve, en millisecondes). */
data class PowResult(val bits: Int, val runs: Int, val meanMs: Long, val maxMs: Long)

/**
 * Mesure locale de la preuve de travail du relais (écran « Mesures (debug) », APK de debug seulement,
 * red team RT-06). Aucun réseau, aucun secret. Remplacé dans les tests.
 */
fun interface PowMeter {
    /** Calcule [runs] preuves de [bits] bits (bloquant : jamais sur le fil principal). */
    fun measure(bits: Int, runs: Int): PowResult
}

/** Mesure par le cœur Rust (`pm_ffi::measure_pow`). */
class RustPowMeter : PowMeter {
    override fun measure(bits: Int, runs: Int): PowResult {
        val m = measurePow(bits.toUByte(), runs.toUInt())
        return PowResult(m.bits.toInt(), m.runs.toInt(), m.meanMs.toLong(), m.maxMs.toLong())
    }
}

/** Difficultés mesurées : celles de la difficulté adaptative du relais (RT-06). */
val POW_BITS = listOf(20, 21, 22)

/** Essais par difficulté. */
const val POW_RUNS = 10
