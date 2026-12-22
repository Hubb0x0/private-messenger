// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger.facteur

import java.io.File

/**
 * Ponts Tor enregistrés par le facteur. L'existence de [file] veut dire « des ponts sont exigés » : tant
 * qu'il existe, Tor n'est jamais joint directement, même si son contenu est devenu illisible (clé du
 * keystore perdue, fichier abîmé). [read] et [write] : contenu scellé.
 */
class SavedBridges(
    private val file: File,
    private val read: () -> ByteArray?,
    private val write: (ByteArray) -> Unit,
    private val engine: CourierEngine,
) {
    /** Au démarrage du service, avant tout usage du réseau. */
    fun restore() {
        if (!file.exists()) return
        val text = runCatching { read() }.getOrNull()?.let { String(it) }
        val count = text?.let { runCatching { engine.setBridges(it) }.getOrNull() }
        if (count == null || count == 0) engine.blockNetwork()
    }

    /** Fixe les ponts ; renvoie leur nombre, ou -1 si le texte est refusé ou ne peut pas être gardé. */
    fun set(text: String): Int {
        val existed = file.exists()
        // La trace « ponts exigés » d'abord : une panne au milieu bloque le réseau au lieu de l'ouvrir.
        if (!existed) {
            file.parentFile?.mkdirs()
            if (!runCatching { file.createNewFile() }.getOrDefault(false)) return REFUSED
        }
        val count = engine.setBridges(text)
        if (count == null || count == 0) {
            // Refusé : rien ne change. Texte vide : connexion ordinaire, choisie par l'utilisateur.
            if (count == 0 || !existed) file.delete()
            return count ?: REFUSED
        }
        runCatching { write(text.toByteArray()) }
        val kept = runCatching { read() }.getOrNull()?.contentEquals(text.toByteArray()) == true
        // Non enregistrés : en service jusqu'à l'arrêt du facteur, puis réseau bloqué. À dire.
        return if (kept) count else REFUSED
    }

    companion object {
        /** Réponse à un texte refusé. */
        const val REFUSED = -1

        /** Nombre de ponts annoncé quand le réseau est bloqué : ponts exigés mais illisibles. */
        const val BLOCKED = -2
    }
}
