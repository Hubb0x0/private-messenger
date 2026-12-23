// SPDX-License-Identifier: AGPL-3.0-only
package app.privatemessenger

import java.text.Normalizer
import uniffi.pm_ffi.AttachmentType
import uniffi.pm_ffi.Content
import uniffi.pm_ffi.MessageView

/** Filtre de l'onglet Discussions. */
enum class ChatFilter { ALL, UNREAD, GROUPS }

/** Nature du dernier message, pour l'aperçu. */
enum class PreviewKind { TEXT, PHOTO, VOICE, FILE, TIMER }

/** Dernier message d'une conversation. [text] : début du texte, ou nom du fichier. */
data class ChatPreview(val kind: PreviewKind, val text: String, val outgoing: Boolean, val viewOnce: Boolean)

/**
 * Résumé d'une conversation pour la liste. Calculé en mémoire depuis l'historique du coffre, jamais écrit,
 * oublié au verrouillage. [nextExpiry] : première échéance d'un message, le résumé est alors à refaire.
 */
data class ChatSummary(val last: ChatPreview?, val at: Long, val unread: Int, val nextExpiry: Long?)

/** Calculs de la liste des discussions : sans état, sans écriture. */
object ChatList {
    private const val EXCERPT = 120
    private const val BEFORE_MATCH = 24
    private val MARKS = Regex("\\p{M}+")

    /** Repère « lu jusqu'ici » : instant et identifiant du dernier message ; `null` si l'historique est vide. */
    fun marker(history: List<MessageView>): String? = history.lastOrNull()?.let { "${it.at}:${it.id}" }

    /**
     * Messages reçus après le repère. Si le message repère n'existe plus (échéance, suppression), son instant
     * suffit. Un changement de durée éphémère n'est pas un message à lire.
     */
    fun unread(history: List<MessageView>, marker: String?): Int {
        val id = marker?.substringAfter(':')
        val at = marker?.substringBefore(':')?.toLongOrNull()
        val index = if (id == null) -1 else history.indexOfLast { it.id == id }
        val after = when {
            index >= 0 -> history.subList(index + 1, history.size)
            at != null -> history.filter { it.at.toLong() > at }
            else -> history
        }
        return after.count { !it.outgoing && it.content !is Content.EphemeralTimer }
    }

    fun summarize(history: List<MessageView>, marker: String?): ChatSummary = ChatSummary(
        last = history.lastOrNull()?.let(::preview),
        at = history.lastOrNull()?.at?.toLong() ?: 0L,
        unread = unread(history, marker),
        nextExpiry = history.mapNotNull { it.expiresAt?.toLong() }.minOrNull(),
    )

    private fun preview(m: MessageView): ChatPreview = when (val c = m.content) {
        is Content.Text -> ChatPreview(PreviewKind.TEXT, c.text.take(EXCERPT), m.outgoing, false)
        is Content.EphemeralTimer -> ChatPreview(PreviewKind.TIMER, "", m.outgoing, false)
        is Content.Attachment -> ChatPreview(
            when (c.kind) {
                AttachmentType.IMAGE -> PreviewKind.PHOTO
                AttachmentType.VOICE -> PreviewKind.VOICE
                AttachmentType.FILE -> PreviewKind.FILE
            },
            c.name.orEmpty(),
            m.outgoing,
            c.viewOnce,
        )
    }

    /** Minuscules sans accents, caractère par caractère : les positions restent celles du texte. */
    private fun fold(text: String): String = buildString(text.length) {
        for (ch in text) {
            val plain = if (ch.code < 0x80) ch else MARKS.replace(Normalizer.normalize(ch.toString(), Normalizer.Form.NFD), "").firstOrNull() ?: ch
            append(plain.lowercaseChar())
        }
    }

    fun matches(text: String, query: String): Boolean = fold(text).contains(fold(query))

    /** Extrait du message le plus récent qui contient [query], ou `null`. */
    fun find(history: List<MessageView>, query: String): String? {
        val wanted = fold(query)
        for (m in history.asReversed()) {
            val text = (m.content as? Content.Text)?.text ?: continue
            val at = fold(text).indexOf(wanted)
            if (at < 0) continue
            val from = if (at <= BEFORE_MATCH) 0 else at - BEFORE_MATCH
            return (if (from > 0) "…" else "") + text.substring(from).take(EXCERPT)
        }
        return null
    }
}
