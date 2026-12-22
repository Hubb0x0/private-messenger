//! Citation affichée au-dessus d'une réponse.
//!
//! Le message envoyé ne porte que l'**identifiant** du message cité, jamais son texte : la citation est
//! recalculée à chaque affichage depuis l'historique local. Elle disparaît donc en même temps que le
//! message d'origine (échéance, suppression pour tous, conversation effacée), et suit ses modifications.
//! Une vue unique n'est jamais citée, même avant d'être ouverte.

use std::collections::HashMap;

use crate::{AttachmentType, Content, MessageView};

/// Longueur maximale de l'extrait d'un texte cité (caractères).
pub const MAX_EXCERPT_CHARS: usize = 80;

/// Ce qui est montré du message cité.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum QuotedContent {
    /// Début du texte, sur une ligne.
    Text {
        /// Au plus [`MAX_EXCERPT_CHARS`] caractères, suivis de « … » si le texte est plus long.
        excerpt: String,
    },
    /// Photo (jamais son contenu).
    Photo,
    /// Message vocal (jamais son contenu).
    Voice,
    /// Fichier (ni son nom, ni son contenu).
    File,
    /// Message disparu, à vue unique, ou jamais reçu : rien n'en est montré, pas même l'auteur.
    Unavailable,
}

/// Citation affichée au-dessus d'une réponse.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct QuoteView {
    /// Vrai si le message cité a été envoyé par l'utilisateur (faux si indisponible).
    pub outgoing: bool,
    /// Groupe : nom affiché par l'auteur du message cité ; vide sinon.
    pub sender: String,
    /// Contenu cité.
    pub content: QuotedContent,
}

impl QuoteView {
    fn unavailable() -> Self {
        Self {
            outgoing: false,
            sender: String::new(),
            content: QuotedContent::Unavailable,
        }
    }
}

/// Citation possible de `message` ; `None` s'il ne se cite pas (vue unique, réglage).
fn quote_of(message: &MessageView, sender: &str) -> Option<QuoteView> {
    let content = match &message.content {
        Content::Text { text } => QuotedContent::Text {
            excerpt: excerpt(text),
        },
        Content::Attachment {
            kind, view_once, ..
        } if !view_once => match kind {
            AttachmentType::Image => QuotedContent::Photo,
            AttachmentType::Voice => QuotedContent::Voice,
            AttachmentType::File => QuotedContent::File,
        },
        Content::Attachment { .. } | Content::EphemeralTimer { .. } => return None,
    };
    Some(QuoteView {
        outgoing: message.outgoing,
        sender: sender.to_owned(),
        content,
    })
}

/// Marques invisibles qui changent le sens d'écriture ou cachent du texte.
fn is_hidden_mark(c: char) -> bool {
    matches!(
        c,
        '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
    )
}

/// Début d'un texte, sur une seule ligne, sans caractère de contrôle ni marque invisible.
fn excerpt(text: &str) -> String {
    let mut line = String::new();
    let mut count = 0usize;
    let clean = text.chars().filter(|c| !is_hidden_mark(*c));
    for c in clean.map(|c| if c.is_control() { ' ' } else { c }) {
        // Espaces de tête et espaces répétés : ignorés.
        if c.is_whitespace() && (line.is_empty() || line.ends_with(' ')) {
            continue;
        }
        if count == MAX_EXCERPT_CHARS {
            line.push('…');
            return line;
        }
        line.push(if c.is_whitespace() { ' ' } else { c });
        count = count.saturating_add(1);
    }
    line.truncate(line.trim_end().len());
    line
}

/// Vrai si `target` désigne exactement un message citable de cette conversation.
pub(crate) fn is_quotable<'a>(
    messages: impl IntoIterator<Item = &'a MessageView>,
    target: &str,
) -> bool {
    let mut found = messages.into_iter().filter(|m| m.id == target);
    let quotable = found.next().is_some_and(|m| quote_of(m, "").is_some());
    quotable && found.next().is_none()
}

/// Remplit la citation de chaque réponse à partir des seuls messages encore présents qui la précèdent.
/// Deux messages de même identifiant (l'expéditeur choisit le sien) : aucun des deux n'est cité.
pub(crate) fn resolve(messages: &mut [(String, MessageView)]) {
    let mut seen: HashMap<String, Option<QuoteView>> = HashMap::new();
    for (sender, m) in messages {
        m.quote = m.reply_to.as_ref().map(|target| {
            seen.get(target)
                .cloned()
                .flatten()
                .unwrap_or_else(QuoteView::unavailable)
        });
        let quote = quote_of(m, sender);
        seen.entry(m.id.clone())
            .and_modify(|q| *q = None)
            .or_insert(quote);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: &str, outgoing: bool, reply_to: Option<&str>, content: Content) -> MessageView {
        MessageView {
            id: id.into(),
            outgoing,
            at: 1,
            expires_at: None,
            reply_to: reply_to.map(Into::into),
            quote: None,
            content,
        }
    }

    fn text(t: &str) -> Content {
        Content::Text { text: t.into() }
    }

    fn media(kind: AttachmentType, view_once: bool, opened: bool) -> Content {
        Content::Attachment {
            kind,
            mime: "a/b".into(),
            name: Some("nom-secret".into()),
            data: vec![1, 2, 3],
            view_once,
            opened,
            missing: false,
        }
    }

    /// Citation de `target` affichée par une réponse placée à la fin de `messages`.
    fn quoted(messages: Vec<(&str, MessageView)>, target: &str) -> QuoteView {
        let mut all: Vec<_> = messages
            .into_iter()
            .map(|(s, m)| (s.to_owned(), m))
            .collect();
        all.push((String::new(), message("r", true, Some(target), text("ok"))));
        resolve(&mut all);
        assert!(all.iter().rev().skip(1).all(|(_, m)| m.quote.is_none()));
        all.pop().unwrap().1.quote.unwrap()
    }

    #[test]
    fn a_text_is_quoted_with_its_author_and_media_by_their_kind_only() {
        let q = quoted(vec![("Bob", message("a", false, None, text("salut")))], "a");
        assert_eq!(q.sender, "Bob");
        assert!(!q.outgoing);
        assert_eq!(
            q.content,
            QuotedContent::Text {
                excerpt: "salut".into()
            }
        );
        for (kind, shown) in [
            (AttachmentType::Image, QuotedContent::Photo),
            (AttachmentType::Voice, QuotedContent::Voice),
            (AttachmentType::File, QuotedContent::File),
        ] {
            let m = message("a", true, None, media(kind, false, false));
            let q = quoted(vec![("", m)], "a");
            assert!(q.outgoing);
            assert_eq!(q.content, shown);
            assert!(!format!("{q:?}").contains("secret"));
        }
    }

    #[test]
    fn a_view_once_message_is_never_quoted_opened_or_not() {
        for kind in [AttachmentType::Image, AttachmentType::Voice] {
            for (outgoing, opened) in [(false, false), (false, true), (true, true)] {
                let m = message("a", outgoing, None, media(kind, true, opened));
                assert!(!is_quotable([&m], "a"));
                assert_eq!(quoted(vec![("Bob", m)], "a"), QuoteView::unavailable());
            }
        }
    }

    #[test]
    fn a_missing_message_a_setting_or_oneself_is_not_quoted() {
        let timer = message("a", false, None, Content::EphemeralTimer { seconds: 300 });
        assert!(!is_quotable([&timer], "a"));
        assert!(!is_quotable([], "a"));
        assert_eq!(quoted(vec![("", timer)], "a"), QuoteView::unavailable());
        assert_eq!(quoted(vec![], "a"), QuoteView::unavailable());
        // Un message qui se cite lui-même.
        assert_eq!(quoted(vec![], "r"), QuoteView::unavailable());
    }

    /// Attaque : un contact envoie un message qui porte l'identifiant d'un message de l'utilisateur,
    /// puis y répond, pour faire croire à une phrase jamais écrite. Un identifiant ambigu ne se cite pas.
    #[test]
    fn a_forged_duplicate_identifier_is_never_quoted() {
        let mine = message("a", true, None, text("je refuse"));
        let forged = message("a", false, None, text("j'accepte"));
        assert!(is_quotable([&mine], "a"));
        assert!(!is_quotable([&mine, &forged], "a"));
        assert_eq!(
            quoted(vec![("", mine), ("", forged)], "a"),
            QuoteView::unavailable()
        );
    }

    /// Une réponse ne cite que ce qui la précède : un message arrivé après elle, sous un identifiant
    /// annoncé d'avance, ne remplit pas sa citation.
    #[test]
    fn a_reply_never_quotes_a_later_message() {
        let mut all = vec![
            (String::new(), message("r", false, Some("a"), text("oui"))),
            (String::new(), message("a", false, None, text("après"))),
        ];
        resolve(&mut all);
        assert_eq!(all[0].1.quote, Some(QuoteView::unavailable()));
    }

    #[test]
    fn an_excerpt_is_one_short_line_without_control_characters() {
        assert_eq!(excerpt("  deux\n\n lignes\t! "), "deux lignes !");
        assert_eq!(excerpt("a\u{202e}b\u{2066}c\u{200f}d"), "abcd");
        let full = "é".repeat(MAX_EXCERPT_CHARS);
        assert_eq!(excerpt(&full), full);
        let cut = excerpt(&"é".repeat(MAX_EXCERPT_CHARS + 1));
        assert_eq!(cut, format!("{full}…"));
        assert!(excerpt(&"mot ".repeat(5_000)).chars().count() <= MAX_EXCERPT_CHARS + 1);
    }
}
