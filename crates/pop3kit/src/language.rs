//! The languages of the server's human-readable text, chosen with `LANG` (RFC 6856 section 3).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Longest tag accepted, in octets.
const MAX_TAG: usize = 40;
/// Longest description or translation, in octets: a status line holds it with its indicator, response code and tag.
const MAX_TEXT: usize = 400;

/// A value of a [`Language`] that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageError {
    /// Not a tag: one to eight letters, then parts of one to eight letters or digits, each after `-`.
    Tag,
    /// A description or translation that holds CR, LF or NUL, is over 400 octets, or is a translation that starts
    /// with `[` and would be read as a response code.
    Text,
    /// The English text is not one of [`Language::TEXTS`].
    UnknownText,
}

impl fmt::Display for LanguageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tag => "not a language tag",
            Self::Text => "text cannot be sent",
            Self::UnknownText => "not a text of the server",
        })
    }
}

impl core::error::Error for LanguageError {}

/// The shape of a language range that is not `*` (RFC 4647 section 2.1).
fn is_tag(tag: &str) -> bool {
    tag.len() <= MAX_TAG
        && tag.split('-').enumerate().all(|(i, part)| {
            (1..=8).contains(&part.len())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
        })
}

fn text(value: &str) -> Result<String, LanguageError> {
    if value.len() > MAX_TEXT || value.contains(['\0', '\r', '\n']) {
        Err(LanguageError::Text)
    } else {
        Ok(value.to_string())
    }
}

/// A language the server offers, with its translations of the server's own texts. A text without a translation is
/// sent in English. Texts a caller gives, to [`Server::reject`](crate::Server::reject) for instance, are sent as they
/// are; [`Server::language`](crate::Server::language) says which to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Language {
    tag: String,
    description: String,
    texts: Vec<(&'static str, String)>,
}

impl Language {
    /// The texts the server writes after the greeting, which can be translated. A response code in front of one is
    /// kept as it is.
    pub const TEXTS: [&'static str; 23] = [
        "UTF8 enabled",
        "USER first",
        "authentication cancelled",
        "begin TLS negotiation",
        "capability list follows",
        "command not available",
        "command not permitted",
        "invalid base64",
        "language listing follows",
        "language selected",
        "line refused",
        "maildrop locked and ready",
        "mechanism not available",
        "message deleted",
        "message follows",
        "message needs UTF-8 mode",
        "no such language",
        "no such message",
        "scan listing follows",
        "send PASS",
        "signing off",
        "syntax error",
        "unique-id listing follows",
    ];

    /// A language by its tag, with a description in the language itself, which may be empty. The one configured
    /// first is what `LANG *` selects.
    ///
    /// # Errors
    ///
    /// [`LanguageError`] for a bad tag or description.
    pub fn new(tag: &str, description: &str) -> Result<Self, LanguageError> {
        if !is_tag(tag) {
            return Err(LanguageError::Tag);
        }
        Ok(Self {
            tag: tag.into(),
            description: text(description)?,
            texts: Vec::new(),
        })
    }

    /// Translate one of [`TEXTS`](Self::TEXTS).
    ///
    /// # Errors
    ///
    /// [`LanguageError`] for another English text or a translation that cannot be sent.
    pub fn translate(mut self, english: &str, translated: &str) -> Result<Self, LanguageError> {
        let english = Self::TEXTS
            .into_iter()
            .find(|t| *t == english)
            .ok_or(LanguageError::UnknownText)?;
        if translated.starts_with('[') {
            return Err(LanguageError::Text);
        }
        let translated = text(translated)?;
        self.texts.retain(|(t, _)| *t != english);
        self.texts.push((english, translated));
        Ok(self)
    }

    /// The tag.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// The text for `english`, which is itself when there is no translation.
    pub(crate) fn text<'a>(&'a self, english: &'a str) -> &'a str {
        self.texts
            .iter()
            .find(|(t, _)| *t == english)
            .map_or(english, |(_, translated)| translated)
    }

    /// Its line of the language listing.
    pub(crate) fn listing(&self) -> Vec<u8> {
        let mut line = self.tag.clone();
        if !self.description.is_empty() {
            line.push(' ');
            line.push_str(&self.description);
        }
        line.into_bytes()
    }

    /// Where in `languages` the range points: `*` is the first, otherwise the tag equal to the range, or else the
    /// first that starts with it and `-`, without regard to case (RFC 4647 section 3.3.1).
    pub(crate) fn matching(languages: &[Self], range: &str) -> Option<usize> {
        if range == "*" {
            return (!languages.is_empty()).then_some(0);
        }
        let equal = |l: &Self| l.tag.eq_ignore_ascii_case(range);
        let prefix = |l: &Self| {
            l.tag
                .get(..range.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(range))
                && l.tag[range.len()..].starts_with('-')
        };
        languages
            .iter()
            .position(equal)
            .or_else(|| languages.iter().position(prefix))
    }
}
