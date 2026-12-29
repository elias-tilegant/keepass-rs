//! The characters XML cannot hold.
//!
//! XML 1.0 has no way to write most control characters, not even as a reference, and KeePassXC
//! rejects a whole document because of one. They get into a field with pasted text: Word and
//! PowerPoint end a line within a paragraph with U+000B.

#[cfg(any(test, feature = "save_kdbx4"))]
use std::borrow::Cow;

use quick_xml::{
    escape::{EscapeError, ParseCharRefError},
    events::BytesRef,
    Error,
};

/// Whether XML 1.0 cannot hold this character.
fn is_lost(character: char) -> bool {
    matches!(character, '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}') && !matches!(character, '\t' | '\n' | '\r')
}

/// The name of a field or an attachment as it is kept, see [`Kept`].
#[cfg(any(test, feature = "save_kdbx4"))]
pub(super) fn name(name: &str) -> Cow<'_, str> {
    let mut kept = Kept::of_an_element(true);
    if kept.stays(name) {
        return Cow::Borrowed(name);
    }
    Cow::Owned(
        name.chars()
            .filter_map(|character| kept.next(character))
            .collect(),
    )
}

/// The character a reference stands for, if it can be one that is not kept as it is.
pub(super) fn of_reference(reference: &BytesRef<'_>) -> Option<char> {
    use {EscapeError::InvalidCharRef, ParseCharRefError::IllegalCharacter};
    let character = match reference.resolve_char_ref() {
        Ok(character) => character?,
        Err(Error::Escape(InvalidCharRef(IllegalCharacter(0)))) => '\0',
        // It is an error further on.
        Err(_) => return None,
    };
    (is_lost(character) || matches!(character, '\r' | '\n')).then_some(character)
}

/// What is kept of the text of an element that is read. It comes in pieces, which other programs can
/// have written as they are, as a reference, in a section or encrypted.
///
/// The end of a line or a page becomes a line break, and the other characters XML cannot hold are left
/// out. In a name they become `_`, so that two names stay two: with one name for both, one of the values
/// would be lost.
///
/// A line break is a line feed from here on, also one that a reference or an encrypted value has as a
/// carriage return. So the text is what comes back when it is written, and a parser never makes one
/// break of two because of what was left out between them.
#[derive(Clone, Copy)]
pub(super) struct Kept {
    is_name: bool,
    after_return: bool,
}

impl Kept {
    pub(super) fn of_an_element(is_name: bool) -> Self {
        Kept {
            is_name,
            after_return: false,
        }
    }

    /// Whether a piece of the document stays as it is.
    pub(super) fn stays(&mut self, piece: &str) -> bool {
        let changes = |character| is_lost(character) || character == '\r';
        let stays = !piece.contains(changes) && !(self.after_return && piece.starts_with('\n'));
        if stays && !piece.is_empty() {
            self.after_return = false;
        }
        stays
    }

    /// A reference to something else comes next, and stays as it is.
    pub(super) fn goes_on(&mut self) {
        self.after_return = false;
    }

    /// What is kept of the next character.
    pub(super) fn next(&mut self, character: char) -> Option<char> {
        let kept = match character {
            '\u{b}' | '\u{c}' => '\n',
            lost if is_lost(lost) => self.is_name.then_some('_')?,
            other => other,
        };
        let ends_the_break = self.after_return && kept == '\n';
        self.after_return = kept == '\r';
        match kept {
            _ if ends_the_break => None,
            '\r' => Some('\n'),
            other => Some(other),
        }
    }
}

/// The characters of a piece of a document. In XML, a carriage return and the line feed after it are
/// one line feed, and so is a carriage return alone.
pub(super) fn of_the_document(piece: &str) -> impl Iterator<Item = char> + '_ {
    let mut rest = piece.chars().peekable();
    std::iter::from_fn(move || {
        let character = rest.next()?;
        if character != '\r' {
            return Some(character);
        }
        if rest.peek() == Some(&'\n') {
            rest.next();
        }
        Some('\n')
    })
}

/// A whole document that was just written, without the characters XML cannot hold. It works in place, so
/// that no second copy of it is in memory.
#[cfg(feature = "save_kdbx4")]
pub(super) fn document(xml: String) -> Vec<u8> {
    let mut xml = xml.into_bytes();
    let mut kept = 0;
    let mut next = 0;
    while next < xml.len() {
        let byte = xml[next];
        // U+FFFE and U+FFFF, the only ones with more than one byte.
        if byte == 0xef && matches!(xml.get(next + 1..next + 3), Some([0xbf, 0xbe | 0xbf])) {
            next += 3;
            continue;
        }
        next += 1;
        xml[kept] = match byte {
            0x0b | 0x0c => b'\n',
            b'\t' | b'\n' | b'\r' | 0x20.. => byte,
            _ => continue,
        };
        kept += 1;
    }
    xml.truncate(kept);
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> impl Iterator<Item = char> {
        (0..=0x10_ffff).filter_map(char::from_u32)
    }

    fn text(text: &str) -> String {
        let mut kept = Kept::of_an_element(false);
        text.chars()
            .filter_map(|character| kept.next(character))
            .collect()
    }

    #[test]
    fn what_xml_can_hold_stays() {
        // `Char` in the specification of XML 1.0.
        let is_char = |it| matches!(it, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}');
        assert!(all().all(|character| is_lost(character) != is_char(character)));
        let held: String = all().filter(|it| !is_lost(*it) && *it != '\r').collect();
        assert!(text(&held) == held);
        assert!(matches!(name(&held), Cow::Borrowed(same) if same == held));
        #[cfg(feature = "save_kdbx4")]
        assert!(document(held.clone()) == held.as_bytes());
    }

    #[test]
    fn the_end_of_a_line_or_a_page_becomes_a_line_break() {
        for there in [
            "one\u{b}two\u{c}three",
            "one\r\ntwo\rthree",
            "one\r\u{b}two\r\u{1}\nthree",
        ] {
            assert_eq!(text(there), "one\ntwo\nthree", "{there:?}");
        }
        assert_eq!(name("one\u{b}two\r\nthree"), "one\ntwo\nthree");
        assert_eq!(text("one\r\rtwo\n\nthree"), "one\n\ntwo\n\nthree");
    }

    #[test]
    fn every_other_one_is_left_out() {
        for lost in all().filter(|it| is_lost(*it) && !matches!(it, '\u{b}' | '\u{c}')) {
            let there = format!("{lost}a{lost}b{lost}");
            assert_eq!(text(&there), "ab", "{lost:?}");
            assert_eq!(name(&there), "_a_b_", "{lost:?}");
        }
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn a_document_is_treated_as_its_text() {
        let every: String = all()
            .flat_map(|character| [character, '\r', character, 'ä'])
            .collect();
        let written = String::from_utf8(document(every.clone())).unwrap();
        assert!(of_the_document(&written).eq(text(&every).chars()));
    }
}
