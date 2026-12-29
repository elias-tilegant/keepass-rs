//! The characters XML cannot hold.
//!
//! XML 1.0 has no way to write most control characters, not even as a reference, and KeePassXC
//! rejects a whole document because of one. They get into a field with pasted text: Word and
//! PowerPoint end a line within a paragraph with U+000B.

use std::borrow::Cow;

use quick_xml::{
    events::{BytesRef, BytesText, Event},
    Error,
};

/// Whether XML 1.0 cannot hold this character.
fn is_lost(character: char) -> bool {
    matches!(character, '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}') && !matches!(character, '\t' | '\n' | '\r')
}

/// The same text without them. The end of a line or a page becomes a line break.
pub(super) fn text(text: &str) -> Cow<'_, str> {
    replaced(text, "")
}

/// The same for the name of a field or an attachment. Every other one becomes `_`, so that two
/// names stay two: with one name for both, one of the values would be lost.
pub(super) fn name(name: &str) -> Cow<'_, str> {
    replaced(name, "_")
}

fn replaced<'a>(text: &'a str, others: &str) -> Cow<'a, str> {
    if !text.contains(is_lost) {
        return Cow::Borrowed(text);
    }
    // None of them is longer afterwards, so it never has to move and leave a copy behind.
    let mut kept = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\u{b}' | '\u{c}' => kept.push('\n'),
            other if is_lost(other) => kept.push_str(others),
            other => kept.push(other),
        }
    }
    Cow::Owned(kept)
}

/// The same for a piece of text in a document that is read. Other programs can have written one of
/// them as it is or as a reference.
pub(super) fn event(event: Event<'_>, is_name: bool) -> Result<Event<'_>, Error> {
    let keep = if is_name { name } else { text };
    Ok(match event {
        Event::Text(piece) => match std::str::from_utf8(&piece).map(keep) {
            Ok(Cow::Owned(kept)) => Event::Text(BytesText::from_escaped(kept)),
            // What is no UTF-8 is an error further on.
            Ok(Cow::Borrowed(_)) | Err(_) => Event::Text(piece),
        },
        // As text: without the character, what is left could end the section.
        Event::CData(piece) => match std::str::from_utf8(&piece).map(keep) {
            Ok(Cow::Owned(kept)) => Event::Text(BytesText::new(&kept).into_owned()),
            Ok(Cow::Borrowed(_)) | Err(_) => Event::CData(piece),
        },
        Event::GeneralRef(reference) => match of_reference(&reference, keep) {
            Some(kept) => Event::Text(BytesText::from_escaped(kept)),
            None => Event::GeneralRef(reference),
        },
        other => other,
    })
}

/// What is read instead of a reference, if it is not what the reference says. A carriage return
/// stands for itself from here on. With that it is part of a line break as any other, and the text
/// is what comes back when it is written.
fn of_reference(reference: &BytesRef<'_>, keep: fn(&str) -> Cow<'_, str>) -> Option<String> {
    let character = reference.resolve_char_ref().ok()??;
    match character {
        '\r' | '\n' => Some(character.into()),
        character if is_lost(character) => Some(keep(character.encode_utf8(&mut [0; 4])).into_owned()),
        _ => None,
    }
}

/// The same for a whole document that was just written. It works in place, so that no second copy
/// of it is in memory.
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

    #[test]
    fn what_xml_can_hold_stays() {
        // `Char` in the specification of XML 1.0.
        let is_char = |it| matches!(it, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}');
        assert!(all().all(|character| is_lost(character) != is_char(character)));
        let held: String = all().filter(|character| !is_lost(*character)).collect();
        assert!(matches!(text(&held), Cow::Borrowed(same) if same == held));
        assert!(matches!(name(&held), Cow::Borrowed(same) if same == held));
        #[cfg(feature = "save_kdbx4")]
        assert!(document(held.clone()) == held.as_bytes());
    }

    #[test]
    fn the_end_of_a_line_or_a_page_becomes_a_line_break() {
        assert_eq!(text("one\u{b}two\u{c}three"), "one\ntwo\nthree");
        assert_eq!(name("one\u{b}two\u{c}three"), "one\ntwo\nthree");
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
        let every: String = all().flat_map(|character| [character, 'ä']).collect();
        assert!(document(every.clone()) == text(&every).as_bytes());
    }
}
