//! The characters XML cannot hold.
//!
//! XML 1.0 has no way to write most control characters, not even as a reference, and KeePassXC
//! refuses a whole document because of one. They get into a field with pasted text: Word and
//! PowerPoint end a line within a paragraph with U+000B.

/// Make line breaks of the two that end a line or a page, and leave the others out.
///
/// It works on the bytes in place, so that no second copy of the document is in memory. What it
/// gets has to be UTF-8, and it stays so.
pub(super) fn keep_what_xml_can_hold(xml: &mut Vec<u8>) {
    let mut kept = 0;
    let mut next = 0;
    while next < xml.len() {
        let byte = xml[next];
        // U+FFFE and U+FFFF, the only ones with more than one byte.
        let is_no_character = byte == 0xef && matches!(xml.get(next + 1..next + 3), Some([0xbf, 0xbe | 0xbf]));
        if is_no_character {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();
        keep_what_xml_can_hold(&mut bytes);
        String::from_utf8(bytes).expect("still UTF-8")
    }

    #[test]
    fn what_xml_can_hold_stays() {
        let text = "tab\tline\nboth\r\nUmlaute äöü, 日本語, 🦀, \u{7f}\u{85}\u{a0}\u{2028}\u{d7ff}\u{e000}\u{fffd}\u{10ffff}";
        assert_eq!(kept(text), text);
        assert_eq!(kept(""), "");
    }

    #[test]
    fn the_end_of_a_line_or_a_page_becomes_a_line_break() {
        assert_eq!(kept("one\u{b}two\u{c}three"), "one\ntwo\nthree");
    }

    #[test]
    fn every_other_one_is_left_out() {
        for number in (0..0x20).chain([0xfffe, 0xffff]) {
            let character = char::from_u32(number).expect("a character");
            if matches!(character, '\t' | '\n' | '\r' | '\u{b}' | '\u{c}') {
                continue;
            }
            assert_eq!(
                kept(&format!("{character}a{character}b{character}")),
                "ab",
                "{number:#x}"
            );
        }
    }
}
