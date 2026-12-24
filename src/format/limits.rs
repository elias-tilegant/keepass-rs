//! How much a file may ask for.
//!
//! A few bytes can unpack to gigabytes, and a few letters of XML become a whole entry in memory. So
//! what is in a file is measured before anything is made of it. No real vault gets near the limits.
//! The same is measured before a file is written: what is saved can be opened again.

use quick_xml::{events::Event, Reader};
use thiserror::Error;

/// How deep groups can stand in each other, the first one not counted. KeePass has the same limit
/// and refuses a file that goes deeper.
pub const MAX_GROUP_DEPTH: usize = 126;

/// How deep entries can stand in each other. A file has no reason for more than an earlier version
/// in an entry, but some have had earlier versions in those too.
const MAX_ENTRY_DEPTH: usize = 20;

/// How deep elements can stand in each other, whatever they are. Whoever reads the document keeps
/// something for each one that is not closed yet.
pub(crate) const MAX_OPEN_ELEMENTS: usize = 1_000_000;

/// How much larger than the file may be what it unpacks to. An attachment of 250 MB fits, also as
/// the third more that it is in the XML of a KDBX 3 file.
const MOST_UNPACKED: usize = 512 * 1024 * 1024;

/// How much memory may be needed for what the XML and the attachments become, by [size_of].
const MOST_MEMORY: usize = 768 * 1024 * 1024;

/// Why a database is not opened or saved although nothing is wrong with it.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    #[error("Groups or entries stand in each other deeper than a vault can have them")]
    TooDeep,

    #[error("There is more in the vault than can be opened")]
    TooLarge,
}

/// How many bytes a file of this size may unpack to.
pub(crate) fn most_unpacked(size: usize) -> usize {
    size.saturating_add(MOST_UNPACKED)
}

/// Run what goes down into the groups, one call in the other, where the stack is large enough for
/// the deepest one. A thread can have as little as half a megabyte, which is not.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn with_stack_for_groups<T: Send>(work: impl FnOnce() -> T + Send) -> std::io::Result<T> {
    const STACK_SIZE: usize = 16 * 1024 * 1024;
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .stack_size(STACK_SIZE)
            .spawn_scoped(scope, work)?;
        Ok(thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}

/// There are no threads.
#[cfg(target_arch = "wasm32")]
pub(crate) fn with_stack_for_groups<T>(work: impl FnOnce() -> T) -> std::io::Result<T> {
    Ok(work())
}

/// How much memory an element takes when it was read, roughly.
///
/// Only elements a document can have any number of count. There are not more of them after saving
/// than there were when the database was opened, so one that opened can be saved.
fn size_of(element: &[u8], in_history: bool) -> usize {
    match element {
        // An earlier version has the fields only. An entry is also put where it can be found.
        b"Entry" if in_history => 1024,
        b"Entry" | b"Group" => 4096,
        b"String" | b"Binary" | b"Item" | b"Association" | b"DeletedObject" | b"Icon" => 256,
        _ => 0,
    }
}

const SIZE_OF_ATTACHMENT: usize = 256;
const SIZE_OF_TAG: usize = 256;

/// The text of an element, to tell how much memory it takes.
///
/// Whoever uses the database has the current texts in it several times: to show them, to search
/// them and to compare them with another version of the same database. The size of the element
/// covers a short one, so that a time or an id does not count.
#[derive(Default)]
struct Text {
    /// The contents of an attachment or of an icon. Those are there once, and a real vault can have
    /// a lot of them.
    is_file: bool,
    /// Every tag becomes a text of its own.
    is_tags: bool,
    /// How long it is without the ways to write a character, which can change when it is saved.
    length: usize,
    commas: usize,
}

impl Text {
    fn of(element: &[u8]) -> Self {
        Text {
            is_file: matches!(element, b"Binary" | b"Data"),
            is_tags: element == b"Tags",
            ..Text::default()
        }
    }

    fn add(&mut self, part: &[u8]) {
        if self.is_tags {
            self.commas += part.iter().filter(|byte| **byte == b',').count();
        }
        self.length += part.len();
    }

    fn size(&self, in_history: bool) -> usize {
        if self.is_file {
            return 0;
        }
        let copies = if in_history { 1 } else { 6 };
        let tags = self.commas.saturating_mul(SIZE_OF_TAG);
        self.length
            .saturating_sub(64)
            .saturating_mul(copies)
            .saturating_add(tags)
    }
}

/// Whether there may be this many attachments.
pub(crate) fn check_attachments(count: usize) -> Result<(), LimitError> {
    if count > MOST_MEMORY / SIZE_OF_ATTACHMENT {
        return Err(LimitError::TooLarge);
    }
    Ok(())
}

/// Go through the XML once without making anything of it. The file has this many attachments
/// besides.
///
/// XML that is damaged passes: the code that reads it afterwards says what is wrong with it and
/// comes no further than this.
pub(crate) fn check_xml(xml: &[u8], attachments: usize) -> Result<(), LimitError> {
    let mut reader = Reader::from_reader(xml);
    // How many elements are open where the reader is.
    let (mut open, mut open_groups, mut open_entries) = (0_usize, 0_usize, 0_usize);
    let mut memory = attachments.saturating_mul(SIZE_OF_ATTACHMENT);
    let mut text = Text::default();
    // Names count without their prefix, as for the code that reads them.
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                let name = element.local_name();
                open += 1;
                memory = memory.saturating_add(size_of(name.as_ref(), open_entries > 0));
                match name.as_ref() {
                    b"Group" => open_groups += 1,
                    b"Entry" => open_entries += 1,
                    _ => {}
                }
                memory = memory.saturating_add(text.size(open_entries > 1));
                text = Text::of(name.as_ref());
            }
            Ok(Event::Empty(element)) => {
                memory = memory.saturating_add(size_of(element.local_name().as_ref(), open_entries > 0));
            }
            Ok(Event::End(element)) => {
                open = open.saturating_sub(1);
                memory = memory.saturating_add(text.size(open_entries > 1));
                text = Text::default();
                match element.local_name().as_ref() {
                    b"Group" => open_groups = open_groups.saturating_sub(1),
                    b"Entry" => open_entries = open_entries.saturating_sub(1),
                    _ => {}
                }
                // What comes after the document is not read. It can be the padding of a cipher.
                if open == 0 {
                    return Ok(());
                }
            }
            Ok(Event::Text(part)) => text.add(&part),
            Ok(Event::CData(part)) => text.add(&part),
            Ok(Event::GeneralRef(name)) => match name.resolve_char_ref() {
                Ok(Some(character)) => text.add(character.encode_utf8(&mut [0; 4]).as_bytes()),
                // One of the five with a name, such as `amp`.
                _ => text.add(b"&"),
            },
            Ok(Event::Eof) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
        // The first group is not counted. An entry has its earlier versions in it, and what
        // those have in them is not read.
        if open_groups > 1 + MAX_GROUP_DEPTH || open_entries > MAX_ENTRY_DEPTH || open > MAX_OPEN_ELEMENTS {
            return Err(LimitError::TooDeep);
        }
        if memory > MOST_MEMORY {
            return Err(LimitError::TooLarge);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// There is more than one way to write a text, and saving can choose another one. What was
    /// opened has to fit all the same.
    #[test]
    fn a_text_is_as_long_as_its_characters() {
        // Leaves room for 1.95 million characters.
        let fields = "<String/>".repeat(3_100_000);
        let check = |notes: String| {
            let xml = format!("<Entry><Value>{}</Value>{}</Entry>", notes, fields);
            check_xml(xml.as_bytes(), 0)
        };
        for ten in [
            "aaaaaaaaaa",
            "&#97;&#x61;aaaaaaaa",
            "&quot;&amp;aaaaaaaa",
            "aaaaa<!-- -->aaaaa",
            "<![CDATA[aaaaaaaaa]]>a",
        ] {
            assert_eq!(check(ten.repeat(190_000)), Ok(()), "{}", ten);
            assert_eq!(check(ten.repeat(200_000)), Err(LimitError::TooLarge), "{}", ten);
        }
    }
}
