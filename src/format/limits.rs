//! How much a file may ask for.
//!
//! A few bytes can unpack to gigabytes, and a few letters of XML become a whole entry in memory. So
//! what a file unpacks to is measured before anything is made of it, against the size of the file
//! itself. The same is measured before a file is written: what is saved can be opened again.

use quick_xml::{events::Event, Reader};
use thiserror::Error;

/// How deep groups can stand in each other, the first one not counted. KeePass has the same limit
/// and refuses a file that goes deeper.
pub const MAX_GROUP_DEPTH: usize = 126;

/// How deep entries can stand in each other. A file has no reason for more than an earlier version
/// in an entry, but some have had earlier versions in those too.
const MAX_ENTRY_DEPTH: usize = 20;

/// Why a file is refused although everything in it can be read.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    #[error("Groups or entries stand in each other deeper than a vault can have them")]
    TooDeep,

    #[error("The file unpacks to far more than a file of its size can hold")]
    TooLarge,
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

/// What a file of a certain size may hold.
///
/// Nothing real gets near these numbers. Every id is 16 bytes that no compression makes smaller, so
/// a file cannot hold more entries and groups than a sixteenth of its size, but for copies.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// Bytes after unpacking.
    pub(crate) bytes: usize,
    /// Entries, their earlier versions, groups, icons and attachments.
    pub(crate) objects: usize,
    /// Elements of the XML of any kind.
    elements: usize,
}

impl Limits {
    /// The limits for this many bytes, counted before they are unpacked.
    pub(crate) fn for_size(size: usize) -> Self {
        // Text packs to a tenth, seldom to less. What is unpacked is there several times while a
        // file is read, and once more for each copy of the database.
        let more = size.saturating_mul(15).saturating_add(64 * 1024 * 1024);
        Limits {
            bytes: size.saturating_add(more.min(1024 * 1024 * 1024)),
            objects: (size / 16).saturating_add(50_000),
            elements: size.saturating_add(2_000_000),
        }
    }

    /// Go through the XML once without making anything of it.
    ///
    /// XML that is damaged passes: the code that reads it afterwards says what is wrong with it and
    /// comes no further than this.
    pub(crate) fn check_xml(&self, xml: &[u8]) -> Result<(), LimitError> {
        let mut reader = Reader::from_reader(xml);
        // How many elements are open where the reader is.
        let (mut open, mut open_groups, mut open_entries) = (0_usize, 0_usize, 0_usize);
        let (mut objects, mut elements) = (0, 0);
        let mut in_tags = false;
        let is_object = |name: &[u8]| matches!(name, b"Group" | b"Entry" | b"Icon" | b"Binary");
        loop {
            match reader.read_event() {
                Ok(Event::Start(element)) => {
                    let name = element.name();
                    open += 1;
                    match name.as_ref() {
                        b"Group" => open_groups += 1,
                        b"Entry" => open_entries += 1,
                        _ => {}
                    }
                    elements += 1;
                    objects += usize::from(is_object(name.as_ref()));
                    in_tags = name.as_ref() == b"Tags";
                }
                Ok(Event::Empty(element)) => {
                    elements += 1;
                    objects += usize::from(is_object(element.name().as_ref()));
                }
                Ok(Event::End(element)) => {
                    open = open.saturating_sub(1);
                    match element.name().as_ref() {
                        b"Group" => open_groups = open_groups.saturating_sub(1),
                        b"Entry" => open_entries = open_entries.saturating_sub(1),
                        _ => {}
                    }
                    in_tags = false;
                    // What comes after the document is not read. It can be the padding of a cipher.
                    if open == 0 {
                        return Ok(());
                    }
                }
                // Every tag becomes a text of its own.
                Ok(Event::Text(text)) if in_tags => {
                    elements += text.iter().filter(|byte| **byte == b',').count();
                }
                Ok(Event::CData(text)) if in_tags => {
                    elements += text.iter().filter(|byte| **byte == b',').count();
                }
                Ok(Event::GeneralRef(_)) if in_tags => elements += 1,
                Ok(Event::Eof) | Err(_) => return Ok(()),
                Ok(_) => {}
            }
            // The first group is not counted. An entry has its earlier versions in it, and what
            // those have in them is not read.
            if open_groups > 1 + MAX_GROUP_DEPTH || open_entries > MAX_ENTRY_DEPTH {
                return Err(LimitError::TooDeep);
            }
            if objects > self.objects || elements > self.elements {
                return Err(LimitError::TooLarge);
            }
        }
    }
}
