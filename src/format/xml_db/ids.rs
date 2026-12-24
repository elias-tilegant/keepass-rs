//! An id of its own for everything in a file.

use std::{collections::HashMap, convert::TryInto};

use uuid::Uuid;

/// Gives out ids that nothing in the database has yet.
///
/// A file can hold two entries or two groups with the same id, after a copy that went wrong or
/// because somebody wrote it like that. KeePass gives all but the first of them a new one. So does
/// this, but the new id is made from the old one: the same file gives the same ids each time it is
/// opened. With random ones every merge would take them for new entries.
#[derive(Default)]
pub(crate) struct FreeIds {
    /// How many ids were made from this one so far.
    made: HashMap<Uuid, u64>,
}

impl FreeIds {
    /// `wanted`, or an id made from it if that one is taken.
    pub(crate) fn get(&mut self, wanted: Uuid, taken: impl Fn(Uuid) -> bool) -> Uuid {
        if !taken(wanted) {
            return wanted;
        }
        let made = self.made.entry(wanted).or_default();
        loop {
            *made += 1;
            let hash = crate::crypt::calculate_sha256(&[wanted.as_bytes(), &made.to_le_bytes()]);
            #[allow(clippy::unwrap_used)] // a SHA-256 has 32 bytes
            let id = Uuid::from_bytes(hash[..16].try_into().unwrap());
            if !taken(id) {
                return id;
            }
        }
    }
}
