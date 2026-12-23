#[cfg(feature = "_merge")]
use std::collections::HashMap;
use std::{
    collections::HashSet,
    ops::{Deref, DerefMut},
};

use crate::{
    db::{Entry, EntryId, EntryMut, EntryRef, Value},
    Database,
};

/// Identifier for an [Attachment]
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct AttachmentId(usize);

impl AttachmentId {
    pub(crate) fn new(id: usize) -> Self {
        AttachmentId(id)
    }

    pub fn id(&self) -> usize {
        self.0
    }

    pub(crate) fn next_free(database: &Database) -> Self {
        let mut id = 0;
        while database.attachments.contains_key(&AttachmentId(id)) {
            id += 1;
        }
        AttachmentId(id)
    }
}

impl std::fmt::Display for AttachmentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Attachment for an entry.
///
/// Both header attachments (KDBX4-style) and XML attachments (KDBX3-style) will be converted to
/// this format when parsing.
///
/// Which entries refer to it is not kept here: the attachment maps of the entries and of their
/// earlier versions say so, and nothing else does.
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Attachment {
    pub(crate) id: AttachmentId,

    /// The binary data of the attachment.
    pub data: Value<Vec<u8>>,
}

impl Attachment {
    pub fn id(&self) -> AttachmentId {
        self.id
    }

    /// What makes two attachments equal, to look one up by.
    #[cfg(feature = "_merge")]
    pub(crate) fn contents(&self) -> (bool, &[u8]) {
        (self.data.is_protected(), self.data.get())
    }
}

impl Deref for Attachment {
    type Target = Value<Vec<u8>>;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for Attachment {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// The versions of an entry that hold an attachment under any name: `None` for the entry as it is
/// now, the place in the history for an earlier version.
fn versions_with(entry: &Entry, id: AttachmentId) -> impl Iterator<Item = Option<usize>> + '_ {
    let earlier = entry.history.iter().flat_map(|history| history.entries.iter());
    std::iter::once((None, entry))
        .chain(earlier.enumerate().map(|(at, version)| (Some(at), version)))
        .filter(move |(_, version)| version.attachments.values().any(|held| *held == id))
        .map(|(at, _)| at)
}

impl Database {
    fn references_to(
        &self,
        id: AttachmentId,
        include_historical: bool,
    ) -> impl Iterator<Item = (EntryId, Option<usize>)> + '_ {
        self.entries
            .iter()
            .flat_map(move |(&entry_id, entry)| versions_with(entry, id).map(move |at| (entry_id, at)))
            .filter(move |(_, at)| include_historical || at.is_none())
    }

    /// The attachments that an entry or an earlier version of one refers to, from the lowest
    /// number to the highest.
    pub(crate) fn attachments_in_use(&self) -> Vec<AttachmentId> {
        let mut in_use: HashSet<AttachmentId> = HashSet::new();
        for entry in self.entries.values() {
            in_use.extend(entry.attachments.values());
            for version in entry.history.iter().flat_map(|history| &history.entries) {
                in_use.extend(version.attachments.values());
            }
        }
        let mut in_use: Vec<AttachmentId> = in_use
            .into_iter()
            .filter(|id| self.attachments.contains_key(id))
            .collect();
        in_use.sort_unstable_by_key(AttachmentId::id);
        in_use
    }

    /// Drop the attachments nobody refers to any more.
    pub(crate) fn drop_unused_attachments(&mut self) {
        if self.attachments.is_empty() {
            return;
        }
        let in_use: HashSet<AttachmentId> = self.attachments_in_use().into_iter().collect();
        self.attachments.retain(|id, _| in_use.contains(id));
    }

    /// Let everyone who refers to one of several equal attachments refer to the first of them.
    /// Other programs write equal contents once, so two databases can only agree on a number when
    /// the contents have one each.
    ///
    /// [Database::merge] begins with this. Call it before, if you hold on to entries or histories
    /// of the database across the merge: their numbers may be gone after it.
    #[cfg(feature = "_merge")]
    pub fn share_equal_attachments(&mut self) {
        let mut ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        ids.sort_unstable_by_key(AttachmentId::id);
        let mut first_with: HashMap<(bool, &[u8]), AttachmentId> = HashMap::new();
        let mut shared: HashMap<AttachmentId, AttachmentId> = HashMap::new();
        for id in ids {
            let first = *first_with.entry(self.attachments[&id].contents()).or_insert(id);
            if first != id {
                shared.insert(id, first);
            }
        }
        if shared.is_empty() {
            return;
        }
        for entry in self.entries.values_mut() {
            let earlier = entry.history.iter_mut().flat_map(|history| &mut history.entries);
            for id in earlier
                .flat_map(|version| version.attachments.values_mut())
                .chain(entry.attachments.values_mut())
            {
                *id = shared.get(id).copied().unwrap_or(*id);
            }
        }
        self.attachments.retain(|id, _| !shared.contains_key(id));
    }
}

/// An immutable reference to an [Attachment]. Implements [Deref] to [&Attachment][Attachment]
pub struct AttachmentRef<'a> {
    database: &'a Database,
    id: AttachmentId,
}

impl AttachmentRef<'_> {
    pub(crate) fn new(database: &Database, id: AttachmentId) -> AttachmentRef<'_> {
        AttachmentRef { database, id }
    }

    pub fn database(&self) -> &Database {
        self.database
    }

    /// Get an iterator over the entries that reference this attachment.
    ///
    /// If `include_historical` is false, only returns entries that currently reference this
    /// attachment. If `include_historical` is true, also returns old versions of entries that
    /// reference this attachment, even if they have been modified to no longer reference it.
    pub fn entries(&self, include_historical: bool) -> impl Iterator<Item = EntryRef<'_>> {
        self.database
            .references_to(self.id, include_historical)
            .map(move |(id, history_index)| EntryRef::new_historical(self.database, id, history_index))
    }
}

impl Deref for AttachmentRef<'_> {
    type Target = Attachment;

    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: AttachmentRef should only be created with valid AttachmentIds
        self.database
            .attachments
            .get(&self.id)
            .expect("AttachmentRef points to non-existent attachment")
    }
}

/// A mutable reference to an [Attachment]. Implements [DerefMut] to [&mut Attachment][Attachment]
pub struct AttachmentMut<'a> {
    database: &'a mut Database,
    id: AttachmentId,
}

impl AttachmentMut<'_> {
    pub(crate) fn new(database: &mut Database, id: AttachmentId) -> AttachmentMut<'_> {
        AttachmentMut { database, id }
    }

    /// Get an immutable reference to this attachment.
    pub fn as_ref(&self) -> AttachmentRef<'_> {
        AttachmentRef {
            database: self.database,
            id: self.id,
        }
    }

    /// Edit this attachment with a closure, which is passed a mutable reference to this attachment.
    pub fn edit(&mut self, f: impl FnOnce(&mut AttachmentMut<'_>)) -> &mut Self {
        f(self);
        self
    }

    /// Get a mutable reference to the database that owns this attachment.
    pub fn database_mut(&mut self) -> &mut Database {
        self.database
    }

    /// Get an iterator over the entries that reference this attachment, with mutable access.
    ///
    /// If `include_historical` is false, only returns entries that currently reference this
    /// attachment. If `include_historical` is true, also returns old versions of entries that
    /// reference this attachment, even if they have been modified to no longer reference it.
    pub fn foreach_entry_mut<F>(&mut self, mut f: F, include_historical: bool)
    where
        F: FnMut(EntryMut<'_>),
    {
        let references: Vec<_> = self.database.references_to(self.id, include_historical).collect();
        for (id, history_index) in references {
            f(EntryMut::new_historical(self.database, id, history_index));
        }
    }

    /// Remove this attachment from the database, and all references to it
    pub fn remove(mut self) {
        let id = self.id;

        self.foreach_entry_mut(
            |mut entry| {
                let mut attachments_to_remove = Vec::new();
                for (name, attachment_id) in &entry.attachments {
                    if *attachment_id == id {
                        attachments_to_remove.push(name.clone());
                    }
                }

                for name in attachments_to_remove {
                    entry.attachments.remove(&name);
                }
            },
            true,
        );

        self.database.attachments.remove(&self.id);
    }
}

impl Deref for AttachmentMut<'_> {
    type Target = Attachment;

    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: AttachmentMut should only be created with valid AttachmentIds
        self.database
            .attachments
            .get(&self.id)
            .expect("AttachmentMut points to non-existent attachment")
    }
}

impl DerefMut for AttachmentMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // UNWRAP safety: AttachmentMut should only be created with valid AttachmentIds
        self.database
            .attachments
            .get_mut(&self.id)
            .expect("AttachmentMut points to non-existent attachment")
    }
}
