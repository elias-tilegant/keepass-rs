use std::{
    collections::{HashMap, HashSet},
    ops::Deref,
};

use chrono::NaiveDateTime;
use thiserror::Error;

use crate::{
    db::{
        Attachment, AttachmentId, CustomIcon, CustomIconId, Entry, EntryId, Group, GroupId, History, Icon,
        MoveGroupError, Times,
    },
    Database,
};

#[derive(Debug, Clone)]
pub enum MergeEventType {
    Created,
    Deleted,
    LocationUpdated,
    Updated,
}

#[derive(Debug, Clone)]
pub enum MergeEventTarget {
    Entry(EntryId),
    Group(GroupId),
}

#[derive(Debug, Clone)]
pub struct MergeEvent {
    pub target: MergeEventTarget,
    pub event_type: MergeEventType,
}

/// Errors while merge two databases
#[derive(Error)]
#[derive(Debug)]
pub enum MergeError {
    #[error("Entries with UUID {0} have the same modification time but have diverged.")]
    EntryModificationTimeNotUpdated(EntryId),

    #[error("Groups with UUID {0} have the same modification time but have diverged.")]
    GroupModificationTimeNotUpdated(GroupId),

    #[error("Found history entries with the same timestamp ({0}) for entry {1}.")]
    DuplicateHistoryEntries(NaiveDateTime, EntryId),

    #[error("Attachment {0} is referenced by an entry but missing from the source database.")]
    AttachmentNotFound(AttachmentId),

    #[error("Group {0} has no way up to the root group.")]
    GroupOutsideOfTheTree(GroupId),

    #[error(transparent)]
    MoveGroupError(#[from] MoveGroupError),
}

/// Which database an object came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeSide {
    Destination,
    Source,
}

impl std::fmt::Display for MergeSide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MergeSide::Destination => write!(f, "Destination"),
            MergeSide::Source => write!(f, "Source"),
        }
    }
}

/// Something the merge could not do cleanly, as data rather than prose.
///
/// The `Display` text is what humans read and what this type used to be. A
/// consumer that has to decide whether a merge lost anything cannot make that
/// call by matching on sentences: it breaks the moment a message is reworded,
/// and it breaks silently, in the direction of accepting a lossy merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeWarning {
    /// The root group has nowhere to move to, and never needs to.
    CannotMoveRootGroup {
        group: GroupId,
    },
    /// The destination lacks the group the source moved this one into, so the
    /// move is dropped and the destination location kept.
    CannotMoveGroup {
        group: GroupId,
        into: GroupId,
    },
    /// The destination lacks the parent group for a new entry, so the entry
    /// is dropped.
    CannotAddEntry {
        entry: EntryId,
        parent: GroupId,
    },
    /// The destination lacks the group the source moved this entry into.
    CannotMoveEntry {
        entry: EntryId,
        into: GroupId,
    },
    /// No location-changed timestamp on one side, so the more recent move
    /// cannot be determined and the destination location is kept.
    AmbiguousGroupMove {
        group: GroupId,
    },
    AmbiguousEntryMove {
        entry: EntryId,
    },
    /// A current object has no last-modification timestamp; a substitute is
    /// used, which decides a comparison the file did not.
    MissingGroupTimestamp {
        side: MergeSide,
        group: GroupId,
    },
    MissingEntryTimestamp {
        side: MergeSide,
        entry: EntryId,
    },
    /// A history version has no timestamp. Substituting there is safe: the
    /// two history lists are unioned rather than compared.
    MissingHistoryTimestamp {
        side: MergeSide,
        entry: EntryId,
    },
    /// One side carried no history at all; an empty default is used.
    NoHistory {
        side: MergeSide,
        entry: EntryId,
    },
    /// Two history versions share a timestamp and differ. Both are kept.
    DivergedHistory {
        entry: EntryId,
        at: chrono::NaiveDateTime,
    },
}

impl std::fmt::Display for MergeWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MergeWarning::CannotMoveRootGroup { group } => {
                write!(f, "Cannot move root group {group}")
            }
            MergeWarning::CannotMoveGroup { group, into } => write!(
                f,
                "Cannot move group {group} to group {into} because the group does not exist in the destination database."
            ),
            MergeWarning::CannotAddEntry { entry, parent } => write!(
                f,
                "Cannot add entry {entry} because its parent group {parent} does not exist in the destination database."
            ),
            MergeWarning::CannotMoveEntry { entry, into } => write!(
                f,
                "Cannot move entry {entry} to group {into} because the group does not exist in the destination database."
            ),
            MergeWarning::AmbiguousGroupMove { group } => write!(
                f,
                "Cannot determine which group {group} move is more recent because one of the groups does not have a location changed timestamp."
            ),
            MergeWarning::AmbiguousEntryMove { entry } => write!(
                f,
                "Cannot determine which entry {entry} move is more recent because one of the entries does not have a location changed timestamp."
            ),
            MergeWarning::MissingGroupTimestamp { side, group } => {
                write!(f, "{side} group {group} did not have a last modification timestamp")
            }
            MergeWarning::MissingEntryTimestamp { side, entry } => {
                write!(f, "{side} entry {entry} did not have a last modification timestamp")
            }
            MergeWarning::MissingHistoryTimestamp { side, entry } => write!(
                f,
                "{side} history entry {entry} did not have a last modification timestamp"
            ),
            MergeWarning::NoHistory { side, entry } => {
                write!(f, "{side} entry {entry} had no history.")
            }
            MergeWarning::DivergedHistory { entry, at } => write!(
                f,
                "History entries for {entry} have the same modification timestamp {at} but have diverged."
            ),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct MergeLog {
    pub warnings: Vec<MergeWarning>,
    pub events: Vec<MergeEvent>,
}

impl Database {
    /// Merge a database with another version of the same database, applying the changes to self.
    ///
    /// This function will use the UUIDs to detect what entries and groups are the same.
    pub fn merge(&mut self, other: &Database) -> Result<MergeLog, MergeError> {
        let mut log = MergeLog::default();
        // Both databases can use one CustomIconUUID for two different images:
        // two clients that each added an icon while offline, or a copy
        // restored from a backup. The merge copies icon *references*, so
        // without this the source's entries silently resolve to the
        // destination's image and the source's image is dropped. Give the
        // colliding ids fresh ones on a copy of the source first, so every
        // reference that arrives from there can only point at its own image.
        let deconflicted;
        let source = match deconflict_custom_icons(self, other) {
            Some(rewritten) => {
                deconflicted = rewritten;
                &deconflicted
            }
            None => other,
        };
        // An entry both sides hold unchanged must not look like two versions
        // of one time because the same contents have two numbers here.
        self.share_equal_attachments();
        merge_groups(self, source, &mut log)?;
        adopt_orphan_tombstones(self, source);
        merge_meta(self, source);
        // The merge copies icon *references* from source onto destination
        // objects. Copy the images those references point at before unused
        // ones go, or the destination ends up with
        // CustomIconUUIDs no client can resolve.
        adopt_source_custom_icons(self, source);
        merge_custom_icon_metadata(self, source);
        self.drop_unused_attachments();
        self.prune_unused_custom_icons();

        Ok(log)
    }
}

/// The numbers of the source's attachments in the destination.
///
/// Every entry of the source comes across with all its earlier versions, and most of them hold an
/// attachment both sides have. So its contents are read once for each merge.
struct AttachmentNumbers<'a> {
    source: &'a Database,
    in_dest: HashMap<AttachmentId, AttachmentId>,
    /// What the destination got, by its contents: equal ones can have several numbers in the source.
    added: HashMap<(bool, &'a [u8]), AttachmentId>,
    /// All numbers below are taken.
    next: usize,
}

impl<'a> AttachmentNumbers<'a> {
    fn new(dest: &Database, source: &'a Database) -> Self {
        let held: HashMap<_, _> = dest
            .attachments
            .values()
            .map(|attachment| (attachment.contents(), attachment.id()))
            .collect();
        let in_dest = source
            .attachments
            .values()
            .filter_map(|attachment| Some((attachment.id(), *held.get(&attachment.contents())?)))
            .collect();
        AttachmentNumbers {
            source,
            in_dest,
            added: HashMap::new(),
            next: 0,
        }
    }

    /// The number of an attachment in the destination, which gets the contents if it has none
    /// like them.
    fn translate(&mut self, dest: &mut Database, id: AttachmentId) -> Result<AttachmentId, MergeError> {
        let attachment = self.source.attachments.get(&id);
        let attachment = attachment.ok_or(MergeError::AttachmentNotFound(id))?;
        // One the destination had can be gone by now, with the last entry that held it.
        if let Some(known) = self.in_dest.get(&id) {
            if dest.attachments.contains_key(known) {
                return Ok(*known);
            }
        }
        let added = self.added.get(&attachment.contents()).copied();
        let number = match added.filter(|added| dest.attachments.contains_key(added)) {
            Some(added) => added,
            None => {
                while dest.attachments.contains_key(&AttachmentId::new(self.next)) {
                    self.next += 1;
                }
                let id = AttachmentId::new(self.next);
                let data = attachment.data.clone();
                dest.attachments.insert(id, Attachment { id, data });
                self.added.insert(attachment.contents(), id);
                id
            }
        };
        self.in_dest.insert(id, number);
        Ok(number)
    }

    /// Clone an entry of the source with its earlier versions, all of them with the numbers of
    /// the destination.
    fn import(&mut self, dest: &mut Database, source: &Entry) -> Result<Entry, MergeError> {
        let mut imported = source.clone();
        let earlier = imported
            .history
            .iter_mut()
            .flat_map(|history| &mut history.entries);
        for id in earlier
            .flat_map(|version| version.attachments.values_mut())
            .chain(imported.attachments.values_mut())
        {
            *id = self.translate(dest, *id)?;
        }
        Ok(imported)
    }
}

/// Copy every custom icon the merged destination now references but does not
/// own. Icon references travel with entries and groups during a merge, while
/// the images live in a database-local table, so without this step a merged
/// vault renders default icons and loses the images on the next save.
///
/// The source UUID is kept whenever it is free, so two databases of the same
/// lineage converge on one icon table instead of minting a fresh id on every
/// merge. Equal images are shared. Ids the two sides use for different images
/// no longer reach here: [`deconflict_custom_icons`] has already renamed them
/// on the source side, before any reference was copied.
fn adopt_source_custom_icons(dest_db: &mut Database, source_db: &Database) {
    let mut translations: HashMap<CustomIconId, Option<CustomIconId>> = HashMap::new();
    let mut by_data: HashMap<&[u8], CustomIconId> = dest_db
        .custom_icons
        .values()
        .map(|icon| (icon.data.as_slice(), icon.id))
        .collect();
    let mut added = Vec::new();
    for id in referenced_custom_icons(dest_db) {
        if dest_db.custom_icons.contains_key(&id) {
            continue;
        }
        let translated = source_db.custom_icons.get(&id).map(|source_icon| {
            *by_data.entry(&source_icon.data).or_insert_with(|| {
                // Keep the source uuid: it is free here by construction (the
                // caller only asks about ids the destination lacks), and
                // reusing it is what lets two copies of the same vault
                // converge on one icon table instead of minting a fresh id on
                // every merge.
                added.push(CustomIcon {
                    id,
                    entries: HashSet::new(),
                    groups: HashSet::new(),
                    data: source_icon.data.clone(),
                    name: source_icon.name.clone(),
                    last_modification_time: source_icon.last_modification_time,
                });
                id
            })
        });
        translations.insert(id, translated);
    }
    dest_db
        .custom_icons
        .extend(added.into_iter().map(|icon| (icon.id, icon)));
    if translations.is_empty() {
        return;
    }

    // `None` means the source referenced an image it does not carry either.
    // Dropping the reference is the only lossless outcome: a dangling
    // CustomIconUUID is not readable by any client.
    let retarget = |icon: &mut Option<Icon>| {
        if let Some(Icon::Custom(id)) = icon {
            if let Some(translated) = translations.get(id) {
                *icon = translated.map(Icon::Custom);
            }
        }
    };
    for entry in dest_db.entries.values_mut() {
        retarget(&mut entry.icon);
        if let Some(history) = entry.history.as_mut() {
            for historical in &mut history.entries {
                retarget(&mut historical.icon);
            }
        }
    }
    for group in dest_db.groups.values_mut() {
        retarget(&mut group.icon);
    }
}

/// Take the tombstones of objects neither database still holds.
///
/// The loops above copy a tombstone only while the destination still contains
/// the object it deletes, which is what turns a remote deletion into a local
/// one. A deletion both sides have already applied has no object left to
/// find, so its record was dropped, and a third copy that still holds the
/// object could then resurrect it on its next sync. A tombstone is the only
/// evidence that a deletion happened at all.
///
/// What the destination still holds has outlived its deletion: the loops above
/// already decided that case. So it has no tombstone afterwards, on either
/// side, or two copies of the same content would differ in it for good.
fn adopt_orphan_tombstones(dest_db: &mut Database, source_db: &Database) {
    let Database {
        entries,
        groups,
        deleted_objects,
        ..
    } = dest_db;
    let still_present = |uuid: &uuid::Uuid| {
        entries.contains_key(&EntryId::from_uuid(*uuid)) || groups.contains_key(&GroupId::from_uuid(*uuid))
    };
    deleted_objects.retain(|uuid, _| !still_present(uuid));
    for (&uuid, &deletion_time) in &source_db.deleted_objects {
        if still_present(&uuid) {
            continue;
        }
        match deleted_objects.get(&uuid) {
            // Keep the later record: the same object can be deleted, restored
            // elsewhere and deleted again.
            Some(&existing) if existing >= deletion_time => {}
            _ => {
                deleted_objects.insert(uuid, deletion_time);
            }
        }
    }
}

/// Merge database-level settings, field by field, by their own change times.
///
/// Nothing merged these at all: the destination's `Meta` survived every merge
/// untouched, so a rename of the database, a changed recycle-bin setting or a
/// changed history limit made on another machine was dropped the moment the
/// two copies met, and the local values were then uploaded over them.
///
/// KDBX records a change time beside each of these for exactly this purpose.
/// Where a field has its own, it decides that field; the rest follow
/// `SettingsChanged`, which is what KeePass bumps when they are edited.
fn merge_meta(dest_db: &mut Database, source_db: &Database) {
    let dest = &mut dest_db.meta;
    let source = &source_db.meta;

    // Strictly newer, so a tie keeps the destination. A tie is not evidence,
    // and keeping the target is what the rest of this merge does with one.
    fn source_is_newer(dest: Option<NaiveDateTime>, source: Option<NaiveDateTime>) -> bool {
        match (dest, source) {
            (Some(dest), Some(source)) => source > dest,
            // Only one side dates its change, so that side is the one that
            // recorded making it.
            (None, Some(_)) => true,
            _ => false,
        }
    }

    // `SettingsChanged` decides the fields KDBX gives no change time of their
    // own, and only those. An absent per-field time means unknown, while
    // `SettingsChanged` moves whenever anything in the block changes, so
    // borrowing it there would hand a value over on the strength of an
    // unrelated edit.
    let settings_block_is_theirs = source_is_newer(dest.settings_changed, source.settings_changed);

    if source_is_newer(dest.database_name_changed, source.database_name_changed) {
        dest.database_name = source.database_name.clone();
        dest.database_name_changed = source.database_name_changed;
    }
    if source_is_newer(
        dest.database_description_changed,
        source.database_description_changed,
    ) {
        dest.database_description = source.database_description.clone();
        dest.database_description_changed = source.database_description_changed;
    }
    if source_is_newer(dest.default_username_changed, source.default_username_changed) {
        dest.default_username = source.default_username.clone();
        dest.default_username_changed = source.default_username_changed;
    }
    if source_is_newer(dest.recyclebin_changed, source.recyclebin_changed) {
        dest.recyclebin_enabled = source.recyclebin_enabled;
        dest.recyclebin_uuid = source.recyclebin_uuid;
        dest.recyclebin_changed = source.recyclebin_changed;
    }
    if source_is_newer(
        dest.entry_templates_group_changed,
        source.entry_templates_group_changed,
    ) {
        dest.entry_templates_group = source.entry_templates_group;
        dest.entry_templates_group_changed = source.entry_templates_group_changed;
    }
    if settings_block_is_theirs {
        dest.color = source.color.clone();
        dest.maintenance_history_days = source.maintenance_history_days;
        dest.memory_protection = source.memory_protection.clone();
        dest.history_max_items = source.history_max_items;
        dest.history_max_size = source.history_max_size;
        dest.master_key_change_rec = source.master_key_change_rec;
        dest.master_key_change_force = source.master_key_change_force;
        dest.settings_changed = source.settings_changed;
    }
    // Custom data is per key, and each item carries its own modification
    // time, so each is decided on its own. A destination-wins union dropped
    // every remote edit to a key that already existed here.
    //
    // Deletions cannot be carried: KDBX records no tombstone for a custom
    // data item, so a key the other side removed is indistinguishable from
    // one it never had, and keeping it is the only non-destructive choice.
    for (key, item) in &source.custom_data {
        let ours = dest.custom_data.get(key);
        let take_theirs = match ours {
            None => true,
            // Undated on both sides is unknown, not theirs: this copy may
            // have set the value, and there is nothing here to say otherwise.
            Some(ours) => match (ours.last_modification_time, item.last_modification_time) {
                (None, None) => false,
                (ours, theirs) => source_is_newer(ours, theirs),
            },
        };
        if take_theirs {
            dest.custom_data.insert(key.clone(), item.clone());
        }
    }
    // `master_key_changed` is deliberately untouched. It describes the key
    // this file is encrypted with, and the two copies share one.
}

/// Give the source's custom icons fresh ids wherever the destination already
/// uses that id for a different image, and retarget every reference in the
/// source to match: current entries, entry history versions, and groups.
///
/// Returns a rewritten copy of the source, or `None` when nothing collides,
/// which is the ordinary case and the reason this does not clone every time.
///
/// This has to happen before `merge_groups`, not after: once references from
/// both sides sit in one database there is no way left to tell which of them
/// meant which image.
fn deconflict_custom_icons(dest_db: &Database, source_db: &Database) -> Option<Database> {
    let mut translations: HashMap<CustomIconId, CustomIconId> = HashMap::new();
    let mut taken = HashSet::new();
    for (id, source_icon) in &source_db.custom_icons {
        let collides = dest_db
            .custom_icons
            .get(id)
            .is_some_and(|dest_icon| dest_icon.data != source_icon.data);
        if !collides {
            continue;
        }
        let mut fresh = CustomIconId::new();
        // Free in both tables and not already handed to an earlier collision
        // in this same pass.
        while dest_db.custom_icons.contains_key(&fresh)
            || source_db.custom_icons.contains_key(&fresh)
            || !taken.insert(fresh)
        {
            fresh = CustomIconId::new();
        }
        translations.insert(*id, fresh);
    }
    if translations.is_empty() {
        return None;
    }

    let mut rewritten = source_db.clone();
    let retarget = |icon: &mut Option<Icon>| {
        if let Some(Icon::Custom(id)) = icon {
            if let Some(fresh) = translations.get(id) {
                *icon = Some(Icon::Custom(*fresh));
            }
        }
    };
    for entry in rewritten.entries.values_mut() {
        retarget(&mut entry.icon);
        if let Some(history) = entry.history.as_mut() {
            for historical in &mut history.entries {
                retarget(&mut historical.icon);
            }
        }
    }
    for group in rewritten.groups.values_mut() {
        retarget(&mut group.icon);
    }
    for (old_id, fresh) in &translations {
        if let Some(mut icon) = rewritten.custom_icons.remove(old_id) {
            icon.id = *fresh;
            rewritten.custom_icons.insert(*fresh, icon);
        }
    }
    Some(rewritten)
}

/// Carry an icon's name and modification time from the side that changed them
/// last.
///
/// Deconfliction and adoption both key on the image bytes, and rightly so:
/// the bytes are what decide whether two ids mean the same picture. But KDBX
/// 4.1 stores a name and a modification time beside each image, and neither
/// was merged at all, so renaming an icon on one machine was reverted by the
/// other's next upload without anything being said.
///
/// Only ids both sides hold for the same image are considered. A different
/// image under the same id is a different icon, which the deconfliction pass
/// has already separated.
fn merge_custom_icon_metadata(dest_db: &mut Database, source_db: &Database) {
    // Only icons something in the source actually points at. An orphan there
    // is about to be pruned, and letting one rename a live image here handed
    // a picture the name of a discarded one.
    let referenced = referenced_custom_icons(source_db);
    for (id, source_icon) in source_db
        .custom_icons
        .iter()
        .filter(|(id, _)| referenced.contains(id))
    {
        // By id when it holds this image, otherwise by the image itself:
        // adoption shares an image the destination already has under another
        // id, and matching on the id alone then skipped the newer name that
        // arrived with it.
        let target = dest_db
            .custom_icons
            .get(id)
            .filter(|ours| ours.data == source_icon.data)
            .or_else(|| {
                dest_db
                    .custom_icons
                    .values()
                    .find(|ours| ours.data == source_icon.data)
            })
            .map(|ours| ours.id);
        let Some(dest_icon) = target.and_then(|target| dest_db.custom_icons.get_mut(&target)) else {
            continue;
        };
        // Strictly newer, so a tie keeps the destination, the same way the
        // rest of this merge treats one.
        let source_is_newer = match (
            dest_icon.last_modification_time,
            source_icon.last_modification_time,
        ) {
            (Some(dest), Some(source)) => source > dest,
            (None, Some(_)) => true,
            _ => false,
        };
        if source_is_newer {
            dest_icon.name = source_icon.name.clone();
            dest_icon.last_modification_time = source_icon.last_modification_time;
        }
    }
}

/// Every custom icon id an entry, an entry's history, or a group points at.
fn referenced_custom_icons(db: &Database) -> HashSet<CustomIconId> {
    let mut referenced = HashSet::new();
    let mut note = |icon: &Option<Icon>| {
        if let Some(Icon::Custom(id)) = icon {
            referenced.insert(*id);
        }
    };
    for entry in db.entries.values() {
        note(&entry.icon);
        if let Some(history) = &entry.history {
            for historical in &history.entries {
                note(&historical.icon);
            }
        }
    }
    for group in db.groups.values() {
        note(&group.icon);
    }
    referenced
}

/// The entries and groups only `holder` has, because `other` has deleted them for good after they
/// were changed or moved last.
///
/// Who moves a group moves what is in it, and nothing in there gets a new time. So a move that the
/// group outlives its deletion by counts for all below it, down to the next group that was deleted
/// after that: taken out of the recycle bin, a group keeps its entries although another device has
/// emptied the bin before. Below a group `other` still has, what is missing there was deleted on
/// its own, and stays deleted. A new name for a group says nothing about its entries.
///
/// A deletion without a time says less than a change with one, whichever side it comes from.
fn deleted_by(other: &Database, holder: &Database) -> HashSet<uuid::Uuid> {
    let is_gone = |id: uuid::Uuid, touched: Option<NaiveDateTime>| {
        let deleted = other.deleted_objects.get(&id);
        deleted.is_some_and(|deleted| match (deleted, touched) {
            (Some(deleted), Some(touched)) => *deleted >= touched,
            (None, Some(_)) => false,
            (_, None) => true,
        })
    };
    let is_missing = |id: &GroupId| !other.groups.contains_key(id);
    // From above, the last move that counts for what is in each group `other` does not have.
    let mut moved: HashMap<GroupId, Option<NaiveDateTime>> = HashMap::new();
    let mut next: Vec<(GroupId, Option<NaiveDateTime>)> = holder
        .groups
        .values()
        .filter(|group| is_missing(&group.id) && !group.parent.is_some_and(|parent| is_missing(&parent)))
        .map(|group| (group.id, None))
        .collect();
    while let Some((id, above)) = next.pop() {
        // Once each, also where a group is listed below itself.
        if let Some(group) = holder.groups.get(&id).filter(|_| !moved.contains_key(&id)) {
            let latest = group.times.location_changed.max(above);
            let latest = latest.filter(|_| !is_gone(id.uuid(), latest));
            moved.insert(id, latest);
            let below = group.groups.iter().filter(|id| is_missing(id));
            next.extend(below.map(|id| (*id, latest)));
        }
    }

    let holds = |id: uuid::Uuid, times: &Times, parent: Option<GroupId>| {
        let along = parent.and_then(|parent| moved.get(&parent).copied()).flatten();
        is_gone(id, times.last_modification.max(times.location_changed).max(along))
    };
    let groups = holder.groups.values().filter(|group| {
        !other.groups.contains_key(&group.id) && holds(group.id.uuid(), &group.times, group.parent)
    });
    let entries = holder.entries.values().filter(|entry| {
        !other.entries.contains_key(&entry.id) && holds(entry.id.uuid(), &entry.times, Some(entry.parent))
    });
    groups
        .map(|group| group.id.uuid())
        .chain(entries.map(|entry| entry.id.uuid()))
        .collect()
}

/// Whether the move in the source is the later one. `None` if one has no time or both have the same.
fn source_moved_later(dest: Option<NaiveDateTime>, source: Option<NaiveDateTime>) -> Option<bool> {
    let (dest, source) = dest.zip(source)?;
    (dest != source).then_some(source > dest)
}

/// What one side holds and the other one has deleted for good.
struct Deletions {
    /// Held by the destination, deleted in the source.
    in_source: HashSet<uuid::Uuid>,
    /// Held by the source, deleted in the destination.
    in_dest: HashSet<uuid::Uuid>,
}

impl Deletions {
    /// Whether the source's place for something is the later one. `None` if nothing tells.
    ///
    /// The later move decides. Where the times do not, because one is missing or both are the
    /// same, the place outside of a deleted group does: it is the same one for both sides.
    fn source_place_wins(
        &self,
        (dest, dest_moved): (Option<GroupId>, Option<NaiveDateTime>),
        (source, source_moved): (Option<GroupId>, Option<NaiveDateTime>),
    ) -> Option<bool> {
        let later = source_moved_later(dest_moved, source_moved);
        if later.is_some() {
            return later;
        }
        let dest_goes = dest.is_some_and(|id| self.in_source.contains(&id.uuid()));
        let source_goes = source.is_some_and(|id| self.in_dest.contains(&id.uuid()));
        (dest_goes != source_goes).then_some(dest_goes)
    }

    /// For each group that stands in another place in the source, whether it moves there. `None` if
    /// nothing tells, and it stays.
    ///
    /// The places of the two sides can make a circle together. If the times tell each of them, two
    /// devices have moved one group into the other, and that is refused. Otherwise nobody needs to
    /// have done that: what was to move without a time stays then, or, where all of them have one,
    /// what was to move below a group whose own place nothing tells.
    fn group_moves(
        &self,
        dest_db: &Database,
        source_db: &Database,
    ) -> Result<HashMap<GroupId, Option<bool>>, MoveGroupError> {
        let mut moves = HashMap::new();
        let mut told_by_time = HashSet::new();
        for (&id, source) in &source_db.groups {
            let Some(dest) = dest_db
                .groups
                .get(&id)
                .filter(|dest| dest.parent != source.parent)
            else {
                continue;
            };
            let [dest_moved, source_moved] = [dest, source].map(|group| group.times.location_changed);
            let wins = self.source_place_wins((dest.parent, dest_moved), (source.parent, source_moved));
            moves.insert(id, wins);
            if source_moved_later(dest_moved, source_moved).is_some() {
                told_by_time.insert(id);
            }
        }
        loop {
            let place = |id: GroupId| {
                let moves = moves.get(&id) == Some(&Some(true));
                let groups = if moves { &source_db.groups } else { &dest_db.groups };
                groups.get(&id).and_then(|group| group.parent)
            };
            let circle_from = |id: GroupId| {
                let mut way = vec![id];
                while let Some(above) = place(*way.last()?) {
                    if above == id {
                        return Some(way);
                    }
                    if way.contains(&above) {
                        return None;
                    }
                    way.push(above);
                }
                None
            };
            let mut moving = moves.iter().filter(|(_, wins)| **wins == Some(true));
            let Some(mut circle) = moving.find_map(|(id, _)| circle_from(*id)) else {
                return Ok(moves);
            };
            circle.retain(|id| moves.contains_key(id));
            if circle.iter().all(|id| told_by_time.contains(id)) {
                return Err(MoveGroupError::WouldCreateCycle);
            }
            circle.retain(|id| moves[id] == Some(true));
            let all_have_a_time = circle.iter().all(|id| told_by_time.contains(id));
            for id in circle {
                if all_have_a_time || !told_by_time.contains(&id) {
                    moves.insert(id, None);
                    told_by_time.remove(&id);
                }
            }
        }
    }
}

/// Merge groups from `source` into `dest`, appending to a log of the merge process.
///
/// Who deletes a group for good cannot know what the other side has put into it, and what they
/// have moved out of it before is still in there on the other side. So the groups one side has
/// deleted are there until everything stands where it belongs, and go only if nothing is left in
/// them then.
///
/// NOTE: this function will also call `merge_entries` to handle entries within the groups.
fn merge_groups(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) -> Result<(), MergeError> {
    let dest_groups = dest_db.groups.keys().cloned().collect::<HashSet<_>>();
    let source_groups = source_db.groups.keys().cloned().collect::<HashSet<_>>();
    let deletions = Deletions {
        in_source: deleted_by(source_db, dest_db),
        in_dest: deleted_by(dest_db, source_db),
    };

    // Handle groups that exist only in source.
    let mut groups_to_add: HashSet<_> = source_groups.difference(&dest_groups).copied().collect();

    // actually add groups from groups_to_add. Use a stack to ensure that parent groups are added as needed
    let mut add_stack = Vec::new();
    loop {
        // refill the stack if it's empty
        if add_stack.is_empty() {
            if let Some(&next) = groups_to_add.iter().next() {
                // refill the stack with an arbitrary group to re-add
                add_stack.push(next);
                groups_to_add.remove(&next);
            } else {
                // no more groups to re-add
                break;
            }
        }

        // get the current group from the stack
        #[allow(clippy::expect_used)] // stack is guaranteed to be non-empty
        let &id = add_stack.last().expect("non-empty queue");

        // get the desired parent of the group to be re-added
        #[allow(clippy::expect_used)] // id is guaranteed to exist in source
        let source = source_db.group(id).expect("source group exists");

        let parent_id = source.parent.ok_or(MergeError::GroupOutsideOfTheTree(id))?;

        // does the parent exist in dest?
        if let Some(mut parent) = dest_db.group_mut(parent_id) {
            // yes - re-add the group
            let mut dest_group = parent.add_group_with_id(id);
            dest_group.times = source.times.clone();
            dest_group.name = source.name.clone();
            dest_group.notes = source.notes.clone();
            dest_group.icon = source.icon.clone();
            dest_group.custom_data = source.custom_data.clone();
            dest_group.is_expanded = source.is_expanded;
            dest_group.default_autotype_sequence = source.default_autotype_sequence.clone();
            dest_group.enable_autotype = source.enable_autotype;
            dest_group.enable_searching = source.enable_searching;
            dest_group.last_top_visible_entry = source.last_top_visible_entry;
            dest_group.previous_parent_group = source.previous_parent_group;
            dest_group.tags = source.tags.clone();

            if !deletions.in_dest.contains(&id.uuid()) {
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Group(id),
                    event_type: MergeEventType::Created,
                });
            }

            // success - remove the current item from the stack (it was already removed from the set)
            add_stack.pop();
        } else {
            // the parent does not exist yet - it doesn't need to be handled later, since we will
            // deal with it now. If it is not left to be handled, it is one of those on the stack or
            // in neither database.
            if !groups_to_add.remove(&parent_id) {
                return Err(MergeError::GroupOutsideOfTheTree(id));
            }

            // add it to the stack to be re-added first
            add_stack.push(parent_id);
        }
    }

    // perform the entry merges now that all groups an entry can stand in are there
    merge_entries(dest_db, source_db, &deletions, log)?;

    let groups_now = dest_db.groups.keys().cloned().collect::<HashSet<_>>();

    // Handle groups that exist in both source and destination.
    let places = deletions.group_moves(dest_db, source_db)?;
    let mut moves = Vec::new();
    let root_id = dest_db.root().id();
    for &id in dest_groups.intersection(&source_groups) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let mut dest = dest_db.group_mut(id).unwrap();

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source = source_db.group(id).unwrap();

        let dest_parent_id = dest.as_ref().parent().map(|p| p.id());
        let source_parent_id = source.parent().map(|p| p.id());

        // was the group moved?
        if dest_parent_id != source_parent_id {
            // Strictly newer, either way. A tie is not evidence, and keeping
            // the destination on one silently discarded a move the other side
            // made in the same second, so it is reported like a missing
            // timestamp rather than decided here.
            if let Some(source_wins) = places.get(&id).copied().flatten() {
                if source_wins {
                    // try to move the destination group to the new location.

                    let Some(parent_id) = source.parent().map(|p| p.id()) else {
                        log.warnings.push(MergeWarning::CannotMoveRootGroup { group: id });
                        continue;
                    };

                    if !groups_now.contains(&parent_id) {
                        log.warnings.push(MergeWarning::CannotMoveGroup {
                            group: id,
                            into: parent_id,
                        });
                        continue;
                    };

                    // to avoid creating cycles in situations where two groups swap their parent-child
                    // relationship, move all groups to root first and then to their final destination
                    moves.push((id, parent_id));
                    dest.move_to(root_id)?;
                    dest.times.location_changed = source.times.location_changed;

                    log.events.push(MergeEvent {
                        target: MergeEventTarget::Group(id),
                        event_type: MergeEventType::LocationUpdated,
                    });
                }
            } else {
                log.warnings.push(MergeWarning::AmbiguousGroupMove { group: id });
            }
        }

        let dest_last_modification = dest.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(MergeWarning::MissingGroupTimestamp {
                side: MergeSide::Destination,
                group: id,
            });
            Times::now()
        });

        let source_last_modification = source.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(MergeWarning::MissingGroupTimestamp {
                side: MergeSide::Source,
                group: id,
            });
            Times::epoch()
        });

        if dest_last_modification == source_last_modification {
            // Each side's icon reference resolves against its own database.
            let dest_ref = dest.as_ref();
            if have_groups_diverged(&dest_ref, dest_ref.database(), &source, source_db) {
                // This should never happen.
                //
                // A group was updated without updating the last modification timestamp.
                return Err(MergeError::GroupModificationTimeNotUpdated(id));
            }
            continue;
        }

        if dest_last_modification > source_last_modification {
            // The destination group is more recent than the source group. Nothing to do.
            continue;
        }

        // The source group is more recent than the destination group. Update dest with source.
        dest.name = source.name.clone();
        dest.notes = source.notes.clone();
        dest.icon = source.icon.clone();
        dest.custom_data = source.custom_data.clone();
        dest.times.last_modification = source.times.last_modification.or(dest.times.last_modification);
        dest.is_expanded = source.is_expanded;
        dest.default_autotype_sequence = source.default_autotype_sequence.clone();
        dest.enable_autotype = source.enable_autotype;
        dest.enable_searching = source.enable_searching;
        dest.last_top_visible_entry = source.last_top_visible_entry;
        // Tags and expiry are user-authored and were missing from this list,
        // so the winning side's fields landed while they were dropped.
        dest.tags = source.tags.clone();
        dest.times.expiry = source.times.expiry;
        dest.times.expires = source.times.expires;
        // Where a restore would put this group back. Omitting it meant a
        // newer side's move to the recycle bin lost its way home.
        dest.previous_parent_group = source.previous_parent_group;

        log.events.push(MergeEvent {
            target: MergeEventTarget::Group(id),
            event_type: MergeEventType::Updated,
        });
    }

    // perform all the moves that were queued up
    for (group_id, parent_id) in moves {
        #[allow(clippy::unwrap_used)] // group_id and parent_id are guaranteed to exist
        let mut group = dest_db.group_mut(group_id).unwrap();
        group.move_to(parent_id)?;
    }

    // Now the deleted groups go, each with those above it that hold nothing else.
    for &id in deletions.in_source.union(&deletions.in_dest) {
        let mut next = Some(GroupId::from_uuid(id));
        while let Some(id) = next {
            let uuid = id.uuid();
            let is_deleted = deletions.in_source.contains(&uuid) || deletions.in_dest.contains(&uuid);
            let Some(group) = dest_db.group_mut(id).filter(|_| is_deleted) else {
                break;
            };
            if !group.entries.is_empty() || !group.groups.is_empty() {
                break;
            }
            next = group.parent;
            group.remove();
            if deletions.in_source.contains(&uuid) {
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Group(id),
                    event_type: MergeEventType::Deleted,
                });
            }
        }
    }
    for id in deletions.in_dest.into_iter().map(GroupId::from_uuid) {
        if dest_db.groups.contains_key(&id) {
            log.events.push(MergeEvent {
                target: MergeEventTarget::Group(id),
                event_type: MergeEventType::Created,
            });
        }
    }

    Ok(())
}

/// Merge entries from `source` into `dest`, appending to a log of the merge process.
fn merge_entries(
    dest_db: &mut Database,
    source_db: &Database,
    deletions: &Deletions,
    log: &mut MergeLog,
) -> Result<(), MergeError> {
    let dest_entries = dest_db.entries.keys().cloned().collect::<HashSet<_>>();
    let source_entries = source_db.entries.keys().cloned().collect::<HashSet<_>>();
    let mut attachment_numbers = AttachmentNumbers::new(dest_db, source_db);

    // Handle entries that exist only in source and might need to be added.
    for &id in source_entries.difference(&dest_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source_entry = source_db.entry(id).unwrap();

        // was the entry deleted in dest, and not changed or moved after that?
        if deletions.in_dest.contains(&id.uuid()) {
            continue;
        }

        let parent_id = source_entry.parent().id();

        if dest_db.group(parent_id).is_none() {
            log.warnings.push(MergeWarning::CannotAddEntry {
                entry: id,
                parent: parent_id,
            });
            continue;
        }

        let imported = attachment_numbers.import(dest_db, &source_entry)?;
        let mut parent = dest_db.group_mut(parent_id).expect("parent checked above");
        let mut entry = parent.add_entry_with_id(id);
        *entry = imported;

        log.events.push(MergeEvent {
            target: MergeEventTarget::Entry(id),
            event_type: MergeEventType::Created,
        });
    }

    // Handle entries that exist only in destination. These entries might need to be deleted.
    for &id in dest_entries.difference(&source_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let dest_entry = dest_db.entry_mut(id).unwrap();

        // was the entry deleted in source, and not changed or moved after that?
        if deletions.in_source.contains(&id.uuid()) {
            dest_entry.remove();

            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::Deleted,
            });
        }
    }

    // Handle entries that exist in both source and destination.
    for &id in dest_entries.intersection(&source_entries) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in source
        let source_entry = source_db.entry(id).unwrap();
        let source_entry = attachment_numbers.import(dest_db, &source_entry)?;

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let mut dest_entry = dest_db.entry_mut(id).unwrap();

        let dest_parent_id = dest_entry.as_ref().parent().id();
        let source_parent_id = source_entry.parent;

        // has the entry moved?
        if dest_parent_id != source_parent_id {
            // which move is more recent?
            let source_location_changed = source_entry.times.location_changed;
            let dest_location_changed = dest_entry.times.location_changed;
            let source_wins = deletions.source_place_wins(
                (Some(dest_parent_id), dest_location_changed),
                (Some(source_parent_id), source_location_changed),
            );
            if source_wins == Some(true) {
                // the source entry has been moved more recently than the destination entry.
                // try to move the destination entry to the new location.

                if dest_entry.move_to(source_parent_id).is_ok() {
                    log.events.push(MergeEvent {
                        target: MergeEventTarget::Entry(id),
                        event_type: MergeEventType::LocationUpdated,
                    });
                    dest_entry.times.location_changed = source_location_changed;
                } else {
                    log.warnings.push(MergeWarning::CannotMoveEntry {
                        entry: id,
                        into: source_parent_id,
                    });
                }
            } else if source_wins.is_none()
                && (source_location_changed.is_none() || dest_location_changed.is_none())
            {
                log.warnings.push(MergeWarning::AmbiguousEntryMove { entry: id });
            }
        }

        let source_last_modification = source_entry.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(MergeWarning::MissingEntryTimestamp {
                side: MergeSide::Source,
                entry: id,
            });
            Times::epoch()
        });

        let dest_last_modification = dest_entry.times.last_modification.unwrap_or_else(|| {
            log.warnings.push(MergeWarning::MissingEntryTimestamp {
                side: MergeSide::Destination,
                entry: id,
            });
            Times::now()
        });

        if dest_last_modification == source_last_modification {
            // `source_entry` came through `AttachmentNumbers::import`, which translates
            // attachment ids and nothing else, so its icon reference still
            // resolves against the source database.
            let dest_ref = dest_entry.as_ref();
            if have_entries_diverged(&dest_ref, dest_ref.database(), &source_entry, source_db) {
                // This should never happen.
                //
                // An entry was updated without updating the last modification timestamp.
                return Err(MergeError::EntryModificationTimeNotUpdated(id));
            }
            // The current versions agree, but their archives need not. A
            // version one side never received is still a version, and
            // returning here dropped it: the next save writes only what this
            // database holds, so the other side's copy went with it.
            let merged_history = merge_history(
                dest_ref.history.as_ref().unwrap_or(&History::default()),
                dest_ref.database(),
                source_entry.history.as_ref().unwrap_or(&History::default()),
                source_db,
                log,
            )?;
            if dest_entry.history.as_ref() != Some(&merged_history) {
                dest_entry.history = Some(merged_history);
            }
            continue;
        }

        let source_history = source_entry.history.clone().unwrap_or_else(|| {
            log.warnings.push(MergeWarning::NoHistory {
                side: MergeSide::Source,
                entry: id,
            });
            History::default()
        });

        let dest_history = dest_entry.history.clone().unwrap_or_else(|| {
            log.warnings.push(MergeWarning::NoHistory {
                side: MergeSide::Destination,
                entry: id,
            });
            History::default()
        });

        let mut merged_history = {
            let dest_ref = dest_entry.as_ref();
            merge_history(
                &dest_history,
                dest_ref.database(),
                &source_history,
                source_db,
                log,
            )?
        };
        // The time of a move the other side has made belongs to the place it has moved the entry to.
        let mut merged_location_timestamp = dest_entry.times.location_changed;
        if dest_entry.parent == source_entry.parent {
            merged_location_timestamp = merged_location_timestamp.or(source_entry.times.location_changed);
        }

        if source_last_modification > dest_last_modification {
            // add the previous dest entry to history if it has diverged
            //
            // The newest merged version can come from either side, so its icon
            // reference is read against the destination and falls back to id
            // equality when the picture is not there. That errs towards
            // archiving, which costs a version rather than losing one.
            let dest_ref = dest_entry.as_ref();
            let should_archive_dest = merged_history.entries.first().is_none_or(|last_history_entry| {
                have_entries_diverged(
                    &dest_ref,
                    dest_ref.database(),
                    last_history_entry,
                    dest_ref.database(),
                )
            });
            if should_archive_dest {
                let mut dest_entry_for_history = dest_entry.deref().clone();
                dest_entry_for_history.history = None;
                merged_history.add_entry(dest_entry_for_history);
            }

            // The source entry is more recent than the destination entry. Replace dest with source.
            dest_entry.times.last_modification = source_entry.times.last_modification;
            dest_entry.fields = source_entry.fields.clone();
            dest_entry.autotype = source_entry.autotype.clone();
            dest_entry.tags = source_entry.tags.clone();
            dest_entry.custom_data = source_entry.custom_data.clone();
            dest_entry.icon = source_entry.icon.clone();
            dest_entry.foreground_color = source_entry.foreground_color.clone();
            dest_entry.background_color = source_entry.background_color.clone();
            dest_entry.override_url = source_entry.override_url.clone();
            dest_entry.quality_check = source_entry.quality_check;
            dest_entry.previous_parent_group = source_entry.previous_parent_group;
            // Expiry is part of the version that won, not of the object. It
            // was missing from this list, so a newer remote that set or
            // cleared an expiry date had that change dropped while the rest
            // of its fields landed.
            dest_entry.times.expiry = source_entry.times.expiry;
            dest_entry.times.expires = source_entry.times.expires;

            dest_entry.attachments = source_entry.attachments.clone();

            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::Updated,
            });
        }

        dest_entry.history = Some(merged_history);
        dest_entry.times.location_changed = merged_location_timestamp;
    }

    Ok(())
}

/// Merge two histories together, returning the merged history.
///
/// Each history is paired with the database its versions' icon references
/// resolve against, because a tie between two versions is settled by comparing
/// them.
fn merge_history(
    dest: &History,
    dest_db: &Database,
    source: &History,
    source_db: &Database,
    log: &mut MergeLog,
) -> Result<History, MergeError> {
    let mut entries: Vec<Entry> = Vec::new();

    let mut entries_dest: Vec<Entry> = dest.entries.to_vec();
    let mut entries_source: Vec<Entry> = source.entries.to_vec();

    for e in entries_dest.iter_mut() {
        if e.times.last_modification.is_none() {
            log.warnings.push(MergeWarning::MissingHistoryTimestamp {
                side: MergeSide::Destination,
                entry: e.id(),
            });
            e.times.last_modification = Some(Times::epoch());
        }
    }

    for e in entries_source.iter_mut() {
        if e.times.last_modification.is_none() {
            log.warnings.push(MergeWarning::MissingHistoryTimestamp {
                side: MergeSide::Source,
                entry: e.id(),
            });
            e.times.last_modification = Some(Times::epoch());
        }
    }

    entries_dest.sort_by_key(|e| e.times.last_modification);
    entries_source.sort_by_key(|e| e.times.last_modification);

    // perform a merge of both histories, which are sorted by last modification time.
    //
    // this code has a lot of unwraps but they are all checked - entry lists are checked for
    // emptiness, and times are made not-none before sorting, so the unwraps should never panic.
    #[allow(clippy::unwrap_used)]
    loop {
        match (entries_dest.is_empty(), entries_source.is_empty()) {
            (false, false) => {
                // Both histories have entries left to process.
                let dest_entry = entries_dest.last().unwrap();
                let source_entry = entries_source.last().unwrap();

                let dest_time = dest_entry.times.last_modification.unwrap();

                let source_time = source_entry.times.last_modification.unwrap();

                if dest_time > source_time {
                    entries.push(entries_dest.pop().unwrap());
                } else if source_time > dest_time {
                    entries.push(entries_source.pop().unwrap());
                } else if have_entries_diverged(dest_entry, dest_db, source_entry, source_db) {
                    log.warnings.push(MergeWarning::DivergedHistory {
                        entry: dest_entry.id(),
                        at: source_time,
                    });

                    // Both entries have the same timestamp but are different.
                    entries.push(entries_dest.pop().unwrap());
                    entries.push(entries_source.pop().unwrap());
                } else {
                    // The entries are the same, so we can just take one of them.
                    entries.push(entries_dest.pop().unwrap());
                    entries_source.pop();
                }
            }

            (true, false) => {
                // Only the source history has entries left to process - just take them all.
                entries.push(entries_source.pop().unwrap());
            }
            (false, true) => {
                // Only the destination history has entries left to process - just take them all.
                entries.push(entries_dest.pop().unwrap());
            }
            (true, true) => break,
        }
    }

    Ok(History { entries })
}

/// The part of `Times` that is a setting rather than a record.
///
/// Everything else says when something happened and must not decide whether
/// two objects differ. Expiry is the exception: it is something the user set,
/// and wiping the whole block along with the rest made two same-second
/// history versions that differ only in when they expire compare equal, so
/// one of them was dropped without a word.
///
/// A date that is not in force says nothing either. KeePassXC writes an
/// explicit far-future date on objects marked as never expiring, without
/// touching their modification time, so comparing the raw pair would report
/// divergence after an ordinary round trip through it.
fn comparable_times(times: &Times) -> Times {
    let in_force = times.expires.unwrap_or(false);
    Times {
        expires: Some(in_force),
        expiry: in_force.then_some(times.expiry).flatten(),
        ..Times::default()
    }
}

/// Whether two icon references show the same icon.
///
/// A custom icon id is bookkeeping, not identity: [`adopt_source_custom_icons`]
/// retargets a reference to whichever id the other side already holds for those
/// bytes, so one merge leaves two files showing one picture under two ids, with
/// nothing recording a change. Comparing the ids called that divergence and
/// failed the next tied merge. Where a picture is missing the ids are all that
/// is left to compare.
fn icons_match(a: Option<&Icon>, a_db: &Database, b: Option<&Icon>, b_db: &Database) -> bool {
    match (a, b) {
        (Some(Icon::Custom(a_id)), Some(Icon::Custom(b_id))) => {
            match (a_db.custom_icons.get(a_id), b_db.custom_icons.get(b_id)) {
                (Some(a_icon), Some(b_icon)) => a_icon.data == b_icon.data,
                _ => a_id == b_id,
            }
        }
        _ => a == b,
    }
}

/// Check if two groups are dissimilar, ignoring their timestamps and pure
/// UI view state. `is_expanded` and `last_top_visible_entry` are written by
/// clients (e.g. KeePassXC) without bumping the modification time, so two
/// otherwise-identical files routinely differ on them with tied timestamps -
/// treating that as divergence would fail the merge for view-only changes.
///
/// Each group is paired with the database its icon reference resolves against.
fn have_groups_diverged(a: &Group, a_db: &Database, b: &Group, b_db: &Database) -> bool {
    if !icons_match(a.icon.as_ref(), a_db, b.icon.as_ref(), b_db) {
        return true;
    }

    let mut a = a.clone();
    a.times = comparable_times(&a.times);
    a.entries.clear();
    a.groups.clear();
    a.parent = None;
    a.is_expanded = false;
    a.last_top_visible_entry = None;
    // Settled above, where two ids can still mean one picture.
    a.icon = None;

    let mut b = b.clone();
    b.times = comparable_times(&b.times);
    b.entries.clear();
    b.groups.clear();
    b.parent = None;
    b.is_expanded = false;
    b.last_top_visible_entry = None;
    b.icon = None;

    !a.eq(&b)
}

/// Check if two entries are dissimilar, ignoring the timestamps that record
/// when something happened.
///
/// Each entry is paired with the database its icon reference resolves against.
fn have_entries_diverged(a: &Entry, a_db: &Database, b: &Entry, b_db: &Database) -> bool {
    if !icons_match(a.icon.as_ref(), a_db, b.icon.as_ref(), b_db) {
        return true;
    }

    let mut a = a.clone();
    a.times = comparable_times(&a.times);
    a.history = None;
    // Settled above, where two ids can still mean one picture.
    a.icon = None;

    let mut b = b.clone();
    b.times = comparable_times(&b.times);
    b.history = None;
    b.icon = None;
    // Where an entry stands has a time of its own, and the merge has dealt with it before.
    b.parent = a.parent;

    !a.eq(&b)
}

#[cfg(test)]
mod merge_tests {
    use uuid::uuid;

    use crate::db::{fields, AttachmentId, EntryId, GroupId, History, Times, Value};
    use crate::Database;

    const ROOT_GROUP_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000001"));
    const GROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000002"));
    const GROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000003"));
    const SUBGROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000004"));
    const SUBGROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000005"));
    const ENTRY1_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000006"));
    const ENTRY2_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000007"));

    /// A caller that resolves a conflict itself has to write the winning
    /// icon reference before this merge runs, and `set_icon_custom` clears
    /// the current icon and only then rejects an unknown ID. Adopting the
    /// image first is the only way to set that reference without losing it.
    #[test]
    fn an_adopted_custom_icon_can_be_referenced_here() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        let image = vec![0x89, b'P', b'N', b'G', 4, 5, 6];
        let icon_id = {
            let mut group = source.group_mut(GROUP1_ID).unwrap();
            let mut icon = group.set_icon_custom_new(image.clone());
            icon.name = Some("Vault".to_string());
            icon.id()
        };

        assert!(
            dest.group_mut(GROUP1_ID)
                .unwrap()
                .set_icon_custom(icon_id)
                .is_err(),
            "the image is not here yet, so the reference cannot be written"
        );

        assert_eq!(dest.adopt_custom_icon_from(&source, icon_id), Some(icon_id));
        dest.group_mut(GROUP1_ID)
            .unwrap()
            .set_icon_custom(icon_id)
            .unwrap();

        let adopted = dest.custom_icon(icon_id).expect("the image is here now");
        assert_eq!(adopted.data, image);
        assert_eq!(adopted.name.as_deref(), Some("Vault"));
        assert_eq!(
            dest.group(GROUP1_ID).unwrap().icon(),
            Some(&crate::db::Icon::Custom(icon_id))
        );

        // Adopting again is a no-op rather than a reset: the reference list
        // built by `set_icon_custom` above has to survive it.
        assert_eq!(dest.adopt_custom_icon_from(&source, icon_id), Some(icon_id));
        assert_eq!(
            dest.group(GROUP1_ID).unwrap().icon(),
            Some(&crate::db::Icon::Custom(icon_id))
        );

        // An ID neither database holds is reported rather than invented.
        let empty = Database::new();
        assert_eq!(
            dest.adopt_custom_icon_from(&empty, crate::db::CustomIconId::new()),
            None
        );
    }

    /// A deletion cannot have known about something written after it. The
    /// freshness check looked at direct children only, so a group was removed
    /// together with a grandchild the deletion predates, and that entry was
    /// gone with nothing logged.
    #[test]
    fn a_newer_grandchild_keeps_its_group_from_being_deleted() {
        use chrono::TimeDelta;

        use crate::db::Times;

        let deleted_at = Times::now() - TimeDelta::minutes(10);
        let mut dest = create_test_database();
        // group1 > subgroup1 > deeper > entry, four levels below the group
        // whose deletion arrives, so a check that stops early cannot see it.
        let deeper = dest
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .add_group()
            .edit(|g| g.name = "deeper".to_string())
            .id();
        let deep_entry = dest
            .group_mut(deeper)
            .unwrap()
            .add_entry()
            .edit(|e| e.set_unprotected("Title", "written later"))
            .id();
        for id in [GROUP1_ID, SUBGROUP1_ID, deeper] {
            dest.group_mut(id).unwrap().times.last_modification = Some(deleted_at);
        }
        for id in [ENTRY1_ID, ENTRY2_ID] {
            dest.entry_mut(id).unwrap().times.last_modification = Some(deleted_at);
        }
        dest.entry_mut(deep_entry).unwrap().times.last_modification = Some(Times::now());

        let mut source = dest.clone();
        source
            .group_mut(GROUP1_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();
        // The deletion happened before the grandchild was written.
        for time in source.deleted_objects.values_mut() {
            *time = Some(deleted_at);
        }

        dest.merge(&source).unwrap();

        assert!(
            dest.entry(deep_entry).is_some(),
            "an entry written after the deletion is not covered by it"
        );
        assert!(dest.group(GROUP1_ID).is_some(), "nor is its group");

        // A deletion that really is the last word still removes the branch.
        let mut dest = create_test_database();
        for id in [GROUP1_ID, SUBGROUP1_ID] {
            dest.group_mut(id).unwrap().times.last_modification = Some(deleted_at);
        }
        dest.entry_mut(ENTRY2_ID).unwrap().times.last_modification = Some(deleted_at);
        let mut source = dest.clone();
        source
            .group_mut(GROUP1_ID)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        dest.merge(&source).unwrap();

        assert!(
            dest.group(GROUP1_ID).is_none(),
            "nothing was touched after it, so the deletion stands"
        );
        assert!(dest.entry(ENTRY2_ID).is_none(), "and takes its entry with it");
    }

    /// Not every group a file holds can be reached from the root. What is alive
    /// in such a branch is as safe from a deletion as anywhere else.
    #[test]
    fn a_deletion_spares_what_the_root_cannot_reach() {
        use chrono::TimeDelta;

        use crate::db::Times;

        let deleted_at = Times::now() - TimeDelta::minutes(10);
        let mut dest = create_test_database();
        for id in [GROUP1_ID, SUBGROUP1_ID] {
            dest.group_mut(id).unwrap().times.last_modification = Some(deleted_at);
        }
        let mut source = dest.clone();
        delete_group(&mut source, GROUP1_ID, 0);
        for time in source.deleted_objects.values_mut() {
            *time = Some(deleted_at);
        }
        dest.entry_mut(ENTRY2_ID).unwrap().times.last_modification = Some(Times::now());
        // Detach the branch from the root without removing it, the shape a
        // file written by something else can carry.
        dest.groups.get_mut(&GROUP1_ID).unwrap().parent = None;
        dest.groups
            .get_mut(&ROOT_GROUP_ID)
            .unwrap()
            .groups
            .remove(&GROUP1_ID);

        dest.merge(&source).unwrap();

        assert!(dest.entry(ENTRY2_ID).is_some());
        assert!(dest.group(GROUP1_ID).is_some());
    }

    /// A move nobody can rank decides nothing. Keeping the destination on a
    /// tie discarded a move the other side made in the same second, and said
    /// nothing about it, so the caller had no way to ask.
    #[test]
    fn a_tied_group_move_is_reported_rather_than_decided() {
        use chrono::TimeDelta;

        use crate::db::{MergeWarning, Times};

        let tied = Times::now() - TimeDelta::minutes(5);
        let mut dest = create_test_database();
        dest.group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .unwrap();
        dest.group_mut(SUBGROUP1_ID).unwrap().times.location_changed = Some(tied);

        let mut source = create_test_database();
        source
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(SUBGROUP2_ID)
            .unwrap();
        source.group_mut(SUBGROUP1_ID).unwrap().times.location_changed = Some(tied);

        let log = dest.merge(&source).unwrap();

        assert!(
            log.warnings.iter().any(|warning| matches!(
                warning,
                MergeWarning::AmbiguousGroupMove { group } if *group == SUBGROUP1_ID
            )),
            "a tied move has to be reported: {:?}",
            log.warnings
        );
        assert_eq!(
            dest.group(SUBGROUP1_ID)
                .unwrap()
                .parent()
                .map(|parent| parent.id()),
            Some(GROUP2_ID),
            "and nothing moves on the strength of a tie"
        );
        assert!(
            !log.events
                .iter()
                .any(|event| matches!(event.event_type, crate::db::MergeEventType::LocationUpdated)),
            "so no move is logged either: {:?}",
            log.events
        );
    }

    /// Expiry is a setting the user made, not a record of when something
    /// happened. Wiping the whole `Times` block before comparing made two
    /// same-second history versions that differ only in when they expire
    /// compare equal, and one of them was then dropped without a word.
    #[test]
    fn a_history_version_that_differs_only_by_expiry_survives() {
        use chrono::TimeDelta;

        use crate::db::Times;

        let same_second = Times::now() - TimeDelta::minutes(10);
        let archived = |db: &mut Database, expires: bool| {
            let mut version = db.entries.get(&ENTRY1_ID).unwrap().clone();
            version.times = Times {
                last_modification: Some(same_second),
                expires: Some(expires),
                expiry: expires.then_some(Times::now() + TimeDelta::days(30)),
                ..Times::default()
            };
            version.history = None;
            db.entry_mut(ENTRY1_ID)
                .unwrap()
                .history
                .get_or_insert_default()
                .add_entry(version);
        };

        let mut dest = create_test_database();
        archived(&mut dest, false);
        let mut source = dest.clone();
        source.entry_mut(ENTRY1_ID).unwrap().history = None;
        archived(&mut source, true);

        dest.merge(&source).unwrap();

        assert_eq!(
            dest.entry(ENTRY1_ID)
                .unwrap()
                .history
                .as_ref()
                .map(|history| history.get_entries().len()),
            Some(2),
            "two versions that expire differently are two versions"
        );

        // A date that is not in force says nothing, though: KeePassXC writes
        // a far-future one on objects marked as never expiring, and that must
        // not read as divergence after an ordinary round trip through it.
        let mut dest = create_test_database();
        archived(&mut dest, false);
        let mut source = dest.clone();
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .history
            .as_mut()
            .unwrap()
            .entries[0]
            .times
            .expiry = Some(Times::now() + TimeDelta::days(3650));

        dest.merge(&source).unwrap();

        assert_eq!(
            dest.entry(ENTRY1_ID)
                .unwrap()
                .history
                .as_ref()
                .map(|history| history.get_entries().len()),
            Some(1),
            "a date nobody is applying is not a difference"
        );
    }

    /// KDBX 4.1 keeps a name and a modification time beside each image.
    /// Neither was merged, so renaming an icon on one machine was reverted by
    /// the other machine's next upload.
    #[test]
    fn a_renamed_custom_icon_carries_its_new_name() {
        use chrono::TimeDelta;

        use crate::db::Times;

        let mut dest = create_test_database();
        let image = vec![0x89, b'P', b'N', b'G', 7];
        let icon_id = {
            let mut group = dest.group_mut(GROUP1_ID).unwrap();
            let mut icon = group.set_icon_custom_new(image.clone());
            icon.name = Some("Old name".to_string());
            icon.last_modification_time = Some(Times::now() - TimeDelta::minutes(10));
            icon.id()
        };
        let mut source = dest.clone();
        {
            let mut icon = source.custom_icon_mut(icon_id).unwrap();
            icon.name = Some("New name".to_string());
            icon.last_modification_time = Some(Times::now());
        }

        dest.merge(&source).unwrap();

        assert_eq!(
            dest.custom_icon(icon_id).unwrap().name.as_deref(),
            Some("New name"),
            "the side that renamed it last decides the name"
        );
        assert_eq!(
            dest.custom_icon(icon_id).unwrap().data,
            image,
            "and the image itself is untouched"
        );

        // Adoption shares an image the destination already holds, under the
        // id it already had, so a source icon can carry the newer name under
        // a different id. Matching on the id alone skipped it.
        let mut renamed_elsewhere = dest.clone();
        let other_id = {
            let mut group = renamed_elsewhere.group_mut(GROUP2_ID).unwrap();
            // A real second group pointing at the same picture under an id of
            // its own, which is what a previous deconfliction leaves behind.
            group.times.last_modification = Some(Times::now() + TimeDelta::minutes(1));
            let mut icon = group.set_icon_custom_new(image.clone());
            icon.name = Some("Renamed there".to_string());
            icon.last_modification_time = Some(Times::now() + TimeDelta::minutes(1));
            icon.id()
        };
        assert_ne!(other_id, icon_id, "a different id for the same image");
        dest.merge(&renamed_elsewhere).unwrap();
        assert_eq!(
            dest.custom_icon(icon_id).unwrap().name.as_deref(),
            Some("Renamed there"),
            "the name follows the image, not only the id"
        );

        // An icon nothing in the other file points at is about to be pruned
        // there. Letting it rename a live picture here handed that picture
        // the name of a discarded one.
        let mut orphan_rename = dest.clone();
        {
            use std::collections::HashSet;

            use crate::db::{CustomIcon, CustomIconId};

            let orphan = CustomIconId::new();
            orphan_rename.custom_icons.insert(
                orphan,
                CustomIcon {
                    id: orphan,
                    entries: HashSet::new(),
                    groups: HashSet::new(),
                    data: image.clone(),
                    name: Some("Discarded".to_string()),
                    last_modification_time: Some(Times::now() + TimeDelta::minutes(5)),
                },
            );
        }
        dest.merge(&orphan_rename).unwrap();
        assert_eq!(
            dest.custom_icon(icon_id).unwrap().name.as_deref(),
            Some("Renamed there"),
            "an orphan does not get to rename anything"
        );

        // The other direction: ours is newer, so theirs does not take it.
        let mut source = dest.clone();
        {
            let mut icon = source.custom_icon_mut(icon_id).unwrap();
            icon.name = Some("Stale name".to_string());
            icon.last_modification_time = Some(Times::now() - TimeDelta::minutes(30));
            let _ = &icon;
        }
        dest.merge(&source).unwrap();
        assert_eq!(
            dest.custom_icon(icon_id).unwrap().name.as_deref(),
            Some("Renamed there")
        );
    }

    /// Two files can reach the same custom icon ID for two different
    /// pictures. Handing that ID back would give the caller a reference that
    /// renders the picture it already had, which is the wrong one and looks
    /// exactly like the choice it just made was ignored.
    #[test]
    fn adopting_a_colliding_icon_id_gives_the_image_a_fresh_one() {
        use std::collections::HashSet;

        use crate::db::{CustomIcon, Icon};

        let mut dest = create_test_database();
        let mut source = dest.clone();

        let ours = vec![0x89, b'P', b'N', b'G', 1];
        let theirs = vec![0x89, b'P', b'N', b'G', 2];
        let shared = dest
            .group_mut(GROUP1_ID)
            .unwrap()
            .set_icon_custom_new(ours.clone())
            .id();
        source.custom_icons.insert(
            shared,
            CustomIcon {
                id: shared,
                entries: HashSet::new(),
                groups: HashSet::new(),
                data: theirs.clone(),
                name: None,
                last_modification_time: None,
            },
        );

        let adopted = dest
            .adopt_custom_icon_from(&source, shared)
            .expect("the source holds it");

        assert_ne!(adopted, shared, "that id already means another picture");
        assert_eq!(dest.custom_icon(adopted).unwrap().data, theirs);
        assert_eq!(
            dest.custom_icon(shared).unwrap().data,
            ours,
            "and the picture that was already here is untouched"
        );
        dest.group_mut(GROUP1_ID)
            .unwrap()
            .set_icon_custom(adopted)
            .unwrap();
        assert_eq!(
            dest.group(GROUP1_ID).unwrap().icon(),
            Some(&Icon::Custom(adopted))
        );
    }

    /// A merge copies icon references from source onto destination objects.
    /// The images live in a database-local table, so the destination has to
    /// take a copy or it renders a default icon and loses the image on save.
    #[test]
    fn merging_an_entry_carries_its_custom_icon_image() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        let image = vec![0x89, b'P', b'N', b'G', 1, 2, 3];
        let icon_id = source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "renamed remotely"))
            .set_icon_custom_new(image.clone())
            .id();
        source.entry_mut(ENTRY1_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(60));

        dest.merge(&source).expect("merge");

        let entry = dest.entry(ENTRY1_ID).expect("entry survives the merge");
        let icon = entry.custom_icon().expect("icon reference resolves");
        assert_eq!(icon.data, image, "the image travelled with the reference");
        assert_eq!(
            icon.id(),
            icon_id,
            "the source uuid is kept so both sides converge on one icon table"
        );
    }

    /// Two databases that already share an image must not accumulate a second
    /// copy of it on every merge.
    #[test]
    fn merging_shares_an_image_the_destination_already_has() {
        let mut dest = create_test_database();
        let image = vec![1, 2, 3, 4];
        dest.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(image.clone());

        // The same image on the other side, under its own uuid: what two
        // machines produce when both fetch the same favicon.
        let mut source = dest.clone();
        source
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "renamed remotely"))
            .set_icon_custom_new(image.clone());
        source.entry_mut(ENTRY2_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(60));

        dest.merge(&source).expect("merge");

        assert_eq!(
            dest.num_custom_icons(),
            1,
            "the same image is stored once, not once per merge"
        );
    }

    /// The field list that copies a winning group left tags out, so a rename
    /// landed while the tags that came with it were dropped.
    #[test]
    fn a_newer_group_brings_its_tags() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        {
            let mut group = source.group_mut(GROUP1_ID).unwrap();
            group.name = "Renamed".into();
            group.tags = vec!["shared".into(), "billing".into()];
            group.times.last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        }

        dest.merge(&source).expect("merge");

        let group = dest.group(GROUP1_ID).expect("group");
        assert_eq!(group.name, "Renamed");
        assert_eq!(group.tags, vec!["shared".to_string(), "billing".to_string()]);
    }

    /// Same shape for entries: expiry belongs to the version that won, and
    /// was missing from the list, so setting an expiry date on another
    /// machine was dropped while the rest of that edit landed.
    #[test]
    fn a_newer_entry_brings_its_expiry() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        let expiry = Times::now() + chrono::Duration::days(30);
        {
            let mut entry = source.entry_mut(ENTRY1_ID).unwrap();
            entry.set_unprotected("Title", "renamed remotely");
            entry.times.expiry = Some(expiry);
            entry.times.expires = Some(true);
            entry.times.last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        }

        dest.merge(&source).expect("merge");

        let entry = dest.entry(ENTRY1_ID).expect("entry");
        assert_eq!(entry.times.expiry, Some(expiry));
        assert_eq!(entry.times.expires, Some(true));
    }

    /// A deletion both copies have already applied leaves no object to find,
    /// so its record was dropped. The record is the only evidence the
    /// deletion happened, and without it a third copy that still holds the
    /// object resurrects it on its next sync.
    #[test]
    fn a_tombstone_survives_when_both_copies_already_deleted_the_object() {
        let mut dest = create_test_database();
        let mut source = dest.clone();
        let deleted_at = Times::now() - chrono::Duration::seconds(60);

        for db in [&mut dest, &mut source] {
            db.entry_mut(ENTRY1_ID).unwrap().remove();
            db.deleted_objects.insert(ENTRY1_ID.uuid(), Some(deleted_at));
        }
        // Only the source records it; the destination merely dropped the
        // entry, as an older client would have.
        dest.deleted_objects.remove(&ENTRY1_ID.uuid());

        dest.merge(&source).expect("merge");

        assert_eq!(
            dest.deleted_objects.get(&ENTRY1_ID.uuid()),
            Some(&Some(deleted_at)),
            "the deletion has to stay recorded for the next copy to see"
        );
    }

    /// Database settings were never merged at all: the destination's Meta
    /// survived every merge untouched, so a rename or a changed limit made on
    /// another machine was dropped the moment the two copies met.
    #[test]
    fn newer_database_settings_are_taken_from_the_other_copy() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        let earlier = Times::now() - chrono::Duration::seconds(120);
        let later = Times::now() - chrono::Duration::seconds(60);
        dest.meta.database_name = Some("Ours".into());
        dest.meta.database_name_changed = Some(earlier);
        dest.meta.settings_changed = Some(earlier);
        dest.meta.history_max_items = Some(10);

        source.meta.database_name = Some("Theirs".into());
        source.meta.database_name_changed = Some(later);
        source.meta.settings_changed = Some(later);
        source.meta.history_max_items = Some(0);

        dest.merge(&source).expect("merge");

        assert_eq!(dest.meta.database_name.as_deref(), Some("Theirs"));
        assert_eq!(dest.meta.history_max_items, Some(0));

        // And the other direction leaves ours alone.
        let mut dest = create_test_database();
        let mut source = dest.clone();
        dest.meta.database_name = Some("Ours".into());
        dest.meta.database_name_changed = Some(later);
        source.meta.database_name = Some("Theirs".into());
        source.meta.database_name_changed = Some(earlier);

        dest.merge(&source).expect("merge");

        assert_eq!(dest.meta.database_name.as_deref(), Some("Ours"));
    }

    /// A group's expiry belongs to the version that won, the same as an
    /// entry's, and was missing from the list.
    #[test]
    fn a_newer_group_brings_its_expiry() {
        let mut dest = create_test_database();
        let mut source = dest.clone();
        let expiry = Times::now() + chrono::Duration::days(7);

        {
            let mut group = source.group_mut(GROUP1_ID).unwrap();
            group.name = "Renamed".into();
            group.times.expiry = Some(expiry);
            group.times.expires = Some(true);
            group.times.last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        }

        dest.merge(&source).expect("merge");

        let group = dest.group(GROUP1_ID).expect("group");
        assert_eq!(group.times.expiry, Some(expiry));
        assert_eq!(group.times.expires, Some(true));
    }

    /// Settings written by a client that omits the per-field change times
    /// could never hand anything over: both sides read as undated and the
    /// destination kept its own. `SettingsChanged` is what KeePass bumps for
    /// the block, so it decides when nothing more specific does.
    #[test]
    fn settings_changed_decides_only_the_fields_without_their_own_time() {
        let mut dest = create_test_database();
        let mut source = dest.clone();
        let earlier = Times::now() - chrono::Duration::seconds(120);
        let later = Times::now() - chrono::Duration::seconds(60);

        // No change time of its own in the format, so the block decides it.
        dest.meta.history_max_items = Some(10);
        dest.meta.settings_changed = Some(earlier);
        source.meta.history_max_items = Some(3);
        source.meta.settings_changed = Some(later);

        // Has one, and neither side set it. The block must not answer for it.
        dest.meta.database_name = Some("Ours".into());
        dest.meta.database_name_changed = None;
        source.meta.database_name = Some("Theirs".into());
        source.meta.database_name_changed = None;

        dest.merge(&source).expect("merge");

        assert_eq!(dest.meta.history_max_items, Some(3));
        assert_eq!(
            dest.meta.database_name.as_deref(),
            Some("Ours"),
            "an unrelated setting changing over there is not evidence about this one"
        );
    }

    /// Where a restore would put a group back. It was missing from the
    /// winning group's field list, so a newer side's move to the recycle bin
    /// arrived without its way home.
    #[test]
    fn a_newer_group_brings_its_previous_parent() {
        let mut dest = create_test_database();
        let mut source = dest.clone();

        {
            let mut group = source.group_mut(SUBGROUP1_ID).unwrap();
            group.previous_parent_group = Some(GROUP2_ID);
            group.times.last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        }

        dest.merge(&source).expect("merge");

        assert_eq!(
            dest.group(SUBGROUP1_ID).unwrap().previous_parent_group,
            Some(GROUP2_ID)
        );
    }

    /// Custom data items carry their own modification time. A
    /// destination-wins union dropped every remote edit to a key that
    /// already existed here, which is where other clients keep their own
    /// per-database state.
    #[test]
    fn a_newer_custom_data_item_replaces_ours() {
        use crate::db::{CustomDataItem, CustomDataValue};
        let mut dest = create_test_database();
        let mut source = dest.clone();
        let earlier = Times::now() - chrono::Duration::seconds(120);
        let later = Times::now() - chrono::Duration::seconds(60);

        dest.meta.custom_data.insert(
            "Plugin".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("ours".into())),
                last_modification_time: Some(earlier),
            },
        );
        source.meta.custom_data.insert(
            "Plugin".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("theirs".into())),
                last_modification_time: Some(later),
            },
        );
        source.meta.custom_data.insert(
            "TheirsOnly".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("new".into())),
                last_modification_time: Some(later),
            },
        );

        dest.merge(&source).expect("merge");

        assert_eq!(
            dest.meta.custom_data.get("Plugin").and_then(|i| i.value.clone()),
            Some(CustomDataValue::String("theirs".into()))
        );
        assert!(dest.meta.custom_data.contains_key("TheirsOnly"));

        // And an older remote item does not overwrite ours.
        let mut dest = create_test_database();
        let mut source = dest.clone();
        dest.meta.custom_data.insert(
            "Plugin".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("ours".into())),
                last_modification_time: Some(later),
            },
        );
        source.meta.custom_data.insert(
            "Plugin".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("theirs".into())),
                last_modification_time: Some(earlier),
            },
        );
        dest.merge(&source).expect("merge");
        assert_eq!(
            dest.meta.custom_data.get("Plugin").and_then(|i| i.value.clone()),
            Some(CustomDataValue::String("ours".into()))
        );

        // Undated on both sides is unknown, not theirs: this copy may have
        // set the value, and nothing here says otherwise.
        let mut dest = create_test_database();
        let mut source = dest.clone();
        for (db, value) in [(&mut dest, "ours"), (&mut source, "theirs")] {
            db.meta.custom_data.insert(
                "Plugin".into(),
                CustomDataItem {
                    value: Some(CustomDataValue::String(value.into())),
                    last_modification_time: None,
                },
            );
        }
        source.meta.settings_changed = Some(later);
        dest.merge(&source).expect("merge");
        assert_eq!(
            dest.meta.custom_data.get("Plugin").and_then(|i| i.value.clone()),
            Some(CustomDataValue::String("ours".into()))
        );
    }

    /// Two copies can agree on an entry's current version and still hold
    /// different archives: one side edited and undid it, or synced against a
    /// third copy. Returning early on equal current versions dropped the
    /// archive the other side had, and the next save wrote only what this
    /// database held, so the version was gone for good.
    #[test]
    fn equal_current_versions_still_union_their_histories() {
        let mut dest = create_test_database();
        let shared = Times::now() - chrono::Duration::seconds(600);
        dest.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(shared);

        let mut source = dest.clone();

        let ours = Times::now() - chrono::Duration::seconds(300);
        let theirs = Times::now() - chrono::Duration::seconds(200);
        add_history_version(&mut dest, ENTRY1_ID, "only here", ours);
        add_history_version(&mut source, ENTRY1_ID, "only there", theirs);

        dest.merge(&source).expect("merge");

        let notes: Vec<String> = dest
            .entry(ENTRY1_ID)
            .unwrap()
            .history
            .as_ref()
            .expect("history survives")
            .get_entries()
            .iter()
            .filter_map(|version| version.get("Notes").map(ToOwned::to_owned))
            .collect();
        assert!(notes.contains(&"only here".to_string()), "{notes:?}");
        assert!(notes.contains(&"only there".to_string()), "{notes:?}");
    }

    /// Append one archived version with a chosen timestamp.
    fn add_history_version(db: &mut Database, id: EntryId, notes: &str, at: chrono::NaiveDateTime) {
        let mut version = std::ops::Deref::deref(&db.entry(id).expect("entry")).clone();
        version.set_unprotected("Notes", notes);
        version.times.last_modification = Some(at);
        version.history = None;
        db.entry_mut(id)
            .expect("entry")
            .history
            .get_or_insert_default()
            .add_entry(version);
    }

    /// Two clients that each add an icon offline can pick the same
    /// CustomIconUUID for different images, and so can a copy restored from a
    /// backup. The merge copies references, so the winning source entry used
    /// to resolve to the destination's image: the wrong picture, silently,
    /// with the source's image dropped.
    #[test]
    fn merging_an_entry_whose_icon_uuid_collides_keeps_its_own_image() {
        let dest_image = vec![1, 2, 3];
        let source_image = vec![9, 8, 7];

        let mut dest = create_test_database();
        let contested_id = dest
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .set_icon_custom_new(dest_image.clone())
            .id();
        dest.entry_mut(ENTRY2_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(30));

        // Same uuid, different image, on an entry that wins the merge.
        let mut source = create_test_database();
        source.custom_icons.insert(
            contested_id,
            crate::db::CustomIcon {
                id: contested_id,
                entries: Default::default(),
                groups: Default::default(),
                data: source_image.clone(),
                name: None,
                last_modification_time: None,
            },
        );
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "renamed remotely"))
            .set_icon_custom(contested_id)
            .expect("the icon was just inserted");
        source.entry_mut(ENTRY1_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(60));

        dest.merge(&source).expect("merge");

        assert_eq!(
            dest.entry(ENTRY1_ID)
                .unwrap()
                .custom_icon()
                .expect("the merged entry still resolves an icon")
                .data,
            source_image,
            "the entry that came from the source keeps the source's image"
        );
        assert_eq!(
            dest.entry(ENTRY2_ID)
                .unwrap()
                .custom_icon()
                .expect("the untouched entry still resolves an icon")
                .data,
            dest_image,
            "and the destination's own entry is unchanged"
        );
        assert_eq!(
            dest.num_custom_icons(),
            2,
            "one uuid was renamed rather than one image being lost"
        );
    }

    /// A merge lets a reference share a picture the other side already holds
    /// under its own id, so one round trip leaves both copies showing one
    /// picture under two ids, with nothing recording a change. Compared by id
    /// that was a divergence, and the next tied merge was refused outright.
    #[test]
    fn tied_entries_showing_one_picture_under_two_ids_are_not_diverged() {
        use std::collections::HashSet;

        use crate::db::{CustomIcon, CustomIconId, Icon};

        let picture = vec![0x89, b'P', b'N', b'G', 1];
        let tied = Times::now();

        let mut dest = create_test_database();
        let ours = dest
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(picture.clone())
            .id();
        dest.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(tied);

        // The same picture there, under an id only that copy uses.
        let mut source = dest.clone();
        let theirs = CustomIconId::new();
        source.custom_icons.insert(
            theirs,
            CustomIcon {
                id: theirs,
                entries: HashSet::new(),
                groups: HashSet::new(),
                data: picture.clone(),
                name: None,
                last_modification_time: None,
            },
        );
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom(theirs)
            .expect("the icon was just inserted");
        source.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(tied);
        assert_ne!(ours, theirs, "one picture, two ids");

        dest.merge(&source).expect("one picture is not a divergence");

        assert_eq!(
            dest.entry(ENTRY1_ID).unwrap().icon(),
            Some(&Icon::Custom(ours)),
            "a tie leaves the destination its own reference"
        );
        assert_eq!(
            dest.num_custom_icons(),
            1,
            "and no second record for the same picture"
        );
    }

    /// The same for a group, which the merge ranks on its own clock and
    /// refuses on its own divergence check.
    #[test]
    fn tied_groups_showing_one_picture_under_two_ids_are_not_diverged() {
        use std::collections::HashSet;

        use crate::db::{CustomIcon, CustomIconId, Icon};

        let picture = vec![0x89, b'P', b'N', b'G', 2];
        let tied = Times::now();

        let mut dest = create_test_database();
        let ours = dest
            .group_mut(GROUP1_ID)
            .unwrap()
            .set_icon_custom_new(picture.clone())
            .id();
        dest.group_mut(GROUP1_ID).unwrap().times.last_modification = Some(tied);

        let mut source = dest.clone();
        let theirs = CustomIconId::new();
        source.custom_icons.insert(
            theirs,
            CustomIcon {
                id: theirs,
                entries: HashSet::new(),
                groups: HashSet::new(),
                data: picture.clone(),
                name: None,
                last_modification_time: None,
            },
        );
        source
            .group_mut(GROUP1_ID)
            .unwrap()
            .set_icon_custom(theirs)
            .expect("the icon was just inserted");
        source.group_mut(GROUP1_ID).unwrap().times.last_modification = Some(tied);
        assert_ne!(ours, theirs, "one picture, two ids");

        dest.merge(&source).expect("one picture is not a divergence");

        assert_eq!(
            dest.group(GROUP1_ID).unwrap().icon(),
            Some(&Icon::Custom(ours)),
            "a tie leaves the destination its own reference"
        );
        assert_eq!(
            dest.num_custom_icons(),
            1,
            "and no second record for the same picture"
        );
    }

    /// The merge retargets an archived version's reference too. Compared by
    /// id, two copies of one version each looked like a version the other had
    /// never seen, so both were kept and every round trip added another pair.
    #[test]
    fn tied_archived_versions_showing_one_picture_under_two_ids_merge_as_one() {
        use std::collections::HashSet;

        use crate::db::{CustomIcon, CustomIconId, Icon, MergeWarning};

        let picture = vec![0x89, b'P', b'N', b'G', 3];
        let tied = Times::now();
        let archived_at = tied - chrono::Duration::minutes(5);

        let mut dest = create_test_database();
        dest.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(picture.clone());
        add_history_version(&mut dest, ENTRY1_ID, "archived", archived_at);
        dest.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(tied);

        // Only the archived version differs, and only in which id it names:
        // the current versions still agree, so this is the history's tie.
        let mut source = dest.clone();
        let theirs = CustomIconId::new();
        source.custom_icons.insert(
            theirs,
            CustomIcon {
                id: theirs,
                entries: HashSet::new(),
                groups: HashSet::new(),
                data: picture.clone(),
                name: None,
                last_modification_time: None,
            },
        );
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .history
            .as_mut()
            .expect("the version added above")
            .entries[0]
            .icon = Some(Icon::Custom(theirs));

        let log = dest.merge(&source).expect("merge");

        assert!(
            !log.warnings
                .iter()
                .any(|warning| matches!(warning, MergeWarning::DivergedHistory { .. })),
            "one picture is one version: {:?}",
            log.warnings
        );
        assert_eq!(
            dest.entry(ENTRY1_ID)
                .unwrap()
                .history
                .as_ref()
                .expect("history")
                .get_entries()
                .len(),
            1,
            "and it is kept once"
        );
        assert_eq!(dest.num_custom_icons(), 1);
    }

    /// Two pictures are still two icons. Only the id is bookkeeping, so a tie
    /// that names two different pictures is somebody's edit on both sides and
    /// has to keep failing closed rather than pick one.
    #[test]
    fn tied_entries_showing_different_pictures_under_two_ids_still_fail() {
        use std::collections::HashSet;

        use super::MergeError;
        use crate::db::{CustomIcon, CustomIconId};

        let tied = Times::now();

        let mut dest = create_test_database();
        dest.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![0x89, b'P', b'N', b'G', 4]);
        dest.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(tied);

        let mut source = dest.clone();
        let theirs = CustomIconId::new();
        source.custom_icons.insert(
            theirs,
            CustomIcon {
                id: theirs,
                entries: HashSet::new(),
                groups: HashSet::new(),
                data: vec![0x89, b'P', b'N', b'G', 5],
                name: None,
                last_modification_time: None,
            },
        );
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom(theirs)
            .expect("the icon was just inserted");
        source.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(tied);

        assert!(
            matches!(
                dest.merge(&source),
                Err(MergeError::EntryModificationTimeNotUpdated(id)) if id == ENTRY1_ID
            ),
            "two pictures in one second is somebody's edit, not bookkeeping"
        );
    }

    /// Clearing an icon remotely must not delete the image locally while the
    /// version the merge archives still renders it.
    #[test]
    fn merging_keeps_an_image_the_archived_version_still_renders() {
        let mut dest = create_test_database();
        dest.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![9, 9, 9]);
        assert_eq!(dest.num_custom_icons(), 1);

        let mut source = dest.clone();
        source
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| e.set_icon_none())
            .times
            .last_modification = Some(Times::now() + chrono::Duration::seconds(60));

        dest.merge(&source).expect("merge");

        assert!(
            dest.entry(ENTRY1_ID).unwrap().icon().is_none(),
            "the current version follows the remote and has no icon"
        );
        assert_eq!(
            dest.num_custom_icons(),
            1,
            "the archived version still points at the image"
        );
    }

    /// An image nothing points at any more is dead weight in every save and
    /// in every future merge.
    #[test]
    fn pruning_drops_images_nothing_references() {
        let mut db = create_test_database();
        db.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![9, 9, 9]);
        db.entry_mut(ENTRY1_ID).unwrap().set_icon_none();

        assert_eq!(db.num_custom_icons(), 1, "set_icon_none leaves the image");
        db.prune_unused_custom_icons();
        assert_eq!(db.num_custom_icons(), 0, "the prune collects it");
    }

    /// Re-fetching icons in bulk replaces them one after another. Without a
    /// prune every previous image stays, so the vault grows without bound and
    /// its icon table drifts away from every other copy.
    #[test]
    fn pruning_after_replacing_an_icon_keeps_only_the_current_image() {
        let mut db = create_test_database();
        db.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![1, 1, 1]);
        db.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![2, 2, 2]);

        db.prune_unused_custom_icons();

        assert_eq!(db.num_custom_icons(), 1, "only the current image is kept");
        assert_eq!(
            db.entry(ENTRY1_ID).unwrap().custom_icon().unwrap().data,
            vec![2, 2, 2]
        );
    }

    /// The prune reads the entry and group icon fields, not the reference
    /// cache: a version archived by `track_changes` never registers itself
    /// there, and deleting its image would blank an archived icon.
    #[test]
    fn pruning_keeps_an_image_a_history_version_still_uses() {
        let mut db = create_test_database();
        db.entry_mut(ENTRY1_ID)
            .unwrap()
            .set_icon_custom_new(vec![1, 1, 1]);
        db.entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .as_mut()
            .set_icon_custom_new(vec![2, 2, 2]);

        db.prune_unused_custom_icons();

        assert_eq!(
            db.num_custom_icons(),
            2,
            "the archived version still renders its own icon"
        );
    }

    /// Build up an example database for testing
    ///
    /// The database structure is as follows:
    ///
    /// root (ROOT_GROUP_ID)
    /// ├── entry1 (ENTRY1_ID)
    /// ├── group1 (GROUP1_ID)
    /// │   └── subgroup1 (SUBGROUP1_ID)
    /// │       └── entry2 (ENTRY2_ID)
    /// └── group2 (GROUP2_ID)
    ///    └── subgroup2 (SUBGROUP2_ID)
    ///
    fn create_test_database() -> Database {
        let mut db = Database::new_with_root_id(ROOT_GROUP_ID);

        // build up root -> group1 -> subgroup1 -> entry2
        db.root_mut()
            .add_group_with_id(GROUP1_ID)
            .edit(|g| g.name = "group1".to_string())
            .add_group_with_id(SUBGROUP1_ID)
            .edit(|sg| sg.name = "subgroup1".to_string())
            .add_entry_with_id(ENTRY2_ID)
            .edit(|e| e.set_unprotected("Title", "entry2"));

        // build up root -> group2 -> subgroup2
        db.root_mut()
            .add_group_with_id(GROUP2_ID)
            .edit(|g| g.name = "group2".to_string())
            .add_group_with_id(SUBGROUP2_ID)
            .edit(|sg| sg.name = "subgroup2".to_string());

        // Placing the first entry in the root group
        db.root_mut()
            .add_entry_with_id(ENTRY1_ID)
            .edit(|e| e.set_unprotected("Title", "entry1"));

        db
    }

    /// sleep for 1 second to ensure different timestamps
    fn sleep() {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    fn assert_history_ordered(history: &History) {
        let mut last_modification_time: Option<&chrono::NaiveDateTime> = None;
        for entry in &history.entries {
            if last_modification_time.is_none() {
                last_modification_time = entry.times.last_modification.as_ref();
            }

            if let Some(entry_modification_time) = entry.times.last_modification.as_ref() {
                if last_modification_time.unwrap() < entry_modification_time {
                    panic!(
                        "History entries are not ordered by last modification time: {:?} came after {:?}",
                        last_modification_time, entry_modification_time
                    );
                }
                last_modification_time = Some(entry_modification_time);
            }
        }
    }

    /// Test that merging a database with itself results in no changes.
    #[test]
    fn test_idempotence() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.root().entries().count(), 1);
        assert_eq!(destination_db.root().groups().count(), 2);

        assert_eq!(destination_db.entries.len(), entry_count_before);
        assert_eq!(destination_db.groups.len(), group_count_before);

        // The two groups should be exactly the same after merging, since
        // nothing was performed during the merge.
        assert_eq!(destination_db, source_db);

        sleep();

        // Now modify an entry in the destination database, and merge again.
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "entry1_updated"));

        // Merging should ignore the change, since destination is more recent.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        let destination_db_just_after_merge = destination_db.clone();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // Merging twice in a row, even if the first merge updated the destination group,
        // should not create more changes.
        assert_eq!(destination_db_just_after_merge, destination_db);
    }

    /// Pure UI view state (IsExpanded, LastTopVisibleEntry) is written by
    /// clients without bumping modification times - with tied timestamps it
    /// must not count as divergence and must not fail the merge.
    #[test]
    fn test_view_state_only_divergence_is_not_a_merge_error() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let dest_expanded = destination_db.groups.get(&GROUP1_ID).unwrap().is_expanded;
        source_db.groups.get_mut(&GROUP1_ID).unwrap().is_expanded = !dest_expanded;
        source_db
            .groups
            .get_mut(&GROUP2_ID)
            .unwrap()
            .last_top_visible_entry = Some(ENTRY1_ID);

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        // On a tie the destination keeps its own view state.
        assert_eq!(
            destination_db.groups.get(&GROUP1_ID).unwrap().is_expanded,
            dest_expanded
        );
        assert_eq!(
            destination_db
                .groups
                .get(&GROUP2_ID)
                .unwrap()
                .last_top_visible_entry,
            None
        );
    }

    /// Test that a new entry in source is added to destination when merging.
    #[test]
    fn test_add_new_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // create a new entry in source_db and retain its id
        let new_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "new_entry"))
            .id();

        // merge source_db into destination_db -- this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);

        let new_entry = destination_db
            .entry(new_entry_id)
            .expect("New entry should exist");
        assert_eq!(new_entry.get(fields::TITLE), Some("new_entry"));

        // Merging the same group again should not create a duplicate entry.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);
    }

    /// Test that an entry that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_entry_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new entry in source_db that will be marked as deleted in destination_db
        let deleted_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        // mark the entry as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_entry_id.uuid(), Some(Times::now()));

        // merge source_db into destination_db -- the entry should not be added
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
    }

    /// Test that an entry that is updated and moved to a group in source but that group is deleted
    /// later in dest should cause the group to be re-added and the entry to be moved there.
    #[test]
    fn test_updated_entry_under_deleted_group() {
        let mut destination_db = create_test_database();

        let modified_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected("Title", "original_title"))
            .id();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // perform the update of the entry in source_db and move it to the group that will be
        // deleted
        source_db
            .entry_mut(modified_entry_id)
            .unwrap()
            .track_changes()
            .edit(|e| {
                e.set_unprotected("Title", "modified_title");
            })
            .move_to(deleted_group_id)
            .unwrap();

        sleep();

        // delete the group in destination_db
        destination_db.group_mut(deleted_group_id).unwrap().remove();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should be re-added and the entry moved there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3); // recreate group, move entry, update entry

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(modified_entry_id).is_some());
    }

    /// Test that a group that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_group_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new group in source_db
        let deleted_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        // mark the group as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_group_id.uuid(), Some(Times::now()));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_none());
    }

    /// Test that an entry that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_entry_in_source() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_group_in_source() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.group(deleted_group_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that an entry that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_entry_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        sleep();

        // modify the entry in destination_db
        destination_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "modified_in_destination"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_some());
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group subtree that is marked as deleted in the source database is deleted from
    /// destination
    #[test]
    fn test_group_subtree_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        // mark the entire group subtree as deleted in source_db
        source_db
            .root_mut()
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entire subtree should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 2);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_none());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a tree that was deleted in source, but contains a group that is newer in
    /// destination is only partially deleted.
    #[test]
    fn test_group_subtree_partial_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // mark the entire group subtree as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the deleted subgroup in destination_db to be newer than the deletion time
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.notes = Some("modified in destination".to_string());
            });

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entry and subgroup should be deleted, but the group should
        // remain
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_group_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the group in destination_db
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| g.notes = Some("modified_in_destination".to_string()));

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but has new entries
    /// added in destination is not deleted
    #[test]
    fn test_deleted_group_has_new_entries() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // add a new entry to the deleted group in destination_db
        let new_entry_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry_in_deleted_group");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
        assert!(!destination_db.deleted_objects.contains_key(&new_entry_id.uuid()));
    }

    fn second(second: i64) -> Option<chrono::NaiveDateTime> {
        Some(Times::epoch() + chrono::TimeDelta::seconds(second))
    }

    fn new_group(db: &mut Database, parent: GroupId, at: i64) -> GroupId {
        let mut parent = db.group_mut(parent).unwrap();
        let mut group = parent.add_group();
        group.times.last_modification = second(at);
        group.times.location_changed = second(at);
        group.id()
    }

    fn new_entry(db: &mut Database, parent: GroupId, at: i64) -> EntryId {
        let mut parent = db.group_mut(parent).unwrap();
        let mut entry = parent.add_entry();
        entry.times.location_changed = second(at);
        let id = entry.id();
        change(db, id, at);
        id
    }

    /// Another version of an entry, with a file of its own.
    fn change(db: &mut Database, id: EntryId, at: i64) {
        let mut entry = db.entry_mut(id).unwrap();
        let mut earlier = crate::db::Entry::clone(&entry);
        let mut history = earlier.history.take().unwrap_or_default();
        if !earlier.attachments.is_empty() {
            history.add_entry(earlier);
        }
        entry.history = Some(history);
        entry.set_unprotected(fields::NOTES, at.to_string());
        entry.remove_attachment_by_name("file");
        entry.add_attachment("file", Value::unprotected(at.to_string().into_bytes()));
        entry.times.last_modification = second(at);
    }

    /// The versions of an entry, the present one included. Each has to hold its own file.
    fn versions(db: &Database, id: EntryId) -> std::collections::BTreeSet<String> {
        let entry = db.entry(id).unwrap();
        let earlier = entry.history.iter().flat_map(|history| &history.entries);
        let versions = earlier.chain([&*entry]).map(|version| {
            let notes = version.get(fields::NOTES).unwrap().to_string();
            let file = db.attachment(version.attachments["file"]).unwrap();
            assert_eq!(file.data.get(), notes.as_bytes());
            notes
        });
        versions.collect()
    }

    fn move_entry(db: &mut Database, id: EntryId, to: GroupId, at: i64) {
        let mut entry = db.entry_mut(id).unwrap();
        entry.move_to(to).unwrap();
        entry.times.location_changed = second(at);
    }

    fn move_group(db: &mut Database, id: GroupId, to: GroupId, at: i64) {
        let mut group = db.group_mut(id).unwrap();
        group.move_to(to).unwrap();
        group.times.location_changed = second(at);
    }

    fn delete_entry(db: &mut Database, id: EntryId, at: i64) {
        db.entry_mut(id).unwrap().track_changes().remove();
        db.deleted_objects.insert(id.uuid(), second(at));
    }

    /// Delete a group for good, with everything in it.
    fn delete_group(db: &mut Database, id: GroupId, at: i64) {
        let earlier = db.deleted_objects.clone();
        db.group_mut(id).unwrap().track_changes().remove().unwrap();
        for (uuid, time) in &mut db.deleted_objects {
            *time = earlier.get(uuid).copied().unwrap_or(second(at));
        }
    }

    /// A group or an entry and the groups above it, without the root.
    fn way_up(db: &Database, id: uuid::Uuid) -> Vec<uuid::Uuid> {
        let above = |id| match db.entries.get(&EntryId::from_uuid(id)) {
            Some(entry) => Some(entry.parent),
            None => db.groups[&GroupId::from_uuid(id)].parent,
        };
        let way = std::iter::successors(Some(id), |id| above(*id).map(|parent| parent.uuid()));
        way.filter(|id| *id != db.root().id().uuid()).collect()
    }

    /// Whatever is still there has no tombstone and all the versions both sides hold, except for
    /// the present one in `source` where `dest` has a later one: the merge does not archive that.
    /// And what nobody has deleted after its own last change or move is still there.
    fn look_after(dest: &Database, source: &Database, merged: &Database) {
        for uuid in merged.deleted_objects.keys() {
            assert!(!merged.entries.contains_key(&EntryId::from_uuid(*uuid)));
            assert!(!merged.groups.contains_key(&GroupId::from_uuid(*uuid)));
        }
        for (holder, other) in [(dest, source), (source, dest)] {
            let may_go = |id: uuid::Uuid, times: &Times| {
                let deleted = other.deleted_objects.get(&id);
                deleted.is_some_and(|at| *at >= times.last_modification.max(times.location_changed))
            };
            for (id, entry) in &holder.entries {
                if !merged.entries.contains_key(id) {
                    assert!(!other.entries.contains_key(id) && may_go(id.uuid(), &entry.times));
                    continue;
                }
                let mut held = versions(holder, *id);
                let later = dest.entries.get(id).map(|ours| ours.times.last_modification);
                if later > Some(entry.times.last_modification) {
                    held.remove(entry.get(fields::NOTES).unwrap());
                }
                assert!(versions(merged, *id).is_superset(&held));
            }
            for (id, group) in &holder.groups {
                if !merged.groups.contains_key(id) {
                    assert!(!other.groups.contains_key(id) && may_go(id.uuid(), &group.times));
                }
            }
        }
    }

    /// Merge `source` into `dest`, with nothing left out and no warning.
    fn merged(dest: &Database, source: &Database) -> (Database, super::MergeLog) {
        let mut merged = dest.clone();
        let log = merged.merge(source).unwrap();
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
        look_after(dest, source, &merged);
        (merged, log)
    }

    /// Merge two copies on both devices. Both come to the same tree and the same tombstones, and
    /// merging again changes nothing but earlier versions that catch up.
    fn merged_both_ways(a: &Database, b: &Database) -> [(Database, super::MergeLog); 2] {
        let places = |db: &Database| {
            let entries = db
                .entries
                .iter()
                .map(|(id, entry)| (id.uuid(), Some(entry.parent)));
            let groups = db.groups.iter().map(|(id, group)| (id.uuid(), group.parent));
            entries
                .chain(groups)
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let without_history = |db: &Database| {
            let mut db = db.clone();
            db.entries.values_mut().for_each(|entry| entry.history = None);
            (db.entries, db.groups, db.deleted_objects)
        };
        let both = [merged(a, b), merged(b, a)];
        let [(on_a, _), (on_b, _)] = &both;
        assert_eq!(places(on_a), places(on_b));
        assert_eq!(on_a.deleted_objects, on_b.deleted_objects);
        for (one, other) in [(on_a, on_b), (on_b, on_a)] {
            assert!(without_history(&merged(one, other).0) == without_history(one));
        }
        both
    }

    fn group_events(log: &super::MergeLog) -> Vec<(GroupId, String)> {
        let events = log.events.iter().filter_map(|event| match event.target {
            super::MergeEventTarget::Group(id) => Some((id, format!("{:?}", event.event_type))),
            super::MergeEventTarget::Entry(_) => None,
        });
        events.collect()
    }

    /// The everyday case in a vault two people share: one puts an entry into a group, and the
    /// other one, who has not seen it, deletes the group for good after that.
    #[test]
    fn an_entry_put_into_a_group_deleted_elsewhere_survives() {
        let mut base = Database::new();
        let root = base.root().id();
        let group = new_group(&mut base, root, 1);
        let old = new_entry(&mut base, group, 2);
        let known = new_entry(&mut base, root, 3);
        let mut deleted = base.clone();
        delete_group(&mut deleted, group, 50);
        // A file under a number the other side uses for another one.
        new_entry(&mut deleted, root, 51);

        let mut added = base.clone();
        let new = new_entry(&mut added, group, 39);
        change(&mut added, new, 40);
        // Some programs set only the time of the move.
        let mut moved = base.clone();
        move_entry(&mut moved, known, group, 40);
        let mut moved_and_changed = moved.clone();
        change(&mut moved_and_changed, known, 41);

        for (ours, id, held) in [
            (added, new, vec!["39", "40"]),
            (moved, known, vec!["3"]),
            (moved_and_changed, known, vec!["3", "41"]),
        ] {
            let [(here, log_here), (there, log_there)] = merged_both_ways(&ours, &deleted);
            for merged in [&here, &there] {
                assert_eq!(merged.entry(id).unwrap().parent().id(), group);
                assert!(versions(merged, id).iter().eq(&held));
                assert!(merged.entry(old).is_none(), "that one was deleted with the group");
                assert!(!merged.deleted_objects.contains_key(&group.uuid()));
            }
            assert_eq!(group_events(&log_here), []);
            assert_eq!(group_events(&log_there), [(group, "Created".to_string())]);
        }
    }

    /// The whole way to what is still alive stays, and nothing beside it.
    #[test]
    fn a_group_deleted_elsewhere_stays_as_the_way_to_what_lives_below_it() {
        let mut base = Database::new();
        let root = base.root().id();
        let shelf = new_group(&mut base, root, 1);
        let above = new_group(&mut base, shelf, 1);
        let way = new_group(&mut base, above, 1);
        let below = new_group(&mut base, way, 1);
        let beside = [above, way, below].map(|parent| new_group(&mut base, parent, 1));
        let old = [way, beside[0]].map(|parent| new_entry(&mut base, parent, 2));
        let mut deleted = base.clone();
        delete_group(&mut deleted, above, 50);

        let mut with_entry = base.clone();
        new_entry(&mut with_entry, below, 40);
        // An empty group nobody has deleted is alive as well.
        let mut with_group = base.clone();
        new_group(&mut with_group, below, 40);

        for ours in [with_entry, with_group] {
            for (merged, log) in merged_both_ways(&ours, &deleted) {
                for id in [above, way, below] {
                    assert!(merged.group(id).is_some());
                    assert!(!group_events(&log).contains(&(id, "Deleted".to_string())));
                }
                assert!(beside.iter().all(|id| merged.group(*id).is_none()));
                assert!(old.iter().all(|id| merged.entry(*id).is_none()));
            }
        }
    }

    /// A group both sides hold stands where it was moved last, also when one of the two places is
    /// in a group that was deleted.
    #[test]
    fn a_group_moved_out_of_or_into_a_deleted_one_survives() {
        let mut base = Database::new();
        let root = base.root().id();
        let [group, elsewhere] = [(); 2].map(|()| new_group(&mut base, root, 1));

        // Moved out of it before it was deleted, and the other side still has it in there.
        let mut ours = base.clone();
        let inner = new_group(&mut ours, group, 2);
        let entry = new_entry(&mut ours, inner, 2);
        let mut deleted = ours.clone();
        move_group(&mut deleted, inner, elsewhere, 40);
        delete_group(&mut deleted, group, 50);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert_eq!(merged.group(inner).unwrap().parent().unwrap().id(), elsewhere);
            assert_eq!(merged.entry(entry).unwrap().parent().id(), inner);
            assert!(merged.group(group).is_none(), "nothing is left in it");
        }

        // Moved into it by a side that does not know it is going to be deleted.
        let mut deleted = base.clone();
        let inner = new_group(&mut deleted, elsewhere, 2);
        let entry = new_entry(&mut deleted, inner, 2);
        let mut ours = deleted.clone();
        move_group(&mut ours, inner, group, 40);
        delete_group(&mut deleted, group, 50);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert_eq!(merged.group(inner).unwrap().parent().unwrap().id(), group);
            assert_eq!(merged.entry(entry).unwrap().parent().id(), inner);
        }
    }

    /// A deletion still is one. Only what was changed after it stays.
    #[test]
    fn a_deleted_group_goes_when_nothing_is_left_in_it() {
        let mut base = Database::new();
        let root = base.root().id();
        let group = new_group(&mut base, root, 1);
        let old = new_entry(&mut base, group, 2);
        let moved = new_entry(&mut base, group, 3);
        let mut deleted = base.clone();
        move_entry(&mut deleted, moved, root, 40);
        delete_group(&mut deleted, group, 50);

        // Changed later, but it is not in the group any more.
        let mut ours = base.clone();
        change(&mut ours, moved, 60);
        change(&mut ours, old, 49);
        for (merged, log) in merged_both_ways(&ours, &deleted) {
            assert!(merged.group(group).is_none());
            assert!(merged.entry(old).is_none());
            assert_eq!(merged.entry(moved).unwrap().parent().id(), root);
            assert!(group_events(&log).iter().all(|(_, event)| event == "Deleted"));
        }

        // Deleted with the group and changed after that.
        change(&mut ours, old, 60);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert_eq!(merged.entry(old).unwrap().parent().id(), group);
        }

        // The group itself was.
        let mut ours = base.clone();
        ours.group_mut(group).unwrap().times.last_modification = second(60);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert!(merged.group(group).is_some());
            assert!(merged.entry(old).is_none());
        }
    }

    /// Some programs write no times. A deletion without one does not hold against a change with
    /// one, on neither side, and a group that goes needs no time.
    #[test]
    fn a_deletion_without_a_time_means_the_same_on_both_sides() {
        let mut base = Database::new();
        let root = base.root().id();
        let group = new_group(&mut base, root, 1);
        let entry = new_entry(&mut base, group, 2);
        let mut deleted = base.clone();
        delete_group(&mut deleted, group, 50);
        for time in deleted.deleted_objects.values_mut() {
            *time = None;
        }
        for (merged, _) in merged_both_ways(&base, &deleted) {
            assert_eq!(merged.entry(entry).unwrap().parent().id(), group);
        }

        let mut undated = Database::new();
        let root = undated.root().id();
        let group = new_group(&mut undated, root, 1);
        undated.group_mut(group).unwrap().times.last_modification = None;
        undated.group_mut(group).unwrap().times.location_changed = None;
        let mut deleted = undated.clone();
        delete_group(&mut deleted, group, 50);
        for (merged, _) in merged_both_ways(&undated, &deleted) {
            assert!(merged.group(group).is_none());
        }
    }

    /// Out of the recycle bin on one device, after another one has emptied it. A program that sets
    /// only the time of the move is as good as one that sets both.
    #[test]
    fn what_is_moved_after_it_was_deleted_elsewhere_is_still_there() {
        let mut base = Database::new();
        let root = base.root().id();
        let [bin, safe] = [(); 2].map(|()| new_group(&mut base, root, 1));
        let group = new_group(&mut base, bin, 2);
        let entry = new_entry(&mut base, bin, 3);
        let left = new_entry(&mut base, bin, 3);
        let mut emptied = base.clone();
        delete_group(&mut emptied, group, 20);
        for id in [entry, left] {
            delete_entry(&mut emptied, id, 20);
        }
        // To where it is safe, or within the bin, where it was put again.
        for to in [safe, bin] {
            let mut ours = base.clone();
            move_entry(&mut ours, entry, to, 30);
            move_group(&mut ours, group, to, 30);
            let mut both_times = ours.clone();
            both_times.entry_mut(entry).unwrap().times.last_modification = second(30);
            both_times.group_mut(group).unwrap().times.last_modification = second(30);
            for ours in [ours, both_times] {
                for (merged, _) in merged_both_ways(&ours, &emptied) {
                    assert_eq!(merged.entry(entry).unwrap().parent().id(), to);
                    assert_eq!(merged.group(group).unwrap().parent().unwrap().id(), to);
                    assert!(merged.entry(left).is_none());
                }
            }
        }
        // Moved before it was deleted.
        let mut ours = base.clone();
        move_entry(&mut ours, entry, safe, 19);
        move_group(&mut ours, group, safe, 19);
        for (merged, _) in merged_both_ways(&ours, &emptied) {
            assert!(merged.entry(entry).is_none());
            assert!(merged.group(group).is_none());
        }
    }

    /// Who takes a group out of the recycle bin takes out what is in it. Nothing in there says so
    /// itself, only the group has a new time.
    #[test]
    fn a_group_moved_after_it_was_deleted_elsewhere_keeps_what_is_in_it() {
        let mut base = Database::new();
        let root = base.root().id();
        let [bin, safe] = [(); 2].map(|()| new_group(&mut base, root, 1));
        let shelf = new_group(&mut base, bin, 1);
        let above = new_group(&mut base, shelf, 1);
        let below = new_group(&mut base, above, 1);
        let [on_shelf, in_above, in_below] = [shelf, above, below].map(|group| new_entry(&mut base, group, 2));
        let everything = [on_shelf, in_above, in_below];
        let held = |db: &Database| everything.map(|id| db.entry(id).is_some());

        let mut emptied = base.clone();
        delete_group(&mut emptied, shelf, 20);
        // Whichever group is moved, all below it comes along and nothing above it does.
        for (moved, expected) in [
            (shelf, [true, true, true]),
            (above, [false, true, true]),
            (below, [false, false, true]),
        ] {
            let mut ours = base.clone();
            move_group(&mut ours, moved, safe, 30);
            for (merged, _) in merged_both_ways(&ours, &emptied) {
                assert_eq!(held(&merged), expected);
                assert_eq!(merged.group(moved).unwrap().parent().unwrap().id(), safe);
                assert_eq!(merged.entry(in_below).unwrap().parent().id(), below);
            }
            let mut ours = base.clone();
            move_group(&mut ours, moved, safe, 19);
            for (merged, _) in merged_both_ways(&ours, &emptied) {
                assert_eq!(held(&merged), [false; 3], "moved before that");
            }
        }

        // One device deletes something on its own, the other one moves a group far above it. That
        // is not about what was deleted.
        let mut ours = base.clone();
        move_group(&mut ours, shelf, safe, 30);
        let mut deleted = base.clone();
        delete_group(&mut deleted, below, 20);
        delete_entry(&mut deleted, on_shelf, 20);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert_eq!(held(&merged), [false, true, false]);
            assert!(merged.group(below).is_none());
        }

        // A new name for the group says nothing about what is in it. KeePassXC even gives a group
        // a new time when an entry is put into it or taken out.
        let mut ours = base.clone();
        ours.group_mut(shelf).unwrap().times.last_modification = second(30);
        for (merged, _) in merged_both_ways(&ours, &emptied) {
            assert_eq!(held(&merged), [false; 3]);
            assert!(merged.group(shelf).is_some());
        }
    }

    /// A move counts for what is in the group only if the group outlives its deletion by it. One
    /// that was deleted after that takes everything along, also what was deleted before it.
    #[test]
    fn a_group_deleted_after_it_was_moved_brings_nothing_back() {
        let mut base = Database::new();
        let root = base.root().id();
        let safe = new_group(&mut base, root, 1);
        let outer = new_group(&mut base, root, 1);
        let inner = new_group(&mut base, outer, 1);
        let [in_outer, in_inner] = [outer, inner].map(|group| new_entry(&mut base, group, 1));
        let entry_moved = new_entry(&mut base, inner, 10);

        // One device takes the group apart: an entry out of it, one deleted on its own, both in
        // the second the other device has moved that entry in, and then all the rest.
        let mut deleted = base.clone();
        move_entry(&mut deleted, entry_moved, safe, 10);
        delete_entry(&mut deleted, in_outer, 10);
        delete_group(&mut deleted, inner, 10);
        delete_group(&mut deleted, outer, 30);
        let mut ours = base.clone();
        move_group(&mut ours, outer, safe, 20);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert_eq!(merged.groups.len(), 2);
            assert_eq!(merged.entries.len(), 1);
            assert_eq!(merged.entry(entry_moved).unwrap().parent().id(), safe);
        }

        // Only the outer one was moved after its deletion.
        let mut deleted = base.clone();
        delete_entry(&mut deleted, in_inner, 10);
        delete_group(&mut deleted, outer, 20);
        deleted.deleted_objects.insert(inner.uuid(), second(30));
        let mut ours = base.clone();
        move_group(&mut ours, outer, safe, 25);
        for (merged, _) in merged_both_ways(&ours, &deleted) {
            assert!(merged.entry(in_outer).is_some());
            assert!(merged.entry(in_inner).is_none());
            assert!(merged.group(inner).is_none());
        }

        // Some programs write no times, for the entry and for its deletion.
        let mut undated = base.clone();
        undated.entry_mut(in_outer).unwrap().times.last_modification = None;
        undated.entry_mut(in_outer).unwrap().times.location_changed = None;
        let mut deleted = undated.clone();
        delete_group(&mut deleted, outer, 30);
        deleted.deleted_objects.insert(in_outer.uuid(), None);
        for (merged, _) in merged_both_ways(&undated, &deleted) {
            assert_eq!(merged.groups.len(), 2);
            assert_eq!(merged.entries.len(), 0);
        }
    }

    /// Who deletes a group for good knows nothing of a new one in it, and what was moved into that
    /// one is deleted where it was before. It comes along when one of the two is moved later.
    #[test]
    fn a_new_group_brings_along_what_was_put_into_it() {
        let mut base = Database::new();
        let root = base.root().id();
        let [bin, safe] = [(); 2].map(|()| new_group(&mut base, root, 1));
        let outer = new_group(&mut base, bin, 1);
        let known = new_group(&mut base, outer, 1);
        let [entry, below] = [outer, known].map(|group| new_entry(&mut base, group, 1));
        let mut emptied = base.clone();
        delete_group(&mut emptied, outer, 20);

        let mut ours = base.clone();
        let new = new_group(&mut ours, outer, 10);
        let newer = new_group(&mut ours, new, 10);
        move_entry(&mut ours, entry, newer, 10);
        move_group(&mut ours, known, newer, 10);
        for restored in [outer, new] {
            let mut ours = ours.clone();
            move_group(&mut ours, restored, safe, 30);
            for (merged, _) in merged_both_ways(&ours, &emptied) {
                assert_eq!(merged.entry(entry).unwrap().parent().id(), newer);
                assert_eq!(merged.entry(below).unwrap().parent().id(), known);
                assert_eq!(merged.group(restored).unwrap().parent().unwrap().id(), safe);
                assert_eq!(merged.group(outer).is_some(), restored == outer);
            }
        }
        // Nobody has moved one of them since.
        for (merged, _) in merged_both_ways(&ours, &emptied) {
            assert!(merged.group(newer).is_some());
            assert!(merged.entry(entry).is_none());
            assert!(merged.group(known).is_none());
        }
    }

    /// Two moves in one second, or one without a time. Where nothing says which one was later, the
    /// place outside of a deleted group is the one both sides take.
    #[test]
    fn a_move_nobody_can_rank_leaves_the_deleted_group() {
        for (inside_at, outside_at) in [
            (second(10), second(10)),
            (None, second(10)),
            (second(10), None),
            (None, None),
        ] {
            for changed in [false, true] {
                let mut inside = Database::new();
                let root = inside.root().id();
                let [group, safe] = [(); 2].map(|()| new_group(&mut inside, root, 1));
                let entry = new_entry(&mut inside, group, 2);
                let inner = new_group(&mut inside, group, 2);
                let mut outside = inside.clone();
                move_entry(&mut outside, entry, safe, 10);
                move_group(&mut outside, inner, safe, 10);
                if changed {
                    change(&mut outside, entry, 11);
                }
                delete_group(&mut outside, group, 50);
                for (db, at) in [(&mut inside, inside_at), (&mut outside, outside_at)] {
                    db.entry_mut(entry).unwrap().times.location_changed = at;
                    db.group_mut(inner).unwrap().times.location_changed = at;
                }
                for (merged, _) in merged_both_ways(&inside, &outside) {
                    assert_eq!(merged.entry(entry).unwrap().parent().id(), safe);
                    assert_eq!(merged.group(inner).unwrap().parent().unwrap().id(), safe);
                    assert!(merged.group(group).is_none());
                    // The time of the move that counts, on both.
                    assert_eq!(merged.entry(entry).unwrap().times.location_changed, outside_at);
                    assert_eq!(merged.group(inner).unwrap().times.location_changed, outside_at);
                }
            }
        }
    }

    /// One device turns groups around, and the times do not say that of all of them.
    /// The other device has done nothing, so there is nothing to refuse. What cannot be done
    /// without the move nobody can rank stays as it is, with a warning.
    #[test]
    fn a_move_nobody_can_rank_makes_no_circle() {
        let ambiguous = |dest: &Database, source: &Database| {
            let mut merged = dest.clone();
            let log = merged.merge(source).unwrap();
            look_after(dest, source, &merged);
            let groups = log.warnings.iter().map(|warning| match warning {
                super::MergeWarning::AmbiguousGroupMove { group } => *group,
                other => panic!("{:?}", other),
            });
            (merged, groups.collect::<std::collections::HashSet<_>>())
        };
        let parent = |db: &Database, id| db.group(id).unwrap().parent().unwrap().id();

        for (before, after) in [([None, None], [20, 21]), ([second(10), second(10)], [10, 10])] {
            let mut base = Database::new();
            let root = base.root().id();
            let deleted = new_group(&mut base, root, 1);
            let above = new_group(&mut base, deleted, 1);
            let below = new_group(&mut base, above, 1);
            let between = new_group(&mut base, root, 1);
            for (group, at) in [(above, before[0]), (below, before[1])] {
                base.group_mut(group).unwrap().times.location_changed = at;
            }
            let mut turned = base.clone();
            move_group(&mut turned, below, root, after[0]);
            move_group(&mut turned, between, below, 22);
            move_group(&mut turned, above, between, after[1]);
            delete_group(&mut turned, deleted, 50);

            let (merged, unranked) = ambiguous(&base, &turned);
            assert!(unranked.len() == 2 && unranked.contains(&above) && unranked.contains(&below));
            assert_eq!(parent(&merged, above), deleted);
            assert_eq!(parent(&merged, below), above);
            assert_eq!(parent(&merged, between), below, "that one has a time");
            assert_eq!(merged.group(above).unwrap().times.location_changed, before[0]);
            let (merged, unranked) = ambiguous(&turned, &base);
            assert!(unranked.len() == 1 && unranked.contains(&below));
            assert_eq!(parent(&merged, above), between);
            assert!(merged.group(deleted).is_none());
        }

        // The other moves have a time, but one leads below the first group, and the next below that.
        let mut base = Database::new();
        let root = base.root().id();
        let outer = new_group(&mut base, root, 1);
        let above = new_group(&mut base, outer, 1);
        let below = new_group(&mut base, above, 1);
        base.group_mut(below).unwrap().times.location_changed = None;
        let mut turned = base.clone();
        move_group(&mut turned, below, root, 20);
        move_group(&mut turned, above, below, 21);
        move_group(&mut turned, outer, above, 22);
        for (dest, source) in [(&base, &turned), (&turned, &base)] {
            let (merged, unranked) = ambiguous(dest, source);
            assert!(unranked.contains(&below));
            for id in [outer, above, below] {
                assert_eq!(parent(&merged, id), parent(dest, id));
            }
        }

        // Two devices, and a time for each move: that is refused.
        let mut base = Database::new();
        let root = base.root().id();
        let [one, two] = [(); 2].map(|()| new_group(&mut base, root, 1));
        let [mut a, mut b] = [base.clone(), base];
        move_group(&mut a, one, two, 20);
        move_group(&mut b, two, one, 21);
        for (dest, source) in [(&a, &b), (&b, &a)] {
            let error = dest.clone().merge(source).unwrap_err();
            assert!(matches!(error, super::MergeError::MoveGroupError(_)));
        }
    }

    /// Without a deleted group nothing decides between two places. The entry stays where it is, and
    /// does not get the time of a move it has not made: the next merge would find two equal times
    /// and say nothing any more.
    #[test]
    fn an_entry_that_was_not_moved_gets_no_time_for_it() {
        let mut ours = Database::new();
        let root = ours.root().id();
        let [here, there] = [(); 2].map(|()| new_group(&mut ours, root, 1));
        let entry = new_entry(&mut ours, here, 2);
        let mut theirs = ours.clone();
        move_entry(&mut theirs, entry, there, 20);
        change(&mut theirs, entry, 20);
        ours.entry_mut(entry).unwrap().times.location_changed = None;
        for _ in 0..2 {
            let log = ours.merge(&theirs).unwrap();
            assert!(matches!(
                log.warnings.as_slice(),
                [super::MergeWarning::AmbiguousEntryMove { .. }]
            ));
            assert_eq!(ours.entry(entry).unwrap().parent().id(), here);
            assert_eq!(ours.entry(entry).unwrap().times.location_changed, None);
        }
    }

    /// A file cannot hold a group without a way to the root, a database made by hand can. That is
    /// an error, and neither a panic nor a loop without an end.
    #[test]
    fn a_group_without_a_way_to_the_root_is_an_error() {
        let mut dest = Database::new();
        let mut source = dest.clone();
        let root = source.root().id();
        let above = new_group(&mut source, root, 1);
        let below = new_group(&mut source, above, 1);
        for parent in [
            None,
            Some(below),
            Some(GroupId::from_uuid(uuid::Uuid::from_u128(7))),
        ] {
            source.groups.get_mut(&above).unwrap().parent = parent;
            let error = dest.merge(&source).unwrap_err();
            assert!(matches!(error, super::MergeError::GroupOutsideOfTheTree(_)));
        }

        // Or one that is listed in a group below it.
        source.groups.get_mut(&above).unwrap().parent = Some(root);
        source.groups.get_mut(&below).unwrap().groups.insert(above);
        for id in [above, below] {
            dest.deleted_objects.insert(id.uuid(), second(50));
        }
        dest.merge(&source).unwrap();
        assert_eq!(dest.groups.len(), 1);
    }

    /// What has happened to a group or an entry, whatever its times say.
    #[derive(Clone, Copy, PartialEq)]
    enum What {
        /// Or made, or an entry moved.
        Changed,
        MovedGroup,
        Deleted,
    }

    /// Everything that has happened to a copy of a vault, in order.
    type Past = std::collections::BTreeMap<(i64, uuid::Uuid), What>;

    /// Compare what a merge has left of `holder` with what has happened to the two. That says
    /// nothing about how the merge comes to it.
    fn compare_with_past(merged: &Database, holder: &Database, other: &Database, past: &Past, exact: bool) {
        let last = |id: uuid::Uuid| {
            let mut events = past.iter().rev().filter(|((_, of), _)| *of == id);
            events.next().map(|((at, _), what)| (*at, *what))
        };
        let groups = holder.groups.keys().map(|id| id.uuid());
        for id in groups.chain(holder.entries.keys().map(|id| id.uuid())) {
            let there = |db: &Database| {
                let entry = db.entries.contains_key(&EntryId::from_uuid(id));
                entry || db.groups.contains_key(&GroupId::from_uuid(id))
            };
            if there(other) || !other.deleted_objects.contains_key(&id) {
                continue;
            }
            // Deleted, and after that nothing has happened to it or to a group it stood in. A
            // group can still be the way to something else.
            let way = way_up(holder, id);
            if way.iter().all(|id| matches!(last(*id), Some((_, What::Deleted)))) {
                let group = merged.groups.get(&GroupId::from_uuid(id));
                let way = group.is_some_and(|group| !group.entries.is_empty() || !group.groups.is_empty());
                assert!(!there(merged) || way, "deleted, and there again");
            }
            // Changed or moved last, or moved along with a group the other side does not have. If
            // it has the group, it has deleted what is in there on its own.
            let unknown = way
                .iter()
                .take_while(|id| !other.groups.contains_key(&GroupId::from_uuid(**id)));
            let latest = unknown.filter_map(|id| last(*id).map(|(at, what)| (at, *id, what)));
            let latest = latest.max_by_key(|(at, of, _)| (*at, *of == id));
            if let Some((_, of, what)) = latest.filter(|_| exact) {
                if of == id && what != What::Deleted || what == What::MovedGroup {
                    assert!(there(merged), "moved or changed last, and gone");
                }
            }
        }
    }

    /// Merge two copies on both devices, and compare that with what has happened to them. `None` if
    /// the devices need somebody to decide: `exact` times never do, unless both have moved groups.
    fn merged_after(a: &(Database, Past), b: &(Database, Past), exact: bool) -> Option<(Database, Past)> {
        let mut past = a.1.clone();
        past.extend(&b.1);
        let both = [(&a.0, &b.0), (&b.0, &a.0)].map(|(dest, source)| {
            let mut merged = dest.clone();
            merged.merge(source).map(|log| {
                look_after(dest, source, &merged);
                compare_with_past(&merged, dest, source, &past, exact);
                compare_with_past(&merged, source, dest, &past, exact);
                (merged, log.warnings.is_empty())
            })
        });
        let [Ok((merged, clean)), Ok((_, clean_there))] = both else {
            assert!(both.iter().all(|merged| merged.is_err()), "refused on one device");
            let alone = |ours: &Past, theirs: &Past| {
                let mut moves = ours.iter().filter(|(_, what)| **what == What::MovedGroup);
                moves.all(|(event, _)| theirs.contains_key(event))
            };
            assert!(!alone(&a.1, &b.1) && !alone(&b.1, &a.1), "refused for one device");
            return None;
        };
        assert_eq!(clean, clean_there, "a warning on one device");
        let undecided = a.0.entries.iter().any(|(id, ours)| {
            let theirs = b.0.entries.get(id).filter(|theirs| theirs.parent != ours.parent);
            theirs.is_some_and(|theirs| theirs.times.location_changed == ours.times.location_changed)
        });
        if !clean || undecided {
            assert!(!exact);
            return None;
        }
        merged_both_ways(&a.0, &b.0);
        Some((merged, past))
    }

    /// Two devices and the file they share, with groups and entries added, changed, moved, put into
    /// the recycle bin, taken out again and deleted for good in any order. In every other round the
    /// times of the moves are missing or rough. [`merged_after`] looks after every single merge.
    #[test]
    fn a_merge_does_what_has_happened_to_the_vault() {
        // Among these is each of the cases above.
        const ROUNDS: std::ops::Range<u64> = 5000..5400;
        for round in ROUNDS {
            let mut state = (round + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut random = |below: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as usize % below
            };
            let exact = round % 2 == 0;
            let mut base = Database::new();
            let root = base.root().id();
            let bin = new_group(&mut base, root, 0);
            let mut groups = vec![root, bin];
            let mut entries = Vec::new();
            for at in 1..5 {
                let parent = groups[random(groups.len())];
                groups.push(new_group(&mut base, parent, at));
                entries.push(new_entry(&mut base, groups[random(groups.len())], at));
            }
            let mut copies = [(); 3].map(|()| (base.clone(), Past::new()));
            for at in 5..10 + random(30) as i64 {
                // In some rounds the other device hardly does anything.
                let alone = round % 4 == 3;
                let device = if alone {
                    usize::from(random(6) == 0)
                } else {
                    random(2)
                };
                if random(8) == 0 {
                    if let Some(merged) = merged_after(&copies[device], &copies[2], exact) {
                        copies[device] = merged.clone();
                        copies[2] = merged;
                    }
                    continue;
                }
                let (db, past) = &mut copies[device];
                let before = db.clone();
                let here: Vec<_> = groups
                    .iter()
                    .copied()
                    .filter(|id| db.groups.contains_key(id))
                    .collect();
                let held: Vec<_> = entries
                    .iter()
                    .copied()
                    .filter(|id| db.entries.contains_key(id))
                    .collect();
                let to = here[random(here.len())];
                let group = here[random(here.len())];
                let inside = group == root || way_up(db, to.uuid()).contains(&group.uuid());
                // Mostly what is in the same group.
                let near = held.iter().filter(|id| db.entries[*id].parent == group);
                let near: Vec<_> = near.copied().collect();
                let near = if near.is_empty() { &held } else { &near };
                let entry = (!near.is_empty()).then(|| near[random(near.len())]);
                let in_bin = |id: &&GroupId| db.groups[id].parent == Some(bin);
                let groups_in_bin: Vec<_> = here.iter().filter(in_bin).copied().collect();
                let in_bin = |id: &&EntryId| db.entries[id].parent == bin;
                let entries_in_bin: Vec<_> = held.iter().filter(in_bin).copied().collect();
                match (random(16), entry) {
                    (0, _) => groups.push(new_group(db, to, at)),
                    (1, _) => entries.push(new_entry(db, to, at)),
                    (2, Some(entry)) => change(db, entry, at),
                    (3 | 4, Some(entry)) => move_entry(db, entry, to, at),
                    (5 | 6, Some(entry)) => delete_entry(db, entry, at),
                    (7 | 8, _) if !inside => move_group(db, group, to, at),
                    (9, _) if group != root => delete_group(db, group, at),
                    (10, _) => db.group_mut(group).unwrap().times.last_modification = second(at),
                    // A new group for what was in the old one.
                    (11, _) => {
                        let inside = db.groups[&group].entries.clone();
                        let new = new_group(db, group, at);
                        groups.push(new);
                        inside.into_iter().for_each(|id| move_entry(db, id, new, at));
                    }
                    // Into the recycle bin, out of it, and what is in it for good.
                    (12, _) if group != root && here.contains(&bin) => {
                        if !way_up(db, bin.uuid()).contains(&group.uuid()) {
                            move_group(db, group, bin, at);
                        }
                    }
                    (13, _) => {
                        groups_in_bin.iter().for_each(|id| delete_group(db, *id, at));
                        entries_in_bin.iter().for_each(|id| delete_entry(db, *id, at));
                    }
                    (14 | 15, _) if !groups_in_bin.is_empty() => {
                        move_group(db, groups_in_bin[random(groups_in_bin.len())], root, at);
                    }
                    (14, _) if !entries_in_bin.is_empty() => {
                        move_entry(db, entries_in_bin[random(entries_in_bin.len())], root, at);
                    }
                    _ => {}
                }
                note(past, &before, db, at);
                if !exact {
                    let rough = [None, second(at / 4 * 4)][random(4).min(1)];
                    let entries = db.entries.values_mut().map(|entry| &mut entry.times);
                    for times in entries.chain(db.groups.values_mut().map(|group| &mut group.times)) {
                        if times.location_changed == second(at) {
                            times.location_changed = rough;
                        }
                    }
                }
            }
            let [a, b, _] = &copies;
            merged_after(a, b, exact);
        }
    }

    /// Put into `past` what has happened between two states of one copy. A group that was moved to
    /// where it stood was moved as well.
    fn note(past: &mut Past, before: &Database, after: &Database, at: i64) {
        for (id, entry) in &after.entries {
            if before.entries.get(id) != Some(entry) {
                past.insert((at, id.uuid()), What::Changed);
            }
        }
        for (id, group) in &after.groups {
            let old = before.groups.get(id).map(|group| &group.times);
            if old.is_some_and(|old| old.location_changed != group.times.location_changed) {
                past.insert((at, id.uuid()), What::MovedGroup);
            } else if old != Some(&group.times) {
                past.insert((at, id.uuid()), What::Changed);
            }
        }
        let gone = after.deleted_objects.keys();
        for id in gone.filter(|id| !before.deleted_objects.contains_key(id)) {
            past.insert((at, *id), What::Deleted);
        }
    }

    /// Test that a new entry in a non-root group in source is added to destination when merging.
    #[test]
    fn test_add_new_non_root_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_entry_id = source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(new_entry_id).is_some());
    }

    // Test that a new entry in source under a new group/subgroup is added to destination when
    // merging.
    #[test]
    fn test_add_new_entry_new_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        let new_subgroup_id = source_db
            .group_mut(new_group_id)
            .unwrap()
            .add_group()
            .edit(|g| g.name = "new_subgroup".to_string())
            .id();

        let new_entry_id = source_db
            .group_mut(new_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry along with the new group and subgroup
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before + 2);

        assert!(destination_db.group(new_group_id).is_some());
        assert!(destination_db.group(new_subgroup_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());
    }

    /// Test that an entry is relocated from one group to another in source and the relocation
    /// is reflected in destination when merging.
    #[test]
    fn test_entry_relocation_existing_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // │       └── entry2 (ENTRY2_ID)   <-- this entry
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // └── group2 (GROUP2_ID)
        //     ├── entry2 (ENTRY2_ID)   <-- moved here
        //     └── subgroup2 (SUBGROUP2_ID)
        //
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry is relocated in source and modified in both source and destination
    /// and the correct content is kept after merging.
    #[test]
    fn test_entry_relocation_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // perform first edit of entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_source");
        });

        // relocate entry in source
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        sleep();

        // perform second edit of entry in destination
        destination_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_destination");
        });

        let entry_modified_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db and keep the
        // content from destination_db since it was modified later
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());
        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from destination is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_destination"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));
    }

    /// Test that if an entry is moved in source and modified in destination, the entry stays
    /// in the new location and gets the modifications.
    #[test]
    fn test_entry_relocation_in_destination_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // edit entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::TITLE, "entry2_modified_in_source");
        });

        let entry_modified_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate entry in destination
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should keep the location from destination and the content from
        // source
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from source is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_source"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));
    }

    /// Test that an entry can be relocated into a newly created group
    #[test]
    fn test_entry_relocation_new_group() {
        let mut destination_db = create_test_database();

        let new_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        sleep();

        // modify the entry in source
        source_db.entry_mut(new_entry_id).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "new_entry_modified_in_source");
        });

        // relocate the entry to the new group in source
        source_db
            .entry_mut(new_entry_id)
            .unwrap()
            .track_changes()
            .move_to(new_group_id)
            .expect("move successful");

        // perform the merge - this should create the new group and update and relocate the entry there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.entry(new_entry_id).is_some());
        let entry = destination_db.entry(new_entry_id).unwrap();
        assert_eq!(entry.parent().id(), new_group_id);
        assert_eq!(entry.get(fields::TITLE), Some("new_entry_modified_in_source"));
    }

    /// Test that a group relocation in source is reflected in destination when merging.
    #[test]
    fn test_group_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID) <-- this group
        // │       └── entry2 (ENTRY2_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //        └── subgroup1 (SUBGROUP1_ID) <-- moved here
        //            └── entry2 (ENTRY2_ID)

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the group in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry updated in destination is not touched when merging.
    #[test]
    fn test_update_in_destination_no_conflict() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in source is merged into destination when merging.
    #[test]
    fn test_update_in_source_no_conflict() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should update the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated
        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in both source and destination is merged correctly.
    #[test]
    fn test_update_with_conflicts() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_destination");
        });

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_source");
        });

        // perform the merge - this should merge the changes from both databases, keeping the newer
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated with the source change (newer)
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_source"));

        // check that history is preserved and contains both older versions
        let merged_history = entry.history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 2);
        assert_eq!(
            merged_history.entries[0].get(fields::TITLE),
            Some("entry1_updated_from_destination")
        );
        assert_eq!(merged_history.entries[1].get(fields::TITLE), Some("entry1"));

        // Merging again should not result in any additional change.
        let merge_result = destination_db.merge(&destination_db.clone()).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
    }

    /// Test that a group updated in source is merged into destination when merging.
    #[test]
    fn test_group_update_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should update the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());

        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );
        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(modification_timestamp)
        );
    }

    /// Test that a group updated in destination is not changed when merging.
    #[test]
    fn test_group_update_in_destination() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .edit_tracking(|g| {
                g.name = "subgroup1_updated_name".to_string();
            });

        let last_modification = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );

        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(last_modification)
        );
    }

    /// Test that a group updated in source and relocated is merged correctly.
    #[test]
    fn test_group_update_and_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.name = "subgroup1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update and relocate the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that a group updated in source and relocated in destionation is merged correctly.
    #[test]
    fn test_group_update_in_destination_and_relocation_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // rename group in source
        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate group in destination
        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update the group name from source and keep the new
        // location from destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    #[test]
    fn test_merge_untracked_group_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the group is not updated
        source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .edit(|g| {
                g.name = "group1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.group(GROUP1_ID).unwrap().times,
            source_db.group(GROUP1_ID).unwrap().times
        );

        // there will be an error during merge since the edit in source_db is not tracked and has
        // the same timestamp as the group in destination_db
        assert!(destination_db.merge(&source_db).is_err());

        // remove the timestamps to test warnings
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.last_modification = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.location_changed = None;

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 3);
        assert_eq!(merge_result.events.len(), 0);
    }

    #[test]
    fn test_merge_untracked_entry_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the entry is not updated
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| {
                e.set_unprotected("Title", "entry1_updated_title");
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().times,
            source_db.entry(ENTRY1_ID).unwrap().times
        );

        // there will be an error during merge since the edit in source_db is not tracked and has
        // the same timestamp as the entry in destination_db
        assert!(destination_db.merge(&source_db).is_err());

        // remove the timestamps to test warnings
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.location_changed = None;

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 3);
        assert_eq!(merge_result.events.len(), 0);
    }

    #[test]
    fn merge_imports_attachment_on_new_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        let entry_id = source_db.root_mut().add_entry().id();
        source_db
            .entry_mut(entry_id)
            .unwrap()
            .add_attachment("secret.bin", Value::protected(vec![1, 2, 3]));

        destination_db.merge(&source_db).unwrap();

        let entry = destination_db.entry(entry_id).unwrap();
        let attachment = entry.attachment_by_name("secret.bin").unwrap();
        assert_eq!(attachment.data.get(), &[1, 2, 3]);
        assert!(attachment.data.is_protected());
        assert_eq!(destination_db.num_attachments(), 1);
    }

    #[test]
    fn merge_remaps_colliding_attachment_ids() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .add_attachment("local.bin", Value::unprotected(vec![4, 5, 6]));
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        sleep();
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .add_attachment("remote.bin", Value::unprotected(vec![7, 8, 9]));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(60));

        destination_db.merge(&source_db).unwrap();

        assert_eq!(destination_db.num_attachments(), 2);
        assert_eq!(
            destination_db
                .entry(ENTRY2_ID)
                .unwrap()
                .attachment_by_name("local.bin")
                .unwrap()
                .data
                .get(),
            &[4, 5, 6]
        );
        assert_eq!(
            destination_db
                .entry(ENTRY1_ID)
                .unwrap()
                .attachment_by_name("remote.bin")
                .unwrap()
                .data
                .get(),
            &[7, 8, 9]
        );
    }

    #[test]
    fn merge_preserves_replaced_attachment_in_history() {
        let mut destination_db = create_test_database();
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .add_attachment("old.bin", Value::unprotected(vec![1, 1, 1]));
        let mut source_db = destination_db.clone();

        sleep();
        {
            let mut source_entry = source_db.entry_mut(ENTRY1_ID).unwrap();
            source_entry.remove_attachment_by_name("old.bin");
            source_entry.add_attachment("new.bin", Value::unprotected(vec![2, 2, 2]));
            source_entry.times.last_modification = Some(Times::now() + chrono::Duration::seconds(60));
        }

        destination_db.merge(&source_db).unwrap();

        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert!(entry.attachment_by_name("old.bin").is_none());
        assert_eq!(
            entry.attachment_by_name("new.bin").unwrap().data.get(),
            &[2, 2, 2]
        );
        let old_version = entry
            .history
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .find(|historical| historical.attachments.contains_key("old.bin"))
            .expect("destination attachment must survive in history");
        let old_id = old_version.attachments["old.bin"];
        assert_eq!(destination_db.attachment(old_id).unwrap().data.get(), &[1, 1, 1]);
    }

    /// Some programs move an entry without a new modification time, and an old
    /// file can lack the time of the move. The folder is no other version of
    /// the entry then, whichever side merges.
    #[test]
    fn merge_does_not_take_another_group_for_another_version() {
        let mut moved = create_test_database();
        let stayed = moved.clone();
        moved.entry_mut(ENTRY1_ID).unwrap().move_to(GROUP2_ID).unwrap();
        moved.entry_mut(ENTRY1_ID).unwrap().times.location_changed = Some(Times::now());
        let mut undated = stayed.clone();
        undated.entry_mut(ENTRY1_ID).unwrap().times.location_changed = None;
        for (mut dest, source) in [(moved.clone(), undated.clone()), (undated, moved)] {
            let group = dest.entry(ENTRY1_ID).unwrap().parent().id();
            let log = dest.merge(&source).unwrap();
            assert_eq!(dest.entry(ENTRY1_ID).unwrap().parent().id(), group);
            assert!(matches!(
                log.warnings.as_slice(),
                [super::MergeWarning::AmbiguousEntryMove { entry: ENTRY1_ID }]
            ));
        }
    }

    #[test]
    fn merge_reuses_equal_attachment_values() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        sleep();
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .add_attachment("existing.bin", Value::protected(vec![4, 2]));
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification = Some(Times::now() + chrono::Duration::seconds(60));

        sleep();
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .add_attachment("same-data.bin", Value::protected(vec![4, 2]));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification =
            Some(Times::now() + chrono::Duration::seconds(60));

        destination_db.merge(&source_db).unwrap();

        assert_eq!(destination_db.num_attachments(), 1);
        let first = destination_db
            .entry(ENTRY1_ID)
            .unwrap()
            .attachment_by_name("same-data.bin")
            .unwrap()
            .id();
        let second = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .attachment_by_name("existing.bin")
            .unwrap()
            .id();
        assert_eq!(first, second);
        assert_eq!(
            destination_db.attachment(first).unwrap().entries(false).count(),
            2
        );
    }

    #[test]
    fn merge_rejects_dangling_source_attachment_reference() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        let entry_id = source_db.root_mut().add_entry().id();
        source_db
            .entries
            .get_mut(&entry_id)
            .unwrap()
            .attachments
            .insert("missing.bin".into(), AttachmentId::new(99));

        let error = destination_db.merge(&source_db).unwrap_err();
        assert!(matches!(error, super::MergeError::AttachmentNotFound(_)));
    }
}
