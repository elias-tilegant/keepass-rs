use crate::db::Entry;

/// An entry's history
#[derive(Debug, Default, Eq, PartialEq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct History {
    pub(crate) entries: Vec<Entry>,
}

/// The entries in the order that [`History::get_entries`] gives them back in.
impl From<Vec<Entry>> for History {
    fn from(mut entries: Vec<Entry>) -> Self {
        for entry in &mut entries {
            // An earlier version has none of its own.
            entry.history = None;
        }
        History { entries }
    }
}

impl History {
    pub fn add_entry(&mut self, mut entry: Entry) {
        // DISCUSS: should we make sure that the last modification time is not the same
        // or older than the entry at the top of the history?
        if entry.history.is_some() {
            // Remove the history from the new history entry to avoid having
            // an exponential number of history entries.
            entry.history.take().unwrap();
        }
        self.entries.insert(0, entry);
    }

    pub fn get_entries(&self) -> &Vec<Entry> {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{EntryId, GroupId};
    use uuid::Uuid;

    #[test]
    fn a_history_from_entries_is_the_one_made_step_by_step() {
        let entries: Vec<Entry> = (1..=3)
            .map(|number| {
                let id = Uuid::from_u128(number);
                let mut entry = Entry::with_id(EntryId::from_uuid(id), GroupId::from_uuid(id));
                entry.history = Some(History::default());
                entry
            })
            .collect();
        let mut history = History::default();
        for entry in entries.iter().rev() {
            history.add_entry(entry.clone());
        }
        assert_eq!(History::from(entries), history);
    }
}
