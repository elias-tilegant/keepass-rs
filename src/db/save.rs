use thiserror::Error;

use crate::{
    config::DatabaseVersion,
    db::{Database, GroupId, LimitError, MAX_GROUP_DEPTH},
    DatabaseKey,
};

impl Database {
    pub fn save(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<(), DatabaseSaveError> {
        use crate::format::kdbx4::dump_kdbx4;

        match self.config.version {
            DatabaseVersion::KDB(_) => Err(DatabaseSaveError::UnsupportedVersion),
            DatabaseVersion::KDB2(_) => Err(DatabaseSaveError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => Err(DatabaseSaveError::UnsupportedVersion),
            DatabaseVersion::KDB4(_) => dump_kdbx4(self, &key, destination),
        }
    }

    /// Whether groups stand in each other deeper than a file may have them.
    pub(crate) fn is_nested_too_deep(&self) -> bool {
        let mut level: Vec<GroupId> = vec![self.root];
        for _ in 0..=MAX_GROUP_DEPTH {
            level = level
                .iter()
                .filter_map(|id| self.groups.get(id))
                .flat_map(|group| group.groups.iter().copied())
                .collect();
        }
        !level.is_empty()
    }
}

#[derive(Debug, Error)]
pub enum DatabaseSaveError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Serialization(#[from] quick_xml::SeError),

    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    #[error(transparent)]
    Random(#[from] getrandom::Error),

    #[error("Unsupported database version")]
    UnsupportedVersion,

    #[error(transparent)]
    Limit(#[from] LimitError),
}
