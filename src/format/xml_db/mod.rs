//! XML (de)serialization for KeePass databases.
//!
//! This module provides types that mirror the ones in `crate::db`, but are tailored to closely fit
//! the XML structure of KeePass databases for easy `#[derive(Serialize, Deserialize)]`.
//!
//! See <https://keepass.info/help/download/KDBX_XML.xsd> for an XML schema.

mod characters;
pub mod custom_serde;
pub mod entry;
pub mod group;
mod ids;
pub mod meta;
pub mod protected;
pub mod times;
pub mod timestamp;

use serde::{Deserialize, Serialize, Serializer};

use base64::{engine::general_purpose as base64_engine, Engine as _};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    compression::UnpackError,
    crypt::ciphers::Cipher,
    db::{GroupId, Value},
    format::limits::{check_xml, with_stack_for_groups, LimitError},
    format::xml_db::{
        custom_serde::cs_opt_time, group::Group, ids::FreeIds, meta::AttachmentError, meta::Meta,
        protected::UnprotectError, timestamp::Timestamp,
    },
};
#[cfg(feature = "save_kdbx4")]
use crate::{crypt::CryptographyError, db::DatabaseSaveError};

/// Make a database of XML and the attachments that came with it. What the XML grows by when it is
/// decrypted, and what the attachments in it unpack to, may be `left` bytes together.
pub fn parse_xml(
    xml: Vec<u8>,
    header_attachments: Vec<Value<Vec<u8>>>,
    inner_decryptor: &mut dyn Cipher,
    mut left: usize,
) -> Result<crate::db::Database, ParseXmlError> {
    // Nothing after this line has the cipher.
    let mut plain = protected::unprotect(&xml, inner_decryptor, &mut left)?;
    drop(xml);
    characters::keep_what_xml_can_hold(&mut plain);
    // Not before: a text that is encrypted does not show what becomes of it.
    check_xml(&plain, header_attachments.len())?;
    with_stack_for_groups(|| {
        // As text and not as bytes: from those every value would be copied twice on its way.
        let text = std::str::from_utf8(&plain)
            .map_err(|error| quick_xml::Error::from(quick_xml::encoding::EncodingError::from(error)))
            .map_err(quick_xml::DeError::from)?;
        let kdbx: KeePassFile = quick_xml::de::from_str(text)?;
        drop(plain);
        kdbx.xml_to_db(header_attachments, &mut left)
    })?
}

#[derive(Debug, Error)]
pub enum ParseXmlError {
    #[error("Error parsing XML inside KDBX: {0}")]
    Xml(#[from] quick_xml::DeError),

    #[error("Error reading a protected value: {0}")]
    Unprotect(#[from] UnprotectError),

    #[error("Error reading an attachment: {0}")]
    Attachment(#[from] AttachmentError),

    #[error(transparent)]
    Limit(#[from] LimitError),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl ParseXmlError {
    /// The limit, if it is only that there is too much of it.
    pub(crate) fn limit(&self) -> Option<LimitError> {
        match self {
            ParseXmlError::Limit(limit)
            | ParseXmlError::Unprotect(UnprotectError::Limit(limit))
            | ParseXmlError::Attachment(AttachmentError::Unpack(UnpackError::Limit(limit))) => Some(*limit),
            _ => None,
        }
    }
}

/// Where the contents of each attachment stand in the file that is being written.
#[cfg(feature = "save_kdbx4")]
pub(crate) type AttachmentPlaces = HashMap<crate::db::AttachmentId, usize>;

#[cfg(feature = "save_kdbx4")]
#[allow(clippy::type_complexity)]
pub fn to_xml(
    db: &crate::db::Database,
    inner_encryptor: &mut dyn Cipher,
) -> Result<(Vec<u8>, Vec<crate::db::Value<Vec<u8>>>), DatabaseSaveError> {
    // An attachment has no number of its own in the file. The place where its contents stand is
    // its number there, so the entries have to name that place and not the number it has here.
    let in_use = db.attachments_in_use();
    let places: AttachmentPlaces = in_use.iter().copied().zip(0..).collect();

    let xml = with_stack_for_groups(|| -> Result<_, DatabaseSaveError> {
        let kdbx = KeePassFile::db_to_xml(db, &places, inner_encryptor)?;
        let mut xml = quick_xml::se::to_string_with_root("KeePassFile", &kdbx)?.into_bytes();
        characters::keep_what_xml_can_hold(&mut xml);
        Ok(xml)
    })??;

    let attachments = in_use.iter().map(|id| db.attachments[id].data.clone()).collect();

    Ok((xml, attachments))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct KeePassFile {
    meta: Meta,
    root: Root,
}

impl KeePassFile {
    /// Convert from XML representation to database representation. The attachments in the XML may
    /// unpack to `left` bytes, all of them together.
    fn xml_to_db(
        mut self,
        header_attachments: Vec<Value<Vec<u8>>>,
        left: &mut usize,
    ) -> Result<crate::db::Database, ParseXmlError> {
        let mut db = crate::db::Database::new_with_root_id(GroupId::from_uuid(self.root.group.uuid.0));

        let mut attachments = HashMap::new();

        // convert header attachments (KDBX4-style) to database attachments
        for (i, header_attachment) in header_attachments.into_iter().enumerate() {
            let attachment = crate::db::Attachment {
                id: crate::db::AttachmentId::new(i),
                data: header_attachment,
            };
            attachments.insert(attachment.id, attachment);
        }

        // convert XML attachments (KDBX3-style) to database attachments
        if let Some(binaries) = self.meta.binaries.take() {
            for binary in binaries.binaries {
                // The number the entries refer to it by.
                let id = crate::db::AttachmentId::new(binary.id);
                let data = binary.xml_to_db(left)?;

                attachments.insert(id, crate::db::Attachment { id, data });
            }
        }

        let custom_icons = self
            .meta
            .custom_icons
            .take()
            .map(|ci| {
                ci.icons
                    .into_iter()
                    .map(|icon| {
                        let ci: crate::db::CustomIcon = icon.into();
                        (ci.id, ci)
                    })
                    .collect()
            })
            .unwrap_or_default();

        db.meta = self.meta.into();

        db.deleted_objects = self
            .root
            .deleted_objects
            .map(|del_objs| {
                del_objs
                    .objects
                    .into_iter()
                    .map(|obj| (obj.uuid.0, obj.deletion_time.map(|ts| ts.time)))
                    .collect()
            })
            .unwrap_or_default();

        self.root
            .group
            .xml_to_db_handle(db.root_mut(), &attachments, &custom_icons, &mut Ids::default())?;

        db.attachments = attachments;
        db.custom_icons = custom_icons;

        Ok(db)
    }

    /// Convert from database representation to XML representation.
    #[cfg(feature = "save_kdbx4")]
    fn db_to_xml(
        db: &crate::db::Database,
        places: &AttachmentPlaces,
        inner_cipher: &mut dyn Cipher,
    ) -> Result<Self, CryptographyError> {
        use crate::format::xml_db::meta::Icon;

        let group = Group::db_to_xml(db.root(), places, inner_cipher)?;

        let mut meta: Meta = db.meta.clone().into();
        meta.custom_icons.get_or_insert_default().icons =
            db.custom_icons.values().cloned().map(Icon::from).collect();

        let deleted_objects = if db.deleted_objects.is_empty() {
            None
        } else {
            Some(DeletedObjects {
                objects: db
                    .deleted_objects
                    .iter()
                    .map(|(uuid, deletion_time)| DeletedObject {
                        uuid: UUID(*uuid),
                        // KDBX 4 mandates base64-encoded i64 seconds. The
                        // `From<NaiveDateTime>` default is Base64, but this
                        // explicit `new_iso8601` override sneaks ISO 8601
                        // back in and KeePass2 rejects the file.
                        deletion_time: deletion_time.map(Timestamp::new_base64),
                    })
                    .collect(),
            })
        };

        Ok(KeePassFile {
            meta,
            root: Root {
                group,
                deleted_objects,
            },
        })
    }
}

/// Entries and groups count apart: KeePass keeps an entry and a group with the same id as they are.
#[derive(Default)]
pub(crate) struct Ids {
    pub(crate) entries: FreeIds,
    pub(crate) groups: FreeIds,
}

/// A UUID deserialized from a Base64 string.
#[allow(clippy::upper_case_acronyms)] // Keep the name consistent with KeePass XML schema
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UUID(Uuid);

impl<'de> Deserialize<'de> for UUID {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let input = String::deserialize(deserializer)?;

        let v = base64_engine::STANDARD
            .decode(input)
            .map_err(serde::de::Error::custom)?;

        let uuid = Uuid::from_slice(&v).map_err(serde::de::Error::custom)?;
        Ok(UUID(uuid))
    }
}

impl Serialize for UUID {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = base64_engine::STANDARD.encode(self.0.as_bytes());
        serializer.serialize_str(&b64)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "Group")]
    pub group: Group,

    #[serde(default, rename = "DeletedObjects")]
    pub deleted_objects: Option<DeletedObjects>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObjects {
    #[serde(default, rename = "DeletedObject")]
    pub objects: Vec<DeletedObject>,
}

#[derive(Debug, Serialize, Deserialize)]
// `rename_all = "PascalCase"` is REQUIRED here - without it, `deletion_time`
// serialises as snake_case `<deletion_time>` and we lose the value on every
// read+write of any KeePass2-written vault (which writes `<DeletionTime>`).
// Real-world vaults have hundreds of DeletedObjects from years of use; the
// missing field made KeePass2 reject the saved file outright.
#[serde(rename_all = "PascalCase")]
pub struct DeletedObject {
    #[serde(rename = "UUID")]
    uuid: UUID,

    // See note in `meta.rs` - `Option<Timestamp>` must skip when None or
    // KeePass2 chokes parsing the empty `<DeletionTime/>` as base64 ticks.
    #[serde(default, with = "cs_opt_time", skip_serializing_if = "Option::is_none")]
    deletion_time: Option<Timestamp>,
}

#[cfg(test)]
mod tests {

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_uuid() {
        let uuid_str = "AAECAwQFBgcICQoLDA0ODw==";
        let uuid: UUID = quick_xml::de::from_str(&format!("{}", uuid_str)).unwrap();
        assert_eq!(
            uuid.0.as_bytes(),
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
        );
    }

    #[test]
    fn test_serialize_uuid() {
        let uuid = UUID(Uuid::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ]));
        let serialized = quick_xml::se::to_string(&Test(uuid)).unwrap();
        assert_eq!(serialized, "<Test>AAECAwQFBgcICQoLDA0ODw==</Test>");
    }

    /// KDBX 3 gives every attachment a number, in any order and with gaps.
    #[test]
    fn entries_get_the_kdbx3_attachments_they_name() {
        let binary = |id, contents: &str| {
            let contents = base64_engine::STANDARD.encode(contents);
            format!(r#"<Binary ID="{id}">{contents}</Binary>"#)
        };
        let entry = |uuid, id| {
            format!(
                r#"<Entry><UUID>{uuid}</UUID><Binary><Key>scan.pdf</Key><Value Ref="{id}"/></Binary></Entry>"#
            )
        };
        let xml = format!(
            "<KeePassFile><Meta><Binaries>{}{}</Binaries></Meta><Root><Group>\
             <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID><Name>Root</Name>{}{}</Group></Root></KeePassFile>",
            binary(4, "four"),
            binary(1, "one"),
            entry("AQECAwQFBgcICQoLDA0ODw==", 1),
            entry("BAECAwQFBgcICQoLDA0ODw==", 4),
        );
        let mut cipher = crate::crypt::ciphers::PlainCipher::new(&[]).unwrap();
        let db = parse_xml(xml.into(), Vec::new(), &mut cipher, 0).unwrap();
        let mut held: Vec<_> = db
            .iter_all_entries()
            .map(|entry| entry.attachment_by_name("scan.pdf").unwrap().data.get().clone())
            .collect();
        held.sort();
        assert_eq!(held, [b"four".to_vec(), b"one".to_vec()]);
    }
}
