//! Text can have characters in it that XML cannot hold. Other programs refuse a whole file because
//! of one, so none may get into a file, and one that is there must not stay.
#![cfg(all(feature = "save_kdbx4", not(target_arch = "wasm32")))]

mod seal;

use keepass::{
    db::{fields, CustomDataItem, CustomDataValue, History},
    debug_decrypt_to_xml, Database, DatabaseKey,
};
use seal::{document, id, key, InnerStream, Kdbx3, Kdbx4};

const PASTED: &str = "one\u{b}two\u{c}three\u{0}\u{1}\u{1b}\u{1f}\u{fffe}\u{ffff}";
const KEPT: &str = "one\ntwo\nthree";

fn is_in_xml(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..)
}

#[test]
fn none_gets_into_a_file() {
    let own_key = || DatabaseKey::new().with_password("demo");
    let mut db = Database::new();
    db.meta.database_name = Some(PASTED.into());
    let value = Some(CustomDataValue::String(PASTED.into()));
    let item = CustomDataItem {
        value,
        last_modification_time: None,
    };
    db.meta.custom_data.insert(format!("Plugin {PASTED}"), item);
    let mut root = db.root_mut();
    root.name = PASTED.into();
    root.notes = Some(PASTED.into());
    root.add_entry().edit(|entry| {
        entry.set_unprotected(fields::NOTES, PASTED);
        let mut earlier = History::default();
        earlier.add_entry((**entry).clone());
        entry.history = Some(earlier);
        entry.set_unprotected(fields::TITLE, PASTED);
        entry.set_unprotected(format!("Own {PASTED}"), PASTED);
        entry.set_protected(fields::PASSWORD, PASTED);
        entry.tags = vec![PASTED.into()];
    });

    let mut file = Vec::new();
    db.save(&mut file, own_key()).unwrap();

    let xml = String::from_utf8(debug_decrypt_to_xml(&file, &own_key()).unwrap()).unwrap();
    assert!(xml.chars().all(is_in_xml));

    let read = Database::parse(&file, own_key()).unwrap();
    assert_eq!(read.meta.database_name.as_deref(), Some(KEPT));
    let item = &read.meta.custom_data[&format!("Plugin {KEPT}")];
    assert_eq!(item.value, Some(CustomDataValue::String(KEPT.into())));
    assert_eq!(read.root().name, KEPT);
    assert_eq!(read.root().notes.as_deref(), Some(KEPT));
    let entry = read.iter_all_entries().next().unwrap();
    assert_eq!(entry.get_title(), Some(KEPT));
    assert_eq!(entry.get(fields::NOTES), Some(KEPT));
    assert_eq!(entry.get(&format!("Own {KEPT}")), Some(KEPT));
    assert_eq!(entry.tags, [KEPT]);
    let earlier = &entry.history.as_ref().unwrap().get_entries()[0];
    assert_eq!(earlier.get(fields::NOTES), Some(KEPT));
    // It is encrypted once more and written as Base64, which can hold everything.
    assert_eq!(entry.get_password(), Some(PASTED));
}

/// Up to now they were written as they are.
#[test]
fn one_that_is_in_a_file_does_not_stay() {
    // Not U+0000, which the reader of the XML takes for the end of the text.
    let there = PASTED.replace('\u{0}', "");
    let xml = document(&format!(
        "<Entry><UUID>{}</UUID><String><Key>Notes</Key><Value>{there}</Value></String>\
         <String><Key>Password</Key><Value Protected=\"True\">{{{{{there}}}}}</Value></String></Entry>",
        id(1)
    ));
    for file in [
        Kdbx3::protected(&xml, InnerStream::ALL[0]).seal(),
        Kdbx4::protected(&xml, InnerStream::ALL[0]).seal(),
    ] {
        let db = Database::parse(&file, key()).unwrap();
        let entry = db.iter_all_entries().next().unwrap();
        assert_eq!(entry.get(fields::NOTES), Some(KEPT));
        assert_eq!(entry.get_password(), Some(there.as_str()));
    }
}
