//! Text can have characters in it that XML cannot hold. Other programs reject a whole file because
//! of one, so none may get into a file, and one that is there must not stay.
#![cfg(all(feature = "save_kdbx4", not(target_arch = "wasm32")))]

mod seal;

use keepass::{
    db::{fields, CustomDataItem, CustomDataValue, Entry, History},
    debug_decrypt_to_xml, Database, DatabaseKey,
};
use seal::{document, id, key, InnerStream, Kdbx3, Kdbx4};

const PASTED: &str = "one\u{b}two\u{c}three\u{0}\u{1}\u{1b}\u{1f}\u{fffe}\u{ffff}";
const KEPT: &str = "one\ntwo\nthree";
const NAME: &str = "one\ntwo\nthree______";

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
    let item = &read.meta.custom_data[&format!("Plugin {NAME}")];
    assert_eq!(item.value, Some(CustomDataValue::String(KEPT.into())));
    assert_eq!(read.root().name, KEPT);
    assert_eq!(read.root().notes.as_deref(), Some(KEPT));
    let entry = read.iter_all_entries().next().unwrap();
    assert_eq!(entry.get_title(), Some(KEPT));
    assert_eq!(entry.get(fields::NOTES), Some(KEPT));
    assert_eq!(entry.get(&format!("Own {NAME}")), Some(KEPT));
    assert_eq!(entry.tags, [KEPT]);
    let earlier = &entry.history.as_ref().unwrap().get_entries()[0];
    assert_eq!(earlier.get(fields::NOTES), Some(KEPT));
    // It is encrypted once more and written as Base64, which can hold everything.
    assert_eq!(entry.get_password(), Some(PASTED));
}

/// The entry of a file with this in its XML.
fn read(notes: &str, more: &str) -> Vec<Entry> {
    let xml = document(&format!(
        "<Entry><UUID>{}</UUID><String><Key>Notes</Key><Value>{notes}</Value></String>{more}\
         <String><Key>Password</Key><Value Protected=\"True\">{{{{{PASTED}}}}}</Value></String></Entry>",
        id(1)
    ));
    let files = [
        Kdbx3::protected(&xml, InnerStream::ALL[0]).seal(),
        Kdbx4::protected(&xml, InnerStream::ALL[0]).seal(),
    ];
    let entries = files.map(|file| {
        let db = Database::parse(&file, key()).unwrap();
        let entry = (*db.iter_all_entries().next().unwrap()).clone();
        assert_eq!(entry.get_password(), Some(PASTED));
        entry
    });
    entries.into()
}

/// They used to be written as they are, and another program can write a reference.
#[test]
fn one_that_is_in_a_file_does_not_stay() {
    let references = "one&#11;two&#xC;three&#0;&#x00;&#1;&#x1b;&#31;&#xFFFE;&#65535;";
    let section = format!("<![CDATA[{PASTED}]]>");
    for there in [PASTED, references, &section] {
        for entry in read(there, "") {
            assert_eq!(entry.get(fields::NOTES), Some(KEPT), "{there:?}");
        }
    }
}

/// Without the character, the rest is still text and no markup.
#[test]
fn what_is_left_ends_no_section() {
    for entry in read("<![CDATA[one]\u{1}]>&amp;<two/>]]>", "") {
        assert_eq!(entry.get(fields::NOTES), Some("one]]>&amp;<two/>"));
    }
}

/// So a text is the same before it is written and after.
#[test]
fn a_carriage_return_is_part_of_a_line_break() {
    for there in [
        "one\r\ntwo\rthree",
        "one&#13;\ntwo&#xD;three",
        "one&#13;&#10;two&#13;three",
    ] {
        for entry in read(there, "") {
            assert_eq!(entry.get(fields::NOTES), Some(KEPT), "{there:?}");
        }
    }
}

/// One that ends a text is a break of its own, whatever comes after it.
#[test]
fn two_line_breaks_stay_two() {
    for there in [
        "one\r&#10;two",
        "one\r&#xA;two",
        "one\r&#13;two",
        "one\r<![CDATA[\n\u{1}two]]>",
        "one\r<![CDATA[\ntwo]]>",
        "one&#13;&#10;&#13;&#10;two",
    ] {
        for entry in read(there, "") {
            assert_eq!(entry.get(fields::NOTES), Some("one\n\ntwo"), "{there:?}");
        }
    }
}

/// With one name for both, one of the values would be lost.
#[test]
fn two_names_stay_two() {
    let field = |name, value| format!("<String><Key>{name}</Key><Value>{value}</Value></String>");
    let more = [
        field("Host", "1"),
        field("Host\u{1}", "2"),
        field("Password&#1;", "3"),
        // Any element can be encrypted, even a name.
        "<String><Key Protected=\"True\">{{Port\u{1}}}</Key><Value>4</Value></String>".into(),
        field("Port", "5"),
    ]
    .concat();
    for entry in read("", &more) {
        assert_eq!(entry.get("Host"), Some("1"));
        assert_eq!(entry.get("Host_"), Some("2"));
        assert_eq!(entry.get("Password_"), Some("3"));
        assert_eq!(entry.get("Port_"), Some("4"));
        assert_eq!(entry.get("Port"), Some("5"));
    }

    let mut db = Database::new();
    db.root_mut().add_entry().edit(|entry| {
        entry.set_unprotected("Host", "1");
        entry.set_unprotected("Host\u{1}", "2");
    });
    let mut file = Vec::new();
    db.save(&mut file, key()).unwrap();
    let read = Database::parse(&file, key()).unwrap();
    let entry = read.iter_all_entries().next().unwrap();
    assert_eq!((entry.get("Host"), entry.get("Host_")), (Some("1"), Some("2")));
}
