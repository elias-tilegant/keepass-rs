//! A damaged file gives an error, or opens with what is left. It never ends the program.
#![cfg(not(target_arch = "wasm32"))]

mod seal;

use chrono::NaiveDateTime;
use keepass::{
    db::{fields, DatabaseOpenError, EntryRef},
    Database,
};
use seal::{base64, document, id, key, Kdbx3, Kdbx4};

fn open(xml: impl AsRef<[u8]>) -> Result<Database, DatabaseOpenError> {
    Database::parse(&Kdbx4::new(xml).seal(), key())
}

fn entry(number: u128, title: &str, more: &str) -> String {
    format!(
        "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>{title}</Value></String>{more}</Entry>",
        id(number)
    )
}

fn titles<'a>(entries: impl Iterator<Item = EntryRef<'a>>) -> Vec<String> {
    let mut titles: Vec<String> = entries
        .map(|entry| entry.get(fields::TITLE).unwrap_or_default().to_string())
        .collect();
    titles.sort();
    titles
}

/// The files the other tests damage open as long as nothing is wrong with them.
#[test]
fn undamaged_files_open() {
    let xml = document(&entry(1, "Mail", ""));
    for file in [Kdbx4::new(&xml).seal(), Kdbx3::new(&xml).seal()] {
        let db = Database::parse(&file, key()).expect("opens");
        assert_eq!(titles(db.iter_all_entries()), ["Mail"]);
    }
}

mod times {
    use super::*;

    fn time(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").unwrap()
    }

    /// The time an entry was made, from a file that has this text for it.
    fn creation(text: &str) -> Option<NaiveDateTime> {
        let times = format!("<Times><CreationTime>{text}</CreationTime></Times>");
        let db = open(document(&entry(1, "Mail", &times))).expect("opens");
        let entry = db.iter_all_entries().next().expect("entry");
        assert_eq!(entry.get(fields::TITLE), Some("Mail"));
        entry.times.creation
    }

    fn seconds(seconds: i64) -> String {
        base64(seconds.to_le_bytes())
    }

    #[test]
    fn a_time_that_was_cut_is_filled_up_with_zeros() {
        assert_eq!(creation(&seconds(1)), Some(time("0001-01-01 00:00:01")));
        assert_eq!(creation(&base64([1])), Some(time("0001-01-01 00:00:01")));
        assert_eq!(creation(&base64([0, 1, 0])), Some(time("0001-01-01 00:04:16")));
        // More than there should be: the rest does not count.
        assert_eq!(
            creation(&base64([1, 0, 0, 0, 0, 0, 0, 0, 7])),
            Some(time("0001-01-01 00:00:01"))
        );
        assert_eq!(creation(""), None);
    }

    /// KeePassXC opens a file with such a time, and so there is nothing to lose here.
    #[test]
    fn a_time_nobody_can_read_counts_as_missing() {
        for text in ["yesterday", "2024-02-30T00:00:00Z", "AQAAA", "\u{1f552}"] {
            assert_eq!(creation(text), None, "{text}");
        }
    }

    #[test]
    fn a_time_in_another_zone() {
        assert_eq!(
            creation("2024-03-01T00:30:00.25+02:00").map(|time| time.and_utc().timestamp()),
            Some(time("2024-02-29 22:30:00").and_utc().timestamp())
        );
    }

    #[test]
    fn a_time_no_calendar_has_becomes_the_nearest_one() {
        let (first, last) = (time("0001-01-01 00:00:00"), time("9999-12-31 23:59:59"));
        let in_the_last_second = (last - first).num_seconds();
        assert_eq!(creation(&seconds(in_the_last_second)), Some(last));
        assert_eq!(creation(&seconds(in_the_last_second + 1)), Some(last));
        assert_eq!(creation(&seconds(i64::MAX)), Some(last));
        assert_eq!(creation(&seconds(-1)), Some(first));
        assert_eq!(creation(&seconds(i64::MIN)), Some(first));
        assert_eq!(creation("9999-12-31T23:59:59Z"), Some(last));
        assert_eq!(creation("+262142-12-31T23:59:59Z"), Some(last));
        assert_eq!(creation("-262143-01-01T00:00:00Z"), Some(first));
        assert_eq!(creation("0000-12-31T23:59:59Z"), Some(first));
    }
}
