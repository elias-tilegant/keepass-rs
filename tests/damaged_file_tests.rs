//! A damaged file gives an error, or opens with what is left. It never ends the program.
#![cfg(not(target_arch = "wasm32"))]

mod seal;

use chrono::NaiveDateTime;
use keepass::{
    db::{fields, DatabaseOpenError, EntryRef},
    Database,
};
use seal::{
    base64, document, field, id, kdb, kdb_field, kdb_group, kdb_with_payload, key, variant, Kdbx3, Kdbx4,
};

fn open(xml: impl AsRef<[u8]>) -> Result<Database, DatabaseOpenError> {
    Database::parse(&Kdbx4::new(xml).seal(), key())
}

fn entry(number: u128, title: &str, more: &str) -> String {
    format!(
        "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>{title}</Value></String>{more}</Entry>",
        id(number)
    )
}

fn group(number: u128, name: &str, children: &str) -> String {
    format!(
        "<Group><UUID>{}</UUID><Name>{name}</Name>{children}</Group>",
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
    let kdb_entry = [
        kdb_field(2, &7u32.to_le_bytes()),
        kdb_field(4, b"Mail\0"),
        kdb_field(0xffff, &[]),
    ]
    .concat();
    let file = kdb(&[kdb_group(7, 0)], &[kdb_entry]);
    let db = Database::parse(&file, key()).expect("opens");
    assert_eq!(titles(db.iter_all_entries()), ["Mail"]);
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

mod headers {
    use super::*;

    /// A file that stops early is an error, wherever it stops.
    #[test]
    fn a_file_that_ends_too_early() {
        let xml = document(&entry(1, "Mail", ""));
        // The last block of a KDBX 4 file is empty and takes 36 bytes. All else is there without it.
        for (file, needed) in [(Kdbx4::new(&xml).seal(), 36), (Kdbx3::new(&xml).seal(), 0)] {
            for end in 0..file.len() - needed {
                assert!(Database::parse(&file[..end], key()).is_err(), "{}", end);
            }
        }
    }

    /// The parameters of the key derivation stop early.
    #[test]
    fn key_derivation_parameters_that_end_too_early() {
        let whole = Kdbx4::kdf_parameters();
        for end in 0..whole.len() {
            let mut file = Kdbx4::new(document(""));
            file.header = Kdbx4::header_with(&whole[..end]);
            assert!(Database::parse(&file.seal(), key()).is_err(), "{}", end);
        }
    }

    /// A number in the parameters of the key derivation has too few bytes.
    #[test]
    fn a_number_that_is_too_short() {
        for kind in [0x04, 0x05, 0x08, 0x0c, 0x0d, 0x18, 0x42] {
            for length in 0..8 {
                let mut parameters = vec![0x00, 0x01];
                parameters.extend(variant(kind, "R", &[1; 8][..length]));
                parameters.push(0);
                let mut file = Kdbx4::new(document(""));
                file.header = Kdbx4::header_with(&parameters);
                assert!(
                    Database::parse(&file.seal(), key()).is_err(),
                    "{} {}",
                    kind,
                    length
                );
            }
        }
    }

    /// A field of the header says it is longer or shorter than it is.
    #[test]
    fn a_field_with_another_length() {
        let xml = document(&entry(1, "Mail", ""));
        let kdbx4 = Kdbx4::new(&xml);
        let kdbx3 = Kdbx3::new(&xml);
        for at in 12..kdbx4.header.len().max(kdbx3.header.len()) {
            for byte in [0, 1, 2, 5, 0x7f, 0xff] {
                let mut file = kdbx4.clone();
                // Not the number of rounds: that would only take long.
                let rounds = file
                    .header
                    .windows(5)
                    .position(|w| w == [b'R', 8, 0, 0, 0])
                    .unwrap();
                if at < file.header.len() && !(rounds + 5..rounds + 13).contains(&at) {
                    file.header[at] = byte;
                    let _ = Database::parse(&file.seal(), key());
                }
                let mut file = kdbx3.clone();
                let rounds = file.header.windows(3).position(|w| w == [6, 8, 0]).unwrap();
                if at < file.header.len() && !(rounds + 3..rounds + 11).contains(&at) {
                    file.header[at] = byte;
                    let _ = Database::parse(&file.seal(), key());
                }
            }
        }
    }

    #[test]
    fn an_inner_header_that_ends_too_early() {
        let xml = document("");
        let whole = Kdbx4::new(&xml).with_binaries([&b"contents"[..]]);
        for end in 0..whole.inner_header.len() {
            let mut file = whole.clone();
            file.inner_header.truncate(end);
            file.xml.clear();
            assert!(Database::parse(&file.seal(), key()).is_err(), "{}", end);
        }
    }

    #[test]
    fn an_inner_header_with_other_lengths() {
        let whole = Kdbx4::new(document("")).with_binaries([&b"contents"[..], b""]);
        for at in 0..whole.inner_header.len() {
            for byte in [0, 1, 2, 3, 0x7f, 0xff] {
                let mut file = whole.clone();
                file.inner_header[at] = byte;
                let _ = Database::parse(&file.seal(), key());
            }
        }
        // Not even the byte that says whether the contents are protected.
        let mut file = Kdbx4::new(document(""));
        file.inner_header = [field(3, &[]), file.inner_header].concat();
        assert!(Database::parse(&file.seal(), key()).is_err());
    }

    /// A KDBX 3 file names the bytes its contents begin with, to tell a wrong password. Neither
    /// more of them than there is nor none at all may get past that.
    #[test]
    fn a_kdbx3_file_with_other_first_bytes() {
        for stream_start in [&[][..], &[5; 31], &[5; 33], &[5; 4096]] {
            let mut file = Kdbx3::new(document(""));
            file.header = Kdbx3::header_with_stream_start(stream_start);
            assert!(Database::parse(&file.seal(), key()).is_err());
            for payload in [&[][..], &[5; 31], &[5; 32], &[5; 33], &[5; 72]] {
                assert!(Database::parse(&file.seal_payload(payload), key()).is_err());
            }
        }
    }

    #[test]
    fn a_kdbx3_file_with_a_block_that_is_too_long() {
        let file = Kdbx3::new(document(""));
        for size in [1u32, 100, u32::MAX] {
            let payload = [vec![5; 32], vec![0; 36], size.to_le_bytes().to_vec()].concat();
            assert!(Database::parse(&file.seal_payload(&payload), key()).is_err());
        }
    }

    #[test]
    fn a_kdb_file_with_too_much_padding() {
        for payload in [&[200][..], &[0; 0], &[255; 17]] {
            assert!(Database::parse(&kdb_with_payload(0, 0, payload), key()).is_err());
        }
    }

    /// A password always gives 32 bytes, a key file as many as somebody wrote into it.
    #[test]
    fn a_kdb_file_with_a_short_key_file() {
        let key_file = "<KeyFile><Key><Data>c2hvcnQ=</Data></Key></KeyFile>";
        let key = keepass::DatabaseKey::new()
            .with_keyfile(&mut key_file.as_bytes())
            .unwrap();
        assert!(Database::parse(&kdb(&[], &[]), key).is_err());
    }
}

mod structure {
    use super::*;

    /// Two entries or two groups with one id are both kept, and they get the same ids each time.
    #[test]
    fn an_id_that_is_there_twice() {
        let xml = document(
            &[
                entry(1, "one", ""),
                entry(1, "two", ""),
                entry(1, "three", ""),
                group(2, "A", &entry(3, "in A", "")),
                group(2, "B", &entry(1, "in B", "")),
                group(0, "has the id of the root", ""),
            ]
            .concat(),
        );
        let db = open(&xml).expect("opens");
        assert_eq!(
            titles(db.iter_all_entries()),
            ["in A", "in B", "one", "three", "two"]
        );
        assert_eq!(db.num_groups(), 4);
        let b = db.root().group_by_name("B").map(|group| titles(group.entries()));
        assert_eq!(b, Some(vec!["in B".to_string()]));

        let again = open(&xml).expect("opens");
        let ids = |db: &Database| {
            let mut ids: Vec<_> = db
                .iter_all_entries()
                .map(|entry| (entry.get(fields::TITLE).unwrap().to_string(), entry.id().uuid()))
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(ids(&db), ids(&again));
    }

    /// An earlier version has no earlier versions of its own.
    #[test]
    fn a_history_in_a_history() {
        let inner = entry(1, "a", "") + &entry(1, "b", "") + &entry(1, "c", "");
        let version = entry(1, "before", &format!("<History>{inner}</History>"));
        let xml = document(&entry(1, "now", &format!("<History>{version}</History>")));
        let db = open(xml).expect("opens");
        let entry = db.iter_all_entries().next().expect("entry");
        assert_eq!(entry.get(fields::TITLE), Some("now"));
        let history = entry.history.as_ref().expect("history");
        let versions: Vec<_> = history
            .get_entries()
            .iter()
            .map(|v| v.get(fields::TITLE))
            .collect();
        assert_eq!(versions, [Some("before")]);
        assert_eq!(history.get_entries()[0].history, None);
    }
}
