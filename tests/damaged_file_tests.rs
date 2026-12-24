//! A damaged file gives an error, or opens with what is left. It never ends the program.
#![cfg(not(target_arch = "wasm32"))]

mod seal;

use chrono::NaiveDateTime;
use keepass::{
    db::{fields, DatabaseOpenError, EntryRef},
    Database,
};
use seal::{
    base64, document, document_with, field, gzip, id, kdb, kdb_field, kdb_group, kdb_with_payload, key,
    variant, Kdbx3, Kdbx4,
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
        for file in [Kdbx4::new(&xml).seal(), Kdbx3::new(&xml).seal()] {
            for end in 0..file.len() {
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

    /// Every byte of the header and of the contents of a KDB file has another value.
    #[test]
    fn a_kdb_file_with_another_byte() {
        let entry = [
            kdb_field(1, &[1; 16]),
            kdb_field(2, &1u32.to_le_bytes()),
            kdb_field(4, b"Mail\0"),
            kdb_field(9, &[0; 5]),
            kdb_field(0xd, b"a.txt\0"),
            kdb_field(0xe, b"contents"),
            kdb_field(0xffff, &[]),
        ]
        .concat();
        let payload = [kdb_group(1, 0), kdb_group(2, 1), entry].concat();
        let file = kdb_with_payload(2, 1, &payload);
        assert!(Database::parse(&file, key()).is_ok());

        for byte in [0, 1, 2, 7, 0x7f, 0xff] {
            // The header ends with the number of rounds, which would only take long.
            for at in 0..120 {
                let mut file = file.clone();
                file[at] = byte;
                let _ = Database::parse(&file, key());
            }
            for at in 0..payload.len() {
                let mut payload = payload.clone();
                payload[at] = byte;
                let _ = Database::parse(&kdb_with_payload(2, 1, &payload), key());
                payload.truncate(at);
                let _ = Database::parse(&kdb_with_payload(2, 1, &payload), key());
            }
        }
    }

    #[test]
    fn a_kdb_file_with_too_much_padding() {
        for payload in [&[200][..], &[255; 17]] {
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

/// Somebody who reads that the password is wrong types it again. For a damaged file that is no help.
mod wrong_password {
    use super::*;
    use keepass::{db::DatabaseOpenError::*, error::DatabaseKeyError, DatabaseKey};
    use seal::Outer;

    fn is_wrong_password(file: &[u8], key: DatabaseKey) -> bool {
        matches!(
            Database::parse(file, key),
            Err(Key(DatabaseKeyError::IncorrectKey))
        )
    }

    /// Whole files of every kind, each with the bytes its header has.
    fn files() -> Vec<(String, Vec<u8>, usize)> {
        let xml = document(&entry(1, "Mail", ""));
        let mut files = Vec::new();
        for &outer in &Outer::ALL {
            let file = Kdbx4::new(&xml).encrypted_with(outer);
            files.push((format!("KDBX 4, {outer:?}"), file.seal(), file.header.len() + 64));
            let file = Kdbx3::new(&xml).encrypted_with(outer);
            files.push((format!("KDBX 3, {outer:?}"), file.seal(), file.header.len() + 32));
        }
        files
    }

    #[test]
    fn a_wrong_password_is_wrong_in_every_format() {
        let mut files = files();
        // Small enough that random bytes at the end are more than there are.
        files.push(("KDB".to_string(), kdb(&[kdb_group(1, 0)], &[]), 0));
        files.push(("KDB without contents".to_string(), kdb(&[], &[]), 0));
        for (format, file, _) in files {
            assert!(Database::parse(&file, key()).is_ok(), "{}", format);
            for number in 0..2_000 {
                let key = DatabaseKey::new().with_password(&number.to_string());
                assert!(is_wrong_password(&file, key), "{}, {}", format, number);
            }
        }
    }

    /// The first bytes tell that the password is right. After them it is the file.
    #[test]
    fn a_damaged_file_has_no_wrong_password() {
        for (format, file, header) in files() {
            for at in header..file.len() {
                let mut other = file.clone();
                other[at] ^= 0x55;
                for file in [&other[..], &file[..at]] {
                    let error = Database::parse(file, key()).err();
                    let is_damaged = matches!(error, Some(Format(_)) | Some(UnexpectedEof));
                    // CBC does not notice a change in the padding, and nothing reads that.
                    assert!(
                        is_damaged || error.is_none() && file.len() == other.len(),
                        "{}, {}: {:?}",
                        format,
                        at,
                        error
                    );
                }
            }
        }
    }

    /// Nobody can tell a KDB file that was changed from one with another password, but one that was
    /// cut in a block.
    #[test]
    fn a_kdb_file_that_was_cut() {
        let file = kdb(&[kdb_group(1, 0)], &[]);
        assert!(matches!(
            Database::parse(&file[..file.len() - 5], key()),
            Err(UnexpectedEof)
        ));
        assert!(matches!(Database::parse(&file[..124], key()), Err(UnexpectedEof)));
        assert!(is_wrong_password(&file[..file.len() - 16], key()));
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

/// A small file must not take gigabytes or run for minutes, nor go so deep that the stack ends.
mod limits {
    use super::*;
    use keepass::db::{LimitError, MAX_GROUP_DEPTH};

    /// Groups that stand in each other, so many levels below the root.
    fn nested_groups(levels: usize) -> String {
        let id = id(0x100);
        let open = |level: usize| {
            // Every group has another id, but making one takes long, and only a few are needed.
            let id = if level <= MAX_GROUP_DEPTH + 1 {
                seal::id(0x100 + level as u128)
            } else {
                id.clone()
            };
            format!("<Group><UUID>{id}</UUID><Name>{level}</Name>")
        };
        let mut xml: String = (1..=levels).map(open).collect();
        xml.extend(std::iter::repeat_n("</Group>", levels));
        document(&xml)
    }

    fn deepest(db: &Database) -> usize {
        let depth = |group: keepass::db::GroupId| {
            let mut parent = db.group(group).unwrap().parent().map(|parent| parent.id());
            let mut depth = 0;
            while let Some(id) = parent {
                depth += 1;
                parent = db.group(id).unwrap().parent().map(|parent| parent.id());
            }
            depth
        };
        db.iter_all_groups().map(|group| depth(group.id())).max().unwrap()
    }

    #[test]
    fn groups_open_as_deep_as_in_keepass() {
        let db = open(nested_groups(MAX_GROUP_DEPTH)).expect("opens");
        assert_eq!(deepest(&db), MAX_GROUP_DEPTH);
        for levels in [MAX_GROUP_DEPTH + 1, 100_000] {
            let xml = nested_groups(levels);
            assert!(open(&xml).is_err(), "{}", levels);
            assert!(Database::parse(&Kdbx3::new(&xml).seal(), key()).is_err());
        }

        let kdb = |levels: usize| {
            let groups: Vec<_> = (0..levels)
                .map(|level| kdb_group(level as u32 + 1, level as u16))
                .collect();
            Database::parse(&seal::kdb(&groups, &[]), key())
        };
        assert_eq!(deepest(&kdb(MAX_GROUP_DEPTH).expect("opens")), MAX_GROUP_DEPTH);
        assert!(kdb(MAX_GROUP_DEPTH + 1).is_err());
        assert!(kdb(60_000).is_err());
    }

    /// A name can have a prefix, and what reads the groups does not mind.
    #[test]
    fn groups_and_entries_with_a_prefix() {
        let levels = 100_000;
        let id = id(1);
        let group = |prefix: &str| {
            let open = format!("<{prefix}Group><UUID>{id}</UUID><Name/>");
            document(&(open.repeat(levels) + &format!("</{prefix}Group>").repeat(levels)))
        };
        let version = |prefix: &str| {
            let open = format!("<{prefix}Entry><UUID>{id}</UUID><History>");
            document(&(open.repeat(levels) + &format!("</History></{prefix}Entry>").repeat(levels)))
        };
        for xml in [group("a:"), version("a:"), group(""), version("")] {
            assert!(matches!(
                open(&xml),
                Err(DatabaseOpenError::Limit(LimitError::TooDeep))
            ));
        }
    }

    #[test]
    fn earlier_versions_in_earlier_versions() {
        let levels = 100_000;
        let xml = format!("<Entry><UUID>{}</UUID><History>", id(1)).repeat(levels)
            + &"</History></Entry>".repeat(levels);
        assert!(open(document(&xml)).is_err());
    }

    /// Nothing is made of an element nobody knows, so it may go as deep as it likes.
    #[test]
    fn unknown_elements_in_unknown_elements() {
        let levels = 500_000;
        let unknown = "<Unknown>".repeat(levels) + &"</Unknown>".repeat(levels);
        let in_a_field = format!("<String><Key>Key</Key>{unknown}<Value/></String>");
        let db = open(document_with(&unknown, &entry(1, "Mail", &in_a_field))).expect("opens");
        assert_eq!(titles(db.iter_all_entries()), ["Mail"]);
        assert!(open("<Unknown>".repeat(levels)).is_err());
    }

    /// Whoever reads the document keeps something for each element that is not closed yet.
    #[test]
    fn millions_of_elements_in_each_other() {
        let levels = 1_100_000;
        let unknown = "<a>".repeat(levels);
        for xml in [document(&(unknown.clone() + &"</a>".repeat(levels))), unknown] {
            assert!(matches!(
                open(&xml),
                Err(DatabaseOpenError::Limit(LimitError::TooDeep))
            ));
        }
    }

    /// A gzip file with so many MiB of zeros. It has about a thousandth of that and no end.
    fn packed_zeros(mebibytes: usize) -> Vec<u8> {
        let mut packed = Vec::with_capacity(1 << 16);
        flate2::Compress::new(flate2::Compression::best(), false)
            .compress_vec(&vec![0; 1 << 20], &mut packed, flate2::FlushCompress::Full)
            .unwrap();
        let start = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        [start.to_vec(), packed.repeat(mebibytes)].concat()
    }

    fn is_too_large(result: Result<Database, DatabaseOpenError>) -> bool {
        matches!(result, Err(DatabaseOpenError::Limit(LimitError::TooLarge)))
    }

    #[test]
    fn a_file_that_unpacks_to_gigabytes() {
        let bomb = packed_zeros(20_000);
        assert!(bomb.len() < 30_000_000);
        // Zeros are no inner header. As the length of an attachment they go on.
        assert!(Database::parse(&Kdbx4::new("").seal_payload(&bomb), key()).is_err());
        assert!(is_too_large(Database::parse(
            &Kdbx3::new("").seal_packed(&bomb),
            key()
        )));

        let start = [
            &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff][..],
            &stored(&[3, 0xff, 0xff, 0xff, 0x7f, 0]),
            &bomb[10..],
        ];
        assert!(is_too_large(Database::parse(
            &Kdbx4::new("").seal_payload(&start.concat()),
            key()
        )));
    }

    /// A block of a gzip file that holds these bytes as they are.
    fn stored(bytes: &[u8]) -> Vec<u8> {
        let length = bytes.len() as u16;
        [&[0][..], &length.to_le_bytes(), &(!length).to_le_bytes(), bytes].concat()
    }

    /// Attachments in a KDBX 3 file are packed once more, each for itself.
    #[test]
    fn attachments_that_unpack_to_gigabytes_together() {
        let binary = format!(
            "Compressed=\"True\">{}</Binary>",
            base64(gzip(&vec![0; 32 << 20]))
        );
        let binaries: String = (0..100)
            .map(|id| format!("<Binary ID=\"{id}\" {binary}"))
            .collect();
        let xml = document_with(&format!("<Binaries>{binaries}</Binaries>"), "");
        assert!(is_too_large(Database::parse(&Kdbx3::new(&xml).seal(), key())));

        // Those in front of the XML count as well.
        let attachment = vec![0; 300 << 20];
        let xml = document_with(
            &format!(
                "<Binaries>{}</Binaries>",
                format!("<Binary ID=\"1\" {binary}").repeat(8)
            ),
            "",
        );
        assert!(Database::parse(&Kdbx4::new(&xml).seal(), key()).is_ok());
        let file = Kdbx4::new(&xml).with_binaries(vec![attachment.as_slice()]).seal();
        assert!(is_too_large(Database::parse(&file, key())));
    }

    #[test]
    fn more_than_there_is_memory_for() {
        let uuid = format!("<UUID>{}</UUID>", id(1));
        for children in [
            format!("<Entry>{uuid}</Entry>").repeat(200_000),
            format!("<a:Entry>{uuid}</a:Entry>").repeat(200_000),
            format!("<Group>{uuid}<Name/></Group>").repeat(200_000),
            format!(
                "<Entry>{uuid}<History>{}</History></Entry>",
                format!("<Entry>{uuid}</Entry>").repeat(800_000)
            ),
            format!("<Entry>{uuid}<Tags>{}</Tags></Entry>", ",".repeat(3_200_000)),
            format!("<Entry>{uuid}<Tags>{}</Tags></Entry>", "&#44;".repeat(3_200_000)),
            format!(
                "<Entry>{uuid}{}</Entry>",
                "<String><Key/><Value/></String>".repeat(3_200_000)
            ),
            format!(
                "<Entry>{uuid}<String><Key>Notes</Key><Value>{}</Value></String></Entry>",
                "a".repeat(140_000_000)
            ),
        ] {
            let what: String = children.chars().take(80).collect();
            assert!(is_too_large(open(document(&children))), "{}", what);
        }

        let binaries = std::iter::repeat_n(&b""[..], 3_200_000);
        let file = Kdbx4::new(document("")).with_binaries(binaries).seal();
        assert!(is_too_large(Database::parse(&file, key())));
    }

    /// A text that is encrypted once more shows only then how much becomes of it.
    #[test]
    fn tags_that_are_encrypted() {
        let open = |tags: usize| {
            let tags = "a,".repeat(tags - 1) + "a";
            let tags = format!("<Tags Protected=\"True\">{{{{{tags}}}}}</Tags>");
            let xml = document(&entry(1, "Server", &tags));
            let file = Kdbx4::protected(&xml, seal::InnerStream::ChaCha20).seal();
            Database::parse(&file, key())
        };
        assert!(is_too_large(open(3_200_000)));

        for count in [3, 3_000_000] {
            let db = open(count).expect("opens");
            let tags = |db: &Database| db.iter_all_entries().next().unwrap().tags.clone();
            assert_eq!(tags(&db).len(), count);
            #[cfg(feature = "save_kdbx4")]
            {
                let mut saved = Vec::new();
                db.save(&mut saved, key()).expect("what opened can be saved");
                let again = Database::parse(&saved, key()).expect("opens again");
                assert!(tags(&again) == tags(&db));
            }
        }
    }

    /// What real vaults have, however well it packs.
    #[test]
    fn a_large_vault_opens() {
        // A log or a table of 250 MB, in both formats.
        let line = b"2026-12-24 10:00:00 INFO  request finished in 12 ms, status 200, nothing to do\n";
        let attachment = line.repeat(250_000_000 / line.len());
        let with_file = entry(1, "Server", "<Binary><Key>log</Key><Value Ref=\"0\"/></Binary>");
        let binaries = format!(
            "<Binaries><Binary ID=\"0\">{}</Binary></Binaries>",
            base64(&attachment)
        );
        for file in [
            Kdbx4::new(document(&with_file))
                .with_binaries(vec![attachment.as_slice()])
                .seal(),
            Kdbx3::new(document_with(&binaries, &with_file)).seal(),
        ] {
            assert!(file.len() < 5_000_000, "{}", file.len());
            let db = Database::parse(&file, key()).expect("opens");
            let entry = db.iter_all_entries().next().unwrap();
            assert!(entry.attachment_by_name("log").unwrap().data.get() == &attachment);
        }

        // 500 entries with ten earlier versions, and ten files or long notes in each of them.
        let files: String = (0..10)
            .map(|file| format!("<Binary><Key>file {file}</Key><Value Ref=\"{file}\"/></Binary>"))
            .collect();
        let notes = "Certificate, first line of many. ".repeat(500);
        let notes = format!("<String><Key>Notes</Key><Value>{notes}</Value></String>");
        for more in [files, notes] {
            let entries: String = (0..500)
                .map(|number| {
                    let version = entry(number, "Server", &more);
                    let history = format!("{more}<History>{}</History>", version.repeat(10));
                    entry(number, "Server", &history)
                })
                .collect();
            let file = Kdbx4::new(document(&entries))
                .with_binaries((0..10).map(|_| &b"file"[..]))
                .seal();
            assert!(file.len() < 1_500_000, "{}", file.len());
            let db = Database::parse(&file, key()).expect("opens");
            assert_eq!(db.num_entries(), 500);
        }
    }

    /// Many of them are fine, whether or not something packs their ids.
    #[test]
    fn many_entries_with_ids_of_their_own() {
        let entries: String = (0..110_000)
            .map(|number| format!("<Entry><UUID>{}</UUID></Entry>", id(number)))
            .collect();
        assert_eq!(open(document(&entries)).expect("opens").num_entries(), 110_000);
    }

    /// Without what does not pack, the rest is as much as before, but its file is smaller.
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn a_vault_saves_after_something_was_removed() {
        let mut noise = 1_u64;
        let photo: Vec<u8> = std::iter::repeat_with(|| {
            noise ^= noise << 13;
            noise ^= noise >> 7;
            noise ^= noise << 17;
            noise as u8
        })
        .take(3_000_000)
        .collect();
        let children = entry(1, "Photo", "<Binary><Key>photo</Key><Value Ref=\"0\"/></Binary>")
            + &entry(2, "Log", "<Binary><Key>log</Key><Value Ref=\"1\"/></Binary>");
        let log = vec![b' '; 80_000_000];
        let file = Kdbx4::new(document(&children))
            .with_binaries(vec![photo.as_slice(), &log])
            .seal();
        let mut db = Database::parse(&file, key()).expect("opens");
        let photo = db
            .iter_all_entries()
            .find(|entry| entry.get(fields::TITLE) == Some("Photo"));
        let photo = photo.unwrap().id();
        db.entry_mut(photo).unwrap().remove();

        let mut saved = Vec::new();
        db.save(&mut saved, key()).expect("saves");
        assert!(saved.len() * 10 < file.len());
        let db = Database::parse(&saved, key()).expect("opens again");
        assert_eq!(titles(db.iter_all_entries()), ["Log"]);
    }

    /// What would not open again is not saved, and nothing is written.
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn what_is_saved_opens_again() {
        use keepass::db::DatabaseSaveError;

        let save = |db: &Database| {
            let mut file = Vec::new();
            let result = db.save(&mut file, key());
            assert_eq!(result.is_err(), file.is_empty());
            result.map(|()| file)
        };

        let mut db = open(nested_groups(MAX_GROUP_DEPTH)).expect("opens");
        let file = save(&db).expect("saves");
        assert_eq!(
            deepest(&Database::parse(&file, key()).expect("opens")),
            MAX_GROUP_DEPTH
        );
        let deepest = db
            .iter_all_groups()
            .find(|group| group.name == MAX_GROUP_DEPTH.to_string())
            .map(|group| group.id())
            .unwrap();
        db.group_mut(deepest).unwrap().add_group();
        assert!(matches!(
            save(&db),
            Err(DatabaseSaveError::Limit(LimitError::TooDeep))
        ));

        let mut db = Database::new();
        db.root_mut().add_entry().tags = vec![String::new(); 3_200_000];
        assert!(matches!(
            save(&db),
            Err(DatabaseSaveError::Limit(LimitError::TooLarge))
        ));
    }
}
