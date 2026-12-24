//! The passwords of a file are encrypted once more, all of them with one stream in the order they
//! stand in. Whatever a file has in it that is not kept, they have to come out right.
#![cfg(not(target_arch = "wasm32"))]

mod seal;

use keepass::{
    db::{CustomDataValue, EntryRef},
    Database,
};
use seal::{base64, document, document_with, gzip, id, key, InnerStream, Kdbx3, Kdbx4};
use std::collections::BTreeMap;

/// The document as a file of each format, encrypted with each cipher.
fn files(xml: &str) -> Vec<(String, Vec<u8>)> {
    InnerStream::ALL
        .iter()
        .flat_map(|&stream| {
            vec![
                (
                    format!("KDBX 3, {stream:?}"),
                    Kdbx3::protected(xml, stream).seal(),
                ),
                (
                    format!("KDBX 4, {stream:?}"),
                    Kdbx4::protected(xml, stream).seal(),
                ),
            ]
        })
        .collect()
}

/// An entry with a password. The password stands between `{{` and `}}`.
fn entry(number: u128, password: &str, more: &str) -> String {
    format!(
        "<Entry><UUID>{}</UUID><String><Key>Password</Key><Value Protected=\"True\">{{{{{password}}}}}</Value>\
         </String>{more}</Entry>",
        id(number)
    )
}

fn passwords(db: &Database) -> Vec<String> {
    let mut passwords: Vec<String> = db
        .iter_all_entries()
        .map(|entry| entry.get_password().unwrap_or("none").to_string())
        .collect();
    passwords.sort();
    passwords
}

/// What a file can have in it that does not become a part of the database, or not where it stood.
#[test]
fn a_password_is_right_after_something_that_is_left_out() {
    let in_entry = |more: &str| document(&(entry(1, "first", more) + &entry(2, "second", "")));
    let in_meta = |more: &str| document_with(more, &(entry(1, "first", "") + &entry(2, "second", "")));
    let protected = "<Value Protected=\"True\">{{left out}}</Value>";
    let custom_data = format!(
        "<CustomData><Item><Key>One</Key>{protected}</Item><Item><Key>One</Key>{protected}</Item></CustomData>"
    );
    let nested_history = format!(
        "<History>{}{}</History>",
        entry(
            1,
            "older",
            &format!("<History>{}</History>", entry(1, "oldest", ""))
        ),
        entry(1, "old", ""),
    );

    let documents = [
        ("a history in a history", in_entry(&nested_history)),
        ("an id that is there twice", {
            document(&(entry(1, "first", "") + &entry(1, "second", "")))
        }),
        ("an attachment that is not there", {
            in_entry("<Binary><Key>gone.txt</Key><Value Ref=\"7\"/></Binary>")
        }),
        (
            "an unknown element in an entry",
            in_entry(&format!("<New>{protected}</New>")),
        ),
        (
            "an unknown element alone",
            in_entry("<New Protected=\"True\">{{left out}}</New>"),
        ),
        (
            "an unknown element in the meta data",
            in_meta(&format!("<New>{protected}</New>")),
        ),
        ("an unknown element in a field", {
            let field = "<Key>Note</Key><New Protected=\"True\">{{left out}}</New>";
            in_entry(&format!("<String>{field}{protected}</String>"))
        }),
        ("a field that is there twice", {
            in_entry(&format!("<String><Key>Password</Key>{protected}</String>"))
                .replacen("left out", "first", 1)
        }),
        ("an empty value", {
            in_entry("<String><Key>Empty</Key><Value Protected=\"True\"></Value></String>")
        }),
        ("custom data of an entry", in_entry(&custom_data)),
        ("custom data of the database", in_meta(&custom_data)),
        (
            "custom data of a group",
            document_with(
                "",
                &(custom_data + &entry(1, "first", "") + &entry(2, "second", "")),
            ),
        ),
        ("a name that is encrypted", {
            in_entry("").replace(
                "<Name>Root</Name>",
                "<Name Protected=\"True\">{{left out}}</Name>",
            )
        }),
        (
            "a color that is encrypted",
            in_entry("<ForegroundColor Protected=\"True\">{{#ff0000}}</ForegroundColor>"),
        ),
        ("a document in a namespace", {
            in_entry("<New xmlns:p=\"urn:p\"><p:Value p:Protected=\"True\">{{left out}}</p:Value></New>")
        }),
        (
            "another way to write true",
            in_entry("<New Protected=\"true\">{{left out}}</New>"),
        ),
        ("a comment in a value", {
            in_entry(&format!("<New>{protected}</New>"))
                .replace("{{left out}}", "<!-- no -->{{left out}}<!-- no -->")
        }),
        ("text that is marked as text", {
            in_entry(&format!("<New>{protected}</New>")).replace("{{left out}}", "<![CDATA[{{left out}}]]>")
        }),
    ];
    let mut wrong = Vec::new();
    for (what, xml) in documents {
        for (format, file) in files(&xml) {
            match Database::parse(&file, key()) {
                Ok(db) if passwords(&db) == ["first", "second"] => {}
                Ok(db) => wrong.push(format!("{what} ({format}): {:?}", passwords(&db))),
                Err(error) => wrong.push(format!("{what} ({format}): {error}")),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// KeePass encrypts fields and attachments only, but reads the mark everywhere.
#[test]
fn other_text_can_be_encrypted_too() {
    let xml = document(
        "<CustomData><Item><Key>Key</Key><Value Protected=\"True\">{{a < b & c}}</Value></Item></CustomData>",
    )
    .replace(
        "<Name>Root</Name>",
        "<Name Protected=\"True\">{{Work & more}}</Name>",
    );
    for (format, file) in files(&xml) {
        let db = Database::parse(&file, key()).expect("opens");
        assert_eq!(db.root().name, "Work & more", "{format}");
        let value = db.root().custom_data["Key"].value.clone();
        assert_eq!(
            value,
            Some(CustomDataValue::String("a < b & c".to_string())),
            "{format}"
        );
    }
}

/// A file of KDBX 3 has its attachments in the XML, encrypted with the same stream.
#[test]
fn a_password_is_right_after_the_attachments_of_a_kdbx3_file() {
    let zipped = base64(gzip(b"zipped"));
    let xml = document_with(
        &format!(
            "<Binaries><Binary ID=\"0\" Protected=\"True\">{{{{plain}}}}</Binary>\
             <Binary ID=\"0\" Protected=\"True\">{{{{twice}}}}</Binary>\
             <Binary ID=\"1\" Compressed=\"True\" Protected=\"True\">{{{{base64:{zipped}}}}}</Binary>\
             <Binary ID=\"2\">{}</Binary></Binaries>",
            base64("open")
        ),
        &entry(
            1,
            "right",
            "<Binary><Key>a</Key><Value Ref=\"0\"/></Binary><Binary><Key>b</Key><Value Ref=\"1\"/></Binary>\
             <Binary><Key>c</Key><Value Ref=\"2\"/></Binary>",
        ),
    );
    for &stream in &InnerStream::ALL {
        let db = Database::parse(&Kdbx3::protected(&xml, stream).seal(), key()).expect("opens");
        assert_eq!(passwords(&db), ["right"], "{stream:?}");
        let entry = db.iter_all_entries().next().unwrap();
        let mut attachments: Vec<_> = entry
            .named_attachments()
            .map(|(name, file)| (name, String::from_utf8_lossy(&file.data).into_owned()))
            .collect();
        attachments.sort();
        let expected = [("a", "twice"), ("b", "zipped"), ("c", "open")];
        assert_eq!(
            attachments,
            expected.map(|(name, text)| (name, text.to_string())),
            "{stream:?}"
        );
    }
}

/// Where the stream goes on after such a value nobody can tell. An error is better than passwords
/// that are wrong.
#[test]
fn a_value_that_cannot_be_decrypted_is_an_error() {
    let values = [
        "<New Protected=\"True\">no Base64!</New>",
        "<New Protected=\"True\">AAAA<More/>AAAA</New>",
        "<New Protected=\"True\">AAAA&unknown;</New>",
        "<String><Key>Key</Key><Value Protected=\"True\">no Base64!</Value></String>",
    ];
    for value in values {
        for (format, file) in files(&document(&(entry(1, "first", value) + &entry(2, "second", "")))) {
            assert!(Database::parse(&file, key()).is_err(), "{} ({})", value, format);
        }
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn one_in(&mut self, times: u64) -> bool {
        self.below(times) == 0
    }

    fn text(&mut self) -> String {
        const LETTERS: [char; 12] = [
            'a',
            'Z',
            '0',
            ' ',
            '=',
            '/',
            '"',
            '\u{e4}',
            '\u{1f511}',
            '\n',
            '.',
            '~',
        ];
        (0..self.below(70))
            .map(|_| LETTERS[self.below(12) as usize])
            .collect()
    }
}

/// The fields of an entry or an earlier version of it. The text says with a letter in front
/// whether it is protected.
type Fields = BTreeMap<String, String>;

/// What a document says about its entries, by a number each of them has in a field.
#[derive(Default)]
struct Written {
    entries: BTreeMap<String, (Fields, Vec<Fields>)>,
    count: u64,
}

impl Written {
    /// Something that is not kept.
    fn left_out(&mut self, random: &mut Random) -> String {
        let text = random.text();
        match random.below(8) {
            0 => format!("<New Protected=\"True\">{{{{{text}}}}}</New>"),
            1 => format!("<New><Deep a=\"1\"><Value Protected=\"1\">{{{{{text}}}}}</Value></Deep>text</New>"),
            2 => "<New Protected=\"True\"/>".to_string(),
            3 => "<New Protected=\"False\">{not encrypted}</New>".to_string(),
            _ => String::new(),
        }
    }

    fn entry(&mut self, random: &mut Random, depth: u32) -> (String, Fields, Vec<Fields>) {
        self.count += 1;
        let mut fields = Fields::new();
        let mut xml = format!("<Entry><UUID>{}</UUID>", id(u128::from(random.below(30))));
        xml += &self.left_out(random);
        xml += &format!("<String><Key>Number</Key><Value>{}</Value></String>", self.count);
        fields.insert("Number".to_string(), format!("-{}", self.count));
        for _ in 0..random.below(5) {
            // Some keys come twice. The last one counts.
            let name = format!("Field {}", random.below(8));
            // A field without a text is left out.
            let text = random.text() + ".";
            let inside = self.left_out(random);
            if random.one_in(4) {
                let escaped = quick_xml::escape::escape(&text);
                xml += &format!("<String><Key>{name}</Key>{inside}<Value>{escaped}</Value></String>");
                fields.insert(name, format!("-{text}"));
            } else {
                xml += &format!(
                    "<String><Key>{name}</Key>{inside}<Value Protected=\"True\">{{{{{text}}}}}</Value></String>"
                );
                fields.insert(name, format!("*{text}"));
            }
        }
        xml += &self.left_out(random);
        if random.one_in(3) {
            xml += "<Binary><Key>gone</Key><Value Ref=\"9\"/></Binary>";
        }
        let mut history = Vec::new();
        if depth < 4 && random.one_in(2) {
            xml += "<History>";
            for _ in 0..random.below(4) {
                let (version, fields, _) = self.entry(random, depth + 1);
                xml += &version;
                history.push(fields);
            }
            xml += "</History>";
        }
        if random.one_in(4) {
            let text = random.text();
            xml += &format!(
                "<CustomData><Item><Key>Key</Key><Value Protected=\"True\">{{{{{text}}}}}</Value></Item></CustomData>"
            );
        }
        xml += &self.left_out(random);
        (xml + "</Entry>", fields, history)
    }

    fn children(&mut self, random: &mut Random, depth: u32) -> String {
        let mut xml = String::new();
        for _ in 0..random.below(5) {
            if depth < 5 && random.one_in(3) {
                let number = u128::from(random.below(30));
                let left_out = self.left_out_of_group(random);
                let children = self.children(random, depth + 1);
                xml += &format!(
                    "<Group><UUID>{}</UUID><Name>Group</Name>{left_out}{children}</Group>",
                    id(number)
                );
            } else {
                let (entry, fields, history) = self.entry(random, 0);
                xml += &entry;
                self.entries.insert(fields["Number"].clone(), (fields, history));
            }
        }
        xml
    }

    fn left_out_of_group(&mut self, random: &mut Random) -> String {
        let text = random.text();
        match random.below(3) {
            0 => format!("<Notes Protected=\"True\">{{{{{text}}}}}</Notes>"),
            1 => format!(
                "<CustomData><Item><Key>Key</Key><Value Protected=\"True\">{{{{{text}}}}}</Value></Item></CustomData>"
            ),
            _ => String::new(),
        }
    }
}

fn read(db: &Database) -> BTreeMap<String, (Fields, Vec<Fields>)> {
    fn fields(entry: &EntryRef) -> Fields {
        let mark = |protected| if protected { '*' } else { '-' };
        entry
            .fields
            .iter()
            .map(|(name, value)| {
                (
                    name.clone(),
                    format!("{}{}", mark(value.is_protected()), value.get()),
                )
            })
            .collect()
    }
    db.iter_all_entries()
        .map(|entry| {
            let history = (0..)
                .map_while(|index| entry.historical(index))
                .map(|old| fields(&old))
                .collect();
            let fields = fields(&entry);
            (fields["Number"].clone(), (fields, history))
        })
        .collect()
}

/// Whatever a document has in it, each value that is kept is the one that was written. After it was
/// saved, too.
#[test]
fn every_value_is_the_one_that_was_written() {
    for seed in 0..100 {
        let mut random = Random(0x9e37_79b9_7f4a_7c15 ^ seed);
        let mut written = Written::default();
        let (before, in_meta) = (written.left_out(&mut random), written.left_out(&mut random));
        let children = written.children(&mut random, 0);
        let xml = document_with(&in_meta, &children).replace("<Root>", &format!("{before}<Root>"));
        for (format, file) in files(&xml) {
            let db = Database::parse(&file, key());
            let db = db.unwrap_or_else(|error| panic!("{}", format!("seed {seed} ({format}): {error}\n{xml}")));
            assert!(
                read(&db) == written.entries,
                "seed {} ({})\n{}",
                seed,
                format,
                xml
            );
            #[cfg(feature = "save_kdbx4")]
            {
                let mut db = db;
                db.config.version = keepass::config::DatabaseVersion::KDB4(1);
                let mut saved = Vec::new();
                db.save(&mut saved, key()).expect("saves");
                let again = Database::parse(&saved, key()).expect("opens again");
                assert!(
                    read(&again) == written.entries,
                    "seed {} ({}), saved\n{}",
                    seed,
                    format,
                    xml
                );
            }
        }
    }
}
