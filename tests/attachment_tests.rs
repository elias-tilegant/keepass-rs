//! Which entry holds which file, after a change and a trip through the file.
#![cfg(feature = "save_kdbx4")]

use keepass::{
    db::{fields, EntryId, Value},
    Database, DatabaseKey,
};

fn through_the_file(db: &Database) -> Database {
    let key = || DatabaseKey::new().with_password("test");
    let mut file = Vec::new();
    db.save(&mut file, key()).expect("saves");
    Database::open(&mut file.as_slice(), key()).expect("opens")
}

/// One entry per item, each with that file, as it comes out of a file.
fn vault<const N: usize>(files: &[&str; N]) -> (Database, [EntryId; N]) {
    let mut db = Database::new();
    let ids = files.map(|contents| {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, contents);
        entry.add_attachment("scan.pdf", Value::unprotected(contents.as_bytes().to_vec()));
        entry.id()
    });
    (through_the_file(&db), ids)
}

fn file(db: &Database, id: EntryId, name: &str) -> Option<String> {
    let entry = db.entry(id).expect("entry");
    let attachment = entry.attachment_by_name(name)?;
    Some(String::from_utf8(attachment.data.get().clone()).expect("text"))
}

fn scan(db: &Database, id: EntryId) -> Option<String> {
    file(db, id, "scan.pdf")
}

/// The contents stand in the file by their place. With one of them gone the
/// others move up, and the entries have to follow.
#[test]
fn removing_an_entry_leaves_the_files_of_the_others() {
    for gone in 0..3 {
        let contents = ["a", "b", "c"];
        let (mut db, ids) = vault(&contents);
        db.entry_mut(ids[gone]).expect("entry").remove();
        for db in [through_the_file(&db), db] {
            assert_eq!(db.num_attachments(), 2, "without {gone}");
            for at in (0..3).filter(|at| *at != gone) {
                assert_eq!(
                    scan(&db, ids[at]).as_deref(),
                    Some(contents[at]),
                    "without {gone}"
                );
            }
        }
    }
}

/// Other programs write equal contents once and let several entries name them.
#[cfg(feature = "_merge")]
#[test]
fn removing_an_entry_leaves_a_file_it_shares() {
    let (mut db, ids) = vault(&["same", "same", "other"]);
    let copy = db.clone();
    db.merge(&copy).expect("merges");
    let mut db = through_the_file(&db);
    assert_eq!(db.num_attachments(), 2, "equal contents are shared");
    db.entry_mut(ids[0]).expect("entry").remove();
    for db in [through_the_file(&db), db] {
        assert_eq!(scan(&db, ids[1]).as_deref(), Some("same"));
        assert_eq!(scan(&db, ids[2]).as_deref(), Some("other"));
    }
}

#[test]
fn an_earlier_version_keeps_a_file_the_entry_no_longer_has() {
    let (mut db, ids) = vault(&["old", "other"]);
    db.entry_mut(ids[0]).expect("entry").edit_tracking(|entry| {
        entry.as_mut().remove_attachment_by_name("scan.pdf");
        entry.add_attachment("new.pdf", Value::unprotected(b"new".to_vec()));
    });
    for db in [through_the_file(&db), db] {
        assert_eq!(scan(&db, ids[0]), None);
        assert_eq!(file(&db, ids[0], "new.pdf").as_deref(), Some("new"));
        assert_eq!(scan(&db, ids[1]).as_deref(), Some("other"));
        let entry = db.entry(ids[0]).expect("entry");
        let earlier = entry.historical(0).expect("an earlier version");
        let earlier = earlier.attachment_by_name("scan.pdf").expect("its file");
        assert_eq!(earlier.data.get(), b"old");
    }
}

/// Neither a replaced file nor one that only an earlier version had stays in
/// the vault once nobody refers to it.
#[test]
fn a_file_nobody_refers_to_is_not_written() {
    let (mut db, ids) = vault(&["old", "other"]);
    let mut entry = db.entry_mut(ids[0]).expect("entry");
    entry.add_attachment("scan.pdf", Value::unprotected(b"new".to_vec()));
    let db = through_the_file(&db);
    assert_eq!(db.num_attachments(), 2);
    assert_eq!(scan(&db, ids[0]).as_deref(), Some("new"));

    let (mut db, ids) = vault(&["old", "other"]);
    db.entry_mut(ids[0]).expect("entry").edit_tracking(|entry| {
        entry.as_mut().remove_attachment_by_name("scan.pdf");
    });
    db.entry_mut(ids[0]).expect("entry").remove();
    assert_eq!(db.num_attachments(), 1, "the earlier version had the other one");
    assert_eq!(scan(&through_the_file(&db), ids[1]).as_deref(), Some("other"));
}

/// Two names in one entry can stand for the same contents.
#[cfg(feature = "_merge")]
#[test]
fn replacing_a_file_leaves_the_same_contents_under_another_name() {
    let (mut db, ids) = vault(&["same"]);
    let mut entry = db.entry_mut(ids[0]).expect("entry");
    entry.add_attachment("copy.pdf", Value::unprotected(b"same".to_vec()));
    let copy = db.clone();
    db.merge(&copy).expect("merges");
    assert_eq!(db.num_attachments(), 1, "equal contents are shared");
    let mut entry = db.entry_mut(ids[0]).expect("entry");
    entry.add_attachment("scan.pdf", Value::unprotected(b"new".to_vec()));
    let db = through_the_file(&db);
    assert_eq!(file(&db, ids[0], "copy.pdf").as_deref(), Some("same"));
    assert_eq!(scan(&db, ids[0]).as_deref(), Some("new"));
}

#[test]
fn an_attachment_knows_who_refers_to_it_after_opening() {
    let (mut db, ids) = vault(&["a", "b"]);
    db.entry_mut(ids[0]).expect("entry").edit_tracking(|entry| {
        entry.set_unprotected(fields::NOTES, "changed");
    });
    let db = through_the_file(&db);
    let entry = db.entry(ids[0]).expect("entry");
    let attachment = entry.attachment_by_name("scan.pdf").expect("its file");
    assert_eq!(attachment.entries(false).count(), 1);
    assert_eq!(attachment.entries(true).count(), 2);
}

/// An entry was removed elsewhere, so its contents go with the merge here.
#[cfg(feature = "_merge")]
#[test]
fn a_merge_that_removes_an_entry_leaves_the_files_of_the_others() {
    let (mut here, ids) = vault(&["a", "b", "c"]);
    let mut there = here.clone();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    there.entry_mut(ids[0]).expect("entry").track_changes().remove();
    here.merge(&there).expect("merges");
    assert!(here.entry(ids[0]).is_none());
    let here = through_the_file(&here);
    assert_eq!(scan(&here, ids[1]).as_deref(), Some("b"));
    assert_eq!(scan(&here, ids[2]).as_deref(), Some("c"));
}

/// A duplicated entry brings the same contents under a second number. An
/// entry nobody touched must not look changed because of that.
#[cfg(feature = "_merge")]
#[test]
fn a_vault_with_the_same_contents_twice_merges() {
    for changed in 0..2 {
        let (mut here, ids) = vault(&["same", "same"]);
        let mut there = here.clone();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        there
            .entry_mut(ids[changed])
            .expect("entry")
            .edit_tracking(|entry| {
                entry.set_unprotected(fields::NOTES, "changed");
            });
        here.merge(&there).expect("merges");
        let here = through_the_file(&here);
        for id in &ids {
            assert_eq!(scan(&here, *id).as_deref(), Some("same"));
        }
        let entry = here.entry(ids[changed]).expect("entry");
        assert_eq!(entry.get(fields::NOTES), Some("changed"));
    }
}

/// The same bytes once as a secret and once not are two attachments. Sharing
/// them would take the protection from one.
#[cfg(feature = "_merge")]
#[test]
fn a_merge_keeps_protected_contents_protected() {
    let (mut here, ids) = vault(&["same", "other"]);
    here.entry_mut(ids[1])
        .expect("entry")
        .add_attachment("scan.pdf", Value::protected(b"same".to_vec()));
    let there = here.clone();
    here.merge(&there).expect("merges");
    let here = through_the_file(&here);
    let protected = |id| {
        let entry = here.entry(id).expect("entry");
        let attachment = entry.attachment_by_name("scan.pdf").expect("its file");
        attachment.data.is_protected()
    };
    assert_eq!(ids.map(protected), [false, true]);
}

/// Each side gets a file the other has never seen, under the same number.
#[cfg(feature = "_merge")]
#[test]
fn files_added_on_both_sides_stay_apart() {
    let (mut here, ids) = vault(&["a", "b"]);
    let mut there = here.clone();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for (db, id, contents) in [(&mut here, ids[0], "here"), (&mut there, ids[1], "there")] {
        db.entry_mut(id).expect("entry").edit_tracking(|entry| {
            let data = Value::unprotected(contents.as_bytes().to_vec());
            entry.add_attachment("new.pdf", data);
        });
    }
    for (one, other) in [(&here, &there), (&there, &here)] {
        let mut merged = one.clone();
        merged.merge(other).expect("merges");
        let merged = through_the_file(&merged);
        assert_eq!(merged.num_attachments(), 4);
        assert_eq!(file(&merged, ids[0], "new.pdf").as_deref(), Some("here"));
        assert_eq!(file(&merged, ids[1], "new.pdf").as_deref(), Some("there"));
        assert_eq!(scan(&merged, ids[0]).as_deref(), Some("a"));
        assert_eq!(scan(&merged, ids[1]).as_deref(), Some("b"));
    }
}
