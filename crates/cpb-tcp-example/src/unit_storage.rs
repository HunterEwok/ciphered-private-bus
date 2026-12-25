// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;
use crate::unit_support::TestDirectory;

/// A kind of record that this version of the logical device does not have.
const UNKNOWN_KIND: u32 = 4_000_000_000;

#[test]
fn a_record_of_an_unknown_kind_is_read_too() {
    let test = TestDirectory::new("unknown-kind");
    let storage = Storage::open(&test.path().join("device"), true).unwrap();
    let name = RecordName { kind: UNKNOWN_KIND, index: 0 };
    storage.write(name, b"record").unwrap().erase().unwrap();
    let records = storage.load().unwrap();
    assert_eq!(records.iter().map(|(name, _)| *name).collect::<Vec<_>>(), [name]);
}

#[test]
fn each_reason_to_refuse_a_directory_has_a_phrase_of_its_own() {
    let phrase = |error: io::Error| unsuitable_phrase(&error);
    let of = |why| {
        let path = PathBuf::from("place");
        phrase(io::Error::other(UnsuitablePath { path, why })).unwrap()
    };
    assert!(of(Unsuitable::DirectoryOpenToOthers).contains("chmod 700 'place'"));
    assert!(of(Unsuitable::FileOpenToOthers).contains("chmod 600 'place'"));
    assert!(of(Unsuitable::NoFile).contains("a link or a directory"));
    // A refusal of the system is not about the permissions for others.
    assert_eq!(phrase(io::ErrorKind::PermissionDenied.into()), None);
}
