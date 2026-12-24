// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;
use crate::unit_support::TestDirectory;

const NAME: &str = "1-0.record";
/// Permissions with which other users list a directory.
const OPEN_TO_ALL: u32 = 0o755;

fn mode(path: &Path) -> u32 {
    const PERMISSIONS: u32 = 0o777;
    fs::metadata(path).unwrap().permissions().mode() & PERMISSIONS
}

#[test]
fn a_directory_and_its_files_are_for_their_owner_alone() {
    let test = TestDirectory::new("permissions");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    directory.write(NAME, b"one").unwrap().erase().unwrap();
    assert_eq!(mode(&path), OWNER_DIRECTORY);
    assert_eq!(mode(&directory.file(NAME)), OWNER_FILE);
    drop(directory);
    fs::set_permissions(&path, fs::Permissions::from_mode(OPEN_TO_ALL)).unwrap();
    assert_eq!(PrivateDirectory::open(&path, true).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn a_directory_that_is_missing_is_made_only_on_request() {
    let test = TestDirectory::new("missing");
    let path = test.path().join("device");
    assert_eq!(PrivateDirectory::open(&path, false).unwrap_err().kind(), io::ErrorKind::NotFound);
    PrivateDirectory::open(&path, true).unwrap();
}

#[test]
fn one_program_at_a_time_uses_a_directory() {
    let test = TestDirectory::new("lock");
    let path = test.path().join("device");
    let first = PrivateDirectory::open(&path, true).unwrap();
    assert_eq!(PrivateDirectory::open(&path, true).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    drop(first);
    PrivateDirectory::open(&path, true).unwrap();
}

#[test]
fn a_new_file_replaces_the_earlier_one_whose_bytes_are_erased() {
    let test = TestDirectory::new("replace");
    let directory = PrivateDirectory::open(&test.path().join("device"), true).unwrap();
    directory.write(NAME, b"earlier").unwrap().erase().unwrap();
    // A second name keeps the earlier file in reach.
    let witness = test.path().join("witness");
    fs::hard_link(directory.file(NAME), &witness).unwrap();
    let earlier = directory.write(NAME, b"new").unwrap();
    assert_eq!(fs::read(&witness).unwrap(), b"earlier");
    earlier.erase().unwrap();
    assert_eq!(fs::read(&witness).unwrap(), [0; b"earlier".len()]);
    assert_eq!(read_secret(&directory.file(NAME)).unwrap().as_slice(), b"new");
    directory.remove(NAME).unwrap().erase().unwrap();
    assert!(!directory.file(NAME).exists());
    directory.remove(NAME).unwrap().erase().unwrap();
}

#[test]
fn what_an_interrupted_write_left_is_deleted_and_the_earlier_file_stays() {
    let test = TestDirectory::new("unfinished");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    directory.write(NAME, b"whole").unwrap().erase().unwrap();
    drop(directory);
    let unfinished = path.join(format!("{NAME}{UNFINISHED_ENDING}"));
    fs::write(&unfinished, b"ha").unwrap();
    let directory = PrivateDirectory::open(&path, true).unwrap();
    assert!(!unfinished.exists());
    assert_eq!(fs::read(directory.file(NAME)).unwrap(), b"whole");
    directory.write(NAME, b"next").unwrap().erase().unwrap();
}

#[test]
fn an_earlier_file_that_cannot_be_opened_is_an_error() {
    let test = TestDirectory::new("not-a-file");
    let directory = PrivateDirectory::open(&test.path().join("device"), true).unwrap();
    fs::create_dir(directory.file(NAME)).unwrap();
    assert_eq!(directory.remove(NAME).unwrap_err().kind(), io::ErrorKind::IsADirectory);
}
