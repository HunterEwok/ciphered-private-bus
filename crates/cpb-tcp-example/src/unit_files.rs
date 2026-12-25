// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use std::os::unix::fs::{PermissionsExt, symlink};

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
    assert_eq!(mode(&directory.file(LOCK_FILE)), OWNER_FILE);
    drop(directory);
    open_to_all(&path);
    assert_eq!(why(&PrivateDirectory::open(&path, true).unwrap_err()), Some(Unsuitable::DirectoryOpenToOthers));
}

fn open_to_all(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(OPEN_TO_ALL)).unwrap();
}

fn why(error: &io::Error) -> Option<Unsuitable> {
    UnsuitablePath::of(error).map(|unsuitable| unsuitable.why)
}

#[test]
fn a_file_that_others_can_reach_is_refused_when_the_directory_is_opened_and_later() {
    let test = TestDirectory::new("open-file");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    directory.write(NAME, b"secret").unwrap().erase().unwrap();
    let file = directory.file(NAME);
    open_to_all(&file);
    for error in [
        read_secret(&file).unwrap_err(),
        append_private(&file).unwrap_err(),
        directory.write(NAME, b"next").unwrap_err(),
    ] {
        assert_eq!(why(&error), Some(Unsuitable::FileOpenToOthers), "{error}");
    }
    assert_eq!(fs::read(&file).unwrap(), b"secret");
    drop(directory);
    let error = PrivateDirectory::open(&path, true).unwrap_err();
    assert_eq!(UnsuitablePath::of(&error).unwrap().path, file);
}

#[test]
fn a_link_in_place_of_a_file_is_not_followed() {
    let test = TestDirectory::new("link");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    let other = test.path().join("other");
    fs::write(&other, b"other").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(OWNER_FILE)).unwrap();
    let file = directory.file(NAME);
    symlink(&other, &file).unwrap();
    for error in
        [read_secret(&file).unwrap_err(), append_private(&file).unwrap_err(), directory.remove(NAME).unwrap_err()]
    {
        assert_eq!(why(&error), Some(Unsuitable::NoFile), "{error}");
    }
    assert_eq!(fs::read(&other).unwrap(), b"other");
    drop(directory);
    assert_eq!(why(&PrivateDirectory::open(&path, true).unwrap_err()), Some(Unsuitable::NoFile));
    // One that leads nowhere does not make a file elsewhere either.
    fs::remove_file(&file).unwrap();
    fs::remove_file(&other).unwrap();
    symlink(&other, &file).unwrap();
    append_private(&file).unwrap_err();
    assert!(!other.exists());
}

#[test]
fn hidden_files_of_the_system_do_not_matter() {
    let test = TestDirectory::new("hidden");
    let path = test.path().join("device");
    drop(PrivateDirectory::open(&path, true).unwrap());
    let hidden = path.join(".DS_Store");
    fs::write(&hidden, b"").unwrap();
    open_to_all(&hidden);
    assert!(PrivateDirectory::open(&path, true).unwrap().names().unwrap().is_empty());
}

#[test]
fn every_directory_above_that_is_missing_is_made_for_the_owner_alone() {
    let test = TestDirectory::new("nested");
    let outer = test.path().join("outer");
    PrivateDirectory::open(&outer.join("inner"), true).unwrap();
    assert_eq!(mode(&outer), OWNER_DIRECTORY);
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
    let witness = private_file(&unfinished, b"ha", &test);
    let directory = PrivateDirectory::open(&path, true).unwrap();
    assert!(!unfinished.exists());
    assert_eq!(fs::read(witness).unwrap(), [0; b"ha".len()]);
    assert_eq!(fs::read(directory.file(NAME)).unwrap(), b"whole");
    directory.write(NAME, b"next").unwrap().erase().unwrap();
}

/// Makes a file of the program with a second name outside the directory, by which the test sees what
/// becomes of its bytes. Gives that name.
fn private_file(path: &Path, bytes: &[u8], test: &TestDirectory) -> PathBuf {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_FILE)).unwrap();
    let witness = test.path().join("witness");
    fs::hard_link(path, &witness).unwrap();
    witness
}

#[test]
fn an_earlier_file_that_was_not_erased_is_erased_at_the_next_start() {
    let test = TestDirectory::new("not-erased");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    directory.write(NAME, b"secret").unwrap().erase().unwrap();
    let witness = test.path().join("witness");
    fs::hard_link(directory.file(NAME), &witness).unwrap();
    // The program is stopped before it erases the file: after a new one, and after a deletion.
    drop(directory.write(NAME, b"new").unwrap());
    drop(directory);
    let directory = PrivateDirectory::open(&path, true).unwrap();
    assert_eq!(fs::read(&witness).unwrap(), [0; b"secret".len()]);
    assert_eq!(directory.names().unwrap(), [NAME]);
    assert_eq!(fs::read(directory.file(NAME)).unwrap(), b"new");
    drop(directory.remove(NAME).unwrap());
    drop(directory);
    assert!(PrivateDirectory::open(&path, true).unwrap().names().unwrap().is_empty());
}

#[test]
fn a_file_in_use_is_not_erased_when_the_new_one_never_took_its_name() {
    let test = TestDirectory::new("two-names");
    let path = test.path().join("device");
    let directory = PrivateDirectory::open(&path, true).unwrap();
    directory.write(NAME, b"in use").unwrap().erase().unwrap();
    let second = directory.file(&format!("{NAME}{EARLIER_ENDING}"));
    fs::hard_link(directory.file(NAME), &second).unwrap();
    drop(directory);
    let directory = PrivateDirectory::open(&path, true).unwrap();
    assert!(!second.exists());
    assert_eq!(fs::read(directory.file(NAME)).unwrap(), b"in use");
}

#[test]
fn a_write_that_failed_leaves_nothing_behind_and_can_be_done_again() {
    let test = TestDirectory::new("failed-write");
    let directory = PrivateDirectory::open(&test.path().join("device"), true).unwrap();
    fs::create_dir(directory.file(NAME)).unwrap();
    assert_eq!(why(&directory.write(NAME, b"secret").unwrap_err()), Some(Unsuitable::NoFile));
    assert_eq!(directory.names().unwrap(), [NAME]);
    fs::remove_dir(directory.file(NAME)).unwrap();
    directory.write(NAME, b"secret").unwrap().erase().unwrap();
    assert_eq!(fs::read(directory.file(NAME)).unwrap(), b"secret");
}

#[test]
fn an_earlier_file_that_cannot_be_opened_is_an_error() {
    let test = TestDirectory::new("not-a-file");
    let directory = PrivateDirectory::open(&test.path().join("device"), true).unwrap();
    fs::create_dir(directory.file(NAME)).unwrap();
    assert_eq!(why(&directory.remove(NAME).unwrap_err()), Some(Unsuitable::NoFile));
}
