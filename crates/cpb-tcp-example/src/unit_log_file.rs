// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;
use crate::unit_support::TestDirectory;

/// The length at which the log of a test begins again.
const SHORT: u64 = 40;

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_full_log_begins_again_and_the_full_file_is_kept() {
    let directory = TestDirectory::new("log-full");
    let path = directory.path().join("log.txt");
    let mut log = LogFile::open_with(&path, SHORT).unwrap();
    log.write("the first entry, which is long enough for the whole file").unwrap();
    log.write("the second entry").unwrap();
    assert!(read(&path).contains("second") && !read(&path).contains("first"));
    assert!(read(&path.with_extension(EARLIER_LOG_EXTENSION)).contains("first"));
}

#[test]
fn a_log_that_cannot_begin_again_goes_on_and_tries_again_later() {
    let directory = TestDirectory::new("log-obstacle");
    let path = directory.path().join("log.txt");
    let obstacle = path.with_extension(EARLIER_LOG_EXTENSION);
    std::fs::create_dir(&obstacle).unwrap();
    let mut log = LogFile::open_with(&path, SHORT).unwrap();
    for entry in ["the first entry, which is long enough for the whole file", "the second entry", "the third entry"] {
        log.write(entry).unwrap();
    }
    let text = read(&path);
    assert!(text.contains("the log could not begin again: ") && text.contains("second"), "{text}");
    std::fs::remove_dir(&obstacle).unwrap();
    log.write("a fourth entry, after which the file is full again").unwrap();
    log.write("the fifth entry").unwrap();
    assert!(read(&obstacle).contains("fourth"));
    assert!(read(&path).contains("fifth") && !read(&path).contains("fourth"));
}

#[test]
fn a_file_that_is_gone_while_the_log_is_open_does_not_end_it() {
    let directory = TestDirectory::new("log-gone");
    let path = directory.path().join("log.txt");
    let mut log = LogFile::open_with(&path, SHORT).unwrap();
    log.write("an entry that is long enough for the whole file of a test").unwrap();
    std::fs::remove_file(&path).unwrap();
    log.write("the next one").unwrap();
    log.write("and one more").unwrap();
}

#[test]
fn an_entry_cannot_imitate_another_one() {
    assert_eq!(harmless("one\r\ntwo\x1b[2Jthree"), "one\\r\n    two\\u{1b}[2Jthree");
    assert_eq!(harmless("na\u{ef}ve"), "na\u{ef}ve");
}

#[test]
fn entries_beyond_the_quota_are_left_out_and_counted() {
    const TOO_MANY: u32 = 7;
    let mut quota = Quota::default();
    let start = Instant::now();
    for _ in 0..MOST_FREQUENT_ENTRIES {
        assert_eq!(quota.count(start), Place::Taken { left_out_before: 0 });
    }
    for _ in 0..TOO_MANY {
        assert_eq!(quota.count(start), Place::LeftOut);
    }
    let later = start.checked_add(QUOTA_TIME).unwrap();
    assert_eq!(quota.count(later), Place::Taken { left_out_before: TOO_MANY });
    assert_eq!(quota.count(later), Place::Taken { left_out_before: 0 });
}
