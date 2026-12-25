// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

#[test]
fn the_cause_names_the_source_that_failed() {
    let missing = "/dev/no-such-source";
    let cause = read_source(missing, READY_CHECK_LENGTH).unwrap_err().cause.to_string();
    assert!(cause.contains(missing), "{cause}");
}

#[test]
fn random_bytes_have_the_length_asked_for() {
    const LENGTH: usize = 48;
    assert_eq!(random_bytes(LENGTH).unwrap().as_slice().len(), LENGTH);
}
