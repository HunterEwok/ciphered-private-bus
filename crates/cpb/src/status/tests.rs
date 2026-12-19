// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `status`.

use super::*;

#[test]
fn values_run_without_gaps() {
    for (index, status) in Status::ALL.into_iter().enumerate() {
        assert_eq!(status.value(), u32::try_from(index).unwrap());
        assert_eq!(Status::from_value(status.value()), Some(status));
        assert!(!status.text().is_empty());
    }
    assert_eq!(Status::from_value(35), None);
}
