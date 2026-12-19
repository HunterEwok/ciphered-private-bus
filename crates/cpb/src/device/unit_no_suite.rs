// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a configuration in every build, also one without a cipher suite.

use super::config::{Config, Limits, MIN_ADDRESSES_PER_PEER, MIN_MESSAGE_PART};
use super::names::KeyLocation;
use crate::codec::{CipherSuite, REGISTERED_SUITES};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// Limits a core can work with.
fn working_limits() -> Limits {
    Limits { max_message_part: MIN_MESSAGE_PART, max_addresses_per_peer: MIN_ADDRESSES_PER_PEER, ..Limits::default() }
}

#[test]
fn a_configuration_takes_each_built_suite_once_and_refuses_the_others() {
    let built: Vec<CipherSuite> =
        REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()).collect();
    for suite in REGISTERED_SUITES {
        let result = Config::new(&[suite], working_limits(), KeyLocation::InLibrary, 0).map(|_| ());
        if built.contains(&suite) {
            assert_eq!(result, Ok(()), "{suite:?}");
            let twice = Config::new(&[suite, suite], working_limits(), KeyLocation::InLibrary, 0).unwrap_err();
            assert_eq!(twice.status, Status::InvalidArgument);
        } else {
            assert_eq!(result.unwrap_err().status, Status::UnsupportedCipherSuite, "{suite:?}");
        }
    }
    let none = Config::new(&[], working_limits(), KeyLocation::InLibrary, 0).unwrap_err();
    assert_eq!(none.status, Status::InvalidArgument);
    if let Some(suite) = built.first() {
        let all = Config::new(&built, working_limits(), KeyLocation::External, 0).unwrap();
        assert!(all.suites().eq(built.iter().copied()));
        for (limits, name) in [
            (Limits { max_message_part: 0, ..working_limits() }, "max_message_part"),
            (Limits { max_addresses_per_peer: 0, ..working_limits() }, "max_addresses_per_peer"),
        ] {
            let refused = Config::new(&[*suite], limits, KeyLocation::InLibrary, 0).unwrap_err();
            assert_eq!(refused.status, Status::InvalidArgument, "{name}");
        }
    }
}

#[test]
fn the_memory_of_a_configuration_grows_with_its_limits_and_overflow_is_refused() {
    /// Entries of the larger tables.
    const MORE: u32 = 8;
    /// The size of an object structure before the tables, in the test.
    const HEADER: usize = 24;
    let Some(suite) = REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()) else {
        return;
    };
    let small = Config::new(&[suite], working_limits(), KeyLocation::InLibrary, 0).unwrap();
    let large = Config::new(
        &[suite],
        Limits { max_queued_outputs: MORE, max_log_records: MORE, ..working_limits() },
        KeyLocation::InLibrary,
        0,
    )
    .unwrap();
    let small_layout = small.plan().unwrap().layout(HEADER).unwrap();
    let large_layout = large.plan().unwrap().layout(HEADER).unwrap();
    assert!(large_layout.size > small_layout.size);
    assert!(small_layout.store.offset >= HEADER);
    assert_eq!(large_layout.store.count, usize::try_from(MORE).unwrap());
    let huge = Config::new(
        &[suite],
        Limits { max_queued_outputs: u32::MAX, max_log_records: u32::MAX, ..working_limits() },
        KeyLocation::InLibrary,
        0,
    )
    .unwrap();
    let result = huge.plan().and_then(|plan| plan.layout(usize::MAX));
    assert_eq!(result.unwrap_err().status, Status::InvalidArgument);
}
