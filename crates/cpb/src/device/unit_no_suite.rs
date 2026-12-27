// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a configuration in every build, also one without a cipher suite.

use super::config::{
    Config, Limits, MAX_HOSTED_MEMBERS, MAX_OBJECT_SIZE, MIN_ADDRESSES_PER_PEER, MIN_KEPT_OWNER_KEY_UPDATES,
    MIN_MESSAGE_PART, MIN_QUEUED_OUTPUTS,
};
use super::names::KeyLocation;
use crate::codec::{CipherSuite, REGISTERED_SUITES};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// Limits a core can work with.
fn working_limits() -> Limits {
    Limits {
        max_message_part: MIN_MESSAGE_PART,
        max_addresses_per_peer: MIN_ADDRESSES_PER_PEER,
        max_queued_outputs: MIN_QUEUED_OUTPUTS,
        ..Limits::default()
    }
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
fn a_configuration_refuses_too_few_waiting_outputs_and_more_hosted_members_than_a_group_state_has_lines() {
    let Some(suite) = REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()) else {
        return;
    };
    let made =
        |limits| Config::new(&[suite], limits, KeyLocation::InLibrary, 0).map(|_| ()).map_err(|failure| failure.status);
    for outputs in 0..MIN_QUEUED_OUTPUTS {
        let limits = Limits { max_queued_outputs: outputs, ..working_limits() };
        assert_eq!(made(limits), Err(Status::InvalidArgument), "{outputs}");
    }
    assert_eq!(made(Limits { max_queued_outputs: MIN_QUEUED_OUTPUTS, ..working_limits() }), Ok(()));
    let hosting = |members| Limits {
        max_hosted_members: members,
        kept_owner_key_updates: MIN_KEPT_OWNER_KEY_UPDATES,
        ..working_limits()
    };
    assert_eq!(made(hosting(MAX_HOSTED_MEMBERS)), Ok(()));
    assert_eq!(made(hosting(MAX_HOSTED_MEMBERS.checked_add(1).unwrap())), Err(Status::InvalidArgument));
}

/// Group members of a host in the test.
const SOME_HOSTED_MEMBERS: u32 = 4;

#[test]
fn a_configuration_of_a_host_keeps_room_for_its_own_update_and_that_of_a_change_of_the_host() {
    let Some(suite) = REGISTERED_SUITES.into_iter().find(|suite| suite_crypto(*suite).is_some()) else {
        return;
    };
    let made = |members: u32, kept: u32| {
        let limits = Limits { max_hosted_members: members, kept_owner_key_updates: kept, ..working_limits() };
        Config::new(&[suite], limits, KeyLocation::InLibrary, 0).map(|_| ()).map_err(|failure| failure.status)
    };
    for kept in 0..MIN_KEPT_OWNER_KEY_UPDATES {
        assert_eq!(made(SOME_HOSTED_MEMBERS, kept), Err(Status::InvalidArgument), "{kept}");
        // A device that never hosts keeps what it likes.
        assert_eq!(made(0, kept), Ok(()), "{kept}");
    }
    assert_eq!(made(SOME_HOSTED_MEMBERS, MIN_KEPT_OWNER_KEY_UPDATES), Ok(()));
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
    // A header past the largest object is refused before any table is placed.
    let result = huge.plan().and_then(|plan| plan.layout(usize::MAX));
    assert_eq!(result.unwrap_err().status, Status::InvalidArgument);
    // On a 64-bit platform the tables of the largest limits fit; moved by a header so that their
    // end passes the largest object of the platform, they are refused, and one step less is not.
    #[cfg(target_pointer_width = "64")]
    {
        /// A step a multiple of the alignment of every table, so that each moves as the header.
        const STEP: usize = 64;
        let plan = huge.plan().unwrap();
        let size = plan.layout(HEADER).unwrap().size;
        assert!(size > large_layout.size);
        let room = MAX_OBJECT_SIZE.checked_sub(size).unwrap().checked_div(STEP).unwrap().checked_mul(STEP).unwrap();
        let fits = HEADER.checked_add(room).unwrap();
        assert_eq!(plan.layout(fits).unwrap().size, size.checked_add(room).unwrap());
        let past = fits.checked_add(STEP).unwrap();
        assert_eq!(plan.layout(past).unwrap_err().status, Status::InvalidArgument);
    }
}
