// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A message, a bootstrapping code or a group copy that ends inside its cipher suite, a field of two bytes of which
//! one is there (format 3.5, 4.1): whatever its kind, no device reads beyond the end, takes anything from it or
//! answers it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{hosted_group, new_device, step_ok};
use cpb_conformance::manage::{last_group_copy, recovery_keys};
use cpb_conformance::observe::{MESSAGE_HEADER_LENGTH, require_suites, required, supported_suites};
use cpb_conformance::states::{DeviceState, discard_claim, discards, reach, snapshot};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::World;
use cpb_simulator::results::Outcome;
use cpb_sys::{CPB_SPECIFICATION_MAJOR_VERSION, CPB_SPECIFICATION_MINOR_VERSION, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4355_545F_5355_4954;
/// The address the messages come from.
const STRANGER: &[u8] = b"stranger";
/// The devices that are given the messages.
const STATES: [DeviceState; 6] = [
    DeviceState::NewDevice,
    DeviceState::HostWithoutGroupState,
    DeviceState::Bootstrapped,
    DeviceState::Member,
    DeviceState::Host,
    DeviceState::HostAfterClosure,
];
/// The message kinds whose cipher suite comes right after the header (format, Types).
const WITH_A_SUITE_FIRST: [cpb_message_kind; 9] = [
    cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE,
    cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE,
    cpb_message_kind::CPB_MESSAGE_GROUP_STATE_CERTIFICATE,
    cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_GROUP_COPY,
    cpb_message_kind::CPB_MESSAGE_RECOVERY_KEY_PROOF,
    cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION,
];
/// The first byte of every cipher suite there is (format 4.1).
const HALF_A_SUITE: u8 = 0;
/// The bytes of the secret that stands before the cipher suite in a bootstrapping code (format 8.1).
const CODE_SECRET_LENGTH: usize = 32;
/// How long the bootstrapping code is valid, in seconds.
const VALID_SECONDS: u32 = 600;
/// Where `length` begins in a message header (format 3.1).
const LENGTH_OFFSET: usize = 3;

/// A message of `kind` that holds the first byte of its cipher suite and no more.
fn ends_in_its_suite(kind: cpb_message_kind) -> Option<Vec<u8>> {
    let mut bytes = vec![
        u8::try_from(CPB_SPECIFICATION_MAJOR_VERSION).ok()?,
        u8::try_from(CPB_SPECIFICATION_MINOR_VERSION).ok()?,
        u8::try_from(kind.0).ok()?,
    ];
    bytes.extend(1_u32.to_be_bytes());
    bytes.push(HALF_A_SUITE);
    Some(bytes)
}

/// The first `kept` bytes of `whole`, with the `length` of so many.
fn cut_after(whole: &[u8], kept: usize) -> Option<Vec<u8>> {
    let mut bytes = whole.get(..kept)?.to_vec();
    let length = u32::try_from(kept.checked_sub(MESSAGE_HEADER_LENGTH)?).ok()?;
    bytes.get_mut(LENGTH_OFFSET..MESSAGE_HEADER_LENGTH)?.copy_from_slice(&length.to_be_bytes());
    Some(bytes)
}

/// Every message kind that names a cipher suite right after its header is given to a device in each state, with one
/// byte after the header.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_message_that_ends_in_its_cipher_suite_is_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/cut_cipher_suites.rs::a_message_that_ends_in_its_cipher_suite_is_discarded";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, state) in suites.into_iter().flat_map(|suite| STATES.map(|state| (suite, state))) {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, state, suite)?;
        for kind in WITH_A_SUITE_FIRST {
            let bytes = ends_in_its_suite(kind).ok_or("a message kind is longer than one byte")?;
            let expected = "a device discards a message that ends inside its cipher suite: CPB_STATUS_DISCARDED, \
                            nothing sent, stored or reported";
            let claim = discard_claim(TEST, &[], "format 3.5, 4.1; api.md 4.1", expected);
            if !discards(&mut world, claim, subject.device, STRANGER, bytes)? {
                failed.push(format!("{suite:?}, {}, {kind:?}: {expected}", state.name()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device is given a bootstrapping code and a group copy that end inside their cipher suite.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_code_and_a_group_copy_that_end_in_their_suite_are_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/cut_cipher_suites.rs::a_code_and_a_group_copy_that_end_in_their_suite_are_refused";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, issued) = world.issue_bootstrapping_code(group.host.device, VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let half_in_the_code = MESSAGE_HEADER_LENGTH + CODE_SECRET_LENGTH + 1;
        let code = cut_after(&issued.code, half_in_the_code).ok_or("the code is too short")?;
        let copy = last_group_copy(&world, &group)?;
        let copy = cut_after(&copy, MESSAGE_HEADER_LENGTH + 1).ok_or("the group copy is too short")?;
        let (recovery_key, _) = recovery_keys(&mut world, &group)?;
        let before = snapshot(&mut world, device)?;
        let with_code = world.start_bootstrapping(device, &code, b"new device")?;
        let after_code = snapshot(&mut world, device)? == before;
        let with_copy = world.take_group_copy(device, &copy, copy.len(), &recovery_key)?;
        let after_copy = snapshot(&mut world, device)? == before;
        let observed = format!(
            "{suite:?}: code {:?}, unchanged {after_code}; group copy {:?}, unchanged {after_copy}",
            with_code.status, with_copy.status
        );
        let held = with_code.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT
            && with_copy.status == cpb_status::CPB_STATUS_DISCARDED
            && after_code
            && after_copy;
        let claim = required(
            TEST,
            &[],
            "format 3.5, 4.1, 8.1, 11.5; api.md 7.2, 8.5, A.1, A.4",
            "a new device given a bootstrapping code that ends inside its cipher suite returns \
             CPB_STATUS_INVALID_ARGUMENT, and CPB_STATUS_DISCARDED for such a group copy; its snapshot and records stay \
             as they were",
        );
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
