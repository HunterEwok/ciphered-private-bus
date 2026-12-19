// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes closed before their time (api.md 7.2, 7.3, A.1, A.2): the host revokes a
//! code it issued and reports which code closed and why; a new device closes the window of its
//! short code and reports why, its counts of failed attempts as they were.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::group::{CODE_VALID_SECONDS, hosted_group, new_device, step_ok};
use cpb_conformance::observe::{required, supported_suites};
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_code_close_reason, cpb_event_kind, cpb_short_code_close_reason,
    cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x434c_4f53_4543_4f44;
/// The failed attempts of a short code no one has tried.
const NO_ATTEMPTS: u32 = 0;
/// The display name the new device proposes when it opens its window.
const PROPOSED_NAME: &[u8] = b"new device";

/// The host revokes a bootstrapping code it issued: `cpb_core_revoke_bootstrapping_code` returns
/// `CPB_STATUS_OK` and the host reports `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` once, naming the code
/// by the number it gave it and `CPB_CODE_REVOKED`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_revokes_a_code_and_says_which_and_why() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::the_host_revokes_a_code_and_says_which_and_why";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let (issued, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(&world, TEST, "api.md 7.2", issued)?;
    let mark = world.mark();
    let revoked = world.revoke_bootstrapping_code(host, code.code_id)?;
    let closed: Vec<(u32, u32)> = world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { code_id, close_reason: reason, .. } => Some((*code_id, *reason)),
            _ => None,
        })
        .collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 7.2, A.1, A.2",
            "cpb_core_revoke_bootstrapping_code returns CPB_STATUS_OK and the host reports \
             CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED once, with the code_id it gave the code and CPB_CODE_REVOKED",
        ),
        &format!("code_id {}; revoke {:?}; closed (code_id, reason) {closed:?}", code.code_id, revoked.status),
        revoked.is_ok() && closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_REVOKED.0)],
    )
}

/// A new device closes the window of its short code: `cpb_core_close_short_code_window` returns
/// `CPB_STATUS_OK` and the device reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` once with
/// `CPB_SHORT_CODE_CLOSED_EARLY` and its counts of failed attempts as they were, none.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_closes_its_short_code_window_early() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::a_new_device_closes_its_short_code_window_early";
    let suites: Vec<cpb_cipher_suite> =
        supported_suites().into_iter().filter(|suite| short_code_digits(*suite) > 0).collect();
    if suites.is_empty() {
        return cpb_conformance::skip(
            SEED,
            TEST,
            "api.md 7.3; format 8.6",
            "a cipher suite with a short bootstrapping code",
            "the build of the library supports no cipher suite whose short code has digits",
        );
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (issued, _) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", issued)?;
        let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", opened)?;
        let mark = world.mark();
        let closed_call = world.close_short_code_window(device)?;
        let closed: Vec<(u32, u32, u32)> = world
            .events_since(Participant::Device(device), mark)
            .iter()
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED)
            .filter_map(|event| match &event.detail {
                EventDetail::ShortCode { failures, failures_in_a_row, close_reason } => {
                    Some((*failures, *failures_in_a_row, *close_reason))
                }
                _ => None,
            })
            .collect();
        let claim = required(
            TEST,
            &[],
            "api.md 7.3, A.1, A.2",
            "cpb_core_close_short_code_window on the open window returns CPB_STATUS_OK and the device reports \
             CPB_EVENT_SHORT_CODE_WINDOW_CLOSED once with CPB_SHORT_CODE_CLOSED_EARLY and no failed attempts",
        );
        let held = closed_call.status == cpb_status::CPB_STATUS_OK
            && closed == [(NO_ATTEMPTS, NO_ATTEMPTS, cpb_short_code_close_reason::CPB_SHORT_CODE_CLOSED_EARLY.0)];
        let observed =
            format!("{suite:?}: close {:?}; closed (failures, in a row, reason) {closed:?}", closed_call.status);
        record(&world, claim, &observed, held)?;
        if !held {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
