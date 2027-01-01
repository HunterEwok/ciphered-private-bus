// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host takes the group closure while it has admission of new devices under way (format 6.6, 8.1, 8.5; api.md 7.1,
//! 7.2, 8.3): no device is admitted any more, so the record of each admission request is deleted, and each open
//! bootstrapping code closes before the group does and takes its time with it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, bootstrap_with_host_code, hosted_group, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{holds_record, required, run_for};
use cpb_conformance::open_codes::closed_codes;
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_code_close_reason, cpb_event_kind, cpb_record_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x434C_4F53_4541_444D;
/// The display name a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// Milliseconds of a second.
const MILLISECONDS: u64 = 1000;
const REQUEST: cpb_record_kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
const CODE_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED;
const GROUP_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_CLOSED;

/// A host that holds an admission request its application was shown takes the group closure: it deletes the record,
/// and gives the application no request, in this session and after a restart.
///
/// Requirement: T-005
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_group_closure_deletes_the_admission_requests() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/closure_ends_admission.rs::the_group_closure_deletes_the_admission_requests";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let device = new_device(&mut world, TEST, "new device", group.suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    let shown = world.admission_requests(host)?.1.len();
    step(
        &world,
        TEST,
        "format 8.5, api.md 8.3",
        "the host holds the admission request of the bootstrapped device in a record and shows it",
        &format!("{shown} admission requests shown; record held {}", holds_record(&world, host, REQUEST)),
        shown == 1 && holds_record(&world, host, REQUEST),
    )?;
    close_group(&mut world, TEST, &group)?;
    let role = state_of(&mut world, host)?.role;
    let (shown, is_held) = (world.admission_requests(host)?.1.len(), holds_record(&world, host, REQUEST));
    restart(&mut world, TEST, host)?;
    settle_network(&mut world, TEST)?;
    let (shown_later, is_held_later) = (world.admission_requests(host)?.1.len(), holds_record(&world, host, REQUEST));
    let role_later = state_of(&mut world, host)?.role;
    let after_closure = cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE;
    check(
        &world,
        required(
            TEST,
            &["T-005"],
            "format 6.6, 8.5; api.md 7.1, 8.3",
            "a host that takes the group closure deletes the record of each admission request and shows none, also \
             after a restart",
        ),
        &format!(
            "role {role:?}, {shown} requests shown, record held {is_held}; after a restart role {role_later:?}, \
             {shown_later} shown, record held {is_held_later}"
        ),
        [role, role_later] == [after_closure; 2] && shown + shown_later == 0 && !is_held && !is_held_later,
    )
}

/// Whose bootstrapping code the host has open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeOf {
    Host,
    NewDevice,
}

/// A host with an open bootstrapping code, one it issued or one of a new device, takes the group closure: it reports
/// that the code closed, and then that the group did. Its next deadline is not the end of the code, and nothing comes
/// at that time.
///
/// Requirement: T-005
/// Requirement: T-089
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_group_closure_closes_each_open_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/closure_ends_admission.rs::the_group_closure_closes_each_open_code";
    let mut failed = Vec::new();
    for code_of in [CodeOf::Host, CodeOf::NewDevice] {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, run_suite(TEST)?)?;
        let host = group.host.device;
        let (call, code) = match code_of {
            CodeOf::Host => world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?,
            CodeOf::NewDevice => {
                let device = new_device(&mut world, TEST, "new device", group.suite)?;
                let (issued, own_code) = world.issue_device_bootstrapping_code(device)?;
                step_ok(&world, TEST, "api.md 7.2", issued)?;
                world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &own_code)?
            }
        };
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let end_of_the_code = world.now.saturating_add(u64::from(CODE_VALID_SECONDS).saturating_mul(MILLISECONDS));
        let mark = world.mark();
        close_group(&mut world, TEST, &group)?;
        let deadline = world.deadlines.get(host).copied().flatten();
        run_for(&mut world, CODE_VALID_SECONDS.saturating_add(1))?;
        let events: Vec<_> = world.events_since(Participant::Device(host), mark).iter().map(|each| each.kind).collect();
        let order: Vec<_> = events.iter().filter(|kind| [CODE_CLOSED, GROUP_CLOSED].contains(kind)).collect();
        let closed = closed_codes(&world, host, mark);
        let observed = format!(
            "code of {code_of:?}: code_id {}, its end at {end_of_the_code} ms; events {events:?}; closed (code_id, \
             reason) {closed:?}; the deadline after the group closure {deadline:?}",
            code.code_id
        );
        let held = order == [&CODE_CLOSED, &GROUP_CLOSED]
            && closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_REVOKED.0)]
            && deadline != Some(end_of_the_code);
        let claim = required(
            TEST,
            &["T-005", "T-089"],
            "format 6.6, 8.1; api.md 4.2, 7.1, 7.2, A.2",
            "a host that takes the group closure reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_REVOKED for \
             its open code, then CPB_EVENT_GROUP_CLOSED; its deadline is not the end of the code, and it reports \
             nothing of the code later",
        );
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
