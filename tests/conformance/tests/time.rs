// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The time the application gives may jump forward by any amount between two calls (api.md 4.2):
//! a jump past the session lifetime and a bootstrapping code's life ends both, as their deadlines
//! would, and a jump to the last value the type holds does the same without fault.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    begin_member_sessions, event_kinds, group_with_members, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{milliseconds, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_code_close_reason, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5449_4D45_4A55_4D50;

/// The session lifetime the group member sets for itself, in seconds.
const SESSION_LIFETIME_SECONDS: u32 = 120;
/// How long the host's bootstrapping code is valid, in seconds.
const CODE_VALID_SECONDS: u32 = 60;
/// How many session lifetimes the time jumps over.
const LIFETIMES_JUMPED: u64 = 10;

/// A group member that set a short session lifetime and a host with an open bootstrapping code are
/// told, in one call each, a time ten session lifetimes later: the member's session ends and it
/// begins a new one under a higher boot count, and the host closes the code as past its time.
///
/// Requirement: T-082
/// Requirement: T-088
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_jump_in_time_ends_what_it_passes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/time.rs::a_jump_in_time_ends_what_it_passes";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let call = world.set_session_lifetime(member.device, SESSION_LIFETIME_SECONDS)?;
        step_ok(&world, TEST, "api.md 4.3, format 7.1", call)?;
        let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let before = state_of(&mut world, member.device)?;
        let later = world.now.saturating_add(milliseconds(SESSION_LIFETIME_SECONDS).saturating_mul(LIFETIMES_JUMPED));
        let mark = world.mark();
        let member_call = world.tell_time(member.device, later)?;
        let host_call = world.tell_time(group.host.device, later)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, member.device)?;
        let member_participant = Participant::Device(member.device);
        check(
            &world,
            required(
                TEST,
                &["T-082"],
                "format C.3, 7.1; api.md 4.2",
                "a group member told a time ten session lifetimes later in one call ends its session and begins a new \
                 one: CPB_STATUS_OK, CPB_EVENT_SESSION_STARTED, a higher boot count",
            ),
            &format!(
                "{:?}; boot count {} then {}; events: {}",
                member_call.status,
                before.boot_count,
                after.boot_count,
                event_kinds(&world, member_participant, mark)
            ),
            member_call.status == cpb_status::CPB_STATUS_OK
                && after.boot_count > before.boot_count
                && reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED),
        )?;
        let closed = world.events_since(Participant::Device(group.host.device), mark).iter().any(|event| {
            event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED
                && matches!(&event.detail, EventDetail::Bootstrapping { code_id, close_reason, .. }
                    if *code_id == issued.code_id && *close_reason == cpb_code_close_reason::CPB_CODE_TIME_PASSED.0)
        });
        check(
            &world,
            required(
                TEST,
                &["T-088"],
                "format C.3, 8.1; api.md 4.2",
                "the host told, in one call, a time past the life of its bootstrapping code closes it: \
                 CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_TIME_PASSED",
            ),
            &format!(
                "{:?}; events: {}",
                host_call.status,
                event_kinds(&world, Participant::Device(group.host.device), mark)
            ),
            host_call.status == cpb_status::CPB_STATUS_OK && closed,
        )?;
    }
    Ok(())
}

/// A group member is told the last time its type holds: its session ends and it begins a new one,
/// with no fault, though the end of the new session lies beyond the type.
///
/// Requirement: T-082
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_last_time_the_type_holds_ends_the_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/time.rs::the_last_time_the_type_holds_ends_the_session";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let before = state_of(&mut world, member.device)?;
        let mark = world.mark();
        let call = world.tell_time(member.device, u64::MAX)?;
        let after = state_of(&mut world, member.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-082"],
                "format C.3, 7.1; api.md 4.2",
                "a group member told the time 2^64 - 1 ms ends its session and begins a new one: CPB_STATUS_OK, \
                 CPB_EVENT_SESSION_STARTED, a higher boot count",
            ),
            &format!(
                "{:?}; boot count {} then {}; events: {}",
                call.status,
                before.boot_count,
                after.boot_count,
                event_kinds(&world, Participant::Device(member.device), mark)
            ),
            call.status == cpb_status::CPB_STATUS_OK
                && after.boot_count > before.boot_count
                && reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED),
        )?;
    }
    Ok(())
}
