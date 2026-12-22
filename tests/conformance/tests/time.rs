// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The time the application gives may jump forward by any amount between two calls (api.md 4.2):
//! a jump past the session lifetime and a bootstrapping code's life ends both, as their deadlines
//! would, and a jump to the last value the type holds does the same without fault. A time that goes
//! back is taken as given: a deadline already set stays where it is on the same clock, and one set
//! at the earlier time counts from it.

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
/// How long the member's session has run when it shortens its lifetime, in seconds.
const RUNNING_SECONDS: u32 = 30;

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
        shortened_while_it_runs(&mut world, TEST, member.device)?;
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

/// The group member begins a session and, once it has run for `RUNNING_SECONDS`, shortens the session
/// lifetime: the running session ends one shorter lifetime after it began, not after the call.
fn shortened_while_it_runs(world: &mut World, test: &str, member: usize) -> Result<(), Failure> {
    let began = world.now;
    let call = world.start_session(member)?;
    step_ok(world, test, "api.md 4.3", call)?;
    settle_network(world, test)?;
    let boot_count = state_of(world, member)?.boot_count;
    let _ = world.tell_time(member, began.saturating_add(milliseconds(RUNNING_SECONDS)))?;
    let call = world.set_session_lifetime(member, SESSION_LIFETIME_SECONDS)?;
    step_ok(world, test, "api.md 4.3, format 7.1", call)?;
    let ends = began.saturating_add(milliseconds(SESSION_LIFETIME_SECONDS));
    let given = deadline_of(world, member);
    let after = state_of(world, member)?.boot_count;
    check(
        world,
        required(
            test,
            &["T-082"],
            "api.md 4.2, 4.3; format 7.1, C.3",
            "a group member that shortens the session lifetime while its session runs goes on with that session and \
             gives as its deadline the start of the session plus the shorter lifetime",
        ),
        &format!(
            "the session began at {began}; deadline {given:?}, expected {ends}; boot count {boot_count} then {after}"
        ),
        given == Some(ends) && after == boot_count,
    )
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

/// The time from which the earlier time is told, in seconds: far enough from the start of the run
/// to go back from.
const LATER_START_SECONDS: u32 = 600;
/// How far the time goes back, in seconds.
const BACK_SECONDS: u32 = 300;
/// How long before a deadline the device is told the time, in milliseconds.
const BEFORE_DEADLINE_MILLISECONDS: u64 = 1;

/// The deadline the device gave last (api.md 4.2, `cpb_core_poll_deadline`).
fn deadline_of(world: &World, device: usize) -> Option<u64> {
    world.deadlines.get(device).copied().flatten()
}

/// The boot count of a device, and whether it began a session since `mark`.
fn session_of(world: &mut World, device: usize, mark: usize) -> Result<(u32, bool), Failure> {
    let state = state_of(world, device)?;
    Ok((state.boot_count, reported_kind(world, device, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED)))
}

/// Tells a device a time and gives the call, its boot count after it and whether it began a
/// session in it.
fn tell(world: &mut World, device: usize, time: u64) -> Result<(cpb_status, u32, bool), Failure> {
    let mark = world.mark();
    let call = world.tell_time(device, time)?;
    let (boot_count, started) = session_of(world, device, mark)?;
    Ok((call.status, boot_count, started))
}

/// A group member whose session began at a time is told an earlier time: the call is as any
/// other, and the session ends at the time it would have ended, by the same clock. A session it
/// begins at the earlier time ends one session lifetime after that time.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_time_that_goes_back_moves_no_deadline_already_set() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/time.rs::a_time_that_goes_back_moves_no_deadline_already_set";
    const SECTION: &str = "api.md 4.2, 10; format 7.1";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?.device;
        let start = milliseconds(LATER_START_SECONDS);
        let lifetime = milliseconds(SESSION_LIFETIME_SECONDS);
        let back = start.saturating_sub(milliseconds(BACK_SECONDS));
        let _ = world.tell_time(member, start)?;
        settle_network(&mut world, TEST)?;
        let call = world.set_session_lifetime(member, SESSION_LIFETIME_SECONDS)?;
        step_ok(&world, TEST, "api.md 4.3, format 7.1", call)?;
        let call = world.start_session(member)?;
        step_ok(&world, TEST, "api.md 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let first = state_of(&mut world, member)?.boot_count;
        let deadline = start.saturating_add(lifetime);
        let set_before = deadline_of(&world, member);

        let (status, boot_count, started) = tell(&mut world, member, back)?;
        let set_after = deadline_of(&world, member);
        check(
            &world,
            required(
                TEST,
                &[],
                SECTION,
                "a group member told a time earlier than the last one: CPB_STATUS_OK, its session goes on, and the \
                 deadline it gives is the one it gave before, the end of the session",
            ),
            &format!(
                "{status:?}; boot count {first} then {boot_count}; a session began {started}; deadline {set_before:?} \
                 then {set_after:?}, the session ends at {deadline}"
            ),
            status == cpb_status::CPB_STATUS_OK
                && boot_count == first
                && !started
                && set_before == Some(deadline)
                && set_after == set_before,
        )?;
        let (_, before_deadline, _) = tell(&mut world, member, deadline.saturating_sub(BEFORE_DEADLINE_MILLISECONDS))?;
        let (_, at_deadline, started) = tell(&mut world, member, deadline)?;
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &[],
                SECTION,
                "the session that began before the time went back ends one session lifetime after it began, by the \
                 same clock: not before, and at that time a new one begins",
            ),
            &format!(
                "boot count {first}; just before the end {before_deadline}; at the end {at_deadline}, a session began \
                 {started}"
            ),
            before_deadline == first && at_deadline > first && started,
        )?;

        let ended = at_deadline;
        let (_, after_back, started_again) = tell(&mut world, member, back)?;
        check(
            &world,
            required(
                TEST,
                &[],
                SECTION,
                "a session that ended before the time went back does not come back: the boot count stays",
            ),
            &format!("boot count {ended} then {after_back}; a session began {started_again}"),
            after_back == ended && !started_again,
        )?;
        let call = world.start_session(member)?;
        step_ok(&world, TEST, "api.md 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let second = state_of(&mut world, member)?.boot_count;
        let deadline = back.saturating_add(lifetime);
        let set = deadline_of(&world, member);
        let (_, before_deadline, _) = tell(&mut world, member, deadline.saturating_sub(BEFORE_DEADLINE_MILLISECONDS))?;
        let (_, at_deadline, started) = tell(&mut world, member, deadline)?;
        check(
            &world,
            required(
                TEST,
                &[],
                SECTION,
                "a session begun at the earlier time gives as its deadline that time plus one session lifetime, and \
                 ends then",
            ),
            &format!(
                "deadline {set:?}, expected {deadline}; boot count {second}; just before the end {before_deadline}; at \
                 the end {at_deadline}, a session began {started}"
            ),
            set == Some(deadline) && before_deadline == second && at_deadline > second && started,
        )?;
    }
    Ok(())
}
