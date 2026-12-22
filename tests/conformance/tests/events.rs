// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is an event of the device itself: its startup, the
//! end of its session lifetime, and the end of a window or of a bootstrapping code. The limits of
//! a packet key (Nseal and Nfail of format 4.2) are not reached through the interface in a run;
//! they are on the list of limits the tests do not reach.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_suites, skip_without_short_code};
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, approve_first_state, event_kinds, group_with_members, hosted_group, new_device, state_of,
    step_ok,
};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{
    asks_to_store, holds_record, milliseconds, reported_kind, require_suites, required, run_for, sent_kinds,
    step_until_new_session, supported_suites,
};
use cpb_conformance::states::{DeviceState, reach};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_code_close_reason, cpb_core_state, cpb_event_kind,
    cpb_message_kind, cpb_record_kind, cpb_role, cpb_short_code_close_reason,
};

use DeviceState::{
    Bootstrapped, Host, HostAfterClosure, HostWithoutCertificate, HostWithoutGroupState, Member,
    MemberWithoutCertificate, NewDevice, Stopped,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4556_454E_5453;
/// How many times its own length a window or a code is watched, so that its end falls inside.
const WATCHED_LENGTHS: u32 = 2;
/// How many code lifetimes a device that keeps no session bound, window or code is watched.
const QUIET_CODE_LIFETIMES: u32 = 4;
/// How long a device that keeps no session bound, window or code is watched, in seconds: past the
/// longest window of a short code and every code of these tests.
const QUIET_HORIZON_SECONDS: u32 = QUIET_CODE_LIFETIMES * CODE_VALID_SECONDS;

/// The row of C.3 for the startup of a state, and how its new session is announced.
fn startup_row(state: DeviceState) -> (&'static str, Option<cpb_message_kind>) {
    match state {
        NewDevice => ("T-076", None),
        HostWithoutGroupState => ("T-077", None),
        Bootstrapped => ("T-078", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        HostAfterClosure => ("T-116", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        MemberWithoutCertificate | Member => ("T-079", Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)),
        HostWithoutCertificate | Host => ("T-080", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        Stopped => ("T-081", None),
    }
}

/// The records a state keeps across a restart, that the test can name without reading them: of each
/// entry at least one. A bootstrapped device keeps the group state of its bootstrap packet (format
/// C.1), under the record of the last group state it accepted or of the one it was shown (api.md
/// A.3); the device the group owner removed keeps that it was removed.
fn kept_records(state: DeviceState) -> &'static [&'static [cpb_record_kind]] {
    match state {
        NewDevice => &[&[cpb_record_kind::CPB_RECORD_DEVICE_KEY]],
        HostWithoutGroupState => &[
            &[cpb_record_kind::CPB_RECORD_DEVICE_KEY],
            &[cpb_record_kind::CPB_RECORD_GROUP],
            &[cpb_record_kind::CPB_RECORD_NEXT_OWNER_KEY_PROOF],
        ],
        HostWithoutCertificate => &[&[cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE]],
        Host => {
            &[&[cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE], &[cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE]]
        }
        HostAfterClosure => &[&[cpb_record_kind::CPB_RECORD_GROUP_CLOSURE]],
        Bootstrapped => &[&[cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE]],
        MemberWithoutCertificate | Member => &[&[cpb_record_kind::CPB_RECORD_GROUP_STATE]],
        Stopped => &[&[cpb_record_kind::CPB_RECORD_REMOVED]],
    }
}

/// The restart of one device in `state`: with the writes held, it asks to write the boot count and
/// the random seed and sends nothing; once they are written it keeps what its row names and
/// announces as its row says. A host without a group state begins no session and so raises no boot
/// count (api.md 3.1); it goes on with the first group state the group owner approves on it.
fn startup_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let before: cpb_core_state = state_of(&mut world, device)?;
    let key = if state == Stopped { Vec::new() } else { world.device_key(device)? };
    let (row, announcement) = startup_row(state);
    world.lose_power(device)?;
    world.store_policy.hold = true;
    let mark = world.mark();
    let _started = world.start_device(device, Start::default())?;
    let begins_a_session = !matches!(state, Stopped | HostWithoutGroupState);
    if begins_a_session {
        let asked = asks_to_store(&world, device, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED);
        let sent = sent_kinds(&world, device, mark);
        let held = asked && sent.is_empty();
        let expected = format!(
            "in the state {}, at startup the device asks to write CPB_RECORD_BOOT_COUNT_AND_SEED and, while that \
             write is unconfirmed, sends nothing",
            state.name()
        );
        let observed = format!("asked to write it: {asked}; sent {sent:?}");
        record(&world, required(test, &[row], "format C.3, 15; api.md 2.5, 3.1", &expected), &observed, held)?;
        if !held {
            failed.push(format!("{row} {}: {observed}", state.name()));
        }
    }
    world.store_policy.hold = false;
    world.answer_held_stores(device)?;
    let after = state_of(&mut world, device)?;
    let sent = sent_kinds(&world, device, mark);
    let missing: Vec<&[cpb_record_kind]> = kept_records(state)
        .iter()
        .copied()
        .filter(|kinds| !kinds.iter().any(|kind| holds_record(&world, device, *kind)))
        .collect();
    let same_key = state == Stopped || world.device_key(device)? == key;
    let announced = match announcement {
        None => sent.is_empty(),
        Some(kind) => sent.contains(&kind),
    };
    let raised = !begins_a_session || after.boot_count == before.boot_count.saturating_add(1);
    let role_kept = after.role == before.role && after.stop_reason == before.stop_reason;
    let not_ready = row != "T-079" || !after.ready;
    let held = missing.is_empty() && same_key && announced && raised && role_kept && not_ready;
    let expected = format!(
        "after a restart in the state {} the device keeps its device key and one record of each of {:?}, its role, and {}; it \
         announces {}{}",
        state.name(),
        kept_records(state),
        match state {
            Stopped => "that it stopped",
            HostWithoutGroupState => "begins no session",
            _ => "a boot count one higher",
        },
        announcement.map_or_else(|| "nothing".to_owned(), |kind| format!("its new session with {kind:?}")),
        if row == "T-079" { ", and holds no group state certificate in it yet" } else { "" }
    );
    let observed = format!(
        "records missing {missing:?}; same key {same_key}; boot count {} then {}; role {:?} then {:?}; ready {}; sent \
         {sent:?}",
        before.boot_count, after.boot_count, before.role, after.role, after.ready
    );
    record(&world, required(test, &[row], "format C.3, 7.1, 11.1, 15", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    if state == HostWithoutGroupState {
        approve_first_state(&mut world, test, &subject.group)?;
        let state_now = state_of(&mut world, device)?;
        let became_host = state_now.role == cpb_role::CPB_ROLE_HOST && state_now.ready;
        let observed = format!("role {:?}, ready {}", state_now.role, state_now.ready);
        let expected = "after the restart the device takes the first group state the group owner approves on it, and \
                        becomes the host";
        record(&world, required(test, &[row], "format C.3, 11.2, 11.3", expected), &observed, became_host)?;
        if !became_host {
            failed.push(format!("{row} {}: {observed}", state.name()));
        }
    }
    Ok(())
}

/// A device in each state restarts and keeps what its row names, writes a new random seed before it
/// sends anything, and begins its session as the row says; a stopped device announces nothing.
///
/// Requirement: T-076
/// Requirement: T-077
/// Requirement: T-078
/// Requirement: T-079
/// Requirement: T-080
/// Requirement: T-081
/// Requirement: T-116
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn startup_keeps_what_the_state_keeps() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::startup_keeps_what_the_state_keeps";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in DeviceState::ALL {
            startup_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether the session lifetime bounds the session of a state (format C.3, `session_lifetime_end`).
const fn session_is_bounded(state: DeviceState) -> bool {
    !matches!(state, NewDevice | HostWithoutGroupState | Stopped)
}

/// How a device whose session the lifetime bounds announces the next one.
fn lifetime_row(state: DeviceState) -> (&'static str, cpb_message_kind) {
    match state {
        MemberWithoutCertificate | Member => ("T-084", cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE),
        _ => ("T-083", cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT),
    }
}

fn lifetime_end_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let before = state_of(&mut world, device)?;
    if session_is_bounded(state) {
        let (row, kind) = lifetime_row(state);
        let begun = step_until_new_session(&mut world, device)?;
        let after = state_of(&mut world, device)?;
        let sent = begun.map(|mark| sent_kinds(&world, device, mark)).unwrap_or_default();
        let not_ready = row != "T-084" || !after.ready;
        let held = begun.is_some() && sent.contains(&kind) && after.role == before.role && not_ready;
        let expected = format!(
            "in the state {} the device ends its session at the session lifetime and begins a new one, announced \
             with {kind:?}, in the same role{}",
            state.name(),
            if row == "T-084" { ", holding no group state certificate in it yet" } else { "" }
        );
        let observed = format!(
            "new session: {}; sent {sent:?}; role {:?} then {:?}; ready {}",
            begun.is_some(),
            before.role,
            after.role,
            after.ready
        );
        record(&world, required(test, &[row], "format C.3, 7.1, 9.2", &expected), &observed, held)?;
        if !held {
            failed.push(format!("{row} {}: {observed}", state.name()));
        }
        return Ok(());
    }
    let row = match state {
        Stopped => "T-090",
        HostWithoutGroupState => "T-117",
        _ => "T-082",
    };
    let mark = world.mark();
    run_for(&mut world, QUIET_HORIZON_SECONDS)?;
    let after = state_of(&mut world, device)?;
    let sent = sent_kinds(&world, device, mark);
    let events = event_kinds(&world, Participant::Device(device), mark);
    let quiet = sent.is_empty() && world.events_since(Participant::Device(device), mark).is_empty();
    let held = quiet && after.boot_count == before.boot_count && after.role == before.role;
    let expected = format!(
        "in the state {} no session lifetime, window or code ends: over {QUIET_HORIZON_SECONDS} seconds the device \
         sends and reports nothing and keeps its boot count and role",
        state.name()
    );
    let observed =
        format!("sent {sent:?}; events: {events}; boot count {} then {}", before.boot_count, after.boot_count);
    record(&world, required(test, &[row], "format C.3, 6.6, 7.1", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    Ok(())
}

/// At the end of the session lifetime a device that holds a group state begins a new session in the
/// same state, a group member without a group state certificate in it; a device without a group
/// state, and a stopped one, changes nothing however long the time runs.
///
/// Requirement: T-082
/// Requirement: T-083
/// Requirement: T-084
/// Requirement: T-090
/// Requirement: T-117
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn sessions_end_at_their_lifetime() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::sessions_end_at_their_lifetime";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in DeviceState::ALL {
            lifetime_end_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device opens the window of its short code and no host answers: at the end of the window it
/// reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` with the time passed, no later than the window.
///
/// Requirement: T-086
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_code_window_closes_at_its_end() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::short_code_window_closes_at_its_end";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    for suite in suites {
        let mut world = World::new(SEED);
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, _) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let latest = world.now.saturating_add(milliseconds(SHORT_CODE_WINDOW_SECONDS));
        let mark = world.mark();
        run_for(&mut world, SHORT_CODE_WINDOW_SECONDS.saturating_mul(WATCHED_LENGTHS))?;
        let closed_at = world.time_of_event(Participant::Device(device), mark, |event| {
            event.kind == cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED
                && matches!(event.detail, EventDetail::ShortCode { close_reason, .. }
                    if close_reason == cpb_short_code_close_reason::CPB_SHORT_CODE_TIME_PASSED.0)
        });
        check(
            &world,
            required(
                TEST,
                &["T-086"],
                "format C.3, 8.6; api.md 7.3",
                "the window of a short code closes at its end: the new device reports CPB_EVENT_SHORT_CODE_WINDOW_CLOSED \
                 with CPB_SHORT_CODE_TIME_PASSED no later than the window it was opened for",
            ),
            &format!(
                "closed at {closed_at:?} ms, window ends at {latest} ms; events: {}",
                event_kinds(&world, Participant::Device(device), mark)
            ),
            closed_at.is_some_and(|time| time <= latest),
        )?;
    }
    Ok(())
}

/// Issues a code on `host`, optionally closes the group, and checks that the code closes at its time
/// with `CPB_CODE_TIME_PASSED`.
fn code_closes(test: &str, suite: cpb_cipher_suite, state: DeviceState) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let group = if state == HostWithoutCertificate {
        reach(&mut world, test, state, suite)?.group
    } else {
        group_with_members(&mut world, test, suite, 1)?
    };
    let host = group.host.device;
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(&world, test, "api.md 7.2", call)?;
    let latest = world.now.saturating_add(milliseconds(CODE_VALID_SECONDS));
    if state == HostAfterClosure {
        close_group(&mut world, test, &group)?;
    }
    let mark = world.mark();
    run_for(&mut world, CODE_VALID_SECONDS.saturating_mul(WATCHED_LENGTHS))?;
    let closed_at = world.time_of_event(Participant::Device(host), mark, |event| {
        event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED
            && matches!(&event.detail, EventDetail::Bootstrapping { code_id, close_reason, .. }
                if *code_id == issued.code_id && *close_reason == cpb_code_close_reason::CPB_CODE_TIME_PASSED.0)
    });
    let expected = format!(
        "in the state {} the code the host issued closes at its time: CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED for its \
         code_id with CPB_CODE_TIME_PASSED, no later than {CODE_VALID_SECONDS} seconds after it was issued",
        state.name()
    );
    check(
        &world,
        required(test, &["T-088"], "format C.3, 8.1; api.md 7.2", &expected),
        &format!("closed at {closed_at:?} ms, its time ends at {latest} ms"),
        closed_at.is_some_and(|time| time <= latest),
    )
}

/// The host, a host without a group state certificate and the host after the group closure each
/// close a code when its time passes.
///
/// Requirement: T-088
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn hosts_close_codes_at_their_time() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::hosts_close_codes_at_their_time";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for state in [Host, HostWithoutCertificate, HostAfterClosure] {
            code_closes(TEST, suite, state)?;
        }
    }
    Ok(())
}

/// Devices that keep no code or window report none closing: a new device that began bootstrapping
/// with a code whose host never answers, and a device in each state that is not the host, past the
/// time of every code; and no device but a new one reports a window of a short code closing.
///
/// Requirement: T-087
/// Requirement: T-089
/// Requirement: T-117
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn only_their_keepers_close_codes_and_windows() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::only_their_keepers_close_codes_and_windows";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        world.isolated.push(Participant::Device(group.host.device));
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let mark = world.mark();
        run_for(&mut world, QUIET_HORIZON_SECONDS)?;
        let closed = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED);
        let role = state_of(&mut world, device)?.role;
        let held = !closed && role == cpb_role::CPB_ROLE_OUTSIDE;
        let observed = format!("events: {}; role {role:?}", event_kinds(&world, Participant::Device(device), mark));
        let claim = required(
            TEST,
            &["T-089"],
            "format C.3, 8.1",
            "a new device that began bootstrapping with a code changes nothing when the code's time passes: only the \
             host keeps that time",
        );
        record(&world, claim, &observed, held)?;
        if !held {
            failed.push(format!("T-089 new device: {observed}"));
        }
        for state in DeviceState::ALL.into_iter().filter(|state| !matches!(state, NewDevice | Stopped)) {
            keeps_no_code_or_window(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

fn keeps_no_code_or_window(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let mark = world.mark();
    run_for(&mut world, QUIET_HORIZON_SECONDS)?;
    let window = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED);
    let host = matches!(state, HostWithoutCertificate | Host | HostAfterClosure);
    let code = !host && reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED);
    let rows: &[&str] = match state {
        HostWithoutGroupState => &["T-117"],
        _ if host => &["T-087"],
        _ => &["T-087", "T-089"],
    };
    let expected = format!(
        "in the state {} the device keeps no window of a short code{}: over {QUIET_HORIZON_SECONDS} seconds it \
         reports no CPB_EVENT_SHORT_CODE_WINDOW_CLOSED{}",
        state.name(),
        if host { "" } else { " and no time of a code" },
        if host { "" } else { " and no CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED" }
    );
    let observed = format!("events: {}", event_kinds(&world, Participant::Device(device), mark));
    let held = !window && !code;
    record(&world, required(test, rows, "format C.3, 8.1, 8.6", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{} {}: {observed}", rows.join(", "), state.name()));
    }
    Ok(())
}
