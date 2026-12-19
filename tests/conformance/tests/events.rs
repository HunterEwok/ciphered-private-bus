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

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, SETTLE_STEPS, event_kinds, group_with_members, hosted_group, new_device, settle_network,
    state_of, step_ok,
};
use cpb_conformance::states::{DeviceState, message_kind, reach};
use cpb_conformance::{Claim, Failure, SUITES, Strength, check, fail_if_any, record, supports};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_MILLISECONDS_PER_SECOND, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_code_close_reason, cpb_core_state,
    cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_short_code_close_reason,
};

use DeviceState::{
    Bootstrapped, FirstHostWithoutGroupState, Host, HostAfterClosure, HostWithoutCertificate, Member,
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

fn supported_suites() -> Vec<cpb_cipher_suite> {
    SUITES.iter().copied().filter(|suite| supports(*suite).0).collect()
}

fn require_suites(test: &str, suites: &[cpb_cipher_suite]) -> Result<(), Failure> {
    if suites.is_empty() {
        return Err(Failure::from(format!(
            "{test}: the library supports no cipher suite, so nothing was checked (format 4.11)"
        )));
    }
    Ok(())
}

fn required<'a>(test: &'a str, requirements: &'a [&'a str], section: &'a str, expected: &'a str) -> Claim<'a> {
    Claim { test, requirements, section, expected, strength: Strength::Required }
}

fn milliseconds(seconds: u32) -> u64 {
    u64::from(seconds) * u64::from(CPB_MILLISECONDS_PER_SECOND)
}

fn sent_kinds(world: &World, device: usize, mark: usize) -> Vec<cpb_message_kind> {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .filter_map(|envelope| message_kind(&envelope.bytes))
        .collect()
}

fn holds_record(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world.devices.get(device).is_some_and(|holder| holder.store.records().any(|(name, _)| name.kind == kind.0))
}

fn asks_to_store(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world
        .devices
        .get(device)
        .is_some_and(|holder| holder.store.pending().iter().any(|pending| pending.name.kind == kind.0))
}

/// The row of C.3 for the startup of a state, and how its new session is announced.
fn startup_row(state: DeviceState) -> (&'static str, Option<cpb_message_kind>) {
    match state {
        NewDevice => ("T-076", None),
        FirstHostWithoutGroupState => ("T-077", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        Bootstrapped | HostAfterClosure => ("T-078", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        MemberWithoutCertificate | Member => ("T-079", Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)),
        HostWithoutCertificate | Host => ("T-080", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
        Stopped => ("T-081", None),
    }
}

/// The records a state keeps across a restart, that the test can name without reading them.
fn kept_records(state: DeviceState) -> &'static [cpb_record_kind] {
    match state {
        NewDevice => &[cpb_record_kind::CPB_RECORD_DEVICE_KEY],
        FirstHostWithoutGroupState => &[cpb_record_kind::CPB_RECORD_DEVICE_KEY, cpb_record_kind::CPB_RECORD_GROUP],
        HostWithoutCertificate => &[cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE],
        Host => &[cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE, cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE],
        HostAfterClosure => &[cpb_record_kind::CPB_RECORD_GROUP_CLOSURE],
        Bootstrapped | MemberWithoutCertificate | Member | Stopped => &[cpb_record_kind::CPB_RECORD_GROUP_STATE],
    }
}

/// The restart of one device in `state`: with the writes held, it asks to write the boot count and
/// the random seed and sends nothing; once they are written it keeps what its row names and
/// announces as its row says.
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
    if state != Stopped {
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
    let kept: Vec<cpb_record_kind> =
        kept_records(state).iter().copied().filter(|kind| !holds_record(&world, device, *kind)).collect();
    let same_key = state == Stopped || world.device_key(device)? == key;
    let announced = match announcement {
        None => sent.is_empty(),
        Some(kind) => sent.contains(&kind),
    };
    let raised = state == Stopped || after.boot_count == before.boot_count.saturating_add(1);
    let role_kept = after.role == before.role && after.stop_reason == before.stop_reason;
    let not_ready = row != "T-079" || !after.ready;
    let held = kept.is_empty() && same_key && announced && raised && role_kept && not_ready;
    let expected = format!(
        "after a restart in the state {} the device keeps its device key and records {:?}, its role, and {}; it \
         announces {}{}",
        state.name(),
        kept_records(state),
        if state == Stopped { "that it stopped" } else { "a boot count one higher" },
        announcement.map_or_else(|| "nothing".to_owned(), |kind| format!("its new session with {kind:?}")),
        if row == "T-079" { ", and holds no group state certificate in it yet" } else { "" }
    );
    let observed = format!(
        "records missing {kept:?}; same key {same_key}; boot count {} then {}; role {:?} then {:?}; ready {}; sent \
         {sent:?}",
        before.boot_count, after.boot_count, before.role, after.role, after.ready
    );
    record(&world, required(test, &[row], "format C.3, 7.1, 11.1, 15", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    if state == FirstHostWithoutGroupState {
        settle_network(&mut world, test)?;
        let state_now = state_of(&mut world, device)?;
        let became_host = state_now.role == cpb_role::CPB_ROLE_HOST && state_now.ready;
        let observed = format!("role {:?}, ready {}", state_now.role, state_now.ready);
        let expected = "the tool seals its request again to the new session of the first host, which becomes the host";
        record(&world, required(test, &[row], "format C.3, 11.1", expected), &observed, became_host)?;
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
    !matches!(state, NewDevice | FirstHostWithoutGroupState | Stopped)
}

/// How a device whose session the lifetime bounds announces the next one.
fn lifetime_row(state: DeviceState) -> (&'static str, cpb_message_kind) {
    match state {
        MemberWithoutCertificate | Member => ("T-084", cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE),
        _ => ("T-083", cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT),
    }
}

/// Moves the world one step at a time until `device` begins a new session; gives the mark of the
/// step in which it did, or none if it did not within the steps of a run.
fn step_until_new_session(world: &mut World, device: usize) -> Result<Option<usize>, Failure> {
    let first = state_of(world, device)?.boot_count;
    for _ in 0..SETTLE_STEPS {
        let mark = world.mark();
        if !world.step()? {
            return Ok(None);
        }
        if state_of(world, device)?.boot_count != first {
            return Ok(Some(mark));
        }
    }
    Ok(None)
}

/// Moves the world on until the time passes `seconds` from now or nothing is left to do.
fn run_for(world: &mut World, seconds: u32) -> Result<(), Failure> {
    let until = world.now.saturating_add(milliseconds(seconds));
    for _ in 0..SETTLE_STEPS {
        if world.now >= until || !world.step()? {
            break;
        }
    }
    Ok(())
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
    let row = if state == Stopped { "T-090" } else { "T-082" };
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

/// Whether a device reported an event of `kind` since `mark`.
fn reported_kind(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| event.kind == kind)
}

/// A new device opens the window of its short code and no host answers: at the end of the window it
/// reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` with the time passed, no later than the window.
///
/// Requirement: T-086
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_code_window_closes_at_its_end() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/events.rs::short_code_window_closes_at_its_end";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites.into_iter().filter(|suite| short_code_digits(*suite) > 0) {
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
    let (host, tool) = if state == HostWithoutCertificate {
        let subject = reach(&mut world, test, state, suite)?;
        (subject.device, subject.group.tool)
    } else {
        let group = group_with_members(&mut world, test, suite, 1)?;
        (group.host.device, group.tool)
    };
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(&world, test, "api.md 7.2", call)?;
    let latest = world.now.saturating_add(milliseconds(CODE_VALID_SECONDS));
    if state == HostAfterClosure {
        let call = world.close_group(tool)?;
        step_ok(&world, test, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, test)?;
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
    let rows: &[&str] = if host { &["T-087"] } else { &["T-087", "T-089"] };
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
        failed.push(format!("T-087/T-089 {}: {observed}", state.name()));
    }
    Ok(())
}
