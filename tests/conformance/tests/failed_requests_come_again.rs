// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A write or a deletion that failed comes again (api.md 5.2): the core asks for it at the next
//! `cpb_core_handle_timeout`, if nothing brought it before. Every kind of record that a device writes or deletes in
//! the life of a group is taken, in every act that makes the request.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::course::{Course, Scene};
use cpb_conformance::failed_requests::{Request, came_again, has_to_come_again, requests_since};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, group_with_members, hosted_group, new_device, settle_network, step_ok,
};
use cpb_conformance::observe::{required, supported_suites};
use cpb_conformance::short_codes::{SESPAKE_SUITE, failed_attempts_in_a_window, short_code_events};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{RecordFault, StoreFault};
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite,
    cpb_event_kind, cpb_record_kind,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4147_4149_4E5F;
/// Group members besides the host.
const MEMBERS: usize = 2;
/// The sessions that a device begins after its records were copied.
const SESSIONS_AFTER_THE_COPY: usize = 2;

/// What makes the devices store something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Play {
    /// An act of the group owner, the host or a device in a group.
    Of(Scene),
    /// A new device issues a short code.
    ShortCodeIssued,
    /// An attempt with the short code of a new device fails.
    ShortCodeAttempt,
    /// The last attempt with it fails, in the suite in which that spends the code.
    ShortCodeSpent,
    /// A new device whose short code had a failed attempt is bootstrapped with it.
    ShortCodeTaken,
    /// A group member starts again from an older copy of its records, and the others take its key as copied.
    KeyCopied,
}

const SHORT_CODE_PLAYS: [Play; 4] =
    [Play::ShortCodeIssued, Play::ShortCodeAttempt, Play::ShortCodeSpent, Play::ShortCodeTaken];

/// Plays `play` in `world` with `fault` planned from where the play itself begins; gives where in the history that
/// was.
fn play_in(
    world: &mut World,
    test: &str,
    (suite, play): (cpb_cipher_suite, Play),
    fault: Option<RecordFault>,
) -> Result<usize, Failure> {
    match play {
        Play::Of(scene) => {
            let mut course = Course::begin(world, test, suite, MEMBERS, scene)?;
            let mark = world.mark();
            world.planned_record_fault = fault;
            course.begin_once(world, test, scene.act)?;
            Ok(mark)
        }
        Play::KeyCopied => key_copied(world, test, suite, fault),
        _ => short_code(world, test, suite, play, fault),
    }
}

fn key_copied(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    fault: Option<RecordFault>,
) -> Result<usize, Failure> {
    let group = group_with_members(world, test, suite, MEMBERS)?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let copy = world.devices.get(device).ok_or("no such device")?.store.clone();
    for _ in 0..SESSIONS_AFTER_THE_COPY {
        let call = world.start_session(device)?;
        step_ok(world, test, "api.md 3.1", call)?;
        settle_network(world, test)?;
    }
    world.lose_power(device)?;
    world.restore_records(device, &copy)?;
    let mark = world.mark();
    world.planned_record_fault = fault;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    Ok(mark)
}

fn short_code(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    play: Play,
    fault: Option<RecordFault>,
) -> Result<usize, Failure> {
    const ONE_ATTEMPT: u32 = 1;
    const OF_A_WINDOW: u32 = CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW - 1;
    let host = hosted_group(world, test, suite)?.host.device;
    let device = new_device(world, test, "new device", suite)?;
    let mut mark = world.mark();
    if play == Play::ShortCodeIssued {
        world.planned_record_fault = fault;
        let _ = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        settle_network(world, test)?;
        return Ok(mark);
    }
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3", call)?;
    if play == Play::ShortCodeAttempt {
        mark = world.mark();
        world.planned_record_fault = fault;
        let _ = failed_attempts_in_a_window(world, test, (host, device), &digits, ONE_ATTEMPT)?;
        return Ok(mark);
    }
    let windows = if play == Play::ShortCodeSpent { CPB_MAX_SHORT_CODE_FAILURES / OF_A_WINDOW } else { ONE_ATTEMPT };
    for window in 1..=windows {
        let is_last = window == windows;
        if is_last && play == Play::ShortCodeSpent {
            mark = world.mark();
            world.planned_record_fault.clone_from(&fault);
        }
        let attempts = if play == Play::ShortCodeSpent { OF_A_WINDOW } else { ONE_ATTEMPT };
        let _ = failed_attempts_in_a_window(world, test, (host, device), &digits, attempts)?;
        if !(is_last && play == Play::ShortCodeSpent) {
            let call = world.close_short_code_window(device)?;
            step_ok(world, test, "api.md 7.3", call)?;
        }
    }
    let _ = world.take_in_flight();
    if play == Play::ShortCodeTaken {
        mark = world.mark();
        world.planned_record_fault = fault;
        begin_an_attempt(world, test, (host, device), &digits)?;
    }
    Ok(mark)
}

/// A person types the digits on the host and opens a window on the device; the network settles.
fn begin_an_attempt(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    digits: &str,
) -> Result<(), Failure> {
    let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, digits)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.3", call)?;
    settle_network(world, test)
}

/// One request of `play` fails; what was seen, and whether it came again. `None` if the play did not make it.
fn comes_again(
    test: &str,
    suite: cpb_cipher_suite,
    play: Play,
    (device, kind, is_deletion): Request,
) -> Result<Option<(World, String, bool)>, Failure> {
    let kind = cpb_record_kind(kind);
    let fault = RecordFault { devices: vec![device], kind, is_deletion, fault: StoreFault::Fails };
    let mut world = World::new(SEED);
    // A play that a failed request ends early is as good as one that goes on: the request is what is looked at.
    let played = play_in(&mut world, test, (suite, play), Some(fault));
    world.planned_record_fault = None;
    let Some(again) = came_again(&mut world)? else { return played.map(|_| None) };
    Ok(Some((world, format!("{suite:?}, {play:?}: {}", again.observed), again.came)))
}

/// Every kind of request in every play fails once, and comes again, but those that the text excepts.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn every_failed_request_comes_again_when_the_time_is_told() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_requests_come_again.rs::\
         every_failed_request_comes_again_when_the_time_is_told";
    let suite = life_cycle_suite();
    let mut plays: Vec<(cpb_cipher_suite, Play)> =
        Scene::STORING.into_iter().map(|scene| (suite, Play::Of(scene))).collect();
    plays.push((suite, Play::KeyCopied));
    for with_codes in supported_suites().into_iter().filter(|one| [suite, SESPAKE_SUITE].contains(one)) {
        let is_played = |play: &Play| *play != Play::ShortCodeSpent || with_codes == SESPAKE_SUITE;
        if short_code_digits(with_codes) > 0 {
            plays.extend(SHORT_CODE_PLAYS.into_iter().filter(is_played).map(|play| (with_codes, play)));
        }
    }
    let claim = required(
        TEST,
        &[],
        "api.md 5.2, A.3",
        "the core asks again for a write or a deletion that failed at the next cpb_core_handle_timeout, if it did not \
         ask for it before; but for the boot count and the random seed, and for the key reference of evidence that \
         came from the host",
    );
    let mut failed = Vec::new();
    for (suite, play) in plays {
        let mut world = World::new(SEED);
        let mark = play_in(&mut world, TEST, (suite, play), None)?;
        let requests = requests_since(&world, mark);
        for request in requests.iter().copied().filter(|request| has_to_come_again(*request, &requests)) {
            let Some((world, observed, held)) = comes_again(TEST, suite, play, request)? else { continue };
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device cannot write the counts of its next attempt: the attempt does not begin, so its core does not ask for
/// that record again when it is told the time, the record stays as it was, and the next attempt is counted as if there
/// had been none between (api.md 5.2, 7.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_attempt_whose_counts_are_not_written_is_not_counted() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_requests_come_again.rs::\
                        an_attempt_whose_counts_are_not_written_is_not_counted";
    const ONE_ATTEMPT: u32 = 1;
    const COUNTED: u32 = 2;
    let counts = cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES;
    let name = RecordName { kind: counts.0, index: 0 };
    let mut failed = Vec::new();
    for suite in supported_suites().into_iter().filter(|suite| short_code_digits(*suite) > 0) {
        let mut world = World::new(SEED);
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let answer = failed_attempts_in_a_window(&mut world, TEST, (host, device), &digits, ONE_ATTEMPT)?;
        let stored = |world: &World| world.devices.get(device).and_then(|holder| holder.store.get(name).cloned());
        let before = stored(&world);

        let fault = RecordFault { devices: vec![device], kind: counts, is_deletion: false, fault: StoreFault::Fails };
        world.planned_record_fault = Some(fault);
        let participant = Participant::Device(device);
        let refused = world.inject(participant, &answer.from_address, answer.bytes.clone())?.status;
        world.planned_record_fault = None;
        let has_failed = world.met_fault.is_some();
        let since = world.met_fault_at;
        let told = world.tell_time(device, world.now)?.status;
        let comes_again = world.stores_asked_since(participant, since).contains(&(name, true));
        let is_as_before = before.is_some() && stored(&world) == before;

        let mark = world.mark();
        let next = world.inject(participant, &answer.from_address, answer.bytes)?.status;
        let call = world.close_short_code_window(device)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let closed = short_code_events(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED);
        let claim = required(
            TEST,
            &[],
            "api.md 5.2, 7.3; format 8.6",
            "a new device whose write of the counts of failed attempts failed begins no attempt, does not ask for that \
             record again when it is told the time and keeps the counts stored before; the next attempt raises them by one",
        );
        let observed = format!(
            "the write failed {has_failed}; the message {refused:?}; cpb_core_handle_timeout {told:?}, asked again \
             {comes_again}, the record as before {is_as_before}; the next attempt {next:?}, the window closed with \
             {closed:?}"
        );
        let held = has_failed && !comes_again && is_as_before && matches!(closed.as_slice(), [(COUNTED, _, _)]);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
