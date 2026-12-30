// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new device whose application takes the messages out of its core late (`cpb_core_poll_transmit`). The new device
//! sends its message again when no answer has come for a time (format 8.2, 8.6); the answer of the host may come after
//! that time and before the application has taken what the core then had ready. The answer ends the wait for it: no
//! call gives `CPB_STATUS_INTERNAL`, and the bootstrapping goes on to its end (format 9.9; api.md 3.2, 7.2, 7.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, approve_held_devices, hosted_group, new_device, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{reported_kind, require_suites, required, run_for, suite_name, supported_suites};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0057_4149_5449_4E47;
/// The display name that the new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// More messages than a host sends a new device in one bootstrapping, and more rounds than all its messages take.
const MOST_ANSWERS: usize = 6;
/// Longer than a new device waits before it sends its message again, and shorter than a short code stays open.
const SECONDS_TO_ASK_AGAIN: u32 = 30;

/// The bootstrapping code with which the new device begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    /// One the host issued.
    OfTheHost,
    /// One the new device issued.
    OfTheDevice,
    /// The digits that the new device shows and a person types on the host.
    Short,
}

impl Code {
    /// The kinds of codes a cipher suite has.
    fn of(suite: cpb_cipher_suite) -> Vec<Self> {
        let long = [Self::OfTheHost, Self::OfTheDevice];
        long.into_iter().chain((short_code_digits(suite) > 0).then_some(Self::Short)).collect()
    }
}

/// Which message of the host waits until the new device has its own message ready once more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Late {
    /// How many messages of the host the new device was given before it.
    answers_before: usize,
    /// The network loses what the host sent right after it: the new device asks for that by sending its own message
    /// again (format 8.6, C.3).
    are_the_next_lost: bool,
}

/// What came of a run.
struct Came {
    world: World,
    /// The kinds of the message that came late, none if the host sent no such message, and whether the time of the
    /// next repetition had come before it.
    late: Option<(String, bool)>,
    observed: String,
    is_as_said: bool,
}

/// The new device begins with a code of the kind asked for.
fn begins(world: &mut World, test: &str, group: &Group, device: usize, code: Code) -> Result<(), Failure> {
    let host = group.host.device;
    if code == Code::Short {
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(world, test, "api.md 7.3", call)?;
        let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(world, test, "api.md 7.3", call)?;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        return step_ok(world, test, "api.md 7.3", call);
    }
    let issued = if code == Code::OfTheHost {
        let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        step_ok(world, test, "api.md 7.2", call)?;
        issued.code
    } else {
        let (call, issued) = world.issue_device_bootstrapping_code(device)?;
        step_ok(world, test, "api.md 7.2", call)?;
        let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &issued)?;
        step_ok(world, test, "api.md 7.2", call)?;
        issued
    };
    let call = world.start_bootstrapping(device, &issued, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)
}

/// Gives every message in flight to the one of the two it is for, until the host sends the message that comes late:
/// gives that message and what the host sent with it, in this order.
fn exchange_until(world: &mut World, (host, device): (usize, usize), late: Late) -> Result<Vec<Envelope>, Failure> {
    let mut answers = 0_usize;
    for _ in 0..MOST_ANSWERS.saturating_mul(2) {
        let mut flight = world.take_in_flight().into_iter();
        while let Some(envelope) = flight.next() {
            let is_of_the_host = envelope.from == Participant::Device(host);
            if is_of_the_host && answers == late.answers_before {
                return Ok(std::iter::once(envelope).chain(flight).collect());
            }
            answers = answers.saturating_add(usize::from(is_of_the_host));
            let to = if is_of_the_host { device } else { host };
            let _ = world.inject(Participant::Device(to), &envelope.from_address, envelope.bytes)?;
        }
    }
    Ok(Vec::new())
}

/// The time at which the new device is next told the time comes while its application leaves the messages in the core,
/// then the first of `late`, then the application takes the messages again, and then come the others. Gives whether
/// there was such a time.
fn comes_late(world: &mut World, device: usize, late: Vec<Envelope>) -> Result<bool, Failure> {
    let deadline = world.deadlines.get(device).copied().flatten();
    world.devices.get_mut(device).ok_or("no such device")?.leaves_transmits = true;
    if let Some(time) = deadline {
        let _ = world.tell_time(device, time)?;
    }
    for envelope in late {
        let _ = world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes)?;
        world.devices.get_mut(device).ok_or("no such device")?.leaves_transmits = false;
        world.settle(Participant::Device(device))?;
    }
    Ok(deadline.is_some())
}

fn run(test: &str, suite: cpb_cipher_suite, code: Code, late: Late) -> Result<Came, Failure> {
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, "new device", suite)?;
    let mark = world.mark();
    begins(&mut world, test, &group, device, code)?;
    let mut messages = exchange_until(&mut world, (group.host.device, device), late)?;
    let sent_with_it = messages.len().saturating_sub(1);
    if late.are_the_next_lost {
        messages.truncate(1);
    }
    let Some(first) = messages.first().filter(|_| !late.are_the_next_lost || sent_with_it != 0) else {
        return Ok(Came { world, late: None, observed: String::new(), is_as_said: true });
    };
    let kind = message_kind(&first.bytes).map_or_else(|| "a message of no kind".to_owned(), |kind| format!("{kind:?}"));
    let ended = comes_late(&mut world, device, messages).and_then(|was_due| {
        settle_network(&mut world, test)?;
        if late.are_the_next_lost {
            run_for(&mut world, SECONDS_TO_ASK_AGAIN)?;
        }
        let is_bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let admitted = approve_held_devices(&mut world, test, &mut group)?.len();
        settle_network(&mut world, test)?;
        Ok((was_due, is_bootstrapped, admitted, state_of(&mut world, device)?.ready))
    });
    let (was_due, observed, is_as_said) = match ended {
        Ok((was_due, is_bootstrapped, admitted, is_ready)) => (
            was_due,
            format!("bootstrapped {is_bootstrapped}, devices admitted {admitted}, ready {is_ready}"),
            is_bootstrapped && admitted == 1 && is_ready,
        ),
        Err(failure) => (true, format!("{failure:?}"), false),
    };
    Ok(Came { world, late: Some((kind, was_due)), observed, is_as_said })
}

/// Each message of the host in turn comes to the new device after the time at which it sends its own message again, and
/// before its application has taken that message out of the core: the bootstrapping goes to its end, with a long code
/// of either side and with a short one.
///
/// Requirement: T-040
/// Requirement: T-042
/// Requirement: T-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_answer_that_overtakes_the_message_sent_again_ends_the_wait() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/answers_to_waiting_announcements.rs::an_answer_that_overtakes_the_message_sent_again_ends_the_wait";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, code) in suites.into_iter().flat_map(|suite| Code::of(suite).into_iter().map(move |code| (suite, code)))
    {
        let mut overtaken = 0_usize;
        for (answers_before, are_the_next_lost) in
            (0..MOST_ANSWERS).flat_map(|answers| [(answers, false), (answers, true)])
        {
            let came = run(TEST, suite, code, Late { answers_before, are_the_next_lost })?;
            let Some((kind, was_due)) = came.late else {
                if are_the_next_lost {
                    continue;
                }
                break;
            };
            overtaken = overtaken.saturating_add(usize::from(was_due));
            let shown = format!(
                "suite {}, code {code:?}, {kind} comes late, those after it lost {are_the_next_lost}, the time to \
                 send again had come: {was_due}: {}",
                suite_name(suite),
                came.observed
            );
            let claim = required(
                TEST,
                &["T-040", "T-042", "T-043"],
                "format 8.2, 8.6, 9.9; api.md 3.2, 7.2, 7.3",
                "a new device whose application takes its messages only after the answer of the host has come goes on \
                 with that answer: no call returns CPB_STATUS_INTERNAL, and the new device is bootstrapped, admitted \
                 and ready",
            );
            record(&came.world, claim, &shown, came.is_as_said)?;
            if !came.is_as_said {
                failed.push(shown);
            }
        }
        if overtaken == 0 {
            failed.push(format!("suite {}, code {code:?}: no message was due again", suite_name(suite)));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
