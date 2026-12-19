// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a message of the short bootstrapping code: the
//! exchange between the host on which a person typed the code and the new device that shows it,
//! step by step (format 8.6), a failed check that counts against the code until it closes, a forged
//! confirmation that fails the attempt, and the messages of the exchange given out of turn.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, event_kinds, hosted_group, new_device, settle_network, step_ok,
};
use cpb_conformance::observe::{
    asks_to_store, reported_kind, require_suites, required, sent_by_device, sent_kinds, supported_suites,
};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite,
    cpb_code_close_reason, cpb_event_kind, cpb_message_kind, cpb_record_kind,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5348_4F52_5443_4F44;
/// The suite whose short code exchange is SESPAKE, with a device confirmation (format 8.6).
const SESPAKE_SUITE: cpb_cipher_suite = cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM;
/// The digits of a short code, as the core writes them.
const DIGITS: &str = "0123456789";

const SHORT_CODE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT;
const HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;
const DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT;
const CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;
const DEVICE_CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION;

/// The suites the library supports that have a short code.
fn short_code_suites() -> Vec<cpb_cipher_suite> {
    supported_suites().into_iter().filter(|suite| short_code_digits(*suite) > 0).collect()
}

/// Takes every message in flight; gives `to` those that `from` sent, in order; gives back what
/// `from` sent.
fn relay(world: &mut World, from: usize, to: usize) -> Result<Vec<Envelope>, Failure> {
    let mut relayed = Vec::new();
    for envelope in world.take_in_flight() {
        if envelope.from == Participant::Device(from) {
            let _ = world.inject(Participant::Device(to), &envelope.from_address, envelope.bytes.clone())?;
            relayed.push(envelope);
        }
    }
    Ok(relayed)
}

fn kinds(envelopes: &[Envelope]) -> Vec<Option<cpb_message_kind>> {
    envelopes.iter().map(|envelope| message_kind(&envelope.bytes)).collect()
}

/// A hosted group, and a new device with a short code whose digits the person typed on the host:
/// the device's own, or `typed` instead.
struct Exchange {
    world: World,
    group: Group,
    device: usize,
}

fn typed_exchange(test: &str, suite: cpb_cipher_suite, typed: Option<&str>) -> Result<Exchange, Failure> {
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, "new device", suite)?;
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(&world, test, "api.md 7.3", call)?;
    let (call, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, typed.unwrap_or(&digits))?;
    step_ok(&world, test, "api.md 7.3", call)?;
    Ok(Exchange { world, group, device })
}

/// Other digits of the same length: each digit one on.
fn other_digits(digits: &str) -> String {
    digits
        .chars()
        .map(|digit| {
            let place = DIGITS.find(digit).unwrap_or(0);
            DIGITS.chars().cycle().nth(place.saturating_add(1)).unwrap_or(digit)
        })
        .collect()
}

/// The exchange of a short code, one message at a time: the host answers the device's
/// announcement; the device, given the host's answer, asks to write its count of failed attempts
/// and sends nothing until it is written, then answers; the host checks `confirmV` and confirms; in
/// suite 0x0005 the device confirms with `MAC_B`; the host sends the bootstrap packet and the device
/// is bootstrapped.
///
/// Requirement: T-036
/// Requirement: T-037
/// Requirement: T-038
/// Requirement: T-042
/// Requirement: T-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_code_exchange_goes_step_by_step() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::short_code_exchange_goes_step_by_step";
    let suites = short_code_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let mark = world.mark();
        world.store_policy.hold = true;
        let answered = relay(&mut world, host, device)?;
        let asked = asks_to_store(&world, device, cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES);
        let early = sent_kinds(&world, device, mark);
        world.store_policy.hold = false;
        world.answer_held_stores(device)?;
        let late = sent_kinds(&world, device, mark);
        check(
            &world,
            required(
                TEST,
                &["T-036", "T-042"],
                "format C.3, 8.6",
                "the host on which the code is typed answers the device's ShortCodeAnnouncement with a \
                 ShortCodeHostAnnouncement; the device asks to write its count of failed attempts, sends nothing \
                 until it is written, and then answers with a ShortCodeDeviceAnnouncement",
            ),
            &format!(
                "host sent {:?}; device asked to write the count: {asked}; sent before the write {early:?}, after \
                 {late:?}",
                kinds(&answered)
            ),
            answered.iter().any(|envelope| message_kind(&envelope.bytes) == Some(HOST_ANNOUNCEMENT))
                && asked
                && early.is_empty()
                && late.contains(&DEVICE_ANNOUNCEMENT),
        )?;
        let confirmed = relay(&mut world, device, host)?;
        let confirmed = relay(&mut world, host, device).map(|answer| (confirmed, answer))?;
        let sespake = suite == SESPAKE_SUITE;
        let device_confirmed = sent_kinds(&world, device, mark).contains(&DEVICE_CONFIRMATION);
        check(
            &world,
            required(
                TEST,
                &["T-037", "T-043"],
                "format C.3, 8.6",
                "the host checks confirmV and answers with a ShortCodeConfirmation; in suite 0x0005 the device then \
                 sends a ShortCodeDeviceConfirmation, and in other suites none",
            ),
            &format!("host sent {:?}; device confirmation sent: {device_confirmed}", kinds(&confirmed.1)),
            confirmed.1.iter().any(|envelope| message_kind(&envelope.bytes) == Some(CONFIRMATION))
                && device_confirmed == sespake,
        )?;
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &["T-038", "T-043"],
                "format C.3, 8.6, 9.9",
                "once the exchange is confirmed the host sends the bootstrap packet and the device reports \
                 CPB_EVENT_BOOTSTRAPPED",
            ),
            &event_kinds(&world, Participant::Device(device), mark),
            reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
    }
    Ok(())
}

/// The person typed other digits on the host: each attempt fails the host's check of `confirmV` and
/// counts against the code, which the host closes with `CPB_CODE_FAILED_CHECKS` after
/// `max_short_code_failures` failed checks, and in suite 0x0005 after
/// `max_short_code_failures_in_a_row`; never before.
///
/// Requirement: T-037
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn failed_checks_close_a_short_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::failed_checks_close_a_short_code";
    let suites = short_code_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let (call, issued) = world.enter_short_code(host, CODE_VALID_SECONDS, &other_digits(&digits))?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let limit =
            if suite == SESPAKE_SUITE { CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW } else { CPB_MAX_SHORT_CODE_FAILURES };
        let mark = world.mark();
        let mut closed_after = None;
        for attempt in 1..=limit {
            let _ = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
            settle_network(&mut world, TEST)?;
            let _ = world.close_short_code_window(device)?;
            let closed = world.events_since(Participant::Device(host), mark).iter().any(|event| {
                event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED
                    && matches!(&event.detail, EventDetail::Bootstrapping { code_id, close_reason, .. }
                        if *code_id == issued.code_id
                            && *close_reason == cpb_code_close_reason::CPB_CODE_FAILED_CHECKS.0)
            });
            if closed {
                closed_after = Some(attempt);
                break;
            }
        }
        check(
            &world,
            required(
                TEST,
                &["T-037"],
                "format C.3, 8.6; api.md 7.3",
                &format!(
                    "every failed check of confirmV counts against the code: the host reports \
                     CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_FAILED_CHECKS after exactly {limit} failed \
                     attempts"
                ),
            ),
            &format!(
                "closed after {closed_after:?} attempts; host events: {}",
                event_kinds(&world, Participant::Device(host), mark)
            ),
            closed_after == Some(limit),
        )?;
    }
    Ok(())
}

/// A `ShortCodeConfirmation` whose `confirmP` is changed in transit fails the device's attempt: it
/// reports `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` and is not bootstrapped.
///
/// Requirement: T-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_forged_confirmation_fails_the_attempt() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_forged_confirmation_fails_the_attempt";
    let suites = short_code_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let _ = relay(&mut world, device, host)?;
        let mut confirmation = world
            .take_in_flight()
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(CONFIRMATION))
            .ok_or("the host sent no ShortCodeConfirmation")?;
        // confirm_p is the last field of a ShortCodeConfirmation (format 8.6): change its last byte.
        if let Some(last) = confirmation.bytes.last_mut() {
            *last ^= 1;
        }
        let mark = world.mark();
        let _ = world.inject(Participant::Device(device), &confirmation.from_address, confirmation.bytes)?;
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &["T-043"],
                "format C.3, 8.6",
                "a ShortCodeConfirmation with a confirmP that is not valid fails the attempt: the device reports \
                 CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED and is not bootstrapped",
            ),
            &event_kinds(&world, Participant::Device(device), mark),
            reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED)
                && !reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
    }
    Ok(())
}

/// After a whole exchange, its messages given again: the host, whose code is used, discards the
/// device's announcement and, in suite 0x0005, a device confirmation it awaits no more; a new device
/// with no window open discards the host's answer.
///
/// Requirement: T-036
/// Requirement: T-038
/// Requirement: T-042
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_code_messages_out_of_turn_are_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::short_code_messages_out_of_turn_are_discarded";
    let suites = short_code_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        settle_network(&mut world, TEST)?;
        let announcement = sent_by_device(&world, device, SHORT_CODE_ANNOUNCEMENT).pop().ok_or("no announcement")?;
        let claim = discard_claim(
            TEST,
            &["T-036"],
            "format C.3, 8.6",
            "a host on which no short code is open any more discards a ShortCodeAnnouncement",
        );
        if !discards(&mut world, claim, host, &announcement.from_address, announcement.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-036 a used short code answered again")));
        }
        let answer = sent_by_device(&world, host, HOST_ANNOUNCEMENT).pop().ok_or("no host announcement")?;
        let other = new_device(&mut world, TEST, "new device without a window", suite)?;
        let claim = discard_claim(
            TEST,
            &["T-042"],
            "format C.3, 8.6",
            "a new device with no window open discards a ShortCodeHostAnnouncement",
        );
        if !discards(&mut world, claim, other, &answer.from_address, answer.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-042 a device without a window took a host's answer")));
        }
        if suite == SESPAKE_SUITE {
            let confirmation =
                sent_by_device(&world, device, DEVICE_CONFIRMATION).pop().ok_or("no device confirmation")?;
            let claim = discard_claim(
                TEST,
                &["T-038"],
                "format C.3, 8.6",
                "in suite 0x0005 a host that awaits no device confirmation discards one",
            );
            if !discards(&mut world, claim, host, &confirmation.from_address, confirmation.bytes)? {
                return Err(Failure::from(format!("{TEST}: T-038 a device confirmation taken twice")));
            }
        }
    }
    Ok(())
}
