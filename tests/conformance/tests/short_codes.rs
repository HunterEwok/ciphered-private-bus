// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a message of the short bootstrapping code: the
//! exchange between the host on which a person typed the code and the new device that shows it,
//! step by step (format 8.6), a failed check that counts against the code until it closes, a forged
//! confirmation that fails the attempt, and the messages of the exchange given out of turn; the
//! failed attempts after which a window of the new device takes no more, the addressee of the
//! host's answer, and in suite 0x0005 a device confirmation whose signature fails; and the announcement of
//! a new device given again to the host that has answered it, as it was made and changed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, bytes_of, device_with_held_key, flip};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, lengths_of, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::core_commands::{Arguments, Command, PROPOSED_NAME, Refusal, refuses};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, event_kinds, hosted_group, new_device, settle_network, step, step_ok,
};
use cpb_conformance::json;
use cpb_conformance::observe::{
    MESSAGE_HEADER_LENGTH, asks_to_store, code_close_reasons, first_of_kind, relay, reported_kind, required,
    sent_by_device, sent_kinds, supported_suites,
};
use cpb_conformance::short_codes::{
    SESPAKE_SUITE, SHORT_CODE_RECORDS, failed_attempts_in_a_window, short_code_records, with_last_bit_changed,
};
use cpb_conformance::states::{discard_claim, discards, message_kind, snapshot};
use cpb_conformance::{Failure, check, fail_if_any, record, skip};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_check,
    cpb_cipher_suite, cpb_code_close_reason, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_short_code_close_reason, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5348_4F52_5443_4F44;
/// The failed attempts of a device whose attempt succeeded.
const NO_FAILURES: u32 = 0;
/// The attempt at whose `ShortCodeDeviceAnnouncement` the count of the host already stands at its limit
/// in suite 0x0005, when it has not seen how those before ended.
const FIRST_ATTEMPT_REFUSED_BY_ITS_COUNT: u32 = CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW + 1;
/// Digits a person types on a host whose cipher suite has no short code.
const DIGITS_OF_ANOTHER_SUITE: &str = "11111112";
/// The digits of a short code, as the core writes them.
const DIGITS: &str = "0123456789";

const SHORT_CODE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT;
const HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;
const DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT;
const CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;
const DEVICE_CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION;

/// The bytes of `pbkdf_salt` in a `ShortCodeAnnouncement`, Ncs of format 4.2: in suite 0x0005 and in the others.
const SALT_LENGTHS: (usize, usize) = (16, 32);
/// The bytes of a `uint32`, as `boot_count` and `pbkdf_iterations` of a `ShortCodeAnnouncement` are.
const FOUR_BYTES: usize = 4;
/// An address from which no message came before.
const UNKNOWN_ADDRESS: &[u8] = b"address of nobody";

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
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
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
        let window = last_counts(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED);
        let code = code_close_reasons(&world, host, mark);
        check(
            &world,
            required(
                TEST,
                &["T-038", "T-043"],
                "format C.3, 8.6, 9.9",
                "once the exchange is confirmed the host sends the bootstrap packet and the device reports \
                 CPB_EVENT_BOOTSTRAPPED; its window closes with CPB_SHORT_CODE_SUCCEEDED and no failed attempt, and \
                 the code of the host with CPB_CODE_USED",
            ),
            &format!(
                "device: {}; window closed (failures, in a row, reason) {window:?}; code closed {code:?}",
                event_kinds(&world, Participant::Device(device), mark)
            ),
            reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED)
                && window == Some((NO_FAILURES, NO_FAILURES, cpb_short_code_close_reason::CPB_SHORT_CODE_SUCCEEDED.0))
                && code == [cpb_code_close_reason::CPB_CODE_USED],
        )?;
    }
    Ok(())
}

/// The person typed other digits on the host: each attempt fails the host's check of `confirmV` and
/// counts against the code, which the host closes with `CPB_CODE_FAILED_CHECKS` after
/// `max_short_code_failures` failed checks; never before. In suite 0x0005 the host learns of no
/// failure: it counts an attempt when it takes the `ShortCodeDeviceAnnouncement` and lowers the count
/// once `MAC_B` verifies, so it closes the code when it takes the first such message after
/// `max_short_code_failures_in_a_row` attempts counted, which it discards before it makes another
/// `MAC_A`. No exchange of the code gives a bootstrap packet.
///
/// Requirement: T-037
/// Requirement: R-088
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn failed_checks_close_a_short_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::failed_checks_close_a_short_code";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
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
            if suite == SESPAKE_SUITE { FIRST_ATTEMPT_REFUSED_BY_ITS_COUNT } else { CPB_MAX_SHORT_CODE_FAILURES };
        let mark = world.mark();
        let mut closed_after = None;
        let mut confirmed_at_the_end = false;
        for attempt in 1..=limit {
            let attempt_mark = world.mark();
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
                confirmed_at_the_end = sent_kinds(&world, host, attempt_mark).contains(&CONFIRMATION);
                break;
            }
        }
        let bootstrapped = sent_kinds(&world, host, mark).contains(&cpb_message_kind::CPB_MESSAGE_PACKET);
        // The check that fails is that of confirmV; in suite 0x0005 the count alone closes the code.
        let is_named = suite == SESPAKE_SUITE || names_the_short_code(&world, host, mark);
        let ending = if suite == SESPAKE_SUITE { "" } else { "; its log names CPB_CHECK_SHORT_CODE" };
        check(
            &world,
            required(
                TEST,
                &["T-037", "R-088"],
                "format C.3, 8.6; api.md 7.3",
                &format!(
                    "every failed attempt counts against the code: the host reports \
                     CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_FAILED_CHECKS at attempt {limit} and not \
                     before, sends no ShortCodeConfirmation in that attempt and no bootstrap packet{ending}"
                ),
            ),
            &format!(
                "closed at attempt {closed_after:?}; a ShortCodeConfirmation sent in it: {confirmed_at_the_end}; \
                 bootstrap packet sent: {bootstrapped}; CPB_CHECK_SHORT_CODE logged: {}; host events: {}",
                names_the_short_code(&world, host, mark),
                event_kinds(&world, Participant::Device(host), mark)
            ),
            closed_after == Some(limit) && !bootstrapped && !confirmed_at_the_end && is_named,
        )?;
    }
    Ok(())
}

/// Whether the log of `device` named `CPB_CHECK_SHORT_CODE` since `mark` (api.md A.5).
fn names_the_short_code(world: &World, device: usize, mark: usize) -> bool {
    let logs = world.logs_since(Participant::Device(device), mark);
    logs.iter().any(|log| log.check == cpb_check::CPB_CHECK_SHORT_CODE)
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
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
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
                 CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED and is not bootstrapped, and its log names \
                 CPB_CHECK_SHORT_CODE",
            ),
            &format!(
                "{}; CPB_CHECK_SHORT_CODE logged: {}",
                event_kinds(&world, Participant::Device(device), mark),
                names_the_short_code(&world, device, mark)
            ),
            names_the_short_code(&world, device, mark)
                && reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED)
                && !reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
    }
    Ok(())
}

/// One attempt tests one guess: a `ShortCodeConfirmation` whose `confirmP` fails ends the attempt of the
/// device, which then discards the right confirmation of the same exchange (format 8.6, C.3).
///
/// Requirement: T-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_attempt_takes_no_second_confirmation() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::an_attempt_takes_no_second_confirmation";
    const ATTEMPT_FAILED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED;
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let _ = relay(&mut world, device, host)?;
        let right =
            first_of_kind(world.take_in_flight(), CONFIRMATION).ok_or("the host sent no ShortCodeConfirmation")?;
        let forged = with_last_bit_changed(right.clone());
        let mark = world.mark();
        let _ = world.inject(Participant::Device(device), &forged.from_address, forged.bytes)?;
        let _ = world.take_in_flight();
        step(
            &world,
            TEST,
            "format 8.6, C.3",
            "a ShortCodeConfirmation with a confirmP that is not valid fails the attempt of the device: \
             CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported_kind(&world, device, mark, ATTEMPT_FAILED),
        )?;
        let expected = "a device whose attempt a failed confirmP ended discards the right ShortCodeConfirmation of \
                        that attempt: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["T-043"], "format 8.6, C.3", expected);
        if !discards(&mut world, claim, device, &right.from_address, right.bytes)? {
            failed.push(format!("{suite:?}: a second confirmation was taken in one attempt"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// In suite 0x0005 the host takes a `ShortCodeDeviceConfirmation` only if its `MAC_B` verifies:
/// one whose `confirm_b` is changed and which the device key signs again over the Group of the host
/// announcement, so that only `MAC_B` fails, gives no admission request and sends the device nothing
/// under the keys of the exchange. The same exchange with the confirmation as the device sent it
/// gives the admission request (format 8.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_takes_a_device_confirmation_only_with_its_mac() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::host_takes_a_device_confirmation_only_with_its_mac";
    if !supported_suites().contains(&SESPAKE_SUITE) {
        return skip(
            SEED,
            TEST,
            "format 4.11, 8.6",
            "cipher suite 0x0005, the one suite whose new device confirms a short code with MAC_B",
            "the build of the library does not support cipher suite 0x0005",
        );
    }
    let mut failed = Vec::new();
    for forged in [true, false] {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, TEST, SESPAKE_SUITE)?;
        let host = group.host.device;
        let (device, holder) = device_with_held_key(&mut world, TEST, &captured, "new device", SESPAKE_SUITE)?;
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let confirmation = world
            .take_in_flight()
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(DEVICE_CONFIRMATION))
            .ok_or("the device sent no ShortCodeDeviceConfirmation")?;
        let bytes = if forged {
            let binding = captured.group_of(&mut world, &group)?;
            let request = [
                ("bytes", json::hex(&confirmation.bytes)),
                ("changes", json::object([("confirm_b", flip())])),
                ("group", binding.clone()),
            ];
            bytes_of(&captured.command(&mut world, &holder, "resign", request)?, "bytes")?
        } else {
            confirmation.bytes.clone()
        };
        let mark = world.mark();
        let _ = world.inject(Participant::Device(host), &confirmation.from_address, bytes)?;
        // The host holds the request once the device has answered its bootstrap packet (format 9.9).
        settle_network(&mut world, TEST)?;
        let held = reported_kind(&world, host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let sent = sent_kinds(&world, host, mark);
        let observed = format!(
            "confirm_b changed: {forged}; host sent {sent:?}; CPB_CHECK_SHORT_CODE logged: {}; host: {}",
            names_the_short_code(&world, host, mark),
            event_kinds(&world, Participant::Device(host), mark)
        );
        let (expected, holds) = if forged {
            (
                "the host takes no ShortCodeDeviceConfirmation whose MAC_B does not verify, though its signature \
                 does: no CPB_EVENT_ADMISSION_REQUEST_HELD, it sends nothing under the keys of the exchange, and its \
                 log names CPB_CHECK_SHORT_CODE",
                !held && sent.is_empty() && names_the_short_code(&world, host, mark),
            )
        } else {
            (
                "the host takes the ShortCodeDeviceConfirmation as the device sent it: \
                 bootstrap packet, and, once the device has acknowledged it, CPB_EVENT_ADMISSION_REQUEST_HELD",
                held && !sent.is_empty(),
            )
        };
        if record(&world, required(TEST, &[], "format 8.6", expected), &observed, holds)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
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
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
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

/// The failed attempts after which a window of the new device closes: in suite 0x0005 those in a
/// row, in other suites those of the window (format 8.6).
fn window_failure_limit(suite: cpb_cipher_suite) -> u32 {
    if suite == SESPAKE_SUITE { CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW } else { CPB_MAX_SHORT_CODE_FAILURES }
}

/// Whether `host` closed a bootstrapping code for failed checks since `mark`.
fn closed_by_failed_checks(world: &World, host: usize, mark: usize) -> bool {
    world.events_since(Participant::Device(host), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED
            && matches!(&event.detail, EventDetail::Bootstrapping { close_reason, .. }
                if *close_reason == cpb_code_close_reason::CPB_CODE_FAILED_CHECKS.0)
    })
}

/// How many times `device` reported `kind` since `mark`.
fn reported_count(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> usize {
    world.events_since(Participant::Device(device), mark).iter().filter(|event| event.kind == kind).count()
}

/// One window of a new device: the host's answer is given to it again and again, each time followed
/// by a `ShortCodeConfirmation` whose `confirmP` is changed. The device takes one attempt for each
/// answer until the window closes after the last failed attempt the window allows, with
/// `CPB_SHORT_CODE_SPENT`, or `CPB_SHORT_CODE_FAILURES_IN_A_ROW` in suite 0x0005; it then takes no attempt, until a person opens a new window. The records of the code stay as they are.
///
/// Requirement: F-021
/// Requirement: F-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_window_takes_no_attempt_after_its_last_failed_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_window_takes_no_attempt_after_its_last_failed_one";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let mark = world.mark();
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let answer = first_of_kind(relay(&mut world, host, device)?, HOST_ANNOUNCEMENT)
            .ok_or("the host did not answer the device's ShortCodeAnnouncement")?;
        let _ = relay(&mut world, device, host)?;
        let forged = first_of_kind(world.take_in_flight(), CONFIRMATION)
            .map(with_last_bit_changed)
            .ok_or("the host sent no ShortCodeConfirmation")?;
        let participant = Participant::Device(device);
        let limit = window_failure_limit(suite);
        let mut attempts_taken: u32 = 1;
        let _ = world.inject(participant, &forged.from_address, forged.bytes.clone())?;
        let _ = world.take_in_flight();
        for _ in 1..limit {
            let before = world.mark();
            let _ = world.inject(participant, &answer.from_address, answer.bytes.clone())?;
            if sent_kinds(&world, device, before).contains(&DEVICE_ANNOUNCEMENT) {
                attempts_taken = attempts_taken.saturating_add(1);
            }
            let _ = world.take_in_flight();
            let _ = world.inject(participant, &forged.from_address, forged.bytes.clone())?;
            let _ = world.take_in_flight();
        }
        let failed = reported_count(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED);
        let closed = last_counts(&world, device, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED);
        let reason = if suite == SESPAKE_SUITE {
            cpb_short_code_close_reason::CPB_SHORT_CODE_FAILURES_IN_A_ROW
        } else {
            cpb_short_code_close_reason::CPB_SHORT_CODE_SPENT
        };
        check(
            &world,
            required(
                TEST,
                &["F-021"],
                "format 8.6",
                &format!(
                    "the device takes an attempt for each answer of the host and fails each on the changed \
                     confirmP: {limit} attempts, {limit} CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED, and the window closes \
                     after the last (CPB_EVENT_SHORT_CODE_WINDOW_CLOSED) with those counts and {reason:?}"
                ),
            ),
            &format!(
                "attempts taken {attempts_taken}; failed attempts reported {failed}; window closed (failures, in a \
                 row, reason) {closed:?}"
            ),
            attempts_taken == limit
                && u32::try_from(failed).ok() == Some(limit)
                && closed.is_some_and(|(failures, _, why)| (failures, why) == (limit, reason.0))
                && (suite != SESPAKE_SUITE || closed.is_some_and(|(_, in_a_row, _)| in_a_row == limit)),
        )?;
        let claim = discard_claim(
            TEST,
            &["F-021"],
            "format 8.6",
            "after the last failed attempt of its window the device takes no further attempt: it discards the \
             host's answer",
        );
        if !discards(&mut world, claim, device, &answer.from_address, answer.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: F-021 an attempt was taken after the window closed")));
        }
        keeps_the_records(&world, TEST, device)?;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        // The new window begins with a new announcement, which the host answers anew.
        let _ = relay(&mut world, device, host)?;
        let reopened = world.mark();
        let _ = relay(&mut world, host, device)?;
        let sent = sent_kinds(&world, device, reopened);
        check(
            &world,
            required(
                TEST,
                &["F-021"],
                "format 8.6",
                "once a person opens a new window, the device takes an attempt again: it answers the host with a \
                 ShortCodeDeviceAnnouncement",
            ),
            &format!("sent {sent:?}"),
            sent.contains(&DEVICE_ANNOUNCEMENT),
        )?;
    }
    Ok(())
}

/// A window that closed while the code can still be used leaves both records of the code on the device.
fn keeps_the_records(world: &World, test: &str, device: usize) -> Result<(), Failure> {
    let held = short_code_records(world, device);
    check(
        world,
        required(
            test,
            &["F-043"],
            "format 8.6; api.md A.3",
            "a window that closes while its code can still be used leaves CPB_RECORD_SHORT_CODE_REGISTRATION and \
             CPB_RECORD_SHORT_CODE_FAILURES as they are",
        ),
        &format!("records of the code {held:?}"),
        held == SHORT_CODE_RECORDS,
    )
}

/// The last counts a new device reported since `mark` with an event of `kind`: the failed attempts,
/// those in a row and the reason its window closed for.
fn last_counts(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> Option<(u32, u32, u32)> {
    world.events_since(Participant::Device(device), mark).iter().rev().find_map(|event| match &event.detail {
        EventDetail::ShortCode { failures, failures_in_a_row, close_reason } if event.kind == kind => {
            Some((*failures, *failures_in_a_row, *close_reason))
        }
        _ => None,
    })
}

/// In suite 0x0005 a new window sets back only the count of failed attempts in a row: a code whose
/// every window ends with fewer than those is spent at its `max_short_code_failures`-th failed
/// attempt in all, closes its window with `CPB_SHORT_CODE_SPENT` and is not taken again; a restart in
/// between gives no attempt back, and the attempt it interrupted stays counted. A code the device
/// issues after that opens a window again (format 8.6; api.md 7.3).
///
/// Requirement: F-021
/// Requirement: F-043
/// Requirement: F-044
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_short_code_is_spent_after_its_failed_attempts_in_all() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_short_code_is_spent_after_its_failed_attempts_in_all";
    const ATTEMPT_FAILED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED;
    const WINDOW_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED;
    /// The failed attempts of a window, one fewer than close it.
    const OF_A_WINDOW: u32 = CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW - 1;
    /// The window in which the device restarts in place of its last failed attempt.
    const RESTARTED_WINDOW: u32 = 2;
    if !supported_suites().contains(&SESPAKE_SUITE) {
        return skip(
            SEED,
            TEST,
            "format 4.11, 8.6",
            "cipher suite 0x0005, the one suite that spends a short code after its failed attempts in all",
            "the build of the library does not support cipher suite 0x0005",
        );
    }
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, SESPAKE_SUITE)?;
    let host = group.host.device;
    let device = new_device(&mut world, TEST, "new device", SESPAKE_SUITE)?;
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(&world, TEST, "api.md 7.3", call)?;
    let mut last_answer = None;
    for window in 1..=CPB_MAX_SHORT_CODE_FAILURES / OF_A_WINDOW {
        let mark = world.mark();
        let restarted = window == RESTARTED_WINDOW;
        let attempts = if restarted { OF_A_WINDOW - 1 } else { OF_A_WINDOW };
        let answer = failed_attempts_in_a_window(&mut world, TEST, (host, device), &digits, attempts)?;
        let failures = window * OF_A_WINDOW;
        let spent = failures == CPB_MAX_SHORT_CODE_FAILURES;
        let reported = last_counts(&world, device, mark, ATTEMPT_FAILED).map(|(all, in_a_row, _)| (all, in_a_row));
        let expected_counts = if restarted { (failures - 1, OF_A_WINDOW - 1) } else { (failures, OF_A_WINDOW) };
        let closed = last_counts(&world, device, mark, WINDOW_CLOSED);
        let closed_as_said = if spent {
            closed == Some((failures, OF_A_WINDOW, cpb_short_code_close_reason::CPB_SHORT_CODE_SPENT.0))
        } else {
            closed.is_none()
        };
        let expected = format!(
            "window {window} of the code: the last failed attempt of the device reports the failed attempts in all \
             and in a row {expected_counts:?}, and the window {}",
            if spent { "closes with CPB_SHORT_CODE_SPENT and those counts" } else { "stays open" }
        );
        check(
            &world,
            required(TEST, &["F-021"], "format 8.6; api.md 7.3, A.2", &expected),
            &format!("last failed attempt {reported:?}; window closed (in all, in a row, reason) {closed:?}"),
            reported == Some(expected_counts) && closed_as_said,
        )?;
        if restarted {
            restart_with_an_attempt_in_progress(&mut world, TEST, device, &answer)?;
        } else if !spent {
            let call = world.close_short_code_window(device)?;
            step_ok(&world, TEST, "api.md 7.3", call)?;
            keeps_the_records(&world, TEST, device)?;
        }
        last_answer = Some(answer);
    }
    let answer = last_answer.ok_or("no window was opened")?;
    let kept = short_code_records(&world, device);
    check(
        &world,
        required(
            TEST,
            &["F-044"],
            "format 8.6, 15; api.md A.3",
            "a device whose code is spent keeps CPB_RECORD_SHORT_CODE_REGISTRATION no more, since nothing takes the \
             code again, and keeps CPB_RECORD_SHORT_CODE_FAILURES",
        ),
        &format!("records of the spent code {kept:?}"),
        kept == [cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES],
    )?;
    let claim =
        discard_claim(TEST, &["F-021"], "format 8.6", "a device whose code is spent discards the host's answer");
    let answer_discarded = discards(&mut world, claim, device, &answer.from_address, answer.bytes)?;
    let mark = world.mark();
    let refused = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    let sent = sent_kinds(&world, device, mark);
    let (issued, _) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    check(
        &world,
        required(
            TEST,
            &["F-021"],
            "format 8.6; api.md 7.3, A.4",
            "a spent code is not taken again: cpb_core_open_short_code_window returns \
             CPB_STATUS_SHORT_CODE_WINDOW_CLOSED and sends nothing; after cpb_core_issue_short_code makes a new code \
             it returns CPB_STATUS_OK",
        ),
        &format!(
            "window with the spent code {:?}, sent {sent:?}; new code {:?}, window with it {:?}",
            refused.status, issued.status, opened.status
        ),
        answer_discarded
            && refused.status == cpb_status::CPB_STATUS_SHORT_CODE_WINDOW_CLOSED
            && sent.is_empty()
            && issued.is_ok()
            && opened.is_ok(),
    )
}

/// The device takes the host's answer, which begins an attempt, loses its power and starts again: it
/// has no window open, so it discards the same answer (format 8.6).
fn restart_with_an_attempt_in_progress(
    world: &mut World,
    test: &str,
    device: usize,
    answer: &Envelope,
) -> Result<(), Failure> {
    let mark = world.mark();
    let _ = world.inject(Participant::Device(device), &answer.from_address, answer.bytes.clone())?;
    let sent = sent_kinds(world, device, mark);
    step(
        world,
        test,
        "format 8.6",
        "the device takes the host's answer once more and answers with a ShortCodeDeviceAnnouncement",
        &format!("sent {sent:?}"),
        sent.contains(&DEVICE_ANNOUNCEMENT),
    )?;
    let _ = world.take_in_flight();
    world.lose_power(device)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    let claim = discard_claim(
        test,
        &["T-076"],
        "format 8.6, C.3",
        "a restart closes the window: the device discards the answer",
    );
    if !discards(world, claim, device, &answer.from_address, answer.bytes.clone())? {
        return Err(Failure::from(format!("{test}: a window outlived a restart of the device")));
    }
    Ok(())
}

/// In every suite with short codes a restart of the new device closes its window with the attempt in
/// progress: the device then discards the host's answer, until a person opens a new window (format
/// 8.6, C.3).
///
/// Requirement: T-076
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_restart_closes_the_window_of_a_short_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_restart_closes_the_window_of_a_short_code";
    const ONE_ATTEMPT: u32 = 1;
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let pair = (group.host.device, device);
        let answer = failed_attempts_in_a_window(&mut world, TEST, pair, &digits, ONE_ATTEMPT)?;
        restart_with_an_attempt_in_progress(&mut world, TEST, device, &answer)?;
        let mark = world.mark();
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        let sent = sent_kinds(&world, device, mark);
        check(
            &world,
            required(
                TEST,
                &["T-076"],
                "format 8.6, C.3; api.md 7.3",
                "the registration of the code outlives the restart: a new window opens with CPB_STATUS_OK and the \
                 device sends a ShortCodeAnnouncement",
            ),
            &format!("{:?}; sent {sent:?}", call.status),
            call.is_ok() && sent.contains(&SHORT_CODE_ANNOUNCEMENT),
        )?;
    }
    Ok(())
}

/// Two new devices with windows open: the host's answer to the first, given to the second, names
/// another device and is discarded; the first takes it.
///
/// Requirement: R-044
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_short_code_answer_reaches_only_its_addressee() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_short_code_answer_reaches_only_its_addressee";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    for suite in suites {
        let Exchange { mut world, group, device } = typed_exchange(TEST, suite, None)?;
        let host = group.host.device;
        let other = new_device(&mut world, TEST, "other new device", suite)?;
        let (call, _) = world.issue_short_code(other, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = relay(&mut world, device, host)?;
        let answer = first_of_kind(world.take_in_flight(), HOST_ANNOUNCEMENT)
            .ok_or("the host did not answer the device's ShortCodeAnnouncement")?;
        let call = world.open_short_code_window(other, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
        let _ = world.take_in_flight();
        let claim = discard_claim(
            TEST,
            &["R-044"],
            "format 8.6",
            "a new device with a window open discards a ShortCodeHostAnnouncement whose addressee names another \
             device",
        );
        if !discards(&mut world, claim, other, &answer.from_address, answer.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: R-044 a device took an answer addressed to another")));
        }
        let mark = world.mark();
        let _ = world.inject(Participant::Device(device), &answer.from_address, answer.bytes)?;
        let sent = sent_kinds(&world, device, mark);
        check(
            &world,
            required(
                TEST,
                &["R-044"],
                "format 8.6",
                "the device the answer names takes it and answers with a ShortCodeDeviceAnnouncement",
            ),
            &format!("sent {sent:?}"),
            sent.contains(&DEVICE_ANNOUNCEMENT),
        )?;
    }
    Ok(())
}

/// In suite 0x0005 the host takes a `ShortCodeDeviceConfirmation` only if its signature verifies;
/// one whose signature fails is a failed check of `MAC_B`. Each attempt of the exchange ends with a
/// changed signature: the host sends no bootstrap packet, and closes the code on the failed check of
/// attempt `max_short_code_failures_in_a_row`, whose outcome it has seen, never before.
///
/// Requirement: R-045
/// Requirement: R-088
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_confirmation_with_a_failed_signature_counts_against_the_code() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_codes.rs::a_device_confirmation_with_a_failed_signature_counts_against_the_code";
    if !short_code_suites().contains(&SESPAKE_SUITE) {
        return skip(
            SEED,
            TEST,
            "format 8.6",
            "suite 0x0005, the one suite with a ShortCodeDeviceConfirmation",
            "the build of the library does not support suite 0x0005: cpb_get_suite_lengths gives no lengths for it",
        );
    }
    let Exchange { mut world, group, device } = typed_exchange(TEST, SESPAKE_SUITE, None)?;
    let host = group.host.device;
    let mark = world.mark();
    let mut closed_at = None;
    let mut bootstrap_sent = false;
    for attempt in 1..=CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW {
        let _ = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let Some(confirmation) = first_of_kind(world.take_in_flight(), DEVICE_CONFIRMATION) else {
            return Err(Failure::from(format!("{TEST}: attempt {attempt}: the device sent no device confirmation")));
        };
        let changed = with_last_bit_changed(confirmation);
        let before = world.mark();
        let _ = world.inject(Participant::Device(host), &changed.from_address, changed.bytes)?;
        bootstrap_sent |= !world.sent_since(Participant::Device(host), before).is_empty();
        let _ = world.take_in_flight();
        let _ = world.close_short_code_window(device)?;
        if closed_by_failed_checks(&world, host, mark) {
            closed_at = Some(attempt);
            break;
        }
    }
    check(
        &world,
        required(
            TEST,
            &["R-045"],
            "format 8.6",
            &format!(
                "a ShortCodeDeviceConfirmation whose signature fails is a failed check of MAC_B: the host sends \
                 nothing for it and closes the code with CPB_CODE_FAILED_CHECKS on that check of attempt \
                 {CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW}, not before"
            ),
        ),
        &format!(
            "closed at attempt {closed_at:?}; host sent after a changed confirmation: {bootstrap_sent}; host \
             events: {}",
            event_kinds(&world, Participant::Device(host), mark)
        ),
        closed_at == Some(CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW) && !bootstrap_sent,
    )
}

/// In a suite without a short bootstrapping code each function of one returns
/// `CPB_STATUS_NOT_IN_SUITE` and changes nothing: on a new device the three that make a code and
/// open and close its window, on a host the one that takes the digits a person typed.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_suite_without_short_codes_has_none_of_their_functions() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_codes.rs::a_suite_without_short_codes_has_none_of_their_functions";
    let suites: Vec<cpb_cipher_suite> =
        supported_suites().into_iter().filter(|suite| short_code_digits(*suite) == 0).collect();
    if suites.is_empty() {
        return skip(
            SEED,
            TEST,
            "format 4.2, 4.11; api.md 7.3",
            "a cipher suite without a short bootstrapping code",
            "every cipher suite the build of the library supports has a short bootstrapping code",
        );
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let given = Arguments { digits: DIGITS_OF_ANOTHER_SUITE.to_owned(), ..Arguments::of_no_device(suite) };
        for (asked, command) in [
            (device, Command::IssueShortCode),
            (device, Command::OpenShortCodeWindow),
            (device, Command::CloseShortCodeWindow),
            (host, Command::EnterShortCode),
        ] {
            let expected = format!(
                "in a suite whose short_code_digits is zero {} returns CPB_STATUS_NOT_IN_SUITE and changes nothing",
                command.function()
            );
            let claim = required(TEST, &[], "api.md 7.3, A.1, A.4; format 4.2", &expected);
            let refusal = Refusal::Status(cpb_status::CPB_STATUS_NOT_IN_SUITE);
            if !refuses(&mut world, claim, asked, command, &given, refusal)? {
                failed.push(format!("{suite:?}: {} was not refused as not in the suite", command.function()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Where the fields of a `ShortCodeAnnouncement` that a test changes lie: the name of each, the check the
/// format gives a ground to name when one bit of it changes, and the place of the byte that changes. All of
/// them stand under the device signature (format 8.6).
fn places_in_the_announcement(
    suite: cpb_cipher_suite,
    whole: usize,
) -> Option<Vec<(&'static str, usize, &'static [cpb_check])>> {
    /// A signature that does not verify has a check of its own (api.md A.5).
    const SIGNATURE: &[cpb_check] = &[cpb_check::CPB_CHECK_SIGNATURE];
    /// A changed field also makes a value outside its field possible, and the format does not say which of
    /// the two a device looks at first (format 3.5).
    const FIELD: &[cpb_check] = &[cpb_check::CPB_CHECK_SIGNATURE, cpb_check::CPB_CHECK_MALFORMED];
    let lengths = lengths_of(suite)?;
    let salt = if suite == SESPAKE_SUITE { SALT_LENGTHS.0 } else { SALT_LENGTHS.1 };
    let signature_length = usize::try_from(lengths.device_signature).ok()?;
    let key_end = MESSAGE_HEADER_LENGTH.checked_add(usize::try_from(lengths.device_public_key).ok()?)?;
    let signature = whole.checked_sub(signature_length)?;
    let iterations = signature.checked_sub(FOUR_BYTES)?;
    let salt_start = iterations.checked_sub(salt)?;
    let boot_count = salt_start.checked_sub(FOUR_BYTES)?;
    let last_before = |end: usize| end.checked_sub(1);
    Some(vec![
        ("the first byte of device_signature", signature, SIGNATURE),
        ("a byte in the middle of device_signature", signature.checked_add(signature_length / 2)?, SIGNATURE),
        ("the last byte of device_signature", last_before(whole)?, SIGNATURE),
        ("device_key", last_before(key_end)?, FIELD),
        ("session_key", last_before(boot_count)?, FIELD),
        ("boot_count", last_before(salt_start)?, FIELD),
        ("pbkdf_salt", last_before(iterations)?, FIELD),
        ("pbkdf_iterations", last_before(signature)?, FIELD),
    ])
}

/// A new device has announced its short code, and the host has answered it: the announcement, and the answer,
/// which nobody was given yet.
fn answered_announcement(test: &str, suite: cpb_cipher_suite) -> Result<(Exchange, Envelope, Envelope), Failure> {
    let mut exchange = typed_exchange(test, suite, None)?;
    let host = exchange.group.host.device;
    let world = &mut exchange.world;
    let call = world.open_short_code_window(exchange.device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let announcement = first_of_kind(relay(world, exchange.device, host)?, SHORT_CODE_ANNOUNCEMENT)
        .ok_or("the new device sent no ShortCodeAnnouncement")?;
    let answer = first_of_kind(world.take_in_flight(), HOST_ANNOUNCEMENT)
        .ok_or("the host did not answer the device's ShortCodeAnnouncement")?;
    Ok((exchange, announcement, answer))
}

/// The host has answered the `ShortCodeAnnouncement` of a new device, whose answer is lost on the way, and is
/// given the same announcement again, byte for byte. The code is still open, so the host answers it: the row
/// of C.3 asks for no more, and the code closes only at its time, after its failed checks or once the
/// bootstrapping succeeds (format 8.6). With that answer the exchange ends with the new device bootstrapped.
/// The format does not say whether the second answer is the first one again, so the result line only tells.
///
/// Requirement: T-036
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_a_repeated_short_code_announcement() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_codes.rs::a_host_answers_a_repeated_short_code_announcement";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let (Exchange { mut world, group, device }, announcement, lost) = answered_announcement(TEST, suite)?;
        let host = group.host.device;
        let before = snapshot(&mut world, host)?;
        let mark = world.mark();
        let call = world.inject(Participant::Device(host), &announcement.from_address, announcement.bytes)?;
        let sent = sent_kinds(&world, host, mark);
        let is_the_same = world.network.in_flight().any(|envelope| envelope.bytes == lost.bytes);
        let is_unchanged = snapshot(&mut world, host)? == before;
        settle_network(&mut world, TEST)?;
        let is_bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let observed = format!(
            "{suite:?}: {:?}, the host sent {sent:?}; the second answer is the first byte for byte: {is_the_same}; \
             the same state snapshot: {is_unchanged}; the new device is bootstrapped: {is_bootstrapped}",
            call.status
        );
        let claim = required(
            TEST,
            &["T-036"],
            "format C.3, 8.6; api.md 4.1",
            "a host that is given again a ShortCodeAnnouncement it has answered, while the short code is open, \
             answers it with one ShortCodeHostAnnouncement, with which the new device is bootstrapped",
        );
        let holds = call.status == cpb_status::CPB_STATUS_OK && sent == [HOST_ANNOUNCEMENT] && is_bootstrapped;
        if record(&world, claim, &observed, holds)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host has answered the `ShortCodeAnnouncement` of a new device and awaits its next message. It is given
/// the announcement again with one bit changed, in the signature or in a field under it, from the address of
/// the device and from one it has not heard: it discards each, though it took the announcement before, since
/// the signature does not verify (format 3.5, 8.6). It names the check, sends nothing and shows the same state,
/// and the exchange then goes on to its end.
///
/// Requirement: T-036
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_discards_a_changed_repeat_of_a_short_code_announcement() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_codes.rs::a_host_discards_a_changed_repeat_of_a_short_code_announcement";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let (Exchange { mut world, group, device }, announcement, answer) = answered_announcement(TEST, suite)?;
        let host = group.host.device;
        let mark = world.mark();
        let _ = world.inject(Participant::Device(device), &answer.from_address, answer.bytes)?;
        let awaited = first_of_kind(world.take_in_flight(), DEVICE_ANNOUNCEMENT)
            .ok_or("the new device sent no ShortCodeDeviceAnnouncement")?;
        let places = places_in_the_announcement(suite, announcement.bytes.len())
            .ok_or("the announcement is shorter than its fields")?;
        for (field, place, checks) in places {
            for address in [announcement.from_address.as_slice(), UNKNOWN_ADDRESS] {
                let mut changed = announcement.bytes.clone();
                *changed.get_mut(place).ok_or("the announcement is shorter than its fields")? ^= 1;
                let observed = discarded_repeat(&mut world, TEST, (host, address), &changed, checks)?;
                if let Err(observed) = observed {
                    let origin = if address == UNKNOWN_ADDRESS { "an unknown address" } else { "its own address" };
                    failed.push(format!("{suite:?}: {field} changed, from {origin}: {observed}"));
                }
            }
        }
        let _ = world.inject(Participant::Device(host), &awaited.from_address, awaited.bytes)?;
        settle_network(&mut world, TEST)?;
        let is_bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let claim = required(
            TEST,
            &["T-036"],
            "format C.3, 3.5, 8.6",
            "after the changed announcements the host discarded, it takes the ShortCodeDeviceAnnouncement it \
             awaits, and the new device is bootstrapped",
        );
        let observed = format!("{suite:?}: {}", event_kinds(&world, Participant::Device(device), mark));
        if record(&world, claim, &observed, is_bootstrapped)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives the host a changed `ShortCodeAnnouncement` from an address, and records whether it discarded it as it
/// must: gives what it did instead, if not.
fn discarded_repeat(
    world: &mut World,
    test: &str,
    (host, address): (usize, &[u8]),
    changed: &[u8],
    checks: &[cpb_check],
) -> Result<Result<(), String>, Failure> {
    let before = snapshot(world, host)?;
    let delivery = world.inject_quietly(host, address, changed)?;
    let broken = world.observe().err();
    let _ = world.take_in_flight();
    let (_, error) = world.devices.get_mut(host).ok_or("no such device")?.last_error()?;
    let error = error.map(|error| (error.status, error.check));
    let sent: Vec<_> = delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
    let is_unchanged = !delivery.changed && snapshot(world, host)? == before;
    let holds = delivery.call.status == cpb_status::CPB_STATUS_DISCARDED
        && error.is_some_and(|(status, check)| status == cpb_status::CPB_STATUS_DISCARDED && checks.contains(&check))
        && sent.is_empty()
        && is_unchanged
        && broken.is_none();
    let observed = format!(
        "{:?}, cpb_core_last_error {error:?}, the host sent {sent:?}, no write, no event and the same state snapshot: \
         {is_unchanged}{}",
        delivery.call.status,
        broken.map(|rule| format!("; {rule}")).unwrap_or_default()
    );
    let expected = format!(
        "a host discards a ShortCodeAnnouncement whose signature does not verify, also one of a device it has \
         answered: CPB_STATUS_DISCARDED, a check of {checks:?} in cpb_core_last_error, no message, no write, no \
         event and the same state snapshot"
    );
    let claim = required(test, &["T-036"], "format C.3, 3.5, 8.6; api.md 4.1, 9.2, A.5", &expected);
    let outcome = record(world, claim, &observed, holds)?;
    Ok(if outcome == Outcome::Failed { Err(observed) } else { Ok(()) })
}
