// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The last message of a short code exchange in suite 0x0005, `ShortCodeDeviceConfirmation`, which the device key
//! signs (format 8.6). Anyone can send the host one whose signature fails: from another address than that of the
//! exchange it ends nothing. A device whose key is held outside the library takes the `ShortCodeConfirmation` it
//! answers once, also while the signature of its answer is still awaited (api.md 5.4).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, device_with_held_key};
use cpb_conformance::catalog::SHORT_CODE_WINDOW_SECONDS;
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{CODE_VALID_SECONDS, event_kinds, hosted_group, settle_network, step_ok};
use cpb_conformance::observe::{first_of_kind, relay, reported_kind, required, supported_suites};
use cpb_conformance::short_codes::{SESPAKE_SUITE, with_last_bit_changed};
use cpb_conformance::{Failure, fail_if_any, record, skip};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4445_5643_4F4E_4649;
/// An address that no device of the bus has.
const ANOTHER_ADDRESS: &[u8] = b"another address";
const CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;
const DEVICE_CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION;

/// A host, and a new device whose key is held outside the library, in an exchange with a short code.
struct Exchange {
    world: World,
    captured: Captured,
    host: usize,
    device: usize,
}

impl Exchange {
    /// The exchange up to the `ShortCodeConfirmation` of the host, which is given too.
    fn up_to_the_confirmation(test: &str) -> Result<(Self, Envelope), Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let host = hosted_group(&mut world, test, SESPAKE_SUITE)?.host.device;
        let (device, _) = device_with_held_key(&mut world, test, &captured, "new device", SESPAKE_SUITE)?;
        let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, test, "api.md 7.3", issued)?;
        let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, test, "api.md 7.3", entered)?;
        let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, test, "api.md 7.3", opened)?;
        let _ = relay(&mut world, device, host)?;
        let _ = relay(&mut world, host, device)?;
        let _ = relay(&mut world, device, host)?;
        let confirmation =
            first_of_kind(world.take_in_flight(), CONFIRMATION).ok_or("the host sent no ShortCodeConfirmation")?;
        Ok((Self { world, captured, host, device }, confirmation))
    }

    /// A device is given a message; gives the status and the checks that its log names.
    fn give(&mut self, to: usize, from: &[u8], bytes: &[u8]) -> Result<(cpb_status, Vec<cpb_check>), Failure> {
        let mark = self.world.mark();
        let participant = Participant::Device(to);
        let status = self.world.inject(participant, from, bytes.to_vec())?.status;
        let checks = self.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        Ok((status, checks))
    }

    /// The rest of the exchange; gives whether the host reports the admission request of the device.
    fn ends_with_a_request(&mut self, test: &str, mark: usize) -> Result<bool, Failure> {
        settle_network(&mut self.world, test)?;
        Ok(reported_kind(&self.world, self.host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD))
    }
}

/// Without suite 0x0005 no device sends the message.
fn lacks_the_suite(test: &str) -> Result<bool, Failure> {
    if supported_suites().contains(&SESPAKE_SUITE) {
        return Ok(false);
    }
    skip(
        SEED,
        test,
        "format 4.11, 8.6",
        "cipher suite 0x0005, the one suite whose new device confirms a short code with a signed message",
        "the build of the library does not support cipher suite 0x0005",
    )?;
    Ok(true)
}

/// The host is given a `ShortCodeDeviceConfirmation` whose signature fails, then the one of the device.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_forged_device_confirmation_from_elsewhere_ends_no_attempt() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_code_device_confirmations.rs::\
                        a_forged_device_confirmation_from_elsewhere_ends_no_attempt";
    if lacks_the_suite(TEST)? {
        return Ok(());
    }
    let mut failed = Vec::new();
    for from_elsewhere in [true, false] {
        let (mut exchange, confirmation) = Exchange::up_to_the_confirmation(TEST)?;
        let (host, device) = (exchange.host, exchange.device);
        let _ = exchange.give(device, &confirmation.from_address, &confirmation.bytes)?;
        let answer = first_of_kind(exchange.world.take_in_flight(), DEVICE_CONFIRMATION)
            .ok_or("the device sent no ShortCodeDeviceConfirmation")?;
        let forged = with_last_bit_changed(answer.clone());
        let mark = exchange.world.mark();
        let from = if from_elsewhere { ANOTHER_ADDRESS } else { &answer.from_address };
        let (status, checks) = exchange.give(host, from, &forged.bytes)?;
        let (taken, _) = exchange.give(host, &answer.from_address, &answer.bytes)?;
        let is_held = exchange.ends_with_a_request(TEST, mark)?;
        let observed = format!(
            "the forged message from another address: {from_elsewhere}: {status:?}, checks {checks:?}; then that of the \
             device: {taken:?}; admission request held: {is_held}; host: {}",
            event_kinds(&exchange.world, Participant::Device(host), mark)
        );
        let expected = if from_elsewhere {
            "the host discards a ShortCodeDeviceConfirmation whose signature fails and that comes from another address \
             than the exchange, with CPB_CHECK_SIGNATURE in the log, and the attempt goes on: it then takes the \
             message of the device and holds its admission request"
        } else {
            "a ShortCodeDeviceConfirmation from the address of the exchange whose signature fails ends the attempt: the \
             host then discards the message of the device and holds no admission request"
        };
        let is_discarded =
            status == cpb_status::CPB_STATUS_DISCARDED && checks.contains(&cpb_check::CPB_CHECK_SIGNATURE);
        let is_right = is_held == from_elsewhere && (is_discarded || !from_elsewhere);
        record(&exchange.world, required(TEST, &[], "format 8.6, 15; api.md A.5", expected), &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The device is given the `ShortCodeConfirmation` again before the signature of its answer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_confirmation_given_again_while_the_answer_is_being_signed_is_taken_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/short_code_device_confirmations.rs::\
                        a_confirmation_given_again_while_the_answer_is_being_signed_is_taken_once";
    if lacks_the_suite(TEST)? {
        return Ok(());
    }
    let (mut exchange, confirmation) = Exchange::up_to_the_confirmation(TEST)?;
    let device = exchange.device;
    let captured = exchange.captured.clone();
    captured.sign_all_but(&mut exchange.world, DEVICE_CONFIRMATION);
    let mark = exchange.world.mark();
    let (first, _) = exchange.give(device, &confirmation.from_address, &confirmation.bytes)?;
    let asked = exchange.world.held_signatures.len();
    let (again, checks) = exchange.give(device, &confirmation.from_address, &confirmation.bytes)?;
    let asked_again = exchange.world.held_signatures.len();
    let signed = captured.sign_held(&mut exchange.world)?;
    let is_held = exchange.ends_with_a_request(TEST, mark)?;
    let observed = format!(
        "first {first:?}, {asked} signatures asked for; again {again:?}, checks {checks:?}, {asked_again} signatures \
         asked for; {signed} signed; the host holds the admission request: {is_held}"
    );
    let claim = required(
        TEST,
        &[],
        "format 8.6; api.md 5.4, A.5",
        "a new device that waits for the signature of its ShortCodeDeviceConfirmation discards the \
         ShortCodeConfirmation given again, with CPB_CHECK_ONCE in the log, and asks for no second signature; once it \
         is signed the exchange ends with an admission request",
    );
    let is_once = again == cpb_status::CPB_STATUS_DISCARDED && checks.contains(&cpb_check::CPB_CHECK_ONCE);
    let is_right = first == cpb_status::CPB_STATUS_OK && (asked, asked_again) == (1, 1) && is_once && is_held;
    record(&exchange.world, claim, &observed, is_right)?;
    fail_if_any(TEST, SEED, &(!is_right).then_some(observed).into_iter().collect::<Vec<_>>())
}
