// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The exchange of a short bootstrapping code with a counterpart written from the text alone
//! (format 8.6, 10.2): a captured host bootstraps a core new device, and a core host a captured new
//! device. The two sides agree only if the core computes the confirmations, the shared key of the
//! exchange and the packet keys from it as the format says; a packet under keys derived without that
//! shared key, which only the confirmations would bind, the core discards.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, SHORT_CODE, TAG_ONLY_KEYS, captured_host_group, sealed, steps_since, took_step,
};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::core_commands::{PROPOSED_NAME, short_code_of};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, event_kinds, hosted_group, new_device, reported, settle_network, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{discard_claim, discards_naming};
use cpb_conformance::{Failure, fail_if_any};
use cpb_simulator::{Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4341_5053_484f_5254;

/// The captured device seals to the core device `receiver` a packet of `type_name` under the keys of
/// their short code exchange, first keys derived without the shared key of the exchange, which the
/// receiver discards, then those of the format, after which it reports `event`.
fn takes_only_under_the_shared_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    (sender, receiver): (&CapturedDevice, usize),
    (type_name, event): (&str, cpb_event_kind),
) -> Result<bool, Failure> {
    let reference = world.key_reference_of(receiver)?;
    let content = || Content::under(type_name, SHORT_CODE, json::object([]));
    let packet = sealed(world, captured, sender, &reference, content().with_variant(TAG_ONLY_KEYS))?;
    let expected = format!(
        "a device discards {type_name} sealed under keys of a short code exchange derived without its shared key: \
         CPB_STATUS_DISCARDED, nothing sent, stored or reported"
    );
    let claim = discard_claim(test, &[], "format 8.6, 10.2; api.md A.5", &expected);
    let named = cpb_check::CPB_CHECK_PACKET_KEY;
    let discarded = discards_naming(world, claim, receiver, &sender.address, packet, named)?;
    let packet = sealed(world, captured, sender, &reference, content())?;
    let mark = world.mark();
    let participant = Participant::Device(receiver);
    world.inject(participant, &sender.address, packet)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 8.6, 9.9, 10.2",
        &format!("the device takes {type_name} under the keys of the short code exchange: {event:?}"),
        &event_kinds(world, participant, mark),
        reported(world, participant, mark, event),
    )?;
    Ok(discarded)
}

/// A core new device that issued a short code answers a host that follows the format: it takes the
/// host's `confirmP`, or `MAC_A` in suite 0x0005, and its own confirmation passes the host's check; it
/// is bootstrapped by a bootstrap packet under the keys that the shared key of the exchange enters.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_follows_the_short_code_exchange_of_the_format() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_short_codes.rs::a_new_device_follows_the_short_code_exchange_of_the_format";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        captured.set(&mut world, &host, "send_bootstrap", Value::Bool(false))?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", call)?;
        captured.command(&mut world, &host, "enter_short_code", [("digits", json::hex(digits.as_bytes()))])?;
        let mark = world.mark();
        let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", call)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 8.6, 10.2",
            "the answers of a new device pass every check of a host that follows the format, and the exchange ends \
             with keys on both sides",
            &format!("steps of the captured host: {}", steps_since(&world, &host, mark)),
            took_step(&world, &host, mark, "pipe_ready"),
        )?;
        let taken = ("BootstrapPacketContent", cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        if !takes_only_under_the_shared_key(&mut world, TEST, &captured, (&host, device), taken)? {
            failed.push(format!("{suite:?}: a bootstrap packet under keys without the shared key was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A core host on which a person typed the short code of a device that follows the format: its
/// confirmation passes the check of the new device, which it sends the bootstrap packet, and it takes
/// the acknowledgment under the keys that the shared key of the exchange enters as an admission request.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_follows_the_short_code_exchange_of_the_format() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_short_codes.rs::a_host_follows_the_short_code_exchange_of_the_format";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let device = captured.add(&mut world, "new device", suite)?;
        captured.set(&mut world, &device, "send_bootstrap_ack", Value::Bool(false))?;
        let digits = short_code_of(usize::try_from(short_code_digits(suite)).map_err(|_| "digits beyond a size")?);
        let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", call)?;
        let mark = world.mark();
        let fields = [("digits", json::hex(digits.as_bytes())), ("proposed_name", json::hex(PROPOSED_NAME))];
        captured.command(&mut world, &device, "announce_short_code", fields)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 8.6, 9.9, 10.2",
            "the messages of a host pass every check of a new device that follows the format, which opens the \
             bootstrap packet of the host",
            &format!("steps of the captured device: {}", steps_since(&world, &device, mark)),
            took_step(&world, &device, mark, "bootstrapped"),
        )?;
        let taken = ("BootstrapAckPacketContent", cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        if !takes_only_under_the_shared_key(&mut world, TEST, &captured, (&device, host), taken)? {
            failed.push(format!("{suite:?}: an acknowledgment under keys without the shared key was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
