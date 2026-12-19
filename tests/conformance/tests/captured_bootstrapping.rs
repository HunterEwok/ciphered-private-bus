// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping with a captured counterpart (format 8.2 to 8.4, 9.9): a captured host answers a core
//! new device, and a captured new device answers a core host, with announcements whose signature
//! does not verify, with another Group than the code names, and with packets of the bootstrapping
//! exchange under keys derived without the code secret. Each the core discards; the honest exchange
//! after them completes, and the code secret never crosses the network.
//! `tests/model.toml` names the variants of the keys model each test checks.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    BOOTSTRAPPING, Captured, CapturedDevice, Content, bytes_of, captured_host_group, flip, sealed, steps_since,
    supported_suites, took_step,
};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, event_kinds, hosted_group, new_device, reported, settle_network, step,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0042_4f4f_5453_5452;
/// The keys of a bootstrapping exchange derived without the code secret (`tools/cpb_device/device.py`).
const TAG_ONLY_KEYS: &str = "tag_only_keys";
/// The epoch a captured host names in place of the epoch of the Group of the code.
const ANOTHER_EPOCH: i128 = 1;
/// The display name every new device of these tests proposes.
const PROPOSED_NAME: &[u8] = b"new device";

/// The changes a captured device makes to one message of bootstrapping it signs (`message_changes`).
fn message_changes(type_name: &str, when: &str, changes: Value) -> Value {
    json::object([(type_name, json::object([(when, changes)]))])
}

/// The signature of a message changed after it was made.
fn broken_signature() -> Value {
    json::object([("device_signature", flip())])
}

/// Whether `device` sent a message of `kind` since `mark`.
fn sent_kind(world: &World, device: usize, mark: usize, kind: cpb_message_kind) -> bool {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .any(|envelope| message_kind(&envelope.bytes) == Some(kind))
}

/// A core new device bootstraps only with a host whose bootstrap host announcement verifies with
/// the host key and names the Group of the code (format 8.3, 8.4), and takes a bootstrap packet only
/// under keys that the code secret enters (format 10.2); the honest packet after them it takes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_bootstraps_only_with_the_host_the_code_names() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_bootstrapping.rs::new_device_bootstraps_only_with_the_host_the_code_names";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let another_group = json::object([("group", json::object([("epoch", Value::Number(ANOTHER_EPOCH))]))]);
        let cases = [
            (
                "a bootstrap host announcement whose signature does not verify",
                message_changes("BootstrapHostAnnouncement", "signed_changes", broken_signature()),
            ),
            (
                "a bootstrap host announcement of another Group than the code names, signed as it is",
                message_changes("BootstrapHostAnnouncement", "changes", another_group),
            ),
        ];
        for (index, (what, changes)) in cases.into_iter().enumerate() {
            captured.set(&mut world, &host, "message_changes", changes)?;
            let device = new_device(&mut world, TEST, &format!("new device {index}"), suite)?;
            let mark = world.mark();
            start_with_captured_code(&mut world, &captured, &host, device)?;
            settle_network(&mut world, TEST)?;
            let answered = sent_kind(&world, device, mark, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT);
            let bootstrapped =
                reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "format 8.3, 8.4",
                expected: "a new device does not answer a bootstrap host announcement whose signature does not \
                           verify with the host key, or that names another Group than its code: no bootstrap device \
                           announcement, no CPB_EVENT_BOOTSTRAPPED",
                strength: Strength::Required,
            };
            let observed = format!(
                "{what}: answered {answered}; events: {}",
                event_kinds(&world, Participant::Device(device), mark)
            );
            if record(&world, claim, &observed, !answered && !bootstrapped)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
        captured.set(&mut world, &host, "message_changes", json::object([]))?;
        captured.set(&mut world, &host, "send_bootstrap", Value::Bool(false))?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        start_with_captured_code(&mut world, &captured, &host, device)?;
        settle_network(&mut world, TEST)?;
        let reference = world.key_reference_of(device)?;
        let content = Content::under("BootstrapPacketContent", BOOTSTRAPPING, json::object([]));
        let packet = sealed(&mut world, &captured, &host, &reference, content.with_variant(TAG_ONLY_KEYS))?;
        let expected = "a new device discards a bootstrap packet sealed under keys derived without the code secret: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 9.9, 10.2", expected);
        if !discards(&mut world, claim, device, &host.address, packet)? {
            failed.push(format!("{suite:?}: a bootstrap packet under keys without the code secret was taken"));
        }
        let content = Content::under("BootstrapPacketContent", BOOTSTRAPPING, json::object([]));
        let packet = sealed(&mut world, &captured, &host, &reference, content)?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, packet)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 9.9; api.md A.2",
            "the new device takes the honest bootstrap packet: CPB_EVENT_BOOTSTRAPPED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The captured host issues a bootstrapping code and the core new device starts with it.
fn start_with_captured_code(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
) -> Result<(), Failure> {
    let issued = captured.command(world, host, "issue_code", [])?;
    let call = world.start_bootstrapping(device, &bytes_of(&issued, "code")?, PROPOSED_NAME)?;
    if call.status == cpb_sys::cpb_status::CPB_STATUS_OK {
        Ok(())
    } else {
        Err(Failure::from(format!("cpb_core_start_bootstrapping gave {:?}", call.status)))
    }
}

/// A core host bootstraps only a new device whose new device announcement and bootstrap device
/// announcement verify with the device key the announcement names (format 8.2, 8.4), and takes its
/// bootstrap acknowledgment only under keys that the code secret enters (format 10.2); the honest
/// acknowledgment after them it holds as an admission request. The code secret never crosses the
/// network, only its number (format 8.1, 8.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_bootstraps_only_a_device_that_signs_with_the_code_secret() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_bootstrapping.rs::host_bootstraps_only_a_device_that_signs_with_the_code_secret";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let first = captured.add(&mut world, "first", suite)?;
        let changes = message_changes("NewDeviceAnnouncement", "signed_changes", broken_signature());
        captured.set(&mut world, &first, "message_changes", changes)?;
        let code = issued_code(&mut world, host)?;
        let fields = [("code", json::hex(&code)), ("proposed_name", json::hex(PROPOSED_NAME))];
        let (_, sent) = captured.quietly(&mut world, &first, "accept_code", fields)?;
        let expected = "a host discards a new device announcement whose signature does not verify with the device \
                        key it names: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 8.2", expected);
        for announcement in sent {
            if !discards(&mut world, claim, host, &first.address, announcement)? {
                failed.push(format!("{suite:?}: an unsigned new device announcement was answered"));
            }
        }
        let second = captured.add(&mut world, "second", suite)?;
        let changes = message_changes("BootstrapDeviceAnnouncement", "signed_changes", broken_signature());
        captured.set(&mut world, &second, "message_changes", changes)?;
        let code = issued_code(&mut world, host)?;
        let mark = world.mark();
        accept(&mut world, &captured, &second, &code)?;
        settle_network(&mut world, TEST)?;
        let packet_sent = sent_kind(&world, host, mark, cpb_message_kind::CPB_MESSAGE_PACKET);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 8.4, 9.9",
            expected: "a host sends no bootstrap packet to a new device whose bootstrap device announcement does not \
                       verify with its device key",
            strength: Strength::Required,
        };
        let observed =
            format!("packet sent: {packet_sent}; events: {}", event_kinds(&world, Participant::Device(host), mark));
        if record(&world, claim, &observed, !packet_sent)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        acknowledgment_needs_the_code_secret(&mut world, TEST, &captured, host, suite, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A third captured device bootstraps without acknowledging; the host discards its acknowledgment
/// under keys without the code secret and holds the honest one as an admission request. Through all
/// of it the code secret never crossed the network.
fn acknowledgment_needs_the_code_secret(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: usize,
    suite: cpb_sys::cpb_cipher_suite,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let third = captured.add(world, "third", suite)?;
    captured.set(world, &third, "send_bootstrap_ack", Value::Bool(false))?;
    let code = issued_code(world, host)?;
    let mark = world.mark();
    accept(world, captured, &third, &code)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 8.3, 8.4, 9.9",
        "the host bootstraps a new device whose announcements verify: it sends its bootstrap packet",
        &format!("steps of the new device: {}", steps_since(world, &third, mark)),
        took_step(world, &third, mark, "bootstrapped"),
    )?;
    let reference = world.key_reference_of(host)?;
    let ack = Content::under("BootstrapAckPacketContent", BOOTSTRAPPING, json::object([]));
    let packet = sealed(world, captured, &third, &reference, ack.with_variant(TAG_ONLY_KEYS))?;
    let expected = "a host discards a bootstrap acknowledgment sealed under keys derived without the code secret: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 9.9, 10.2", expected);
    if !discards(world, claim, host, &third.address, packet)? {
        failed.push(format!("{suite:?}: a bootstrap acknowledgment under keys without the code secret was taken"));
    }
    let ack = Content::under("BootstrapAckPacketContent", BOOTSTRAPPING, json::object([]));
    let packet = sealed(world, captured, &third, &reference, ack)?;
    let mark = world.mark();
    world.inject(Participant::Device(host), &third.address, packet)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 9.9; api.md A.2",
        "the host takes the honest bootstrap acknowledgment: CPB_EVENT_ADMISSION_REQUEST_HELD",
        &event_kinds(world, Participant::Device(host), mark),
        reported(world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD),
    )?;
    let read = captured.read(world, &third, &code)?;
    let secret = bytes_of(&read.value, "code_secret")?;
    let open = world.seen.iter().any(|envelope| envelope.bytes.windows(secret.len()).any(|window| window == secret));
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 8.1, 8.2",
        expected: "no message on the network carries the code secret of a bootstrapping code, only its number",
        strength: Strength::Required,
    };
    if record(world, claim, &format!("code secret in the clear: {open}"), !open)? == Outcome::Failed {
        failed.push(format!("{suite:?}: the code secret crossed the network"));
    }
    Ok(())
}

/// A bootstrapping code the core host issues.
fn issued_code(world: &mut World, host: usize) -> Result<Vec<u8>, Failure> {
    let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    if call.status == cpb_sys::cpb_status::CPB_STATUS_OK {
        Ok(code.code)
    } else {
        Err(Failure::from(format!("cpb_core_issue_bootstrapping_code gave {:?}", call.status)))
    }
}

/// The captured device starts bootstrapping with `code`; the network carries what it sends.
fn accept(world: &mut World, captured: &Captured, device: &CapturedDevice, code: &[u8]) -> Result<(), Failure> {
    captured.command(
        world,
        device,
        "accept_code",
        [("code", json::hex(code)), ("proposed_name", json::hex(PROPOSED_NAME))],
    )?;
    Ok(())
}
