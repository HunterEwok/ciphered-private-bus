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
    BOOTSTRAPPING, Captured, CapturedDevice, Content, TAG_ONLY_KEYS, bytes_of, captured_host_group, flip,
    owner_held_group_of_a_captured_host, sealed, sealed_bytes_under, steps_since, supported_suites, took_step,
};
use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits, skip_without_short_code};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, event_kinds, hosted_group, new_device, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{deliver_holding, required};
use cpb_conformance::states::{
    discard_claim, discards, discards_naming, discards_naming_one_of, message_kind, seen_of_kind,
};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x0042_4f4f_5453_5452;
/// The epoch a captured host names in place of the epoch of the Group of the code.
const ANOTHER_EPOCH: i128 = 1;
/// The display name every new device of these tests proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// Where `code_secret` begins in a bootstrapping code: after its 7 bytes of header (format 8.1).
const CODE_SECRET_OFFSET: usize = 7;
/// The bit flipped to change a byte.
const FLIPPED_BIT: u8 = 1;
/// The address copied key evidence comes from in the clear: anyone may deliver it.
const ANYONE_ADDRESS: &[u8] = b"anyone";

/// The bytes a later minor version adds: the fewest, and more than one byte can count.
const SHORT_TAIL: usize = 1;
const LONG_TAIL: usize = 289;
/// The tails of the group state in a bootstrap packet and of the owner key confirmation in it.
const TAILS: [(usize, usize); 6] = [
    (SHORT_TAIL, 0),
    (LONG_TAIL, 0),
    (0, SHORT_TAIL),
    (0, LONG_TAIL),
    (SHORT_TAIL, SHORT_TAIL),
    (LONG_TAIL, LONG_TAIL),
];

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

/// Delivers what is in flight, and what follows, but for the messages of `kind`, and gives the one
/// message of that kind.
fn held_message(world: &mut World, kind: cpb_message_kind) -> Result<Envelope, Failure> {
    let mut held = deliver_holding(world, |envelope| message_kind(&envelope.bytes) == Some(kind))?;
    match (held.pop(), held.is_empty()) {
        (Some(envelope), true) => Ok(envelope),
        _ => Err(Failure::from(format!("not exactly one message of {kind:?} was sent"))),
    }
}

/// A core new device bootstraps only with a host whose bootstrap host announcement verifies with
/// the host key and names the Group of the code (format 8.3, 8.4), and takes a bootstrap packet only
/// under keys that the code secret enters (format 10.2); copied key evidence about that host it
/// discards, as it holds no line (format 7.3); the honest packet after them it takes.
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
                vec![cpb_check::CPB_CHECK_SIGNATURE],
            ),
            (
                "a bootstrap host announcement of another Group than the code names, signed as it is",
                message_changes("BootstrapHostAnnouncement", "changes", another_group),
                // The Group is not that of the code (format 8.3), and it differs from it in the epoch.
                vec![cpb_check::CPB_CHECK_EPOCH, cpb_check::CPB_CHECK_BOOTSTRAPPING_CODE],
            ),
        ];
        for (index, (what, changes, checks)) in cases.into_iter().enumerate() {
            captured.set(&mut world, &host, "message_changes", changes)?;
            let device = new_device(&mut world, TEST, &format!("new device {index}"), suite)?;
            start_with_captured_code(&mut world, &captured, &host, device)?;
            let answer = held_message(&mut world, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT)?;
            let expected = format!(
                "a new device discards {what}: CPB_STATUS_DISCARDED, the log names one of {checks:?}, nothing sent, \
                 stored or reported"
            );
            let claim = discard_claim(TEST, &[], "format 8.3, 8.4; api.md A.5", &expected);
            if !discards_naming_one_of(&mut world, claim, device, &host.address, answer.bytes, &checks)? {
                failed.push(format!("{suite:?}: {what} was not discarded"));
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
        let evidence = bytes_of(&captured.command(&mut world, &host, "evidence", [])?, "bytes")?;
        let expected = "a new device discards copied key evidence about the host that bootstraps it: it holds no \
                        line, so it takes no evidence (format 7.3): CPB_STATUS_DISCARDED, nothing sent, stored or \
                        reported";
        let claim = discard_claim(TEST, &[], "format 7.3", expected);
        if !discards(&mut world, claim, device, ANYONE_ADDRESS, evidence)? {
            failed.push(format!("{suite:?}: a new device took evidence about the host that bootstraps it"));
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

/// A new device takes the answer to its new device announcement only from the host its code names:
/// another device bound to the same Group that holds the same code, and answers with the right
/// addressee, session and code number, signed with its own key, is discarded. The answer of the host
/// the code names it then takes, and goes on with its bootstrap device announcement (format 8.1, 8.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_takes_an_answer_only_from_the_host_its_code_names() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_bootstrapping.rs::new_device_takes_an_answer_only_from_the_host_its_code_names";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let other = captured.add(&mut world, "another host", suite)?;
        let binding = captured.group_of(&mut world, &group)?;
        captured.command(&mut world, &other, "bind_group", [("group", binding.clone())])?;
        captured.command(&mut world, &other, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let issued = captured.command(&mut world, &host, "issue_code", [])?;
        captured.command(&mut world, &other, "share_issued", [("from", Value::Text(host.name.clone()))])?;
        let call = world.start_bootstrapping(device, &bytes_of(&issued, "code")?, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.2, format 8.2", call)?;
        let held = world.take_in_flight();
        let announcement = held
            .iter()
            .find(|envelope| {
                message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT)
            })
            .ok_or("the new device sent no new device announcement")?;
        let given =
            [("from_address", json::hex(&announcement.from_address)), ("bytes", json::hex(&announcement.bytes))];
        let answer = answer_of(&mut world, &captured, &other, given.clone())?;
        let expected = "a new device discards a bootstrap host announcement for its session and code from a device \
                        that is not the host its code names: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 8.1, 8.3", expected);
        if !discards(&mut world, claim, device, &other.address, answer)? {
            failed.push(format!("{suite:?}: an answer of a host the code does not name was taken"));
        }
        let answer = answer_of(&mut world, &captured, &host, given)?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, answer)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 8.3, 8.4",
            "the new device takes the answer of the host its code names: it sends its bootstrap device announcement",
            &event_kinds(&world, Participant::Device(device), mark),
            sent_kind(&world, device, mark, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The bootstrap host announcement a captured device sends when it is given `given`, a new device
/// announcement, without putting it in flight.
fn answer_of<'a>(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    given: impl IntoIterator<Item = (&'a str, Value)>,
) -> Result<Vec<u8>, Failure> {
    let (_, sent) = captured.quietly(world, device, "receive", given)?;
    sent.into_iter()
        .find(|bytes| message_kind(bytes) == Some(cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT))
        .ok_or_else(|| Failure::from(format!("{} gave no bootstrap host announcement", device.name)))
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
    if call.status == cpb_status::CPB_STATUS_OK {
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
        accept(&mut world, &captured, &second, &code)?;
        let announcement = held_message(&mut world, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT)?;
        let expected = "a host discards a bootstrap device announcement that does not verify with the device key of \
                        the new device: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SIGNATURE, no bootstrap packet \
                        or anything else sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 8.4, 9.9; api.md A.5", expected);
        let check = cpb_check::CPB_CHECK_SIGNATURE;
        if !discards_naming(&mut world, claim, host, &second.address, announcement.bytes, check)? {
            failed.push(format!("{suite:?}: a bootstrap device announcement that does not verify was not discarded"));
        }
        acknowledgment_needs_the_code_secret(&mut world, TEST, &captured, host, suite, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host that took the bootstrapping code of a new device answers that device alone (format 8.2): it
/// discards the new device announcement of another device that holds the same code, one made with
/// another code secret, and one of the device itself whose binder is not right, each naming
/// `CPB_CHECK_BOOTSTRAPPING_CODE`; the announcement of the device as it sent it bootstraps it.
///
/// Requirement: F-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_answers_the_code_of_a_device_only_to_that_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_bootstrapping.rs::host_answers_the_code_of_a_device_only_to_that_device";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let issuer = captured.add(&mut world, "device that issued the code", suite)?;
        let other = captured.add(&mut world, "another device", suite)?;
        let code = code_naming(&mut world, TEST, &issuer, suite)?;
        let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let mut other_secret = code.clone();
        *other_secret.get_mut(CODE_SECRET_OFFSET).ok_or("the code is shorter than its header")? ^= FLIPPED_BIT;
        let wrong_binder = message_changes("NewDeviceAnnouncement", "changes", json::object([("binder", flip())]));
        let unchanged = json::object([]);
        let cases = [
            ("of another device that holds the code", &other, &code, unchanged.clone()),
            ("of the device the code names, made with another code secret", &issuer, &other_secret, unchanged.clone()),
            ("of the device the code names with a binder that is not right", &issuer, &code, wrong_binder),
        ];
        for (what, sender, used, changes) in cases {
            captured.set(&mut world, sender, "message_changes", changes)?;
            let fields = [("code", json::hex(used)), ("proposed_name", json::hex(PROPOSED_NAME))];
            let (_, sent) = captured.quietly(&mut world, sender, "accept_code", fields)?;
            let announcement = sent.into_iter().next().ok_or("the captured device announced nothing")?;
            let expected = format!(
                "a host that took the code of a new device discards a new device announcement {what}: \
                 CPB_STATUS_DISCARDED, the log names CPB_CHECK_BOOTSTRAPPING_CODE, nothing sent, stored or reported"
            );
            let claim = discard_claim(TEST, &["F-019"], "format 8.1, 8.2, 10.3; api.md A.5", &expected);
            let check = cpb_check::CPB_CHECK_BOOTSTRAPPING_CODE;
            if !discards_naming(&mut world, claim, host, &sender.address, announcement, check)? {
                failed.push(format!("{suite:?}: a new device announcement {what} was not discarded"));
            }
        }
        captured.set(&mut world, &issuer, "message_changes", unchanged)?;
        let mark = world.mark();
        accept(&mut world, &captured, &issuer, &code)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 8.2 to 8.4, 9.9",
            "the host bootstraps the device that issued the code: CPB_EVENT_ADMISSION_REQUEST_HELD",
            &event_kinds(&world, Participant::Device(host), mark),
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapping code that names the captured `device`, as a new device issues it (format 8.1): the
/// one a core new device makes, whose last field, the key reference of the device, is that of the
/// captured one.
fn code_naming(
    world: &mut World,
    test: &str,
    device: &CapturedDevice,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<Vec<u8>, Failure> {
    let donor = new_device(world, test, "device whose code is changed", suite)?;
    let (call, mut code) = world.issue_device_bootstrapping_code(donor)?;
    step_ok(world, test, "api.md 7.2", call)?;
    let own = world.key_reference_of(donor)?;
    let start = code.len().checked_sub(own.len()).ok_or("the code is shorter than a key reference")?;
    let named = code.get_mut(start..).ok_or("the code is shorter than a key reference")?;
    if named != own.as_slice() || own.len() != device.reference.len() {
        return Err(Failure::from("the code of a new device does not end with its key reference"));
    }
    named.copy_from_slice(&device.reference);
    Ok(code)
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
    if call.status == cpb_status::CPB_STATUS_OK {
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

/// The kinds of the messages of a short code exchange, with the type the second reader of the
/// format reads each as (format 8.6).
const SHORT_CODE_MESSAGES: [(cpb_message_kind, &str); 5] = [
    (cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT, "ShortCodeAnnouncement"),
    (cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT, "ShortCodeHostAnnouncement"),
    (cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT, "ShortCodeDeviceAnnouncement"),
    (cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION, "ShortCodeConfirmation"),
    (cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION, "ShortCodeDeviceConfirmation"),
];

/// A new device and a host that bootstrap with a short code send in its exchange only the fields of
/// format 8.6, which hold no tag of the code: the second reader of the format reads each message
/// whole, as its type, with nothing after its last field, and no message carries the digits of the
/// code. A guess of the code is then tested only in an attempt the window counts.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_code_messages_carry_only_the_fields_of_the_format() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_bootstrapping.rs::short_code_messages_carry_only_the_fields_of_the_format";
    let mut failed = Vec::new();
    let suites: Vec<_> =
        supported_suites(TEST, &mut failed).into_iter().filter(|suite| short_code_digits(*suite) > 0).collect();
    if suites.is_empty() && failed.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let reader = captured.add(&mut world, "reader", suite)?;
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", issued)?;
        let (entered, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", entered)?;
        let mark = world.mark();
        let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", opened)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "api.md 7.3, format 8.6, 9.9",
            "the new device reports CPB_EVENT_BOOTSTRAPPED once the exchange with the host ends",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
        let mut observed = Vec::new();
        for (kind, type_name) in SHORT_CODE_MESSAGES {
            for envelope in seen_of_kind(&world, kind) {
                match captured.read(&mut world, &reader, &envelope.bytes) {
                    Ok(read) if read.type_name == type_name => {}
                    Ok(read) => observed.push(format!("a {kind:?} message read as {}", read.type_name)),
                    Err(error) => observed.push(format!("a {kind:?} message the second reader refused: {error:?}")),
                }
                if in_the_clear(&envelope.bytes, digits.as_bytes()) {
                    observed.push(format!("a {kind:?} message carries the digits of the code"));
                }
            }
        }
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 8.6",
            expected: "every message of a short code exchange holds the fields of its type in format 8.6 and nothing \
                       after them, and none carries the digits of the code",
            strength: Strength::Required,
        };
        let text = if observed.is_empty() { "each message as its type".to_owned() } else { observed.join("; ") };
        if record(&world, claim, &text, observed.is_empty())? == Outcome::Failed {
            failed.push(format!("{suite:?}: {text}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether `part` stands in `bytes` as it is.
fn in_the_clear(bytes: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && bytes.windows(part.len()).any(|window| window == part)
}

/// What a new device does with a bootstrap packet, and when it starts again.
#[derive(Debug)]
struct Answered {
    /// What `cpb_core_receive` returns for the packet.
    status: cpb_status,
    /// Whether the device reports `CPB_EVENT_BOOTSTRAPPED`.
    is_bootstrapped: bool,
    /// Whether its log names `CPB_CHECK_CAPACITY`.
    names_capacity: bool,
    /// What its start returns after its power failed with every record written that it asked for.
    start: cpb_status,
    /// Its role after that start.
    role: cpb_role,
    /// Whether a call or a log record in all this gives `CPB_STATUS_INTERNAL`.
    fails_internally: bool,
}

impl Answered {
    /// The device takes the packet or has no room for it, and starts again as what it then is.
    fn is_allowed(&self) -> bool {
        let taken = self.status == cpb_status::CPB_STATUS_OK
            && self.is_bootstrapped
            && self.role == cpb_role::CPB_ROLE_NEW_DEVICE;
        let no_room = self.status == cpb_status::CPB_STATUS_DISCARDED
            && self.names_capacity
            && !self.is_bootstrapped
            && self.role == cpb_role::CPB_ROLE_OUTSIDE;
        (taken || no_room) && self.start == cpb_status::CPB_STATUS_OK && !self.fails_internally
    }
}

/// Delivers what is in flight until the network is quiet, which it is after a few messages: an exchange that
/// goes on is an error that tells the first log records of `device` since `mark`.
fn settle_in_few_deliveries(world: &mut World, device: usize, mark: usize) -> Result<(), Failure> {
    /// More deliveries than a device and its host need after one packet or one start.
    const MOST_DELIVERIES: usize = 200;
    const LOG_RECORDS_TOLD: usize = 5;
    if world.run_messages(MOST_DELIVERIES)? < MOST_DELIVERIES {
        return Ok(());
    }
    let logs = world.logs_since(Participant::Device(device), mark);
    let first: Vec<String> = logs
        .iter()
        .take(LOG_RECORDS_TOLD)
        .map(|log| format!("{:?}, {:?}, {}, {:?}", log.status, log.check, log.section, log.message_kind))
        .collect();
    Err(Failure::from(format!(
        "the network is not quiet after {MOST_DELIVERIES} deliveries (api.md 3.2); the device gave {} log records, \
         the first: [{}]",
        logs.len(),
        first.join("; ")
    )))
}

/// Gives `device` the packet `packet` of the captured device `host`, then takes its power away and starts it
/// from its records.
fn takes_and_starts_again(
    world: &mut World,
    device: usize,
    (host, packet): (&CapturedDevice, Vec<u8>),
) -> Result<Answered, Failure> {
    let participant = Participant::Device(device);
    let mark = world.mark();
    let status = world.inject(participant, &host.address, packet)?.status;
    settle_in_few_deliveries(world, device, mark)?;
    let is_bootstrapped = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let names_capacity =
        world.logs_since(participant, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY);
    world.lose_power(device)?;
    let start = world.start_device(device, Start::default())?.status;
    settle_in_few_deliveries(world, device, mark)?;
    let role = state_of(world, device)?.role;
    let internal = cpb_status::CPB_STATUS_INTERNAL;
    let fails_internally = world.calls_since(participant, mark).iter().any(|call| call.status == internal)
        || world.logs_since(participant, mark).iter().any(|log| log.status == internal);
    Ok(Answered { status, is_bootstrapped, names_capacity, start, role, fails_internally })
}

/// A host of a later minor version bootstraps a new device: the group state in its bootstrap packet, the owner
/// key confirmation in that, or both have a tail, short or long, and the group owner signed each over its
/// tail. The new device skips the tails, or has no room for them and discards the packet; the records it asked
/// for start it again as a bootstrapped device or as a device outside a group (format 3.3, 6.1, 9.9).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrap_packet_of_a_later_minor_version_is_taken_or_has_no_room() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_bootstrapping.rs::a_bootstrap_packet_of_a_later_minor_version_is_taken_or_has_no_room";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for (tail, inner_tail) in TAILS {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let (_, host, owner) = owner_held_group_of_a_captured_host(&mut world, TEST, &captured, suite)?;
            captured.set(&mut world, &host, "send_bootstrap", Value::Bool(false))?;
            let device = new_device(&mut world, TEST, "new device", suite)?;
            start_with_captured_code(&mut world, &captured, &host, device)?;
            settle_network(&mut world, TEST)?;
            let content = captured.bootstrap_with_tails(&owner, &host, (tail, inner_tail))?;
            let reference = world.key_reference_of(device)?;
            let packet = sealed_bytes_under(&mut world, &captured, (&host, BOOTSTRAPPING), &reference, &content)?;
            let answered = takes_and_starts_again(&mut world, device, (&host, packet));
            let held = answered.as_ref().is_ok_and(Answered::is_allowed);
            let expected = "a new device given a bootstrap packet whose GroupState or its OwnerKeyConfirmation is of a \
                            later minor version, with a tail that its signature covers, takes it and reports \
                            CPB_EVENT_BOOTSTRAPPED, or discards it with CPB_CHECK_CAPACITY in the log; no call and no \
                            log record gives CPB_STATUS_INTERNAL, the exchange ends, and after a power loss it starts \
                            from the records it asked to write with CPB_STATUS_OK, bootstrapped or outside a group";
            let observed = format!(
                "{suite:?}, {tail} bytes after the fields of the GroupState, {inner_tail} after those of its \
                 OwnerKeyConfirmation: {answered:?}"
            );
            let claim = required(TEST, &[], "format 3.3, 6.1, 6.10, 9.9; api.md 3.1, 5.2, A.5", expected);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
