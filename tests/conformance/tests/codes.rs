// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes and their messages (format 8.1 to 8.4, 8.6): the digits of a short code
//! are of the values the text allows; the host answers a new device announcement only for an open
//! code of its own, with the right binder, from the device the code names; a host's answer reaches
//! only its addressee, and a device announcement of a closed code is not taken again; and a new device
//! announcement given again to the host that has answered it, as it was made and changed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::format_numbers::MAX_TAIL_LENGTH;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, bootstrap_with_host_code, event_kinds, hosted_group,
    hosted_group_with, new_device, reported, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{
    deliver_holding, first_of_kind, relay, reported_kind, require_suites, required, sent_kinds, suite_lengths,
    supported_suites,
};
use cpb_conformance::repeats::{
    FOUR_BYTES, Pair, answers_an_exact_repeat, changed_places, discards_changed_repeats, ends_bootstrapped,
};
use cpb_conformance::states::{
    PacketAgain, discard_claim, discards, discards_and_sends_again, discards_naming, message_kind, snapshot,
};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x434F_4445_5321;

const NEW_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT;
const BOOTSTRAP_HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT;
const BOOTSTRAP_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
/// The first message of a new device with a short bootstrapping code (format 8.6).
const SHORT_CODE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT;
/// The host's answer to a short code announcement (format 8.6).
const SHORT_CODE_HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;

/// A packet sent once more in a bootstrapping exchange.
const ONE_PACKET: usize = 1;

/// The admission requests the host of the test of their limit holds at once.
const ONE_ADMISSION_REQUEST: u32 = 1;

/// Short codes made for the check of their digits, each by a new device of its own.
const SHORT_CODES_MADE: usize = 24;
/// The digits of a short code of eight digits.
const EIGHT_DIGITS: usize = 8;
/// The largest short code of eight digits (format 8.6).
const LARGEST_EIGHT_DIGIT_CODE: u64 = 99_999_998;
/// The short codes of eight digits that are not used (format 8.6).
const EXCLUDED_EIGHT_DIGIT_CODES: [u64; 10] = [
    11_111_111, 22_222_222, 33_333_333, 44_444_444, 55_555_555, 66_666_666, 77_777_777, 88_888_888, 12_345_678,
    87_654_321,
];
/// The largest short code of eleven digits, suite 0x0005 (format 8.6).
const LARGEST_ELEVEN_DIGIT_CODE: u64 = 99_999_999_998;
/// The short codes of eleven digits that are not used (format 8.6).
const EXCLUDED_ELEVEN_DIGIT_CODES: [u64; 10] = [
    11_111_111_111,
    22_222_222_222,
    33_333_333_333,
    44_444_444_444,
    55_555_555_555,
    66_666_666_666,
    77_777_777_777,
    88_888_888_888,
    12_345_678_901,
    10_987_654_321,
];
/// Where `code_secret` begins in a bootstrapping code (format 8.1): after the 7 bytes of header.
const CODE_SECRET_OFFSET: usize = 7;
/// The bit flipped to change a byte.
const FLIPPED_BIT: u8 = 1;
/// Where `minor_version` is in a message header (format 3.6).
const MINOR_VERSION_OFFSET: usize = 1;
/// Where `length` is in a message header, the bytes after it (format 3.5).
const LENGTH_FIELD: std::ops::Range<usize> = 3..7;
/// The tail of a later minor version, which no receiver reads (format 3.3).
const TAIL_BYTE: u8 = 0;
/// The shortest display name, in bytes (format 5).
const SHORTEST_DISPLAY_NAME: usize = 1;
/// The longest display name, in bytes: `CPB_MAX_DISPLAY_NAME_LENGTH` (format 5).
const LONGEST_DISPLAY_NAME: usize = 255;
/// The byte that fills a display name.
const NAME_BYTE: u8 = b'n';

/// Whether `digits` is a short code the text allows for a suite of `length` digits.
fn allowed_short_code(digits: &str, length: usize) -> bool {
    let Ok(value) = digits.parse::<u64>() else {
        return false;
    };
    let (largest, excluded): (u64, &[u64]) = if length == EIGHT_DIGITS {
        (LARGEST_EIGHT_DIGIT_CODE, &EXCLUDED_EIGHT_DIGIT_CODES)
    } else {
        (LARGEST_ELEVEN_DIGIT_CODE, &EXCLUDED_ELEVEN_DIGIT_CODES)
    };
    digits.len() == length
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (1..=largest).contains(&value)
        && !excluded.contains(&value)
}

/// Each of 24 new devices makes a short bootstrapping code: each has the number of digits of the
/// suite, eight or eleven, and is a value the text allows, none of the excluded ones.
///
/// Requirement: F-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_codes_have_the_values_the_text_allows() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::short_codes_have_the_values_the_text_allows";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let length = usize::try_from(short_code_digits(suite)).unwrap_or(0);
        let mut codes = Vec::new();
        for number in 0..SHORT_CODES_MADE {
            let device = new_device(&mut world, TEST, &format!("new device {number}"), suite)?;
            let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
            step_ok(&world, TEST, "api.md 7.3", call)?;
            codes.push(digits);
        }
        let wrong: Vec<&String> = codes.iter().filter(|digits| !allowed_short_code(digits, length)).collect();
        let claim = required(
            TEST,
            &["F-020"],
            "format 8.6",
            "every short bootstrapping code has the digits of its suite (eight, or eleven in suite 0x0005), from 1 \
             to 99999998 (99999999998) and none of the excluded values",
        );
        let held = wrong.is_empty();
        record(&world, claim, &format!("{} codes, not allowed: {wrong:?}", codes.len()), held)?;
        if !held {
            failed.push(format!("{suite:?}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives the host `bytes` as a new device announcement from `from`; whether the host discarded it
/// naming `CPB_CHECK_BOOTSTRAPPING_CODE` and answered nothing.
fn host_refuses(
    world: &mut World,
    test: &str,
    group: &Group,
    from: &[u8],
    bytes: Vec<u8>,
    what: &str,
) -> Result<(), Failure> {
    let host = Participant::Device(group.host.device);
    let mark = world.mark();
    let call = world.inject(host, from, bytes)?;
    let sent = world.sent_since(host, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(host, mark).iter().map(|log| log.check).collect();
    check(
        world,
        required(
            test,
            &["F-019"],
            "format 8.2; api.md A.5",
            &format!(
                "the host discards a new device announcement {what}: CPB_STATUS_DISCARDED, the log names \
                 CPB_CHECK_BOOTSTRAPPING_CODE, and it answers nothing"
            ),
        ),
        &format!("{:?}; sent {sent}; checks logged {checks:?}", call.status),
        call.status == cpb_status::CPB_STATUS_DISCARDED
            && sent == 0
            && checks.contains(&cpb_check::CPB_CHECK_BOOTSTRAPPING_CODE),
    )
}

/// The new device announcement that `device` sends when it begins bootstrapping with `code`,
/// taken out of the network before anyone gets it.
fn announcement_with(world: &mut World, test: &str, device: usize, code: &[u8]) -> Result<Envelope, Failure> {
    let call = world.start_bootstrapping(device, code, b"new device")?;
    step_ok(world, test, "api.md 7.2", call)?;
    new_device_announcement(world)
}

/// The new device announcement in flight, taken out of the network with everything else in flight.
fn new_device_announcement(world: &mut World) -> Result<Envelope, Failure> {
    world
        .take_in_flight()
        .into_iter()
        .find(|envelope| message_kind(&envelope.bytes) == Some(NEW_DEVICE_ANNOUNCEMENT))
        .ok_or_else(|| Failure::from("the new device sent no new device announcement"))
}

/// The host answers a new device announcement only if the code is an open code of its own, the
/// binder is right, and a code that names a new device is used by that device: a device that a
/// code does not name, a code whose secret is changed and an announcement whose binder is changed
/// get no answer. The unchanged announcement of the named device gets one.
///
/// Requirement: F-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_answers_only_the_code_it_holds_for_that_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::host_answers_only_the_code_it_holds_for_that_device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
        let signature = usize::try_from(lengths.device_signature).unwrap_or(0);
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let named = new_device(&mut world, TEST, "named device", suite)?;
        let other = new_device(&mut world, TEST, "other device", suite)?;
        let named_reference = world.key_reference_of(named)?;
        let (call, issued) =
            world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, Some(&named_reference))?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        // What the host does with an announcement of such a device a captured one shows
        // (`captured_bootstrapping.rs`).
        let mark = world.mark();
        let refused = world.start_bootstrapping(other, &issued.code, b"new device")?.status;
        let sent = world.sent_since(Participant::Device(other), mark).len();
        let expected = "cpb_core_start_bootstrapping with a code that names another device returns \
                        CPB_STATUS_INVALID_ARGUMENT, and nothing is sent";
        let claim = required(TEST, &[], "format 8.1; api.md 7.2", expected);
        let held = refused == cpb_status::CPB_STATUS_INVALID_ARGUMENT && sent == 0;
        check(&world, claim, &format!("{refused:?}, {sent} messages sent"), held)?;
        let third = new_device(&mut world, TEST, "third device", suite)?;
        let (call, open_code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let mut changed_code = open_code.code;
        if let Some(byte) = changed_code.get_mut(CODE_SECRET_OFFSET) {
            *byte ^= FLIPPED_BIT;
        }
        let changed = announcement_with(&mut world, TEST, third, &changed_code)?;
        host_refuses(
            &mut world,
            TEST,
            &group,
            &changed.from_address,
            changed.bytes,
            "of a code whose secret was changed",
        )?;
        let original = announcement_with(&mut world, TEST, named, &issued.code)?;
        let mut wrong_binder = original.bytes.clone();
        let binder_last = wrong_binder.len().saturating_sub(signature.saturating_add(1));
        if let Some(byte) = wrong_binder.get_mut(binder_last) {
            *byte ^= FLIPPED_BIT;
        }
        host_refuses(
            &mut world,
            TEST,
            &group,
            &original.from_address,
            wrong_binder,
            "whose binder was changed in transit",
        )?;
        let host = Participant::Device(group.host.device);
        let mark = world.mark();
        let _ = world.inject(host, &original.from_address, original.bytes)?;
        let answered = world
            .sent_since(host, mark)
            .iter()
            .any(|envelope| message_kind(&envelope.bytes) == Some(BOOTSTRAP_HOST_ANNOUNCEMENT));
        check(
            &world,
            required(
                TEST,
                &["F-019"],
                "format 8.2, 8.3",
                "the unchanged new device announcement of the device the code names gets the host's bootstrap host \
                 announcement",
            ),
            &format!("answered: {answered}; host: {}", event_kinds(&world, host, mark)),
            answered,
        )?;
    }
    Ok(())
}

/// Two new devices bootstrap with two codes of the host: the host's answer to the first, given to
/// the second, is discarded; once the first is bootstrapped, its bootstrap device announcement
/// given to the host again is discarded, the code being closed; the second then bootstraps.
///
/// Requirement: R-042
/// Requirement: R-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn bootstrap_messages_reach_only_their_addressee() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::bootstrap_messages_reach_only_their_addressee";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let first = new_device(&mut world, TEST, "first device", suite)?;
        let second = new_device(&mut world, TEST, "second device", suite)?;
        let (call, first_code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let (call, second_code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let mark = world.mark();
        let call = world.start_bootstrapping(first, &first_code.code, b"first device")?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        settle_network(&mut world, TEST)?;
        let host = Participant::Device(group.host.device);
        let answer = last_of(&world, host, mark, BOOTSTRAP_HOST_ANNOUNCEMENT)?;
        let device_announcement = last_of(&world, Participant::Device(first), mark, BOOTSTRAP_DEVICE_ANNOUNCEMENT)?;
        if !reported_kind(&world, first, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED) {
            return Err(Failure::from(format!("{TEST}: the first device did not bootstrap to begin with")));
        }
        let call = world.start_bootstrapping(second, &second_code.code, b"second device")?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let held = world.take_in_flight();
        let claim = discard_claim(
            TEST,
            &["R-042"],
            "format 8.3",
            "a new device that began bootstrapping discards the host's bootstrap host announcement addressed to \
             another new device, of another code",
        );
        if !discards(&mut world, claim, second, &answer.from_address, answer.bytes)? {
            return Err(Failure::from(format!("{TEST}: R-042 a device took an answer meant for another")));
        }
        let claim = discard_claim(
            TEST,
            &["R-043"],
            "format 8.4",
            "the host discards a bootstrap device announcement given again after the bootstrapping of its code \
             succeeded: the code is closed",
        );
        if !discards(
            &mut world,
            claim,
            group.host.device,
            &device_announcement.from_address,
            device_announcement.bytes,
        )? {
            return Err(Failure::from(format!("{TEST}: R-043 the host took a device announcement of a closed code")));
        }
        let mark = world.mark();
        for envelope in held {
            let _ = world.inject(host, &envelope.from_address, envelope.bytes)?;
        }
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &["R-042", "R-043"],
                "format 8.2 to 8.4, 9.9",
                "the second new device then bootstraps with its own code: CPB_EVENT_BOOTSTRAPPED",
            ),
            &event_kinds(&world, Participant::Device(second), mark),
            reported_kind(&world, second, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
    }
    Ok(())
}

/// Whose packets the network loses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loses {
    PacketsOfTheHost,
    PacketsOfTheNewDevice,
}

/// A host and a new device in a bootstrapping exchange of which the network lost the packets of one.
struct LostPackets {
    world: World,
    group: Group,
    device: usize,
    code: Vec<u8>,
    /// The new device's bootstrap device announcement, which the host has taken.
    device_announcement: Envelope,
    /// The packets, in the order they were sent, not delivered.
    packets: Vec<Envelope>,
}

/// A new device bootstraps with a code of the host, and the packets of one of the two do not arrive.
fn bootstrapping_that(loses: Loses, test: &str, suite: cpb_cipher_suite) -> Result<LostPackets, Failure> {
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, "new device", suite)?;
    let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(&world, test, "api.md 7.2", call)?;
    let mark = world.mark();
    let call = world.start_bootstrapping(device, &issued.code, b"new device")?;
    step_ok(&world, test, "api.md 7.2", call)?;
    let sender_of_the_lost =
        Participant::Device(if loses == Loses::PacketsOfTheHost { group.host.device } else { device });
    let packets = deliver_holding(&mut world, |envelope| {
        envelope.from == sender_of_the_lost && message_kind(&envelope.bytes) == Some(PACKET)
    })?;
    let device_announcement = last_of(&world, Participant::Device(device), mark, BOOTSTRAP_DEVICE_ANNOUNCEMENT)?;
    Ok(LostPackets { world, group, device, code: issued.code, device_announcement, packets })
}

/// The network loses the bootstrap acknowledgement of a new device. The host, given the bootstrap device
/// announcement again, discards it, naming `CPB_CHECK_ONCE`, and sends its bootstrap packet once more;
/// the new device, which took the first one, discards it and sends its acknowledgement once more, which
/// the host takes: it holds one admission request, and the device was bootstrapped once (format 8.4, 9.9,
/// C.3).
///
/// Requirement: T-035
/// Requirement: T-053
/// Requirement: R-090
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_lost_bootstrap_acknowledgement_is_sent_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_lost_bootstrap_acknowledgement_is_sent_again";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let lost = bootstrapping_that(Loses::PacketsOfTheNewDevice, TEST, suite)?;
        let LostPackets { mut world, group, device, device_announcement, .. } = lost;
        let (host, new_device_reference) = (group.host.device, world.key_reference_of(device)?);
        let bootstrapped = state_of(&mut world, device)?.role == cpb_role::CPB_ROLE_NEW_DEVICE;
        let requests = world.admission_requests(host)?.1.len();
        if !bootstrapped || requests != 0 {
            failed.push(format!("{suite:?}: bootstrapped {bootstrapped}, requests {requests} without the packet"));
        }
        let expected = "the host discards a bootstrap device announcement it has taken: CPB_STATUS_DISCARDED, the \
                        log names CPB_CHECK_ONCE, nothing stored or reported; it sends its bootstrap packet once \
                        more, one packet to the new device, and nothing else";
        let claim = discard_claim(TEST, &["T-035", "R-090"], "format 8.4, 9.9, C.3; api.md A.5", expected);
        let again = PacketAgain { to: &new_device_reference, count: ONE_PACKET..=ONE_PACKET };
        let (address, bytes) = (device_announcement.from_address.as_slice(), device_announcement.bytes);
        let once = [cpb_check::CPB_CHECK_ONCE];
        if !discards_and_sends_again(&mut world, claim, host, (address, bytes), &once, &again)? {
            failed.push(format!("{suite:?}: {expected}"));
        }
        let packet = world.take_in_flight().into_iter().next().ok_or("the host sent no bootstrap packet again")?;
        let expected = "the new device discards another bootstrap packet of the exchange in which it took one: \
                        CPB_STATUS_DISCARDED, nothing stored or reported; it sends its bootstrap acknowledgement \
                        once more, one packet to the host, and nothing else";
        let claim = discard_claim(TEST, &["T-053", "R-090"], "format 9.9, C.3", expected);
        let again = PacketAgain { to: &group.host.reference, count: ONE_PACKET..=ONE_PACKET };
        let message = (packet.from_address.as_slice(), packet.bytes);
        if !discards_and_sends_again(&mut world, claim, device, message, &[], &again)? {
            failed.push(format!("{suite:?}: {expected}"));
        }
        let mark = world.mark();
        settle_network(&mut world, TEST)?;
        let held = reported_kind(&world, host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let requests = world.admission_requests(host)?.1.len();
        let again_bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let expected = "the host takes the acknowledgement sent again: CPB_EVENT_ADMISSION_REQUEST_HELD and one \
                        admission request; the new device reports no second CPB_EVENT_BOOTSTRAPPED";
        let observed = format!("held {held}, requests {requests}, bootstrapped again {again_bootstrapped}");
        let claim = required(TEST, &["T-035", "T-053"], "format 8.5, 9.9", expected);
        let as_expected = held && requests == 1 && !again_bootstrapped;
        if record(&world, claim, &observed, as_expected)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device has been bootstrapped: the host took its acknowledgement and announced its session to it, and the two
/// hold a pipe. The bootstrap packet that then comes again gets no acknowledgement any more, from the new device and
/// from the group member it becomes: the exchange has ended, and with it the key of that packet (format 9.3, 9.9).
///
/// Requirement: T-053
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrap_packet_after_the_session_announcement_gets_no_answer() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/codes.rs::a_bootstrap_packet_after_the_session_announcement_gets_no_answer";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (host, mark) = (Participant::Device(group.host.device), world.mark());
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"new device")?;
        let sent = world.sent_since(host, mark);
        let is_packet = |envelope: &&&Envelope| message_kind(&envelope.bytes) == Some(PACKET);
        let packet = sent.iter().find(is_packet).ok_or("the host sent no bootstrap packet")?;
        let (address, bytes) = (packet.from_address.clone(), packet.bytes.clone());
        for role in [cpb_role::CPB_ROLE_NEW_DEVICE, cpb_role::CPB_ROLE_MEMBER] {
            if role == cpb_role::CPB_ROLE_MEMBER {
                admit_held_devices(&mut world, TEST, &mut group)?;
            }
            let shown = state_of(&mut world, device)?.role;
            let expected = "a device that holds a pipe with the host that bootstrapped it discards the bootstrap packet \
                            that comes again: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
            let claim = discard_claim(TEST, &["T-053"], "format 9.3, 9.9, C.3", expected);
            if !discards(&mut world, claim, device, &address, bytes.clone())? || shown != role {
                failed.push(format!("{suite:?}, {shown:?}: {expected}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host begins a new session while a new device has not taken its bootstrap packet yet: the exchange,
/// whose keys come from the two sessions, has ended. The host discards the bootstrap device announcement
/// made for its ended session. The code stays open: the new device, on which the application begins
/// bootstrapping again with it, is bootstrapped, and the host holds one admission request (format 8.1,
/// 8.4, 10.2).
///
/// Requirement: R-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_of_the_host_ends_the_exchange_and_not_the_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_new_session_of_the_host_ends_the_exchange_and_not_the_code";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let lost = bootstrapping_that(Loses::PacketsOfTheHost, TEST, suite)?;
        let LostPackets { mut world, group, device, code, device_announcement, packets } = lost;
        if packets.is_empty() {
            return Err(Failure::from(format!("{TEST}: the host sent no bootstrap packet to begin with")));
        }
        let host = group.host.device;
        let call = world.start_session(host)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let expected = "the host discards a bootstrap device announcement addressed to a session it has ended: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-043"], "format 8.4", expected);
        let (address, bytes) = (device_announcement.from_address.as_slice(), device_announcement.bytes);
        if !discards(&mut world, claim, host, address, bytes)? {
            failed.push(format!("{suite:?}: {expected}"));
        }
        let mark = world.mark();
        let call = world.start_bootstrapping(device, &code, b"new device")?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        settle_network(&mut world, TEST)?;
        let bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let requests = world.admission_requests(host)?.1.len();
        let expected = "the code is still open after a new session of the host: the new device that begins \
                        bootstrapping with it again reports CPB_EVENT_BOOTSTRAPPED, and the host holds one admission \
                        request";
        let claim = required(TEST, &["R-043"], "format 8.1, 8.2, 9.9", expected);
        let observed = format!("bootstrapped {bootstrapped}, admission requests {requests}");
        if record(&world, claim, &observed, bootstrapped && requests == 1)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapping code ends with the bootstrapping it gave: a second new device that starts
/// bootstrapping with the code the first used gets no bootstrap host announcement, the host holds no
/// second admission request and the second device is not bootstrapped; a new exchange on the closed
/// code, not a repeat of the first one's messages (format 8.1, 8.5, 9.9).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_used_code_bootstraps_no_second_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_used_code_bootstraps_no_second_device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let first = new_device(&mut world, TEST, "first new device", suite)?;
        let code = bootstrap_with_host_code(&mut world, TEST, &group, first, b"first new device")?;
        let second = new_device(&mut world, TEST, "second new device", suite)?;
        let mark = world.mark();
        let call = world.start_bootstrapping(second, &code.code, b"second new device")?;
        step_ok(&world, TEST, "api.md 7.2, format 8.2", call)?;
        settle_network(&mut world, TEST)?;
        let host = Participant::Device(group.host.device);
        let answered = sent_kinds(&world, group.host.device, mark).contains(&BOOTSTRAP_HOST_ANNOUNCEMENT);
        let held = reported(&world, host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let bootstrapped = reported(&world, Participant::Device(second), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let observed = format!(
            "host answered with a bootstrap host announcement: {answered}; host: {}; second device: {}",
            event_kinds(&world, host, mark),
            event_kinds(&world, Participant::Device(second), mark)
        );
        let claim = required(
            TEST,
            &[],
            "format 8.1, 8.5, 9.9",
            "a host answers no new device announcement made with a code it closed when it bootstrapped another \
             device: no BootstrapHostAnnouncement, no CPB_EVENT_ADMISSION_REQUEST_HELD, and the second device \
             reports no CPB_EVENT_BOOTSTRAPPED",
        );
        if record(&world, claim, &observed, !answered && !held && !bootstrapped)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The last message of `kind` that `participant` sent since `mark`.
fn last_of(world: &World, participant: Participant, mark: usize, kind: cpb_message_kind) -> Result<Envelope, Failure> {
    world
        .sent_since(participant, mark)
        .into_iter()
        .rfind(|envelope| message_kind(&envelope.bytes) == Some(kind))
        .cloned()
        .ok_or_else(|| Failure::from(format!("no message of kind {kind:?} was sent")))
}

/// The code with which the second new device begins while the host is full.
#[derive(Clone, Copy, Debug)]
enum SecondCode {
    /// A bootstrapping code the host issued: a new device announcement, answered with a
    /// `BootstrapHostAnnouncement`.
    Issued,
    /// A short bootstrapping code of the new device, typed on the host: a short code announcement,
    /// answered with a `ShortCodeHostAnnouncement`.
    Short,
}

/// A host that holds as many admission requests as `cpb_core_limits.max_admission_requests` says
/// answers no new device announcement and no short code announcement while it holds them; once the
/// group owner approved a group state with the line of one, the announcement is answered, given again
/// or repeated by the new device (format 8.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_full_of_admission_requests_answers_no_new_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_host_full_of_admission_requests_answers_no_new_device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let codes: &[SecondCode] =
            if short_code_digits(suite) > 0 { &[SecondCode::Issued, SecondCode::Short] } else { &[SecondCode::Issued] };
        for code in codes {
            if !full_host_waits_for_the_owner(TEST, suite, *code)? {
                failed.push(format!("{suite:?}, {code:?}: the limit of admission requests was not kept"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One run of `a_host_full_of_admission_requests_answers_no_new_device`: a host that holds one
/// admission request, its limit, and a second new device that begins with `code`. Gives whether the
/// host kept the limit, after recording the result line.
fn full_host_waits_for_the_owner(test: &str, suite: cpb_cipher_suite, code: SecondCode) -> Result<bool, Failure> {
    let (announcement_kind, answer_kind) = match code {
        SecondCode::Issued => (NEW_DEVICE_ANNOUNCEMENT, BOOTSTRAP_HOST_ANNOUNCEMENT),
        SecondCode::Short => (SHORT_CODE_ANNOUNCEMENT, SHORT_CODE_HOST_ANNOUNCEMENT),
    };
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(suite);
    config.limits.max_admission_requests = ONE_ADMISSION_REQUEST;
    let mut group = hosted_group_with(&mut world, test, config)?;
    let host = group.host.device;
    let (issued, second_code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(&world, test, "api.md 7.2, format 8.1", issued)?;
    let first = new_device(&mut world, test, "first", suite)?;
    bootstrap_with_host_code(&mut world, test, &group, first, b"first")?;
    let second = new_device(&mut world, test, "second", suite)?;
    let mark = world.mark();
    match code {
        SecondCode::Issued => {
            let call = world.start_bootstrapping(second, &second_code.code, b"second")?;
            step_ok(&world, test, "api.md 7.2, format 8.2", call)?;
        }
        SecondCode::Short => {
            let (issued, digits) = world.issue_short_code(second, CPB_MIN_PBKDF_ITERATIONS)?;
            step_ok(&world, test, "api.md 7.3, format 8.6", issued)?;
            let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
            step_ok(&world, test, "api.md 7.3, format 8.6", entered)?;
            let opened = world.open_short_code_window(second, SHORT_CODE_WINDOW_SECONDS, b"second")?;
            step_ok(&world, test, "api.md 7.3, format 8.6", opened)?;
        }
    }
    settle_network(&mut world, test)?;
    let announcement = world
        .sent_since(Participant::Device(second), mark)
        .into_iter()
        .find(|envelope| message_kind(&envelope.bytes) == Some(announcement_kind))
        .cloned()
        .ok_or_else(|| Failure::from(format!("the second new device sent no {announcement_kind:?}")))?;
    let answered_when_full = sent_kinds(&world, host, mark).contains(&answer_kind);
    let held_when_full =
        reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
    let mark = world.mark();
    admit_held_devices(&mut world, test, &mut group)?;
    let _ = world.deliver_to(&announcement, Participant::Device(host))?;
    settle_network(&mut world, test)?;
    let answered_after = sent_kinds(&world, host, mark).contains(&answer_kind);
    let expected = format!(
        "a host whose cpb_core_limits.max_admission_requests is {ONE_ADMISSION_REQUEST} and that holds one admission \
         request sends no {answer_kind:?} for a second new device's {announcement_kind:?} and holds no second \
         request; once a group state admits the first, it answers the same announcement"
    );
    let claim = required(test, &[], "format 8.5; api.md cpb_core_limits", &expected);
    let held = !answered_when_full && !held_when_full && answered_after;
    let observed = format!(
        "{suite:?}, {code:?}: answered while full {answered_when_full}, a second request held {held_when_full}; \
         answered after the first was admitted {answered_after}"
    );
    record(&world, claim, &observed, held)?;
    Ok(held)
}

/// A host that holds as many admission requests as it can, and on which a person typed the short code of another
/// new device, is given the first `ShortCodeAnnouncement` of that device: it discards the message naming
/// `CPB_CHECK_CAPACITY` and sends nothing (format 8.5, 8.6).
///
/// Requirement: T-036
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_host_discards_a_short_code_announcement_for_want_of_room() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/codes.rs::a_full_host_discards_a_short_code_announcement_for_want_of_room";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(suite);
        config.limits.max_admission_requests = ONE_ADMISSION_REQUEST;
        let group = hosted_group_with(&mut world, TEST, config)?;
        let host = group.host.device;
        let first = new_device(&mut world, TEST, "first", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, first, b"first")?;
        let second = new_device(&mut world, TEST, "second", suite)?;
        let (issued, digits) = world.issue_short_code(second, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", issued)?;
        let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", entered)?;
        let opened = world.open_short_code_window(second, SHORT_CODE_WINDOW_SECONDS, b"second")?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", opened)?;
        let announcement = first_of_kind(world.take_in_flight(), SHORT_CODE_ANNOUNCEMENT)
            .ok_or("the second new device sent no ShortCodeAnnouncement")?;
        let claim = discard_claim(
            TEST,
            &["T-036"],
            "format 8.5, 8.6, C.3; api.md 9.2, A.6",
            "a host that holds as many admission requests as cpb_core_limits.max_admission_requests says discards a \
             ShortCodeAnnouncement made with a short code typed on it: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_CAPACITY, nothing sent, stored or reported",
        );
        let check = cpb_check::CPB_CHECK_CAPACITY;
        if !discards_naming(&mut world, claim, host, &announcement.from_address, announcement.bytes, check)? {
            failed.push(format!("{suite:?}: the announcement was not discarded for want of room"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Which kind of bootstrapping code a new device begins with (format 8.1).
#[derive(Clone, Copy, Debug)]
enum CodeKind {
    /// `BootstrappingCode`, issued by the host.
    Unnamed,
    /// `BootstrappingCodeNamedDevice`, issued by the host.
    NamedDevice,
    /// `BootstrappingCodeFromDevice`, issued by the new device itself.
    FromDevice,
}

const CODE_KINDS: [CodeKind; 3] = [CodeKind::Unnamed, CodeKind::NamedDevice, CodeKind::FromDevice];

/// The tails of a bootstrapping code: the shortest, the longest that a device has to take (format 3.3), and one
/// byte more.
const CODE_TAILS: [usize; 3] = [1, MAX_TAIL_LENGTH, MAX_TAIL_LENGTH + 1];

/// `code` as the next minor version could make it: with a tail of `length` bytes, which the receiver skips
/// (format 3.3).
fn code_of_a_later_minor_version(code: &[u8], length: usize) -> Result<Vec<u8>, Failure> {
    let mut later = code.to_vec();
    later.resize(later.len().saturating_add(length), TAIL_BYTE);
    let after_header = later.len().checked_sub(LENGTH_FIELD.end).ok_or("the code has no header")?;
    let length = u32::try_from(after_header).map_err(|_| "the code is longer than a header can say")?;
    later.get_mut(LENGTH_FIELD).ok_or("the code has no header")?.copy_from_slice(&length.to_be_bytes());
    let minor_version = later.get_mut(MINOR_VERSION_OFFSET).ok_or("the code has no header")?;
    *minor_version = minor_version.checked_add(1).ok_or("there is no later minor version")?;
    Ok(later)
}

/// A new device is given a bootstrapping code of a later minor version, longer than its own version makes it.
/// With a tail of up to `max_tail_length` bytes `cpb_core_start_bootstrapping` returns `CPB_STATUS_OK`, also with
/// the longest display name (format 3.3). With a longer tail it may have no room: it then returns
/// `CPB_STATUS_CAPACITY` and changes nothing.
///
/// Requirement: T-111
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_code_of_a_later_minor_version_is_taken_or_has_no_room() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_code_of_a_later_minor_version_is_taken_or_has_no_room";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, kind) in suites.into_iter().flat_map(|suite| CODE_KINDS.map(|kind| (suite, kind))) {
        for (tail, name_length) in CODE_TAILS
            .into_iter()
            .flat_map(|tail| [SHORTEST_DISPLAY_NAME, LONGEST_DISPLAY_NAME].map(|name_length| (tail, name_length)))
        {
            let mut world = World::new(SEED);
            let host = hosted_group(&mut world, TEST, suite)?.host.device;
            let device = new_device(&mut world, TEST, "new device", suite)?;
            let (call, code) = match kind {
                CodeKind::Unnamed => {
                    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
                    (call, issued.code)
                }
                CodeKind::NamedDevice => {
                    let named = world.key_reference_of(device)?;
                    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, Some(&named))?;
                    (call, issued.code)
                }
                CodeKind::FromDevice => world.issue_device_bootstrapping_code(device)?,
            };
            step_ok(&world, TEST, "api.md 7.2", call)?;
            let later = code_of_a_later_minor_version(&code, tail)?;
            let before = snapshot(&mut world, device)?;
            let mark = world.mark();
            let status = world.start_bootstrapping(device, &later, &vec![NAME_BYTE; name_length])?.status;
            let announced = sent_kinds(&world, device, mark).contains(&NEW_DEVICE_ANNOUNCEMENT);
            let same = snapshot(&mut world, device)? == before
                && world.sent_since(Participant::Device(device), mark).is_empty();
            let taken = status == cpb_status::CPB_STATUS_OK && announced;
            let no_room = status == cpb_status::CPB_STATUS_CAPACITY && same && tail > MAX_TAIL_LENGTH;
            let expected = "cpb_core_start_bootstrapping with a bootstrapping code of a later minor version returns \
                            CPB_STATUS_OK and the new device sends a NewDeviceAnnouncement; only with a tail of more \
                            than 256 bytes it may return CPB_STATUS_CAPACITY instead and change and send nothing";
            let observed = format!(
                "{suite:?}, {kind:?}, a tail of {tail} bytes, a display name of {name_length} bytes: {status:?}, announced {announced}, \
                 unchanged {same}"
            );
            let claim = required(TEST, &["T-111"], "format 3.3, 8.1, 8.2; api.md 7.2, A.4", expected);
            if record(&world, claim, &observed, taken || no_room)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Which side issued a bootstrapping code: the announcement made with it names the group under its signature, or
/// does not (format 8.2).
#[derive(Clone, Copy, Debug)]
enum IssuedBy {
    /// The host.
    TheHost,
    /// The new device, whose code the host accepts.
    TheNewDevice,
}

const BOTH_SIDES: [IssuedBy; 2] = [IssuedBy::TheHost, IssuedBy::TheNewDevice];

/// A host that has answered the announcement of a new device.
struct Answered {
    world: World,
    pair: Pair,
    /// The `NewDeviceAnnouncement`.
    announcement: Envelope,
    /// The `BootstrapHostAnnouncement`, which nobody was given yet.
    answer: Envelope,
}

fn answered_announcement(test: &str, suite: cpb_cipher_suite, issued_by: IssuedBy) -> Result<Answered, Failure> {
    let mut world = World::new(SEED);
    let host = hosted_group(&mut world, test, suite)?.host.device;
    let device = new_device(&mut world, test, "new device", suite)?;
    let code = match issued_by {
        IssuedBy::TheHost => {
            let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            issued.code
        }
        IssuedBy::TheNewDevice => {
            let (call, code) = world.issue_device_bootstrapping_code(device)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            code
        }
    };
    let call = world.start_bootstrapping(device, &code, b"new device")?;
    step_ok(&world, test, "api.md 7.2", call)?;
    let announcement = first_of_kind(relay(&mut world, device, host)?, NEW_DEVICE_ANNOUNCEMENT)
        .ok_or("the new device sent no NewDeviceAnnouncement")?;
    let answer = first_of_kind(world.take_in_flight(), BOOTSTRAP_HOST_ANNOUNCEMENT)
        .ok_or("the host did not answer the NewDeviceAnnouncement")?;
    Ok(Answered { world, pair: Pair { host, device }, announcement, answer })
}

/// The host has answered the `NewDeviceAnnouncement` of a new device, whose answer is lost on the way, and is given
/// the same announcement again, byte for byte. The code is still open and the binder right, so the host answers
/// it: the row of C.3 asks for no more, and the code closes only at its time or once the bootstrapping succeeds
/// (format 8.1, 8.2). With that answer the exchange ends with the new device bootstrapped.
///
/// Requirement: T-034
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_a_repeated_new_device_announcement() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/codes.rs::a_host_answers_a_repeated_new_device_announcement";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, issued_by) in suites.into_iter().flat_map(|suite| BOTH_SIDES.map(|side| (suite, side))) {
        let Answered { mut world, pair, announcement, answer } = answered_announcement(TEST, suite, issued_by)?;
        let claim = required(
            TEST,
            &["T-034"],
            "format C.3, 8.1, 8.2; api.md 4.1",
            "a host that is given again a NewDeviceAnnouncement it has answered, while its code is open, answers it \
             with one BootstrapHostAnnouncement, with which the new device is bootstrapped",
        );
        let run = format!("{suite:?}, code issued by {issued_by:?}");
        failed.extend(answers_an_exact_repeat(&mut world, claim, &run, pair, announcement, &answer)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host has answered the `NewDeviceAnnouncement` of a new device and awaits its next message. It is given the
/// announcement again with one bit changed, in the signature, in `minor_version` or in a field, from the address of
/// the device and from one it has not heard: it discards each, though it took the announcement before, since the
/// signature does not verify (format 3.5, 8.2). It sends nothing and shows the same state, and the exchange then
/// goes on to its end.
///
/// Requirement: T-034
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_discards_a_changed_repeat_of_a_new_device_announcement() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/codes.rs::a_host_discards_a_changed_repeat_of_a_new_device_announcement";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, issued_by) in suites.into_iter().flat_map(|suite| BOTH_SIDES.map(|side| (suite, side))) {
        let Answered { mut world, pair, announcement, answer } = answered_announcement(TEST, suite, issued_by)?;
        let run = format!("{suite:?}, code issued by {issued_by:?}");
        let _ = world.inject(Participant::Device(pair.device), &answer.from_address, answer.bytes)?;
        let awaited = first_of_kind(world.take_in_flight(), BOOTSTRAP_DEVICE_ANNOUNCEMENT)
            .ok_or("the new device sent no BootstrapDeviceAnnouncement")?;
        let hash = suite_lengths(suite).and_then(|lengths| usize::try_from(lengths.hash).ok()).unwrap_or(0);
        let behind = [("boot_count", FOUR_BYTES), ("code_number", hash), ("binder", hash)];
        let places = changed_places(suite, announcement.bytes.len(), &behind)
            .ok_or("the announcement is shorter than its fields")?;
        let claim = required(
            TEST,
            &["T-034"],
            "format C.3, 3.5, 8.2; api.md 4.1",
            "a host discards a NewDeviceAnnouncement whose signature does not verify, also one of a device it has \
             answered: CPB_STATUS_DISCARDED, no message, no write, no event and the same state snapshot",
        );
        failed.extend(discards_changed_repeats(&mut world, claim, &run, pair.host, &announcement, &places)?);
        let claim = required(
            TEST,
            &["T-034"],
            "format C.3, 3.5, 8.2, 8.4",
            "after the changed announcements the host discarded, it takes the BootstrapDeviceAnnouncement it awaits, \
             and the new device is bootstrapped",
        );
        failed.extend(ends_bootstrapped(&mut world, claim, &run, pair, awaited)?);
    }
    fail_if_any(TEST, SEED, &failed)
}
