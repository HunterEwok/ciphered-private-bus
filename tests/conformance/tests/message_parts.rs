// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A message given to `cpb_core_receive` in parts (api.md 2.6, 4.1): a part with offset 0 begins a
//! new message and drops the one not yet whole; a part out of order (another offset, another length
//! of the whole, another transport address) or one beyond the length of the whole gives
//! `CPB_STATUS_INVALID_ARGUMENT` and changes nothing, so the message not yet whole goes on. A new
//! device, which holds no group, discards every message once it is whole, which shows that the
//! parts made a whole message; a group member takes the group state update packet of its host
//! given in parts, which shows that no byte of it was lost.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{begin_member_sessions, group_with_members, reported, settle_network, step_ok};
use cpb_conformance::manage::{Change, approve_in_flight};
use cpb_conformance::observe::{held_group_state_update, suite_lengths};
use cpb_conformance::states::{DeviceState, message_kind, reach, snapshot};
use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::device::Call;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5041_5254_5331;
/// The address the parts come from.
const SENDER_ADDRESS: &[u8] = b"sender";
/// Another transport address.
const OTHER_ADDRESS: &[u8] = b"other";
/// The bytes of the first part: fewer than the three bytes every message begins with (format 3.6),
/// so that no receiver can judge the message by them.
const FIRST_PART_LENGTH: usize = 2;
/// The shortest message this test splits: the first part, a byte skipped and a last part.
const SHORTEST_MESSAGE: usize = FIRST_PART_LENGTH + 2;
/// The bytes of a part of one byte.
const ONE_BYTE_PART: usize = 1;
/// The parts a message comes in when it is split into thirds.
const THREE_PARTS: usize = 3;
/// The bytes of a part of a message longer than the memory of a core.
const LONG_MESSAGE_PART: usize = 0x4000;
/// The bytes of the tail of a later minor version, which no receiver reads (format 3.3).
const TAIL_BYTE: u8 = 0;
/// Where `minor_version` is in a message header (format 3.6).
const MINOR_VERSION_BYTE: usize = 1;
/// A minor version later than any library this suite checks knows (format 3.3).
const LATER_MINOR_VERSION: u8 = u8::MAX;
/// Where `length` is in a message header (format 3.6: `uint32 length` after three bytes).
const LENGTH_AT: std::ops::Range<usize> = 3..7;
/// The offset at which every message begins.
const START: u64 = 0;
/// One byte, for an offset or a length one off.
const ONE_BYTE: u64 = 1;
/// The mark before everything of a run.
const WHOLE_RUN: usize = 0;
/// The group members of the group in which a member is given a message in parts.
const ONE_MEMBER: usize = 1;
/// The display name of the group in the next group state.
const NEW_GROUP_NAME: &[u8] = b"group taken in parts";

/// A message a receiver discards, from the vectors of `life_cycle_suite()`.
fn discarded_message() -> Result<Vec<u8>, Failure> {
    vectors::load(life_cycle_suite())?
        .into_iter()
        .find(|vector| {
            vector.read_as == ReadAs::Message
                && matches!(vector.outcome, VectorOutcome::Discard { .. })
                && vector.bytes.len() >= SHORTEST_MESSAGE
        })
        .map(|vector| vector.bytes)
        .ok_or_else(|| Failure::from("the vectors hold no message a receiver discards"))
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// Parts out of order and beyond the whole are refused without changing the message not yet whole,
/// which the right next part then completes; a part with offset 0 begins the message again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn parts_out_of_order_change_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/message_parts.rs::parts_out_of_order_change_nothing";
    let mut world = World::new(SEED);
    let device = world.add_device("new device", DeviceConfig::new(life_cycle_suite()));
    let call = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let message = discarded_message()?;
    let whole = length_of(&message);
    let (first_bytes, rest) = message.split_at(FIRST_PART_LENGTH);
    let after_head = length_of(first_bytes);
    let now = world.now;
    let core = world.devices.get_mut(device).ok_or("no such device")?;

    let first = core.receive_part(now, SENDER_ADDRESS, whole, START, first_bytes)?;
    let skipped = core.receive_part(now, SENDER_ADDRESS, whole, after_head + ONE_BYTE, rest)?;
    let other_whole = core.receive_part(now, SENDER_ADDRESS, whole + ONE_BYTE, after_head, rest)?;
    let other_address = core.receive_part(now, OTHER_ADDRESS, whole, after_head, rest)?;
    let mut too_long = rest.to_vec();
    too_long.push(0);
    let beyond = core.receive_part(now, SENDER_ADDRESS, whole, after_head, &too_long)?;
    let last = core.receive_part(now, SENDER_ADDRESS, whole, after_head, rest)?;
    let refused = [&skipped, &other_whole, &other_address, &beyond];
    let names = |calls: &[&Call]| calls.iter().map(|call| format!("{:?}", call.status)).collect::<Vec<_>>().join(", ");
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.6, 4.1",
        expected: "the first part returns CPB_STATUS_OK; a part at another offset, with another length of the whole, \
                   from another transport address, or beyond the length of the whole returns \
                   CPB_STATUS_INVALID_ARGUMENT; the right last part then completes the message, which the new \
                   device discards: CPB_STATUS_DISCARDED",
        strength: Strength::Required,
    };
    let observed = format!(
        "first {:?}; another offset, another whole, another address, beyond the whole: {}; last {:?}",
        first.status,
        names(&refused),
        last.status
    );
    let held = first.is_ok()
        && refused.iter().all(|call| call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT)
        && last.status == cpb_status::CPB_STATUS_DISCARDED;
    check(&world, claim, &observed, held)?;

    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let abandoned = core.receive_part(now, SENDER_ADDRESS, whole, START, first_bytes)?;
    let again = core.receive_part(now, OTHER_ADDRESS, whole, START, first_bytes)?;
    let continued_old = core.receive_part(now, SENDER_ADDRESS, whole, after_head, rest)?;
    let completed = core.receive_part(now, OTHER_ADDRESS, whole, after_head, rest)?;
    let claim = Claim {
        expected: "a part with offset 0 begins a new message and drops the one not yet whole: after it, the next \
                   part of the dropped message returns CPB_STATUS_INVALID_ARGUMENT and the new message completes \
                   with CPB_STATUS_DISCARDED",
        ..claim
    };
    let observed = format!(
        "first part {:?}; new first part from another address {:?}; next part of the dropped message {:?}; last \
         part of the new one {:?}",
        abandoned.status, again.status, continued_old.status, completed.status
    );
    let held = abandoned.is_ok()
        && again.is_ok()
        && continued_old.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT
        && completed.status == cpb_status::CPB_STATUS_DISCARDED;
    check(&world, claim, &observed, held)
}

/// A message in three parts and more is taken as one in two; a part that begins inside what the
/// core has already, or that continues a message when none is in progress, changes nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_message_comes_in_any_number_of_parts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/message_parts.rs::a_message_comes_in_any_number_of_parts";
    let mut world = World::new(SEED);
    let device = world.add_device("new device", DeviceConfig::new(life_cycle_suite()));
    let call = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let message = discarded_message()?;
    let whole = length_of(&message);
    let now = world.now;
    let invalid = cpb_status::CPB_STATUS_INVALID_ARGUMENT;
    for part_length in [ONE_BYTE_PART, FIRST_PART_LENGTH, message.len().div_ceil(THREE_PARTS)] {
        let first_offset = length_of(message.get(..part_length).unwrap_or_default());
        let rest = message.get(part_length..).unwrap_or_default();
        let core = world.devices.get_mut(device).ok_or("no such device")?;
        let before_any = core.receive_part(now, SENDER_ADDRESS, whole, first_offset, rest)?;
        let mut offset = START;
        let mut statuses = Vec::new();
        let mut overlaps = Vec::new();
        for part in message.chunks(part_length) {
            // From the third part on, the last byte of the part before is given once more.
            if offset > first_offset {
                let overlap = core.receive_part(now, SENDER_ADDRESS, whole, offset - ONE_BYTE, part)?;
                overlaps.push(overlap.status);
            }
            statuses.push(core.receive_part(now, SENDER_ADDRESS, whole, offset, part)?.status);
            offset += length_of(part);
        }
        let last = statuses.pop();
        let after = core.receive_part(now, SENDER_ADDRESS, whole, first_offset, rest)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 2.6, 4.1",
            expected: "a part with an offset above 0 returns CPB_STATUS_INVALID_ARGUMENT before a message is begun \
                       and after it is whole; every part in order but the last returns CPB_STATUS_OK, whatever their \
                       number; a part that begins one byte before the next one due returns \
                       CPB_STATUS_INVALID_ARGUMENT and changes nothing; the last part completes the message, which \
                       the new device discards: CPB_STATUS_DISCARDED",
            strength: Strength::Required,
        };
        let not_taken = statuses.iter().filter(|status| **status != cpb_status::CPB_STATUS_OK).count();
        let not_refused = overlaps.iter().filter(|status| **status != invalid).count();
        let observed = format!(
            "parts of {part_length} bytes: before any {:?}; {} parts before the last, not CPB_STATUS_OK {not_taken}; \
             {} parts begun one byte early, not refused {not_refused}; last {last:?}; after the whole {:?}",
            before_any.status,
            statuses.len(),
            overlaps.len(),
            after.status
        );
        let held = before_any.status == invalid
            && statuses.len() >= THREE_PARTS - 1
            && not_taken == 0
            && not_refused == 0
            && last == Some(cpb_status::CPB_STATUS_DISCARDED)
            && after.status == invalid;
        check(&world, claim, &observed, held)?;
    }
    Ok(())
}

/// A session announcement as a later minor version could send it, with a tail
/// before its signature that makes it one byte longer than `size` (format 3.3): a tail alone makes
/// no message malformed, so that only its length speaks against it.
fn announcement_longer_than(announcement: &[u8], signature: usize, size: usize) -> Result<Vec<u8>, Failure> {
    let signed = announcement.len().checked_sub(signature).ok_or("the announcement is shorter than its signature")?;
    let (fields, signature_bytes) = announcement.split_at(signed);
    let mut message = fields.to_vec();
    message.resize(size.saturating_add(1).max(announcement.len()).saturating_sub(signature), TAIL_BYTE);
    message.extend_from_slice(signature_bytes);
    let after_header = message.len().checked_sub(LENGTH_AT.end).ok_or("the announcement has no header")?;
    let length = u32::try_from(after_header).map_err(|_| "the message is longer than a header can say")?;
    *message.get_mut(MINOR_VERSION_BYTE).ok_or("the announcement has no header")? = LATER_MINOR_VERSION;
    message.get_mut(LENGTH_AT).ok_or("the announcement has no header")?.copy_from_slice(&length.to_be_bytes());
    Ok(message)
}

/// A message longer than all the memory of the core is given in parts: each part but the last is
/// taken, and at the last one the message is discarded with `CPB_CHECK_CAPACITY`; it changes
/// nothing, and the group member then takes the announcement of the host as it was.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_message_too_long_to_hold_is_discarded_at_its_last_part() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/message_parts.rs::a_message_too_long_to_hold_is_discarded_at_its_last_part";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let member = group.members.first().cloned().ok_or("the group has no group member")?;
    let (receiver, sender) = (Participant::Device(member.device), Participant::Device(group.host.device));
    world.isolated.push(sender);
    let mark = world.mark();
    let call = world.start_session(group.host.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let announcement = world
        .sent_since(sender, mark)
        .into_iter()
        .find(|sent| message_kind(&sent.bytes) == Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
        .cloned()
        .ok_or("the host announced no session")?;
    let signature = usize::try_from(suite_lengths(suite).ok_or("the suite has no lengths")?.device_signature)
        .map_err(|_| "a signature is longer than the memory of this machine")?;
    let size = world.devices.get(member.device).ok_or("no such device")?.memory_size()?;
    let message = announcement_longer_than(&announcement.bytes, signature, size)?;
    let whole = length_of(&message);
    let before = snapshot(&mut world, member.device)?;
    let mark = world.mark();
    let now = world.now;
    let core = world.devices.get_mut(member.device).ok_or("no such device")?;
    let mut offset = START;
    let mut statuses = Vec::new();
    for part in message.chunks(LONG_MESSAGE_PART) {
        statuses.push(core.receive_part(now, &announcement.from_address, whole, offset, part)?.status);
        offset += length_of(part);
    }
    let last = statuses.pop();
    world.settle(receiver)?;
    let capacity = world.logs_since(receiver, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY);
    let unchanged = snapshot(&mut world, member.device)? == before && world.sent_since(receiver, mark).is_empty();
    let mark = world.mark();
    let taken = world.inject(receiver, &announcement.from_address, announcement.bytes.clone())?;
    // The host has already answered the session it holds of the group member: that answer is in flight.
    settle_network(&mut world, TEST)?;
    let session = reported(&world, receiver, mark, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 3.3; api.md 2.6, 4.1, A.5",
        expected: "a session announcement with a tail of a later minor version, one byte longer than the memory of \
                   the core, given in parts: every part but the last returns CPB_STATUS_OK, the last \
                   CPB_STATUS_DISCARDED with a log record that names CPB_CHECK_CAPACITY; the group member sends nothing \
                   and its snapshot and records stay as they were; the announcement as the host sent it is then taken: CPB_EVENT_PEER_SESSION_STARTED",
        strength: Strength::Required,
    };
    let not_taken = statuses.iter().filter(|status| **status != cpb_status::CPB_STATUS_OK).count();
    let observed = format!(
        "{} bytes for a core of {size}; {} parts before the last, not CPB_STATUS_OK {not_taken}; last {last:?}; \
         CPB_CHECK_CAPACITY logged {capacity}; unchanged {unchanged}; the announcement itself {taken:?}, new session \
         {session}",
        message.len(),
        statuses.len()
    );
    let held = not_taken == 0 && last == Some(cpb_status::CPB_STATUS_DISCARDED) && capacity && unchanged && session;
    check(&world, claim, &observed, held)
}

/// A device that has stopped is given a message in parts, a short one and one longer than its memory. It takes no
/// step for either (api.md 3.3): the last part says that the message is not taken, as `CPB_STATUS_DISCARDED` or
/// `CPB_STATUS_STOPPED`, no part is called out of order, and nothing changes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_stopped_device_takes_no_message_in_parts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/message_parts.rs::a_stopped_device_takes_no_message_in_parts";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let subject = reach(&mut world, TEST, DeviceState::Stopped, suite)?;
    let participant = Participant::Device(subject.device);
    let short = discarded_message()?;
    let announcement = world
        .sent_since(Participant::Device(subject.group.host.device), WHOLE_RUN)
        .into_iter()
        .find(|sent| message_kind(&sent.bytes) == Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
        .map(|sent| sent.bytes.clone())
        .ok_or("the host announced no session")?;
    let signature = usize::try_from(suite_lengths(suite).ok_or("the suite has no lengths")?.device_signature)
        .map_err(|_| "a signature is longer than the memory of this machine")?;
    let size = world.devices.get(subject.device).ok_or("no such device")?.memory_size()?;
    let long = announcement_longer_than(&announcement, signature, size)?;
    let [ok, discarded, stopped] =
        [cpb_status::CPB_STATUS_OK, cpb_status::CPB_STATUS_DISCARDED, cpb_status::CPB_STATUS_STOPPED];
    for (message, part_length) in [(short, FIRST_PART_LENGTH), (long, LONG_MESSAGE_PART)] {
        let before = snapshot(&mut world, subject.device)?;
        let mark = world.mark();
        let now = world.now;
        let core = world.devices.get_mut(subject.device).ok_or("no such device")?;
        let mut offset = START;
        let mut statuses = Vec::new();
        for part in message.chunks(part_length) {
            statuses.push(core.receive_part(now, SENDER_ADDRESS, length_of(&message), offset, part)?.status);
            offset += length_of(part);
        }
        let last = statuses.pop();
        world.settle(participant)?;
        let unexpected: Vec<_> = statuses.iter().filter(|status| ![ok, stopped].contains(status)).collect();
        let is_unchanged = snapshot(&mut world, subject.device)? == before
            && world.sent_since(participant, mark).is_empty()
            && world.events_since(participant, mark).is_empty();
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 2.6, 3.3, 4.1; cpb_core_receive",
            expected: "a device that has stopped is given a message in parts: each part but the last returns \
                       CPB_STATUS_OK or CPB_STATUS_STOPPED, the last CPB_STATUS_DISCARDED or CPB_STATUS_STOPPED; it \
                       sends and reports nothing, and its snapshot and records stay as they were",
            strength: Strength::Required,
        };
        let observed = format!(
            "{} bytes; {} parts before the last, with another status {unexpected:?}; last {last:?}; unchanged \
             {is_unchanged}",
            message.len(),
            statuses.len()
        );
        let is_refused = last.is_some_and(|status| [discarded, stopped].contains(&status));
        check(&world, claim, &observed, unexpected.is_empty() && is_refused && is_unchanged)?;
    }
    Ok(())
}

/// How the group member is given the packet of its host in parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Feeding {
    /// The first part, then parts the core refuses, then the right last part.
    AfterRefusedParts,
    /// The first part of another message, then the packet from its first part on, which drops it.
    ReplacingAStartedMessage,
}

/// A group member is given the group state update packet of its host in parts, as `feeding` says:
/// the parts it refuses, or the message they began, take nothing of the packet, which the group
/// member takes whole: its last part returns `CPB_STATUS_OK` and the group member reports
/// `CPB_EVENT_GROUP_STATE_ACCEPTED`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_member_takes_a_packet_given_in_parts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/message_parts.rs::a_group_member_takes_a_packet_given_in_parts";
    for feeding in [Feeding::AfterRefusedParts, Feeding::ReplacingAStartedMessage] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no group member")?;
        let participant = Participant::Device(member.device);
        approve_in_flight(&mut world, TEST, &group, &[Change::GroupName(NEW_GROUP_NAME)])?;
        let update = held_group_state_update(&mut world, group.host.device, &member)?;
        let from = update.from_address.as_slice();
        let message = update.bytes.as_slice();
        if message.len() < SHORTEST_MESSAGE {
            return Err(Failure::from("the packet of the host is shorter than the test splits"));
        }
        let whole = length_of(message);
        let (first_bytes, rest) = message.split_at(FIRST_PART_LENGTH);
        let after_head = length_of(first_bytes);
        let other = discarded_message()?;
        let now = world.now;
        let before = world.mark();
        let core = world.devices.get_mut(member.device).ok_or("no such device")?;
        let mut calls: Vec<(&str, Call)> = Vec::new();
        match feeding {
            Feeding::AfterRefusedParts => {
                calls.push(("first part", core.receive_part(now, from, whole, START, first_bytes)?));
                calls.push(("another offset", core.receive_part(now, from, whole, after_head + ONE_BYTE, rest)?));
                calls.push(("another whole", core.receive_part(now, from, whole + ONE_BYTE, after_head, rest)?));
                calls.push(("another address", core.receive_part(now, OTHER_ADDRESS, whole, after_head, rest)?));
            }
            Feeding::ReplacingAStartedMessage => {
                let (other_first, _) = other.split_at(FIRST_PART_LENGTH);
                calls.push((
                    "first part of another message",
                    core.receive_part(now, OTHER_ADDRESS, length_of(&other), START, other_first)?,
                ));
                calls.push(("first part", core.receive_part(now, from, whole, START, first_bytes)?));
            }
        }
        let last = core.receive_part(now, from, whole, after_head, rest)?;
        world.settle(participant)?;
        let accepted = reported(&world, participant, before, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let refused_as_expected = calls.iter().all(|(what, call)| {
            if what.starts_with("another") {
                call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT
            } else {
                call.is_ok()
            }
        });
        let expected = match feeding {
            Feeding::AfterRefusedParts => {
                "the first part of the packet returns CPB_STATUS_OK; a part at another offset, with another length of \
                 the whole or from another transport address returns CPB_STATUS_INVALID_ARGUMENT; the right last \
                 part returns CPB_STATUS_OK and the group member reports CPB_EVENT_GROUP_STATE_ACCEPTED"
            }
            Feeding::ReplacingAStartedMessage => {
                "the first part of another message and then the first part of the packet return CPB_STATUS_OK; the \
                 last part of the packet returns CPB_STATUS_OK and the group member reports \
                 CPB_EVENT_GROUP_STATE_ACCEPTED"
            }
        };
        let claim =
            Claim { test: TEST, requirements: &[], section: "api.md 2.6, 4.1", expected, strength: Strength::Required };
        let described: Vec<String> = calls.iter().map(|(what, call)| format!("{what} {:?}", call.status)).collect();
        let observed =
            format!("{}; last part {:?}; group state accepted: {accepted}", described.join(", "), last.status);
        check(&world, claim, &observed, refused_as_expected && last.is_ok() && accepted)?;
    }
    Ok(())
}
