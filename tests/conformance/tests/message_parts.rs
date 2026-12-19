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

use cpb_conformance::catalog::rename_group;
use cpb_conformance::group::{Member, begin_member_sessions, group_with_members, reported, step_ok};
use cpb_conformance::states::message_kind;
use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::device::Call;
use cpb_simulator::interface::Destination;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_status};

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
/// The offset at which every message begins.
const START: u64 = 0;
/// One byte, for an offset or a length one off.
const ONE_BYTE: u64 = 1;
/// The group members of the group in which a member is given a message in parts.
const ONE_MEMBER: usize = 1;
/// The display name the tool gives the group in the next group state.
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

/// How the group member is given the packet of its host in parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Feeding {
    /// The first part, then parts the core refuses, then the right last part.
    AfterRefusedParts,
    /// The first part of another message, then the packet from its first part on, which drops it.
    ReplacingAStartedMessage,
}

/// The packets the host sent since `mark` to `member`, which was out of reach of the network.
fn packets_for(world: &World, host: usize, mark: usize, member: &Member) -> Vec<Envelope> {
    world
        .sent_since(Participant::Device(host), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == member.reference)
        })
        .cloned()
        .collect()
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
        world.isolated.push(participant);
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let mut packets = packets_for(&world, group.host.device, mark, &member);
        let last_packet = packets.pop().ok_or("the host sent the group member no packet")?;
        for envelope in packets {
            let _ = world.inject(participant, &envelope.from_address, envelope.bytes)?;
        }
        let from = last_packet.from_address.as_slice();
        let message = last_packet.bytes.as_slice();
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
