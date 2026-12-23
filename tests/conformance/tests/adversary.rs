// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The attacker of the goals controls the network: it repeats what it saw, in any order, to any device.
//! A group lives a while: sessions, transfers both ways, a next group state; then every message the
//! network carried is given again to every device of the group, in an order the seed chooses. No
//! device takes anything from them: none accepts a packet, opens a transfer, takes a group state or
//! an epoch, or stops, and its state and records stay as they were. It may answer, as a device
//! answers an older announcement with the one it holds. A message assembled from two it saw is
//! discarded.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::rename_group;
use cpb_conformance::group::{
    Member, begin_member_sessions, event_kinds, group_with_members, reported, settle_network, step_ok,
};
use cpb_conformance::observe::{require_suites, required, sent_by_device, supported_suites};
use cpb_conformance::states::{Snapshot, discard_claim, discards, message_kind, snapshot};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::Destination;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind};

const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;

/// The seed of every run in this file.
const SEED: u64 = 0x4144_5645_5253_4152;
/// The application protocol of the transfers.
const PROTOCOL: u16 = 11;
/// One data packet per transfer.
const TRANSFER_LENGTH: u32 = 1;
const PAYLOAD: &[u8] = b"seen once";
/// The display names of the group in its next group state.
const RENAMED: &[u8] = b"renamed by the owner";

/// The events by which a device takes something: none may follow a message it was given before.
const TAKING_EVENTS: [cpb_event_kind; 7] = [
    cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED,
    cpb_event_kind::CPB_EVENT_TRANSFER_OPENED,
    cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
    cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
    cpb_event_kind::CPB_EVENT_BOOTSTRAPPED,
    cpb_event_kind::CPB_EVENT_STOPPED,
    cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED,
];

fn send_transfer(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<(), Failure> {
    let (call, transfer) = world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, PROTOCOL)?;
    step_ok(world, test, "api.md 6", call)?;
    let call = world.send_data(sender.device, &receiver.reference, transfer, TRANSFER_LENGTH, true, PAYLOAD)?;
    step_ok(world, test, "api.md 6", call)?;
    settle_network(world, test)
}

/// `items` in an order the world's seed chooses (Fisher and Yates).
fn shuffled<T>(world: &mut World, mut items: Vec<T>) -> Vec<T> {
    for last in (1..items.len()).rev() {
        let bound = u64::try_from(last).unwrap_or(u64::MAX).saturating_add(1);
        let chosen = usize::try_from(world.random().below(bound)).unwrap_or(0);
        items.swap(last, chosen);
    }
    items
}

/// Every message of the run is given again to every device of the group, in a chosen order: each
/// device is also given its own announcements, which it does not answer (format 7.2: a device
/// exchanges packets with another device).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn messages_given_again_change_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/adversary.rs::messages_given_again_change_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(first), Some(second)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        send_transfer(&mut world, TEST, &first, &second)?;
        rename_group(&mut world, TEST, &group, RENAMED)?;
        send_transfer(&mut world, TEST, &second, &first)?;
        let devices: Vec<usize> = [group.host.device, first.device, second.device].to_vec();
        let mut before: Vec<Snapshot> = Vec::new();
        for device in &devices {
            before.push(snapshot(&mut world, *device)?);
        }
        let mut deliveries: Vec<(usize, Envelope)> = Vec::new();
        for device in &devices {
            deliveries.extend(world.seen.iter().cloned().map(|envelope| (*device, envelope)));
        }
        let given = deliveries.len();
        let deliveries = shuffled(&mut world, deliveries);
        let mark = world.mark();
        for (device, envelope) in deliveries {
            let _ = world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes)?;
        }
        settle_network(&mut world, TEST)?;
        let mut changed = Vec::new();
        for (device, earlier) in devices.iter().zip(&before) {
            let own = world.key_reference_of(*device)?;
            let to_itself = world
                .sent_since(Participant::Device(*device), mark)
                .iter()
                .filter(|envelope| {
                    matches!(&envelope.destination, Destination::Device { key_reference, .. } if *key_reference == own)
                })
                .count();
            if to_itself > 0 {
                changed.push(format!("device {device}: {to_itself} messages addressed to its own key"));
            }
            let now = snapshot(&mut world, *device)?;
            let took = world
                .events_since(Participant::Device(*device), mark)
                .iter()
                .any(|event| TAKING_EVENTS.contains(&event.kind));
            if took || now != *earlier {
                changed.push(format!(
                    "device {device}: events {}; state and records unchanged: {}",
                    event_kinds(&world, Participant::Device(*device), mark),
                    now == *earlier
                ));
            }
        }
        check(
            &world,
            required(
                TEST,
                &[],
                "goals, Attacker and Assumptions; format 9.2, 9.12",
                "every message the network carried, given again to every device of the group in another order, \
                 changes nothing: no packet accepted, no transfer opened, no group state, epoch or session taken, \
                 no stop, no message addressed to the device's own key (a device given its own announcement does \
                 not answer it), and the state and records of each device as they were",
            ),
            &format!("{given} messages given again; devices that changed: {changed:?}"),
            changed.is_empty(),
        )?;
    }
    Ok(())
}

/// What the log may name for an announcement that comes with the line of another device: two
/// conditions of format 7.5 fail at once, and the text does not say which a device checks first.
const MISMATCHED_LINE_CHECKS: [cpb_check; 2] = [cpb_check::CPB_CHECK_LINE_NOT_HELD, cpb_check::CPB_CHECK_SIGNATURE];

/// Where `length` begins in a message header (format 3.1).
const LENGTH_OFFSET: usize = 3;
/// The bytes of a message header.
const HEADER_LENGTH: usize = 7;
/// The major version of every message of this specification.
const MAJOR_VERSION: u8 = 1;

/// Where the announcement inside an `AnnouncementWithLine` begins: its last field, a whole message
/// whose header is a session announcement or an addressed one and whose length runs to the end.
fn inner_announcement_start(bytes: &[u8]) -> Option<usize> {
    let kinds = [
        cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT,
        cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
    ];
    (HEADER_LENGTH..bytes.len().saturating_sub(HEADER_LENGTH)).rev().find(|start| {
        let header = bytes.get(*start..start.saturating_add(HEADER_LENGTH));
        header.is_some_and(|header| {
            let length = header.get(LENGTH_OFFSET..HEADER_LENGTH).and_then(|field| field.try_into().ok());
            header.first() == Some(&MAJOR_VERSION)
                && message_kind(header).is_some_and(|kind| kinds.contains(&kind))
                && length.map(u32::from_be_bytes).and_then(|length| usize::try_from(length).ok())
                    == Some(bytes.len().saturating_sub(start.saturating_add(HEADER_LENGTH)))
        })
    })
}

/// An `AnnouncementWithLine` made of the line of one and the announcement of another.
fn spliced(with_line: &[u8], announcement: &[u8]) -> Option<Vec<u8>> {
    let start = inner_announcement_start(with_line)?;
    let mut bytes = with_line.get(..start)?.to_vec();
    bytes.extend_from_slice(announcement);
    let length = u32::try_from(bytes.len().checked_sub(HEADER_LENGTH)?).ok()?;
    bytes.get_mut(LENGTH_OFFSET..HEADER_LENGTH)?.copy_from_slice(&length.to_be_bytes());
    Some(bytes)
}

/// The announcement inside the last `AnnouncementWithLine` of `device` since `mark` that carries one
/// for every device, not for one session, and the message itself.
fn session_announced(world: &World, device: usize, mark: usize) -> Option<(Vec<u8>, Envelope)> {
    world.sent_since(Participant::Device(device), mark).into_iter().rev().find_map(|envelope| {
        let start = inner_announcement_start(&envelope.bytes)?;
        let announcement = envelope.bytes.get(start..)?.to_vec();
        (message_kind(&announcement) == Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
            .then(|| (announcement, envelope.clone()))
    })
}

/// The attacker assembles a message from two it saw: the line of one group member with the session
/// announcement of another, of a session that did not reach the receiver. The receiver discards it:
/// the line does not name the key of the announcement. The announcement with its own line it then
/// takes.
///
/// Requirement: R-037
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_assembled_from_two_is_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/adversary.rs::an_announcement_assembled_from_two_is_discarded";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 3)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(receiver), Some(lined), Some(announced)) =
            (group.members.first().cloned(), group.members.get(1).cloned(), group.members.get(2).cloned())
        else {
            return Err(Failure::from("the group has fewer than three group members"));
        };
        let with_line = sent_by_device(&world, lined.device, ANNOUNCEMENT_WITH_LINE)
            .pop()
            .ok_or("the group member sent no announcement with its line")?;
        let participant = Participant::Device(receiver.device);
        let begun = world.mark();
        world.isolated.push(participant);
        let call = world.start_session(announced.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let (announcement, genuine) = session_announced(&world, announced.device, begun)
            .ok_or("the other group member sent no session announcement with its line")?;
        let bytes = spliced(&with_line.bytes, &announcement).ok_or("the two messages could not be put together")?;
        let claim = discard_claim(
            TEST,
            &["R-037"],
            "format 7.5",
            "a group member discards an AnnouncementWithLine whose line names another key than the device of its \
             announcement",
        );
        let mark = world.mark();
        if !discards(&mut world, claim, receiver.device, &with_line.from_address, bytes)? {
            return Err(Failure::from(format!("{TEST}: R-037 a member took a line with another's announcement")));
        }
        let named: Vec<_> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        check(
            &world,
            required(
                TEST,
                &["R-037"],
                "format 7.5; api.md A.5",
                "the log names what the message failed: the line is not that of the device of the announcement \
                 (CPB_CHECK_LINE_NOT_HELD), so its key does not verify the signature either (CPB_CHECK_SIGNATURE)",
            ),
            &format!("{named:?}"),
            named.iter().any(|name| MISMATCHED_LINE_CHECKS.contains(name)),
        )?;
        // The addressed announcement the other group member sent the receiver was lost with the first.
        let addressed: Vec<Envelope> = world
            .sent_since(Participant::Device(announced.device), begun)
            .into_iter()
            .filter(|envelope| {
                matches!(&envelope.destination, Destination::Device { key_reference, .. }
                    if *key_reference == receiver.reference)
            })
            .cloned()
            .collect();
        let mark = world.mark();
        world.inject(participant, &genuine.from_address, genuine.bytes)?;
        for envelope in addressed {
            world.inject(participant, &envelope.from_address, envelope.bytes)?;
        }
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &["R-037"],
                "format 7.5; api.md A.2",
                "the group member takes the same announcement with the line of its own device, and the addressed one \
                 that follows it: CPB_EVENT_PEER_SESSION_STARTED",
            ),
            &event_kinds(&world, participant, mark),
            reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED),
        )?;
    }
    Ok(())
}
