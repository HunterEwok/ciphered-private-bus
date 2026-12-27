// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the sender of a transfer can do and see (api.md 6.1, 11.1, A.1): a cancelled transfer is
//! forgotten with the data packets it still queues and frees its place among the open transfers; a
//! full queue refuses a packet with `CPB_STATUS_BLOCKED` and reports
//! `CPB_EVENT_TRANSFER_WRITABLE` when it has room again; a payload of the largest length is taken and
//! one byte more is refused; the core gives the addresses it accepted messages of a device from,
//! the most recent first.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, Member, begin_member_sessions, group_with_members, reported, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{deliver_holding, required};
use cpb_conformance::runs::{FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL, member_at, run_suite};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MAX_PAYLOAD_LENGTH, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5345_4e44_4552;
/// Two group members: the sender and the receiver, neither of them the host.
const TWO_MEMBERS: usize = 2;
/// The payload of the data packets of this file.
const PAYLOAD: &[u8] = b"sender command";
/// Where `CPB_EVENT_TRANSFER_WRITABLE` puts the packets the core takes now among its numbers.
const WRITABLE_PACKETS_AT: usize = 0;
/// Where `CPB_EVENT_TRANSFER_WRITABLE` puts the lowest packet number not yet given.
const NEXT_PACKET_AT: usize = 1;
/// Packets beyond the queue in the transfer that fills it: the one refused and one after it.
const PACKETS_BEYOND_THE_QUEUE: u32 = 2;
/// The length of a transfer shorter than any queue: one data packet.
const ONE_PACKET_LONG: u32 = 1;
/// The first and the second address of the receiver's peer, by their position.
const MOST_RECENT: u32 = 0;
/// The second most recent address.
const SECOND_MOST_RECENT: u32 = 1;
/// The address from which the test gives the receiver a message of the sender on a second path.
const SECOND_PATH: &[u8] = b"second path";
/// The addresses the receiver remembers for the sender.
const TWO_ADDRESSES: u32 = 2;
/// Milliseconds between the two messages the receiver is given on two paths.
const LATER_BY: u64 = 1000;

/// A group of two members whose sessions have begun: the group, the sender and the receiver.
fn two_members(world: &mut World, test: &str) -> Result<(Group, Member, Member), Failure> {
    let group = group_with_members(world, test, run_suite(test)?, TWO_MEMBERS)?;
    begin_member_sessions(world, test, &group)?;
    let sender = member_at(&group, 0)?;
    let receiver = member_at(&group, 1)?;
    Ok((group, sender, receiver))
}

/// The packets the sender sent since `mark` to the receiver.
fn packets_to(world: &World, sender: &Member, receiver: &Member, mark: usize) -> usize {
    world
        .sent_since(Participant::Device(sender.device), mark)
        .iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == receiver.reference)
        })
        .count()
}

/// Each `CPB_EVENT_TRANSFER_WRITABLE` of `transfer` the sender reported since `mark`: the packets it
/// takes now and the lowest packet number not yet given.
fn writable_events(world: &World, sender: &Member, mark: usize, transfer: u32) -> Vec<(u64, u64)> {
    world
        .events_since(Participant::Device(sender.device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_WRITABLE)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { transfer_number, numbers, .. } if *transfer_number == transfer => Some((
                numbers.get(WRITABLE_PACKETS_AT).copied().unwrap_or_default(),
                numbers.get(NEXT_PACKET_AT).copied().unwrap_or_default(),
            )),
            _ => None,
        })
        .collect()
}

/// The sender cancels a transfer while its first data packet is still queued: the call returns
/// `CPB_STATUS_OK`, the queued packet is never sent, a later `cpb_core_send_data` returns
/// `CPB_STATUS_UNKNOWN_TRANSFER`, and the place of the transfer among `max_open_transfers` is free
/// again: with every place taken, a cancel lets the next transfer open.
///
/// Requirement: T-141
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_cancelled_transfer_is_forgotten_and_frees_its_place() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/sender_commands.rs::a_cancelled_transfer_is_forgotten_and_frees_its_place";
    let mut world = World::new(SEED);
    let (_, sender, receiver) = two_members(&mut world, TEST)?;
    let participant = Participant::Device(sender.device);
    let (opened, transfer) =
        world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    settle_network(&mut world, TEST)?;
    let mark = world.mark();
    world.unpolled.push(participant);
    let queued = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, false, PAYLOAD)?;
    let cancelled = world.cancel_transfer(sender.device, &receiver.reference, transfer)?;
    world.unpolled.retain(|unpolled| *unpolled != participant);
    world.settle(participant)?;
    settle_network(&mut world, TEST)?;
    let sent = packets_to(&world, &sender, &receiver, mark);
    let after = world.send_data(sender.device, &receiver.reference, transfer, RUN_TRANSFER_LENGTH, true, PAYLOAD)?;
    check(
        &world,
        required(
            TEST,
            &["T-141"],
            "format C.3, 9.5; api.md 6.1, A.1",
            "the sender cancels a transfer whose first data packet is still queued: CPB_STATUS_OK, the queued packet \
             is not sent, and cpb_core_send_data for the transfer then returns CPB_STATUS_UNKNOWN_TRANSFER",
        ),
        &format!(
            "open {:?}; queued packet {:?}; cancel {:?}; packets sent after the open {sent}; send after the cancel \
             {:?}",
            opened.status, queued.status, cancelled.status, after.status
        ),
        opened.is_ok()
            && queued.is_ok()
            && cancelled.is_ok()
            && sent == 0
            && after.status == cpb_status::CPB_STATUS_UNKNOWN_TRANSFER,
    )?;
    let places = world.devices.get(sender.device).ok_or("no such device")?.config.limits.max_open_transfers;
    let mut open = Vec::new();
    let mut refused = None;
    for _ in 0..=places {
        let (call, number) =
            world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
        if call.is_ok() {
            open.push(number);
        } else {
            refused = Some(call.status);
            break;
        }
    }
    let freed = match open.first() {
        Some(first) => Some(world.cancel_transfer(sender.device, &receiver.reference, *first)?.status),
        None => None,
    };
    let (again, _) =
        world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 6.1, 10, A.1",
            "with the cancelled transfer forgotten, the sender opens max_open_transfers transfers and refuses the next \
             with CPB_STATUS_CAPACITY; once one of them is cancelled, a transfer opens again",
        ),
        &format!(
            "max_open_transfers {places}; opened {}; then {refused:?}; cancel {freed:?}; open again {:?}",
            open.len(),
            again.status
        ),
        u32::try_from(open.len()).ok() == Some(places)
            && refused == Some(cpb_status::CPB_STATUS_CAPACITY)
            && freed == Some(cpb_status::CPB_STATUS_OK)
            && again.is_ok(),
    )
}

/// Who cancels the transfer it opened, and with whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Canceller {
    /// A group member, of a transfer to another.
    Member,
    /// A group member that holds no group state certificate in its session yet, of a transfer to the host.
    MemberWithoutCertificate,
    /// The host, of a transfer to a group member.
    Host,
}

impl Canceller {
    const ALL: [Self; 3] = [Self::Member, Self::MemberWithoutCertificate, Self::Host];
}

/// Whether `receiver` reported since `mark` that it accepted a data packet of `transfer`.
fn accepted_one_of(world: &World, receiver: &Member, mark: usize, transfer: u32) -> bool {
    world.events_since(Participant::Device(receiver.device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED
            && matches!(&event.detail, EventDetail::Transfer { transfer_number, .. } if *transfer_number == transfer)
    })
}

/// A group member, one without a group state certificate and the host each cancel a transfer whose setup packet
/// the receiver took, while its first data packet is under way: the call returns `CPB_STATUS_OK` and the sender
/// sends nothing about it. The receiver, which no message tells, keeps the transfer: it accepts the data packet
/// that arrives after the cancel. To cancel the transfer again returns `CPB_STATUS_UNKNOWN_TRANSFER`.
///
/// Requirement: T-141
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_cancelled_transfer_stays_with_its_receiver() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/sender_commands.rs::a_cancelled_transfer_stays_with_its_receiver";
    for canceller in Canceller::ALL {
        let mut world = World::new(SEED);
        let (group, first, second) = two_members(&mut world, TEST)?;
        let (sender, receiver) = match canceller {
            Canceller::Member => (first, second),
            Canceller::MemberWithoutCertificate => (first, group.host.clone()),
            Canceller::Host => (group.host.clone(), first),
        };
        let from_host = Participant::Device(group.host.device);
        let waits = canceller == Canceller::MemberWithoutCertificate;
        let is_held = |envelope: &Envelope| {
            waits
                && envelope.from == from_host
                && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
        };
        if waits {
            let call = world.start_session(sender.device)?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
            deliver_holding(&mut world, is_held)?;
        }
        let ready = state_of(&mut world, sender.device)?.ready;
        let begun = world.mark();
        let (opened, transfer) =
            world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
        deliver_holding(&mut world, is_held)?;
        let taken =
            reported(&world, Participant::Device(receiver.device), begun, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        let given =
            world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, false, PAYLOAD)?.status;
        let under_way = world.take_in_flight();
        let mark = world.mark();
        let cancelled = world.cancel_transfer(sender.device, &receiver.reference, transfer)?.status;
        let again = world.cancel_transfer(sender.device, &receiver.reference, transfer)?.status;
        settle_network(&mut world, TEST)?;
        let sent = packets_to(&world, &sender, &receiver, mark);
        for envelope in under_way.into_iter().filter(|envelope| envelope.from == Participant::Device(sender.device)) {
            let _ = world.inject(Participant::Device(receiver.device), &envelope.from_address, envelope.bytes)?;
        }
        let accepted = accepted_one_of(&world, &receiver, mark, transfer);
        check(
            &world,
            required(
                TEST,
                &["T-141"],
                "format C.3, 9.5; api.md 6.1, A.1",
                "a group member, also one without a group state certificate, and the host cancel a transfer they \
                 opened: CPB_STATUS_OK, no packet is sent to the receiver, and to cancel it again returns \
                 CPB_STATUS_UNKNOWN_TRANSFER; the receiver keeps the transfer and accepts the data packet that was \
                 under way",
            ),
            &format!(
                "{canceller:?}: ready {ready}; open {:?}, taken by the receiver {taken}; data packet {given:?}; cancel \
                 {cancelled:?}, again {again:?}; packets sent after the cancel {sent}; data packet accepted {accepted}",
                opened.status
            ),
            ready != waits
                && opened.is_ok()
                && taken
                && given == cpb_status::CPB_STATUS_OK
                && cancelled == cpb_status::CPB_STATUS_OK
                && again == cpb_status::CPB_STATUS_UNKNOWN_TRANSFER
                && sent == 0
                && accepted,
        )?;
    }
    Ok(())
}

/// A transfer reports `CPB_EVENT_TRANSFER_WRITABLE` when it is opened, with room for
/// `max_queued_packets` packets on an empty queue, whatever its length, since a packet number may be
/// given again, and packet 1 next. While
/// nobody polls the sender, it takes `max_queued_packets` data packets and refuses the next with
/// `CPB_STATUS_BLOCKED`, which is no error: its last error stays as it was and no log record is queued. Once its queue is polled it
/// reports `CPB_EVENT_TRANSFER_WRITABLE` once, with room for at least one packet and the refused
/// packet as the lowest number not yet given.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_queue_blocks_and_reports_when_it_is_writable_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/sender_commands.rs::a_full_queue_blocks_and_reports_when_it_is_writable_again";
    let mut world = World::new(SEED);
    let (_, sender, receiver) = two_members(&mut world, TEST)?;
    let participant = Participant::Device(sender.device);
    let queue = world.devices.get(sender.device).ok_or("no such device")?.config.limits.max_queued_packets;
    let length = queue.saturating_add(PACKETS_BEYOND_THE_QUEUE);
    let short_mark = world.mark();
    let (short_opened, short_transfer) =
        world.open_transfer(sender.device, &receiver.reference, ONE_PACKET_LONG, RUN_TRANSFER_PROTOCOL)?;
    let short_at_open = writable_events(&world, &sender, short_mark, short_transfer);
    let mark = world.mark();
    let (opened, transfer) = world.open_transfer(sender.device, &receiver.reference, length, RUN_TRANSFER_PROTOCOL)?;
    let at_open = writable_events(&world, &sender, mark, transfer);
    let whole_queue = [(u64::from(queue), u64::from(FIRST_DATA_PACKET))];
    let room = |events: &[(u64, u64)], next: u32| {
        events.len() == 1
            && events
                .iter()
                .all(|(packets, number)| (1..=u64::from(queue)).contains(packets) && *number == u64::from(next))
    };
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 6.1, A.2",
            "a transfer opened on an empty queue reports CPB_EVENT_TRANSFER_WRITABLE once, with room for \
             max_queued_packets packets and packet 1 as the lowest number not yet given: for a transfer one packet long and for one longer than the queue",
        ),
        &format!(
            "max_queued_packets {queue}; one packet long: open {:?}, writable events (packets, next number) \
             {short_at_open:?}; {length} packets long: open {:?}, writable events {at_open:?}",
            short_opened.status, opened.status
        ),
        short_opened.is_ok() && short_at_open == whole_queue && opened.is_ok() && at_open == whole_queue,
    )?;
    world.unpolled.push(participant);
    let mut taken = Vec::new();
    for packet in FIRST_DATA_PACKET..=queue {
        taken.push(world.send_data(sender.device, &receiver.reference, transfer, packet, false, PAYLOAD)?.status);
    }
    let (_, error_before) = world.devices.get_mut(sender.device).ok_or("no such device")?.last_error()?;
    let blocked_packet = queue.saturating_add(FIRST_DATA_PACKET);
    let before_the_refusal = world.mark();
    let blocked = world.send_data(sender.device, &receiver.reference, transfer, blocked_packet, false, PAYLOAD)?;
    let (_, error_after) = world.devices.get_mut(sender.device).ok_or("no such device")?.last_error()?;
    let mark = world.mark();
    world.unpolled.retain(|unpolled| *unpolled != participant);
    world.settle(participant)?;
    let logged: Vec<cpb_status> =
        world.logs_since(participant, before_the_refusal).iter().map(|record| record.status).collect();
    let again = writable_events(&world, &sender, mark, transfer);
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 6.1, A.2; format 9.5",
            "with nobody polling, the sender takes max_queued_packets data packets (CPB_STATUS_OK each), refuses the \
             next with CPB_STATUS_BLOCKED without a log record or a change of its last error, and once polled reports \
             CPB_EVENT_TRANSFER_WRITABLE once with room for 1 to max_queued_packets packets and the refused packet \
             as the lowest number not yet given",
        ),
        &format!(
            "max_queued_packets {queue}; taken {taken:?}; packet {blocked_packet} {:?}; last error the same: {}; \
             log records {logged:?}; writable events (packets, next number) {again:?}",
            blocked.status,
            error_before == error_after
        ),
        taken.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
            && blocked.status == cpb_status::CPB_STATUS_BLOCKED
            && error_before == error_after
            && logged.is_empty()
            && room(&again, blocked_packet),
    )
}

/// A data packet with a payload of `CPB_MAX_PAYLOAD_LENGTH` bytes is sent and accepted; one byte
/// more is refused with `CPB_STATUS_INVALID_ARGUMENT`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_longest_payload_is_sent_and_one_byte_more_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/sender_commands.rs::the_longest_payload_is_sent_and_one_byte_more_is_refused";
    let mut world = World::new(SEED);
    let (_, sender, receiver) = two_members(&mut world, TEST)?;
    let longest = vec![PAYLOAD.first().copied().unwrap_or_default(); CPB_MAX_PAYLOAD_LENGTH as usize];
    let mut too_long = longest.clone();
    too_long.push(PAYLOAD.first().copied().unwrap_or_default());
    let (opened, transfer) =
        world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    let refused = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, false, &too_long)?;
    let mark = world.mark();
    let sent = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, false, &longest)?;
    settle_network(&mut world, TEST)?;
    let payloads: Vec<usize> = world
        .events_since(Participant::Device(receiver.device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { payload, .. } => Some(payload.len()),
            _ => None,
        })
        .collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 6.1, A.1; format 9.5",
            "a payload one byte above CPB_MAX_PAYLOAD_LENGTH gives CPB_STATUS_INVALID_ARGUMENT; one of \
             CPB_MAX_PAYLOAD_LENGTH bytes gives CPB_STATUS_OK and the receiver accepts it whole",
        ),
        &format!(
            "open {:?}; one byte more {:?}; the longest {:?}; payload lengths accepted {payloads:?}",
            opened.status, refused.status, sent.status
        ),
        opened.is_ok()
            && refused.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT
            && sent.is_ok()
            && payloads == [CPB_MAX_PAYLOAD_LENGTH as usize],
    )
}

/// The receiver is given the setup packet of the sender from a second address, then later a data
/// packet of the sender from its own: `cpb_core_get_peer_address` gives the sender's own address
/// first and the second one after it, each with the time the core accepted a message there.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_addresses_of_a_device_come_most_recent_first() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/sender_commands.rs::the_addresses_of_a_device_come_most_recent_first";
    let mut world = World::new(SEED);
    let (_, sender, receiver) = two_members(&mut world, TEST)?;
    let to_receiver = Participant::Device(receiver.device);
    world.isolated.push(to_receiver);
    let mark = world.mark();
    let (opened, transfer) =
        world.open_transfer(sender.device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
    world.isolated.retain(|isolated| *isolated != to_receiver);
    let setup = world
        .sent_since(Participant::Device(sender.device), mark)
        .into_iter()
        .rfind(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .cloned()
        .ok_or("the sender sent no setup packet")?;
    let first_time = world.now;
    let given = world.inject(to_receiver, SECOND_PATH, setup.bytes)?;
    world.now = first_time.saturating_add(LATER_BY);
    let second_time = world.now;
    let sent = world.send_data(sender.device, &receiver.reference, transfer, FIRST_DATA_PACKET, false, PAYLOAD)?;
    settle_network(&mut world, TEST)?;
    let own = world.devices.get(sender.device).ok_or("no such device")?.address.clone();
    let core = world.devices.get_mut(receiver.device).ok_or("no such device")?;
    let (first_call, first_address, first_received) = core.peer_address(&sender.reference, MOST_RECENT)?;
    let (second_call, second_address, second_received) = core.peer_address(&sender.reference, SECOND_MOST_RECENT)?;
    let peers = core.state()?.peer_count;
    let mut address_count = None;
    for position in 0..peers {
        let (_, peer) = core.peer(position)?;
        let length = usize::from(peer.device.length).min(peer.device.bytes.len());
        if peer.device.bytes.get(..length) == Some(sender.reference.as_slice()) {
            address_count = Some(peer.address_count);
        }
    }
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 11.1, A.1",
            "cpb_core_get_peer gives the sender with two addresses; cpb_core_get_peer_address gives the address of \
             the sender's latest accepted message first, with its time, and the earlier second address after it, \
             with the earlier time",
        ),
        &format!(
            "open {:?}; setup packet from the second address {:?} at {first_time}; data packet {:?} at \
             {second_time}; position 0 {:?} {first_address:02x?} at {first_received}; position 1 {:?} \
             {second_address:02x?} at {second_received}; addresses of the sender in cpb_core_get_peer \
             {address_count:?}",
            opened.status, given.status, sent.status, first_call.status, second_call.status
        ),
        opened.is_ok()
            && sent.is_ok()
            && first_call.is_ok()
            && second_call.is_ok()
            && first_address == own
            && second_address == SECOND_PATH
            && first_received == second_time
            && second_received == first_time
            && address_count == Some(TWO_ADDRESSES),
    )
}
