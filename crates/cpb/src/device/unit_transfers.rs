// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of transfers (format 9.5; `api.md` 6; goals 3, 4 and 9), with cores of real devices
//! passing their messages to each other and the test playing the host's part of issuing group
//! state certificates.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits};
use super::events::{
    EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_SESSION_STARTED, EVENT_KIND_TRANSFER_ENDED, EVENT_KIND_TRANSFER_OPENED,
    EVENT_KIND_TRANSFER_WRITABLE, Event,
};
use super::log::KeyReference;
use super::names::{KeyLocation, Rule};
use super::transfers::{Direction, EndReason, RECEIVE_LIMIT_ENTRIES, TransferId};
use super::unit_group_support::{TEST_GROUP_STATE_NUMBER, TestGroup};
use super::unit_packets_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::{confirm_records, keyed_core, poll_message};
use super::unit_support::*;
use crate::codec::{
    DataPacketContent, LineIndex, MAX_PAYLOAD_LENGTH, MIN_PACKET_NUMBER, Number, PacketContent, SetupPacketContent,
};
use crate::limits::SealCounter;
use crate::status::Status;

/// Transfers each core of the tests holds at once.
const OPEN_TRANSFERS: u32 = 3;
/// Outgoing data packets each core of the tests queues.
const QUEUED_PACKETS: u32 = 2;
/// Packet numbers each received transfer remembers above its threshold.
const RECEIVE_WINDOW: u32 = 8;
/// Data packets a core of the tests accepts in a transfer of an application protocol without its
/// own limit.
const DEFAULT_RECEIVE_LIMIT: u32 = 100;
/// The application protocol of the tests.
const PROTOCOL: u16 = 0x0C0A;
/// Another application protocol.
const OTHER_PROTOCOL: u16 = 0x0C0B;
/// The declared length of the transfers of the tests.
const LENGTH: u32 = 4;
/// The first host number the tests issue.
const FIRST_HOST_NUMBER: Number = Number::FIRST;
/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The first packet number.
const FIRST_PACKET: Number = MIN_PACKET_NUMBER;
/// A payload of the tests.
const PAYLOAD: &[u8] = b"first part";
/// Another payload.
const OTHER_PAYLOAD: &[u8] = b"second part";
/// A length or a threshold of no packets.
const NO_PACKETS: u32 = 0;

/// The configuration of the tests of transfers.
fn transfer_config() -> Config {
    let limits = Limits {
        max_open_transfers: OPEN_TRANSFERS,
        max_queued_packets: QUEUED_PACKETS,
        receive_window: RECEIVE_WINDOW,
        ..test_limits()
    };
    Config::new(&built_suites(), limits, KeyLocation::InLibrary, DEFAULT_RECEIVE_LIMIT).unwrap()
}

/// Gives node `to` the certificate of `fields` from the host, and writes its number.
fn certify(nodes: &mut [Node<'_>], group: &TestGroup, fields: &CertificateFields, to: usize) {
    let message = certificate(group, fields, &device_private(&nodes[HOST].core));
    let device = nodes[to].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &device, &message);
    give_to(nodes, to, HOST, &packet).unwrap();
    write_certificate_number(&mut nodes[to].core);
}

/// Three devices whose pipes are made, both members certified and every line exchanged; their
/// events taken.
fn ready(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let (mut nodes, group) = started_group(memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    for member in [FIRST, SECOND] {
        certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), member);
        assert_eq!(settle(&mut nodes), []);
    }
    for node in &mut nodes {
        node.take_events();
        node.events.clear();
    }
    (nodes, group)
}

/// The events node `node` reported since this was last asked, and the payloads among them.
fn events_of(nodes: &mut [Node<'_>], node: usize) -> (Vec<Event>, Vec<Vec<u8>>) {
    nodes[node].take_events();
    (core::mem::take(&mut nodes[node].events), core::mem::take(&mut nodes[node].payloads))
}

/// The number of the first transfer of a session.
const FIRST_TRANSFER: Number = Number::FIRST;

/// Opens a transfer of [`LENGTH`] from node `from` to node `to`.
fn open(nodes: &mut [Node<'_>], from: usize, to: usize) -> Result<Number, Status> {
    let receiver = nodes[to].device();
    nodes[from].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), LENGTH, PROTOCOL)
}

/// Gives node `from` data packet `packet_number` of transfer `number` to node `to`.
fn send(
    nodes: &mut [Node<'_>],
    (from, to, number): (usize, usize, Number),
    packet_number: u32,
    end_of_transfer: bool,
    payload: &[u8],
) -> Result<(), Status> {
    let receiver = nodes[to].device();
    nodes[from].core.send_data(MESSAGE_TIME, receiver.as_bytes(), number, packet_number, end_of_transfer, payload)
}

/// A setup packet of transfer `number` from node `from`, sealed for node `to`.
fn setup_packet(nodes: &mut [Node<'_>], from: usize, to: usize, number: Number, group_state_number: Number) -> Vec<u8> {
    let receiver = nodes[to].device();
    let content = PacketContent::Setup(SetupPacketContent {
        group_state_number,
        transfer_number: number,
        max_transfer_length: LENGTH,
        application_protocol: PROTOCOL,
    });
    sealed_by(&mut nodes[from].core, &receiver, &content)
}

/// A data packet of transfer `number` from node `from`, sealed for node `to`.
fn data_packet(
    nodes: &mut [Node<'_>],
    (from, to, number): (usize, usize, Number),
    packet_number: Number,
    end_of_transfer: bool,
) -> Vec<u8> {
    data_packet_of(nodes, (from, to, number), packet_number, end_of_transfer, TEST_GROUP_STATE_NUMBER)
}

/// A data packet of transfer `number` from node `from` of group state `group_state_number`,
/// sealed for node `to`.
fn data_packet_of(
    nodes: &mut [Node<'_>],
    (from, to, number): (usize, usize, Number),
    packet_number: Number,
    end_of_transfer: bool,
    group_state_number: Number,
) -> Vec<u8> {
    let receiver = nodes[to].device();
    let content = PacketContent::Data(DataPacketContent {
        group_state_number,
        transfer_number: number,
        packet_number,
        end_of_transfer,
        payload: PAYLOAD,
    });
    sealed_by(&mut nodes[from].core, &receiver, &content)
}

/// The check of the last message node `to` discarded.
fn refused(nodes: &[Node<'_>], to: usize) -> Rule {
    discarded_by(&nodes[to].core)
}

/// The statuses of the log records `core` holds, which are taken.
fn logged_statuses(core: &mut Core<'_>) -> Vec<Status> {
    core::iter::from_fn(|| core.log.pop(core.log_table)).map(|record| record.status).collect()
}

/// Whether node `node` reported an event of `kind`; its events are taken.
fn reported(nodes: &mut [Node<'_>], node: usize, kind: u32) -> bool {
    events_of(nodes, node).0.iter().any(|event| event.kind() == kind)
}

/// How many transfers `core` holds open and how many sent or taken whole.
fn held_transfers(core: &Core<'_>) -> (usize, usize) {
    let held = core.transfer_table.iter().filter_map(|slot| slot.transfer.as_ref());
    let (whole, open): (Vec<_>, Vec<_>) = held.partition(|transfer| transfer.is_whole());
    (open.len(), whole.len())
}

/// No transfer held.
const NONE_HELD: (usize, usize) = (0, 0);
/// One transfer held, sent or taken whole.
const ONE_WHOLE: (usize, usize) = (0, 1);

/// Gives node `to` the setup packet of transfer `number` from node `from`.
fn give_setup(nodes: &mut [Node<'_>], from: usize, to: usize, number: Number) -> Result<(), Status> {
    let packet = setup_packet(nodes, from, to, number, TEST_GROUP_STATE_NUMBER);
    give_to(nodes, to, from, &packet)
}

/// Gives node `to` the first data packet of transfer `number` from node `from`, marked last: the
/// transfer is then taken whole.
fn give_only_packet(nodes: &mut [Node<'_>], from: usize, to: usize, number: Number) -> Result<(), Status> {
    let packet = data_packet(nodes, (from, to, number), FIRST_PACKET, true);
    give_to(nodes, to, from, &packet)
}

#[test]
fn a_transfer_goes_from_one_member_to_another_and_ends_with_its_last_packet() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let (first, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    let outgoing = TransferId { device: second, direction: Direction::Outgoing, transfer_number: number };
    let (events, _) = events_of(&mut nodes, FIRST);
    assert_eq!(
        events,
        [Event::TransferWritable {
            transfer: outgoing,
            writable_packets: QUEUED_PACKETS,
            next_packet_number: FIRST_PACKET
        }]
    );
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.plus(1).get(), true, OTHER_PAYLOAD).unwrap();
    // Nothing is given after the packet marked last.
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::TransferLimit)
    );
    assert_eq!(settle(&mut nodes), []);
    let incoming = TransferId { device: first, direction: Direction::Incoming, transfer_number: number };
    let (events, payloads) = events_of(&mut nodes, SECOND);
    let kinds: Vec<u32> = events.iter().map(|event| event.kind()).collect();
    assert_eq!(kinds, [EVENT_KIND_TRANSFER_OPENED, EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_PACKET_ACCEPTED]);
    assert_eq!(
        events[0],
        Event::TransferOpened {
            transfer: incoming,
            max_transfer_length: LENGTH,
            receive_limit: DEFAULT_RECEIVE_LIMIT,
            application_protocol: PROTOCOL,
        }
    );
    // The packets go in the order given; the receiver reports each with its number and flag.
    assert!(matches!(
        events[1],
        Event::PacketAccepted { transfer, packet_number: FIRST_PACKET, end_of_transfer: false, .. }
            if transfer == incoming
    ));
    assert!(matches!(
        events[2],
        Event::PacketAccepted { packet_number, end_of_transfer: true, .. } if packet_number == FIRST_PACKET.plus(1)
    ));
    assert_eq!(payloads, [PAYLOAD.to_vec(), OTHER_PAYLOAD.to_vec()]);
    let queued = &nodes[FIRST].core.areas.queued_payloads;
    assert!(!queued.windows(PAYLOAD.len()).any(|bytes| bytes == PAYLOAD), "sent payloads are erased");
    // The sender remembers the transfer sent whole, and refuses a packet after its last one; there is
    // nothing left to cancel. The receiver, which took every packet up to it, remembers it taken
    // whole, with no event.
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::TransferLimit)
    );
    let second = nodes[SECOND].device();
    assert_eq!(
        nodes[FIRST].core.cancel_transfer(MESSAGE_TIME, second.as_bytes(), number),
        Err(Status::UnknownTransfer)
    );
    assert_eq!(held_transfers(&nodes[FIRST].core), ONE_WHOLE);
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    // Its setup packet is not taken again.
    let again = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &again), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
    assert_eq!(nodes[SECOND].core.last_error().unwrap().transfer_number, Some(number));
    // The next transfer has the next number.
    assert_eq!(open(&mut nodes, FIRST, SECOND), Ok(number.plus(1)));
}

#[test]
fn a_packet_of_a_transfer_erases_no_more_of_the_stack_than_its_sealing_and_opening_used() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let erasings = crate::stack::unit_watch::erasings_of_all(|| {
        send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.plus(1).get(), false, OTHER_PAYLOAD).unwrap();
        assert_eq!(settle(&mut nodes), []);
    });
    assert_eq!(erasings, 0);
    let (_, payloads) = events_of(&mut nodes, SECOND);
    assert_eq!(payloads, [PAYLOAD.to_vec(), OTHER_PAYLOAD.to_vec()]);
}

#[test]
fn the_application_gives_data_packets_only_as_the_text_allows() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    let to_second = (FIRST, SECOND, number);
    let too_long = vec![0; MAX_PAYLOAD_LENGTH + 1];
    assert_eq!(send(&mut nodes, to_second, FIRST_PACKET.get(), false, &too_long), Err(Status::InvalidArgument));
    assert_eq!(send(&mut nodes, to_second, FIRST_PACKET.get() - 1, false, PAYLOAD), Err(Status::InvalidArgument));
    assert_eq!(send(&mut nodes, to_second, LENGTH + 1, false, PAYLOAD), Err(Status::TransferLimit));
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, number.plus(1)), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::UnknownTransfer)
    );
    assert_eq!(
        send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::UnknownTransfer)
    );
    send(&mut nodes, to_second, FIRST_PACKET.plus(1).get(), false, PAYLOAD).unwrap();
    // The packet marked last is above every number given; nothing follows it.
    assert_eq!(send(&mut nodes, to_second, FIRST_PACKET.plus(1).get(), true, PAYLOAD), Err(Status::InvalidArgument));
    // The queue is full: blocked, and writable again once the packets are sent.
    send(&mut nodes, to_second, FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    let before = nodes[FIRST].core.last_error().copied();
    assert_eq!(send(&mut nodes, to_second, LENGTH, true, PAYLOAD), Err(Status::Blocked));
    assert_eq!(nodes[FIRST].core.last_error().copied(), before, "a full queue is no error");
    events_of(&mut nodes, FIRST);
    assert_eq!(settle(&mut nodes), []);
    let outgoing =
        TransferId { device: nodes[SECOND].device(), direction: Direction::Outgoing, transfer_number: number };
    // Reported as soon as the first queued packet is sent, with the room there is then.
    let (events, _) = events_of(&mut nodes, FIRST);
    assert_eq!(
        events,
        [Event::TransferWritable {
            transfer: outgoing,
            writable_packets: QUEUED_PACKETS - 1,
            next_packet_number: FIRST_PACKET.plus(2)
        }]
    );
    send(&mut nodes, to_second, LENGTH, true, PAYLOAD).unwrap();
    assert_eq!(send(&mut nodes, to_second, LENGTH - 1, false, PAYLOAD), Err(Status::TransferLimit));
    // A cancelled transfer is forgotten with its queued packet; nothing is sent.
    let second = nodes[SECOND].device();
    nodes[FIRST].core.cancel_transfer(MESSAGE_TIME, second.as_bytes(), number).unwrap();
    assert_eq!(send(&mut nodes, to_second, LENGTH, true, PAYLOAD), Err(Status::UnknownTransfer));
    assert!(collect(&mut nodes).is_empty());
    assert_eq!(
        nodes[FIRST].core.cancel_transfer(MESSAGE_TIME, second.as_bytes(), number),
        Err(Status::UnknownTransfer)
    );
}

#[test]
fn a_device_not_ready_says_so_before_it_says_that_it_holds_no_transfer() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    // Without a group state certificate of the session a member sends to the host alone.
    let given =
        |nodes: &mut [Node<'_>], to| send(nodes, (FIRST, to, FIRST_TRANSFER), FIRST_PACKET.get(), false, PAYLOAD);
    assert_eq!(given(&mut nodes, SECOND), Err(Status::NotReady));
    assert_eq!(given(&mut nodes, HOST), Err(Status::UnknownTransfer));
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST);
    assert_eq!(given(&mut nodes, SECOND), Err(Status::UnknownTransfer));
}

#[test]
fn the_log_record_of_a_refused_command_names_its_transfer() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let second = nodes[SECOND].device();
    let core = &mut nodes[FIRST].core;
    let named = |core: &Core<'_>, status| {
        let record = core.last_error().unwrap();
        assert_eq!(record.status, status);
        (record.device, record.transfer_number, record.packet_number)
    };
    let unknown = Status::UnknownTransfer;
    let (transfer, packet) = (Some(FIRST_TRANSFER), Some(FIRST_PACKET));
    core.open_transfer(MESSAGE_TIME, second.as_bytes(), NO_PACKETS, PROTOCOL).unwrap_err();
    assert_eq!(named(core, Status::InvalidArgument), (second, None, None));
    core.send_data(MESSAGE_TIME, second.as_bytes(), FIRST_TRANSFER, FIRST_PACKET, false, PAYLOAD).unwrap_err();
    assert_eq!(named(core, unknown), (second, transfer, packet));
    core.cancel_transfer(MESSAGE_TIME, second.as_bytes(), FIRST_TRANSFER).unwrap_err();
    assert_eq!(named(core, unknown), (second, transfer, None));
    core.forget_packets(second.as_bytes(), FIRST_TRANSFER, FIRST_PACKET.get()).unwrap_err();
    assert_eq!(named(core, unknown), (second, transfer, None));
    // A device whose session is not held, and bytes that are no key reference.
    let own = core.state().device;
    core.forget_transfers(own.as_bytes(), FIRST_TRANSFER.get()).unwrap_err();
    assert_eq!(named(core, Status::NoPeerSession), (own, None, None));
    core.cancel_transfer(MESSAGE_TIME, PAYLOAD, FIRST_TRANSFER).unwrap_err();
    assert_eq!(named(core, Status::InvalidArgument), (KeyReference::NONE, transfer, None));
}

#[test]
fn the_deadline_is_the_present_time_while_a_packet_can_be_given() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let deadline = |nodes: &mut [Node<'_>]| {
        events_of(nodes, FIRST);
        nodes[FIRST].core.poll_deadline().unwrap().unwrap()
    };
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    assert!(deadline(&mut nodes) > MESSAGE_TIME);
    // The setup packet waits, and then a data packet.
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(deadline(&mut nodes), MESSAGE_TIME);
    assert!(poll_message(&mut nodes[FIRST].core).is_some());
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    assert!(deadline(&mut nodes) > MESSAGE_TIME);
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    assert_eq!(deadline(&mut nodes), MESSAGE_TIME);
    // While the host suspends the device the packet waits for a certificate, not for the application.
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, FIRST);
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    assert!(deadline(&mut nodes) > MESSAGE_TIME);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), FIRST);
    assert_eq!(deadline(&mut nodes), MESSAGE_TIME);
    assert!(poll_message(&mut nodes[FIRST].core).is_some());
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    assert!(deadline(&mut nodes) > MESSAGE_TIME);
}

#[test]
fn a_transfer_is_opened_only_as_the_text_allows() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    // Not before a group state certificate taken in the session.
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::NotReady));
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST);
    let second = nodes[SECOND].device();
    assert_eq!(
        nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), NO_PACKETS, PROTOCOL),
        Err(Status::InvalidArgument)
    );
    let own = nodes[FIRST].device();
    assert_eq!(
        nodes[FIRST].core.open_transfer(MESSAGE_TIME, own.as_bytes(), LENGTH, PROTOCOL),
        Err(Status::NoPeerSession)
    );
    let slot = slot_of(&nodes[FIRST].core, &second);
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().link.may_send_to = false;
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::NotPermitted));
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().link.may_send_to = true;
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().marks.key_copied = true;
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::PeerKeyCopied));
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().marks.key_copied = false;
    // No room for the event that reports it.
    fill_events(&mut nodes[FIRST].core);
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::Capacity));
    events_of(&mut nodes, FIRST);
    // Every place taken; the queue full of their packets.
    let mut numbers = Vec::new();
    for _ in 0..OPEN_TRANSFERS {
        numbers.push(open(&mut nodes, FIRST, SECOND).unwrap());
        events_of(&mut nodes, FIRST);
    }
    for number in &numbers[..usize::try_from(QUEUED_PACKETS).unwrap()] {
        send(&mut nodes, (FIRST, SECOND, *number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    }
    assert_eq!(open(&mut nodes, FIRST, HOST), Err(Status::Capacity));
    // Not while suspended, nor to a revoked key; a revoked key ends its transfers.
    let mut marking = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    marking.revoked = vec![SECOND_LINE];
    certify(&mut nodes, &group, &marking, FIRST);
    let (events, _) = events_of(&mut nodes, FIRST);
    let ended: Vec<&Event> = events.iter().filter(|event| event.kind() == EVENT_KIND_TRANSFER_ENDED).collect();
    assert_eq!(ended.len(), usize::try_from(OPEN_TRANSFERS).unwrap());
    assert!(ended.iter().all(|event| matches!(event, Event::TransferEnded { reason: EndReason::PeerKeyRevoked, .. })));
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::PeerKeyRevoked));
    // The transfers that ended took their queued packets with them.
    let to_host = open(&mut nodes, FIRST, HOST).unwrap();
    let host = nodes[HOST].device();
    let (events, _) = events_of(&mut nodes, FIRST);
    assert_eq!(
        events,
        [Event::TransferWritable {
            transfer: TransferId { device: host, direction: Direction::Outgoing, transfer_number: to_host },
            writable_packets: QUEUED_PACKETS,
            next_packet_number: FIRST_PACKET
        }]
    );
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, FIRST);
    assert_eq!(open(&mut nodes, FIRST, HOST), Err(Status::Suspended));
}

/// The line of the second group member.
const SECOND_LINE: LineIndex = LineIndex::of(1);

#[test]
fn a_setup_packet_is_taken_only_as_the_text_allows() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    let number = MIN_PACKET_NUMBER;
    // From a member before the receiver holds a group state certificate in its session.
    let early = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &early), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::CertificateFirst);
    // While the receiver does not know the line of the sender in the group state it holds.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), SECOND);
    let first_slot = slot_of(&nodes[SECOND].core, &nodes[FIRST].device());
    nodes[SECOND].core.peer_table[first_slot].peer.as_mut().unwrap().place_unknown = true;
    let no_line = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &no_line), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::LineNotHeld);
    nodes[SECOND].core.peer_table[first_slot].peer.as_mut().unwrap().place_unknown = false;
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST);
    assert_eq!(settle(&mut nodes), []);
    // Of another group state.
    let other_state = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER.plus(1));
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &other_state), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::GroupStateNumber);
    // Without a permission.
    let first = nodes[FIRST].device();
    let slot = slot_of(&nodes[SECOND].core, &first);
    nodes[SECOND].core.peer_table[slot].peer.as_mut().unwrap().link.may_receive_from = false;
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Permission);
    nodes[SECOND].core.peer_table[slot].peer.as_mut().unwrap().link.may_receive_from = true;
    // Taken once; a second setup packet of the number is not.
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
    // A forgotten transfer ends, and its number and those below are refused.
    events_of(&mut nodes, SECOND);
    nodes[SECOND].core.forget_transfers(first.as_bytes(), number.plus(1).get()).unwrap();
    let (events, _) = events_of(&mut nodes, SECOND);
    let incoming = TransferId { device: first, direction: Direction::Incoming, transfer_number: number };
    assert_eq!(events, [Event::TransferEnded { transfer: incoming, reason: EndReason::Forgotten }]);
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number.plus(1), TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    // From a suspended sender; a suspended receiver takes it (goal 9).
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, SECOND);
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number.plus(2), TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Suspension);
    let mut own = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2));
    own.suspended = vec![SECOND_LINE];
    certify(&mut nodes, &group, &own, SECOND);
    let packet = setup_packet(&mut nodes, FIRST, SECOND, number.plus(2), TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    let own = nodes[SECOND].device();
    assert_eq!(nodes[SECOND].core.forget_transfers(own.as_bytes(), number.get()), Err(Status::NoPeerSession));
}

#[test]
fn a_member_takes_a_setup_packet_with_the_line_that_came_beside_the_announcement() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), SECOND);
    // The sender, not certified, has sent no line packet: its line came beside its session announcement.
    let first = nodes[FIRST].device();
    let slot = slot_of(&nodes[SECOND].core, &first);
    assert!(!nodes[SECOND].core.peer_table[slot].peer.as_ref().unwrap().line_held);
    let packet = setup_packet(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &packet), Ok(()));
    assert!(reported(&mut nodes, SECOND, EVENT_KIND_TRANSFER_OPENED));
}

#[test]
fn a_command_past_the_last_transfer_number_says_so_also_when_no_session_can_begin() {
    for last_session in [false, true] {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, _) = ready(&mut memories);
        let core = &mut nodes[FIRST].core;
        core.transfers.last_number = Some(Number::LAST);
        if last_session {
            core.boot_count = Some(Number::LAST);
        } else {
            fill_records(core);
        }
        assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::NumberExhausted), "last session: {last_session}");
        assert_eq!(nodes[FIRST].core.state().role == super::names::Role::Stopped, last_session);
    }
}

#[test]
fn a_command_past_the_last_transfer_number_says_so_before_it_looks_at_the_pipe_the_permission_and_the_places() {
    type Change = fn(&mut Node<'_>, usize);
    let changes: [Change; 4] = [
        |node, slot| node.core.forget_peer(slot),
        |node, slot| node.core.peer_table[slot].peer.as_mut().unwrap().pipe.keys = None,
        |node, slot| node.core.peer_table[slot].peer.as_mut().unwrap().link.may_send_to = false,
        |node, _| fill_events(&mut node.core),
    ];
    for (case, change) in changes.into_iter().enumerate() {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, _) = ready(&mut memories);
        let second = nodes[SECOND].device();
        let first = &mut nodes[FIRST];
        let slot = first.core.peer_slot(second.as_bytes()).unwrap();
        first.core.transfers.last_number = Some(Number::LAST);
        let boot_count = first.core.state().boot_count.unwrap();
        change(first, slot);
        assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::NumberExhausted), "case {case}");
        assert_eq!(nodes[FIRST].core.state().boot_count, Some(boot_count.plus(1)), "case {case}: a new session begins");
    }
}

#[test]
fn a_data_packet_is_taken_only_as_the_text_allows() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let number = MIN_PACKET_NUMBER;
    let to_second = (FIRST, SECOND, number);
    // Before its setup packet.
    let early = data_packet(&mut nodes, to_second, FIRST_PACKET, false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &early), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::None);
    let setup = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, SECOND, FIRST, &setup).unwrap();
    // Beyond the declared length.
    let beyond = data_packet(&mut nodes, to_second, Number::of(LENGTH + 1), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &beyond), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::TransferLength);
    assert_eq!(nodes[SECOND].core.last_error().unwrap().packet_number, Some(Number::of(LENGTH + 1)));
    // Taken once.
    let packet = data_packet(&mut nodes, to_second, FIRST_PACKET.plus(1), false);
    give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    let again = data_packet(&mut nodes, to_second, FIRST_PACKET.plus(1), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &again), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
    // Marked last below a packet taken.
    let last_too_low = data_packet(&mut nodes, to_second, FIRST_PACKET, true);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &last_too_low), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::TransferLength);
    // The packet marked last ends what can come: one above it is beyond the transfer.
    let last = data_packet(&mut nodes, to_second, Number::of(LENGTH - 1), true);
    give_to(&mut nodes, SECOND, FIRST, &last).unwrap();
    let after = data_packet(&mut nodes, to_second, Number::of(LENGTH), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &after), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::TransferLength);
    assert_eq!(
        nodes[SECOND].core.forget_packets(first.as_bytes(), number.plus(1), FIRST_PACKET.get()),
        Err(Status::UnknownTransfer)
    );
    // Forgetting the one packet missing completes the transfer, which stays remembered.
    nodes[SECOND].core.forget_packets(first.as_bytes(), number, FIRST_PACKET.get()).unwrap();
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    let forgotten = data_packet(&mut nodes, to_second, FIRST_PACKET, false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &forgotten), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    let again = data_packet(&mut nodes, to_second, FIRST_PACKET.plus(1), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &again), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
}

#[test]
fn the_receive_limit_of_an_application_protocol_bounds_its_transfers() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let limit = FIRST_PACKET.plus(1);
    nodes[SECOND].core.set_receive_limit(PROTOCOL, limit.get()).unwrap();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (events, _) = events_of(&mut nodes, SECOND);
    assert!(matches!(events[..], [Event::TransferOpened { receive_limit, .. }] if receive_limit == limit.get()));
    let beyond = data_packet(&mut nodes, (FIRST, SECOND, number), limit.plus(1), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &beyond), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::TransferLength);
    // Every packet up to the limit taken: the transfer is taken whole.
    for packet_number in FIRST_PACKET.up_to(limit) {
        let packet = data_packet(&mut nodes, (FIRST, SECOND, number), packet_number, false);
        give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    }
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    // The table of limits is bounded; the default limit frees an entry.
    let mut protocol = OTHER_PROTOCOL;
    // The protocol of the tests holds one entry already.
    for _ in 1..RECEIVE_LIMIT_ENTRIES {
        nodes[SECOND].core.set_receive_limit(protocol, limit.get()).unwrap();
        protocol += 1;
    }
    assert_eq!(nodes[SECOND].core.set_receive_limit(protocol, limit.get()), Err(Status::Capacity));
    nodes[SECOND].core.set_receive_limit(PROTOCOL, DEFAULT_RECEIVE_LIMIT).unwrap();
    nodes[SECOND].core.set_receive_limit(protocol, limit.get()).unwrap();
}

#[test]
fn packets_far_ahead_slide_the_window_of_a_transfer() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let long = RECEIVE_WINDOW * 2;
    let first = nodes[FIRST].device();
    let receiver = nodes[SECOND].device();
    let number = nodes[FIRST].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), long, PROTOCOL).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let far = data_packet(&mut nodes, (FIRST, SECOND, number), Number::of(long), false);
    give_to(&mut nodes, SECOND, FIRST, &far).unwrap();
    // The numbers that slid out are forgotten; those in the window are still taken.
    let slid = data_packet(&mut nodes, (FIRST, SECOND, number), Number::of(long - RECEIVE_WINDOW), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &slid), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    let inside = data_packet(&mut nodes, (FIRST, SECOND, number), Number::of(long - RECEIVE_WINDOW + 1), false);
    give_to(&mut nodes, SECOND, FIRST, &inside).unwrap();
    assert_eq!(nodes[SECOND].core.forget_packets(first.as_bytes(), number, NO_PACKETS), Ok(()));
}

#[test]
fn transfers_end_when_either_side_begins_a_new_session() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let (first, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    let to_host = open(&mut nodes, FIRST, HOST).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, FIRST);
    events_of(&mut nodes, SECOND);
    // The second member begins a new session: its incoming transfer ends with its session, and
    // the sender's outgoing one ends once it takes the new session.
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[SECOND].core);
    let (events, _) = events_of(&mut nodes, SECOND);
    let incoming = TransferId { device: first, direction: Direction::Incoming, transfer_number: number };
    assert!(events.contains(&Event::TransferEnded { transfer: incoming, reason: EndReason::SessionEnded }));
    assert_eq!(settle(&mut nodes), []);
    let (events, _) = events_of(&mut nodes, FIRST);
    let outgoing = TransferId { device: second, direction: Direction::Outgoing, transfer_number: number };
    assert!(events.contains(&Event::TransferEnded { transfer: outgoing, reason: EndReason::PeerRestarted }));
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.plus(1).get(), false, PAYLOAD),
        Err(Status::UnknownTransfer)
    );
    // The transfer to the host goes on, and the host takes it whole.
    send(&mut nodes, (FIRST, HOST, to_host), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(held_transfers(&nodes[HOST].core), ONE_WHOLE);
    assert_eq!(held_transfers(&nodes[FIRST].core), ONE_WHOLE, "sent whole");
    assert_eq!(held_transfers(&nodes[SECOND].core), NONE_HELD);
}

#[test]
fn a_transfer_sent_whole_gives_its_place_to_the_next_one() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    // More transfers than places, one after another: none is refused for the ones before it.
    let numbers: Vec<Number> = (0..=OPEN_TRANSFERS)
        .map(|_| {
            let number = open(&mut nodes, FIRST, SECOND).unwrap();
            send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
            assert_eq!(settle(&mut nodes), []);
            let (events, _) = events_of(&mut nodes, FIRST);
            assert!(!events.iter().any(|event| matches!(event, Event::TransferEnded { .. })));
            events_of(&mut nodes, SECOND);
            number
        })
        .collect();
    assert_eq!(held_transfers(&nodes[FIRST].core), (0, usize::try_from(OPEN_TRANSFERS).unwrap()));
    // The one with the lowest number gave its place; the last is still known as sent whole.
    let (lowest, last) = (*numbers.first().unwrap(), *numbers.last().unwrap());
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, lowest), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::UnknownTransfer)
    );
    assert_eq!(send(&mut nodes, (FIRST, SECOND, last), FIRST_PACKET.get(), false, PAYLOAD), Err(Status::TransferLimit));
    // Open transfers take every place; only then is there no room.
    for _ in 0..OPEN_TRANSFERS {
        open(&mut nodes, FIRST, SECOND).unwrap();
    }
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::Capacity));
}

#[test]
fn a_transfer_sent_whole_gives_its_place_before_one_taken_whole() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    // One transfer taken whole by the second member, and in every other place one it sent whole.
    let taken = MIN_PACKET_NUMBER;
    give_setup(&mut nodes, FIRST, SECOND, taken).unwrap();
    give_only_packet(&mut nodes, FIRST, SECOND, taken).unwrap();
    events_of(&mut nodes, SECOND);
    let sent: Vec<Number> = (1..OPEN_TRANSFERS)
        .map(|_| {
            let number = open(&mut nodes, SECOND, FIRST).unwrap();
            send(&mut nodes, (SECOND, FIRST, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
            assert_eq!(settle(&mut nodes), []);
            events_of(&mut nodes, FIRST);
            number
        })
        .collect();
    assert_eq!(held_transfers(&nodes[SECOND].core), (0, usize::try_from(OPEN_TRANSFERS).unwrap()));
    // The next one takes the place of the first sent whole; the one taken whole is still held, and
    // the threshold of its sender has not risen.
    open(&mut nodes, SECOND, FIRST).unwrap();
    let lowest = *sent.first().unwrap();
    assert_eq!(
        send(&mut nodes, (SECOND, FIRST, lowest), FIRST_PACKET.get(), false, PAYLOAD),
        Err(Status::UnknownTransfer)
    );
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, taken), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
}

#[test]
fn an_ended_transfer_is_reported_once_the_table_of_events_has_room() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, SECOND);
    let core = &mut nodes[SECOND].core;
    fill_events(core);
    logged_statuses(core);
    core.forget_transfers(first.as_bytes(), number.get()).unwrap();
    // The transfer holds its place until its end is reported, ended for every command; the
    // report waits without an error.
    assert!(core.transfer_table.iter().any(|slot| slot.transfer.is_some()));
    assert_eq!(core.forget_packets(first.as_bytes(), number, FIRST_PACKET.get()), Err(Status::UnknownTransfer));
    assert!(!logged_statuses(core).contains(&Status::Capacity));
    let (events, _) = events_of(&mut nodes, SECOND);
    assert_eq!(events.iter().filter(|event| event.kind() == EVENT_KIND_TRANSFER_ENDED).count(), 1);
    assert!(nodes[SECOND].core.transfer_table.iter().all(|slot| slot.transfer.is_none()));
    assert_eq!(
        EVENT_KIND_TRANSFER_WRITABLE,
        Event::TransferWritable {
            transfer: TransferId { device: first, direction: Direction::Outgoing, transfer_number: number },
            writable_packets: NO_PACKETS,
            next_packet_number: FIRST_PACKET,
        }
        .kind()
    );
}

#[test]
fn the_host_sends_transfers_to_a_member_and_takes_them_from_one() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let host = nodes[HOST].device();
    // Before it issues a certificate, the host opens none, and a session it does not hold is no
    // matter yet.
    for receiver in [nodes[FIRST].device(), host] {
        let opened = nodes[HOST].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), LENGTH, PROTOCOL);
        assert_eq!(opened, Err(Status::NotReady));
    }
    // The test signs the certificates of this host itself. A member takes its transfer, and it
    // takes one from a member (format 9.5).
    nodes[HOST].core.certificate.in_session = true;
    let to_member = open(&mut nodes, HOST, FIRST).unwrap();
    send(&mut nodes, (HOST, FIRST, to_member), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (_, payloads) = events_of(&mut nodes, FIRST);
    assert_eq!(payloads, [PAYLOAD.to_vec()]);
    let number = open(&mut nodes, FIRST, HOST).unwrap();
    send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (_, payloads) = events_of(&mut nodes, HOST);
    assert_eq!(payloads, [PAYLOAD.to_vec()]);
    assert!(nodes[HOST].core.peer_slot(host.as_bytes()).is_none());
}

#[test]
fn the_sender_gives_nothing_while_suspended_and_marks_last_above_every_number_given() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    let to_second = (FIRST, SECOND, number);
    let highest = FIRST_PACKET.plus(2);
    send(&mut nodes, to_second, highest.get(), false, PAYLOAD).unwrap();
    send(&mut nodes, to_second, FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    assert_eq!(send(&mut nodes, to_second, highest.get() - 1, true, PAYLOAD), Err(Status::InvalidArgument));
    // Suspended, the sender gives nothing and sends nothing it queued: no setup packet, no data.
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, FIRST);
    assert_eq!(send(&mut nodes, to_second, highest.plus(1).get(), true, PAYLOAD), Err(Status::Suspended));
    // The suspension comes before what the transfer or a session not held would refuse.
    assert_eq!(send(&mut nodes, to_second, LENGTH + 1, false, PAYLOAD), Err(Status::Suspended));
    let unknown = (FIRST, SECOND, number.plus(1));
    assert_eq!(send(&mut nodes, unknown, FIRST_PACKET.get(), false, PAYLOAD), Err(Status::Suspended));
    let own = nodes[FIRST].device();
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, own.as_bytes(), LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::Suspended));
    assert_eq!(settle(&mut nodes), []);
    let (events, _) = events_of(&mut nodes, SECOND);
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn a_raised_threshold_of_transfers_is_not_lowered_and_touches_no_outgoing_transfer() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let outgoing = open(&mut nodes, SECOND, FIRST).unwrap();
    let incoming = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let threshold = incoming.plus(2);
    nodes[SECOND].core.forget_transfers(first.as_bytes(), threshold.get()).unwrap();
    nodes[SECOND].core.forget_transfers(first.as_bytes(), incoming.get()).unwrap();
    let below = setup_packet(&mut nodes, FIRST, SECOND, threshold, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &below), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    // The threshold is of the transfers the first member sends; the second's own goes on.
    send(&mut nodes, (SECOND, FIRST, outgoing), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    assert!(reported(&mut nodes, FIRST, EVENT_KIND_PACKET_ACCEPTED));
}

#[test]
fn a_member_takes_the_hosts_setup_packet_before_any_certificate() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    // The host's line comes with the group state, not in a line packet.
    let packet = setup_packet(&mut nodes, HOST, FIRST, MIN_PACKET_NUMBER, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    assert!(reported(&mut nodes, FIRST, EVENT_KIND_TRANSFER_OPENED));
}

#[test]
fn a_receive_limit_of_no_packets_completes_a_transfer_at_its_setup() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let none = NO_PACKETS;
    nodes[SECOND].core.set_receive_limit(PROTOCOL, none).unwrap();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (events, _) = events_of(&mut nodes, SECOND);
    assert!(matches!(events[..], [Event::TransferOpened { receive_limit, .. }] if receive_limit == none));
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    let again = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &again), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
}

#[test]
fn only_a_packet_taken_shows_that_a_device_holds_the_group_state_that_names_it() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let slot = slot_of(&nodes[HOST].core, &nodes[FIRST].device());
    let unnamed_from = |nodes: &[Node<'_>]| nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap().unnamed_from;
    nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap().unnamed_from = Some(TEST_GROUP_STATE_NUMBER);
    let of_no_transfer = data_packet(&mut nodes, (FIRST, HOST, MIN_PACKET_NUMBER), FIRST_PACKET, false);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &of_no_transfer), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::None);
    assert_eq!(unnamed_from(&nodes), Some(TEST_GROUP_STATE_NUMBER));
    let setup = setup_packet(&mut nodes, FIRST, HOST, MIN_PACKET_NUMBER, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, HOST, FIRST, &setup).unwrap();
    assert_eq!(unnamed_from(&nodes), None);
}

#[test]
fn a_data_packet_is_checked_against_what_its_transfer_holds() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let number = MIN_PACKET_NUMBER;
    let to_second = (FIRST, SECOND, number);
    let setup = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, SECOND, FIRST, &setup).unwrap();
    let highest = FIRST_PACKET.plus(2);
    for packet_number in [highest, FIRST_PACKET] {
        let packet = data_packet(&mut nodes, to_second, packet_number, false);
        give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    }
    // Marked last below the highest packet taken, though above the one taken last.
    let between = FIRST_PACKET.plus(1);
    let last_too_low = data_packet(&mut nodes, to_second, between, true);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &last_too_low), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::TransferLength);
    let other_state = data_packet_of(&mut nodes, to_second, between, false, TEST_GROUP_STATE_NUMBER.plus(1));
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &other_state), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::GroupStateNumber);
    // The number is that of the group state held, which is of the epoch before: the device holds none of its own.
    let member = nodes[SECOND].core.group.as_mut().unwrap();
    member.state_epoch = member.state_epoch.checked_sub(1).unwrap();
    let between_epochs = data_packet(&mut nodes, to_second, between, false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &between_epochs), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::GroupStateNumber);
    let member = nodes[SECOND].core.group.as_mut().unwrap();
    member.state_epoch = member.epoch;
    nodes[SECOND].core.forget_packets(first.as_bytes(), number, between.get()).unwrap();
    let forgotten = data_packet(&mut nodes, to_second, between, false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &forgotten), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    events_of(&mut nodes, SECOND);
    // From a sender suspended after its setup packet.
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, SECOND);
    let suspended = data_packet(&mut nodes, to_second, Number::of(LENGTH), false);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &suspended), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Suspension);
}

#[test]
fn a_lower_number_is_taken_after_a_higher_one_is_taken_whole() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let (lower, higher) = (MIN_PACKET_NUMBER, MIN_PACKET_NUMBER.plus(1));
    give_setup(&mut nodes, FIRST, SECOND, higher).unwrap();
    give_only_packet(&mut nodes, FIRST, SECOND, higher).unwrap();
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    events_of(&mut nodes, SECOND);
    // The network reordered the two: the lower comes after the higher is taken whole.
    give_setup(&mut nodes, FIRST, SECOND, lower).unwrap();
    assert!(reported(&mut nodes, SECOND, EVENT_KIND_TRANSFER_OPENED));
    give_only_packet(&mut nodes, FIRST, SECOND, lower).unwrap();
    assert!(reported(&mut nodes, SECOND, EVENT_KIND_PACKET_ACCEPTED));
    // Neither is taken again.
    for number in [lower, higher] {
        assert_eq!(give_setup(&mut nodes, FIRST, SECOND, number), Err(Status::Discarded));
        assert_eq!(refused(&nodes, SECOND), Rule::Once);
    }
}

#[test]
fn a_transfer_taken_whole_is_forgotten_only_when_its_place_is_needed() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    // Two open transfers of the first member, and two taken whole above them: the table is full.
    let numbers: Vec<Number> = (0..=OPEN_TRANSFERS).map(|offset| MIN_PACKET_NUMBER.plus(offset)).collect();
    let (open_low, open_high, whole_low, whole_high) = (numbers[0], numbers[1], numbers[2], numbers[3]);
    for number in [whole_low, whole_high] {
        give_setup(&mut nodes, FIRST, SECOND, number).unwrap();
        give_only_packet(&mut nodes, FIRST, SECOND, number).unwrap();
        events_of(&mut nodes, SECOND);
    }
    give_setup(&mut nodes, FIRST, SECOND, open_low).unwrap();
    events_of(&mut nodes, SECOND);
    // A full table: the new transfer takes the place of the transfer taken whole with the lowest
    // number, and the threshold of its sender rises to that number.
    give_setup(&mut nodes, FIRST, SECOND, open_high).unwrap();
    assert_eq!(held_transfers(&nodes[SECOND].core), (2, 1));
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, whole_low), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, whole_high), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
    // Open transfers below the threshold go on, with no event of an end.
    let (events, _) = events_of(&mut nodes, SECOND);
    assert!(events.iter().all(|event| event.kind() != EVENT_KIND_TRANSFER_ENDED), "{events:?}");
    let packet = data_packet(&mut nodes, (FIRST, SECOND, open_low), FIRST_PACKET, false);
    give_to(&mut nodes, SECOND, FIRST, &packet).unwrap();
    assert!(reported(&mut nodes, SECOND, EVENT_KIND_PACKET_ACCEPTED));
    // The application opening a transfer forgets the last one taken whole.
    let first = nodes[FIRST].device();
    let outgoing = nodes[SECOND].core.open_transfer(MESSAGE_TIME, first.as_bytes(), LENGTH, PROTOCOL).unwrap();
    assert_eq!(held_transfers(&nodes[SECOND].core), (usize::try_from(OPEN_TRANSFERS).unwrap(), 0));
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, whole_high), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    // With none taken whole, a full table takes no setup packet and opens no transfer.
    let next = whole_high.plus(1);
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, next), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Capacity);
    assert_eq!(
        nodes[SECOND].core.open_transfer(MESSAGE_TIME, first.as_bytes(), LENGTH, PROTOCOL),
        Err(Status::Capacity)
    );
    nodes[SECOND].core.cancel_transfer(MESSAGE_TIME, first.as_bytes(), outgoing).unwrap();
    give_setup(&mut nodes, FIRST, SECOND, next).unwrap();
}

#[test]
fn transfers_taken_whole_are_forgotten_without_an_event_with_what_restarts_their_numbers() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let (number, other) = (MIN_PACKET_NUMBER, MIN_PACKET_NUMBER.plus(1));
    for to in [SECOND, HOST] {
        give_setup(&mut nodes, FIRST, to, number).unwrap();
        give_only_packet(&mut nodes, FIRST, to, number).unwrap();
    }
    events_of(&mut nodes, SECOND);
    give_setup(&mut nodes, FIRST, SECOND, other).unwrap();
    give_only_packet(&mut nodes, FIRST, SECOND, other).unwrap();
    events_of(&mut nodes, SECOND);
    // Forgetting transfers up to a threshold takes those taken whole at or below it, silently.
    nodes[SECOND].core.forget_transfers(first.as_bytes(), number.get()).unwrap();
    assert_eq!(held_transfers(&nodes[SECOND].core), ONE_WHOLE);
    assert_eq!(events_of(&mut nodes, SECOND).0, []);
    // A new session of the receiver, or of the sender, takes the rest.
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[SECOND].core);
    assert_eq!(held_transfers(&nodes[SECOND].core), NONE_HELD);
    assert!(!reported(&mut nodes, SECOND, EVENT_KIND_TRANSFER_ENDED));
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(held_transfers(&nodes[HOST].core), ONE_WHOLE);
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(held_transfers(&nodes[HOST].core), NONE_HELD);
    assert!(!reported(&mut nodes, HOST, EVENT_KIND_TRANSFER_ENDED));
}

#[test]
fn a_transfer_taken_whole_is_remembered_while_its_sender_is_revoked() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    give_setup(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER).unwrap();
    give_only_packet(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER).unwrap();
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    revoking.revoked = vec![FIRST_LINE];
    certify(&mut nodes, &group, &revoking, SECOND);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), SECOND);
    events_of(&mut nodes, SECOND);
    // The revocation is lifted in the same session and group state: its setup packet is still
    // not taken.
    assert_eq!(give_setup(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Once);
}

#[test]
fn a_transfer_not_taken_whole_is_not_taken_again_once_the_revocation_of_its_sender_is_lifted() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let setup = setup_packet(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER, TEST_GROUP_STATE_NUMBER);
    let data = data_packet(&mut nodes, (FIRST, SECOND, MIN_PACKET_NUMBER), FIRST_PACKET, false);
    for packet in [&setup, &data] {
        give_to(&mut nodes, SECOND, FIRST, packet).unwrap();
    }
    assert_eq!(events_of(&mut nodes, SECOND).1, [PAYLOAD]);
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    revoking.revoked = vec![FIRST_LINE];
    certify(&mut nodes, &group, &revoking, SECOND);
    let (mut events, _) = events_of(&mut nodes, SECOND);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), SECOND);
    events.append(&mut events_of(&mut nodes, SECOND).0);
    let ended = |event: &&Event| matches!(event, Event::TransferEnded { reason: EndReason::PeerKeyRevoked, .. });
    assert_eq!(events.iter().filter(ended).count(), 1);
    assert_eq!(held_transfers(&nodes[SECOND].core), NONE_HELD);
    // The revocation is lifted in the same session and group state, under the same keys of the pipe:
    // the same packets, given again, open no transfer and bring no payload a second time.
    for packet in [&setup, &data] {
        assert_eq!(give_to(&mut nodes, SECOND, FIRST, packet), Err(Status::Discarded));
        assert_eq!(refused(&nodes, SECOND), Rule::Threshold);
    }
    let (events, payloads) = events_of(&mut nodes, SECOND);
    assert!(events.is_empty() && payloads.is_empty(), "{events:?}");
    // A transfer of a later number is taken as before.
    give_setup(&mut nodes, FIRST, SECOND, MIN_PACKET_NUMBER.plus(1)).unwrap();
}

#[test]
fn a_member_suspended_in_an_earlier_session_sends_nothing_to_the_host_before_a_later_certificate() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![FIRST_LINE];
    certify(&mut nodes, &group, &suspending, FIRST);
    assert_eq!(open(&mut nodes, FIRST, HOST), Err(Status::Suspended));
    // In its next session the device still holds that certificate, and has taken none in the session.
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    assert_eq!(settle(&mut nodes), []);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.suspended), (false, true));
    assert_eq!(open(&mut nodes, FIRST, HOST), Err(Status::Suspended));
    let sent = send(&mut nodes, (FIRST, HOST, MIN_PACKET_NUMBER), FIRST_PACKET.get(), true, PAYLOAD);
    assert_eq!(sent, Err(Status::Suspended));
    assert!(collect(&mut nodes).iter().all(|message| message.from != FIRST));
    // A later certificate that names its line no more ends it.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), FIRST);
    let number = open(&mut nodes, FIRST, HOST).unwrap();
    send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert!(collect(&mut nodes).iter().any(|message| message.from == FIRST && reaches(&nodes, message, HOST)));
}

#[test]
fn a_suspended_member_takes_the_transfers_of_the_host_and_of_another_member() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group) = ready(&mut memories);
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![SECOND_LINE];
    certify(&mut nodes, &group, &suspending, SECOND);
    events_of(&mut nodes, SECOND);
    for from in [FIRST, HOST] {
        give_setup(&mut nodes, from, SECOND, MIN_PACKET_NUMBER).unwrap();
        give_only_packet(&mut nodes, from, SECOND, MIN_PACKET_NUMBER).unwrap();
        let (events, _) = events_of(&mut nodes, SECOND);
        let kinds: Vec<u32> = events.iter().map(|event| event.kind()).collect();
        assert_eq!(kinds, [EVENT_KIND_TRANSFER_OPENED, EVENT_KIND_PACKET_ACCEPTED]);
    }
}

#[test]
fn a_member_sends_to_the_host_before_any_certificate_and_to_no_one_else() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = started_group(&mut memories, transfer_config());
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::NotReady));
    let number = open(&mut nodes, FIRST, HOST).unwrap();
    send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (_, payloads) = events_of(&mut nodes, HOST);
    assert_eq!(payloads, [PAYLOAD.to_vec()]);
}

/// Whether `core` holds the line of `device` from a line packet, and whether it holds the keys of a pipe
/// with it.
fn holds_line_or_keys(core: &Core<'_>, device: &KeyReference) -> (bool, bool) {
    let peer = core.peer_slot(device.as_bytes()).and_then(|slot| core.peer_table[slot].peer.as_ref());
    peer.map_or((false, false), |peer| (peer.line_held, peer.pipe.keys.is_some()))
}

#[test]
fn the_host_takes_the_setup_packet_of_a_member_whose_line_packet_has_not_come() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = started_group(&mut memories, transfer_config());
    let (host, first) = (nodes[HOST].device(), nodes[FIRST].device());
    // The transport loses what the first member sends to the host once the two hold the keys of their
    // pipe: its line packet.
    let mut rounds = Rounds::default();
    loop {
        rounds.begin();
        let passed = collect(&mut nodes);
        if passed.is_empty() {
            break;
        }
        nodes.iter_mut().for_each(Node::take_events);
        for message in &passed {
            for to in 0..nodes.len() {
                let is_lost = message.from == FIRST && to == HOST && holds_line_or_keys(&nodes[HOST].core, &first).1;
                if reaches(&nodes, message, to) && !is_lost {
                    let from = nodes[message.from].address;
                    let _ = give(&mut nodes[to].core, &from, &message.bytes);
                }
            }
        }
    }
    assert_eq!(holds_line_or_keys(&nodes[HOST].core, &first), (false, true));
    // The host holds every line of the group state it hosts (format 7.5): it needs no line packet.
    let number = open(&mut nodes, FIRST, HOST).unwrap();
    send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let (events, payloads) = events_of(&mut nodes, HOST);
    assert_eq!(payloads, [PAYLOAD.to_vec()]);
    let opened = TransferId { device: first, direction: Direction::Incoming, transfer_number: number };
    assert!(events.iter().any(|event| matches!(event, Event::TransferOpened { transfer, .. } if *transfer == opened)));
    assert!(nodes[HOST].core.peer_slot(host.as_bytes()).is_none());
}

#[test]
fn a_last_packet_the_key_cannot_seal_ends_its_transfer_with_the_session() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let second = nodes[SECOND].device();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, FIRST);
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), true, PAYLOAD).unwrap();
    let slot = slot_of(&nodes[FIRST].core, &second);
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap().sealed =
        SealCounter::at(first_suite(), None, 0);
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    let (events, _) = events_of(&mut nodes, FIRST);
    let outgoing = TransferId { device: second, direction: Direction::Outgoing, transfer_number: number };
    assert!(events.contains(&Event::TransferEnded { transfer: outgoing, reason: EndReason::SessionEnded }));
}

/// The own line packets owed in a test of a spent key.
const ONE_LINE_OWED: u8 = 1;

/// What waits to be sent in a test of a spent key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Waiting {
    /// The state request to the host.
    StateRequest,
    /// The own line packet to the second member.
    LinePacket,
    /// The setup packet of a transfer to the second member.
    Setup,
    /// A data packet to the host.
    Data,
}

#[test]
fn a_spent_key_ends_the_session_also_without_room_for_the_record_of_the_next_one() {
    for waiting in [Waiting::StateRequest, Waiting::LinePacket, Waiting::Setup, Waiting::Data] {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, _) = ready(&mut memories);
        let (second, host) = (nodes[SECOND].device(), nodes[HOST].device());
        let to_host = open(&mut nodes, FIRST, HOST).unwrap();
        assert_eq!(settle(&mut nodes), []);
        match waiting {
            Waiting::StateRequest => nodes[FIRST].core.state_request_owed = true,
            Waiting::LinePacket => {
                let slot = slot_of(&nodes[FIRST].core, &second);
                nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().lines_owed = ONE_LINE_OWED;
            }
            Waiting::Setup => assert!(open(&mut nodes, FIRST, SECOND).is_ok()),
            Waiting::Data => send(&mut nodes, (FIRST, HOST, to_host), FIRST_PACKET.get(), false, PAYLOAD).unwrap(),
        }
        spend_key(&mut nodes, FIRST, SECOND);
        spend_key(&mut nodes, FIRST, HOST);
        let boot_count = nodes[FIRST].core.state().boot_count.unwrap();
        fill_records(&mut nodes[FIRST].core);
        assert!(is_without_session(&mut nodes[FIRST].core));
        assert_eq!(nodes[FIRST].core.state().boot_count, Some(boot_count));
        assert!(!nodes[FIRST].core.state().ready);
        // A device without a session sends to no device, the host included.
        for other in [HOST, SECOND] {
            assert_eq!(open(&mut nodes, FIRST, other), Err(Status::NotReady));
            let sent = send(&mut nodes, (FIRST, other, to_host), FIRST_PACKET.get(), false, PAYLOAD);
            assert_eq!(sent, Err(Status::NotReady));
        }
        let (events, _) = events_of(&mut nodes, FIRST);
        let transfer = TransferId { device: host, direction: Direction::Outgoing, transfer_number: to_host };
        assert!(events.contains(&Event::TransferEnded { transfer, reason: EndReason::SessionEnded }));
        assert!(!events.iter().any(|event| event.kind() == EVENT_KIND_SESSION_STARTED), "{events:?}");
        // The new session begins by itself once the records are written.
        confirm_records(&mut nodes[FIRST].core);
        settle(&mut nodes);
        assert_eq!(nodes[FIRST].core.state().boot_count, Some(boot_count.plus(1)));
        assert!(reported(&mut nodes, FIRST, EVENT_KIND_SESSION_STARTED));
        assert!(
            nodes[FIRST]
                .core
                .peer_table
                .iter()
                .filter_map(|entry| entry.peer.as_ref())
                .all(|peer| peer.pipe.keys.is_some())
        );
    }
}

/// A call that gives the core a time.
type CallAt = fn(&mut Node<'_>, u64, &KeyReference) -> Result<(), Status>;

#[test]
fn every_call_with_a_time_past_the_lifetime_of_the_session_ends_the_session_first() {
    let calls: [(CallAt, Status); 6] = [
        (
            |node, now, device| node.core.open_transfer(now, device.as_bytes(), LENGTH, PROTOCOL).map(drop),
            Status::NotReady,
        ),
        (
            |node, now, device| {
                node.core.send_data(now, device.as_bytes(), FIRST_TRANSFER, FIRST_PACKET, true, PAYLOAD)
            },
            Status::NotReady,
        ),
        (
            |node, now, device| node.core.cancel_transfer(now, device.as_bytes(), FIRST_TRANSFER),
            Status::UnknownTransfer,
        ),
        (
            |node, now, _| node.core.receive(now, &super::transmit::TransportAddress::EMPTY, 0, 0, &[]),
            Status::Discarded,
        ),
        (|node, now, _| node.core.certify_group_state(now), Status::NotHost),
        (|node, now, _| node.core.handle_timeout(now), Status::Ok),
    ];
    for (case, (call, status)) in calls.into_iter().enumerate() {
        for has_room in [true, false] {
            let mut memories = memories(&transfer_config(), DEVICES);
            let (mut nodes, _) = ready(&mut memories);
            let second = nodes[SECOND].device();
            assert_eq!(open(&mut nodes, FIRST, SECOND), Ok(FIRST_TRANSFER));
            assert_eq!(settle(&mut nodes), []);
            events_of(&mut nodes, FIRST);
            let boot_count = nodes[FIRST].core.state().boot_count.unwrap();
            let deadline = nodes[FIRST].core.poll_deadline().unwrap().unwrap();
            if !has_room {
                fill_records(&mut nodes[FIRST].core);
            }
            let given = call(&mut nodes[FIRST], deadline, &second).err().unwrap_or(Status::Ok);
            assert_eq!(given, status, "case {case}, room {has_room}");
            let first = &mut nodes[FIRST].core;
            let next = if has_room { boot_count.plus(1) } else { boot_count };
            assert_eq!((first.state().boot_count, first.session.is_some()), (Some(next), has_room), "case {case}");
            let pipes = first.peer_table.iter().filter_map(|entry| entry.peer.as_ref());
            assert!(pipes.into_iter().all(|peer| peer.pipe.keys.is_none()), "case {case}");
            confirm_records(first);
            assert_eq!(settle(&mut nodes), []);
            assert_eq!(nodes[FIRST].core.state().boot_count, Some(boot_count.plus(1)), "case {case}");
        }
    }
}

#[test]
fn a_device_whose_spent_key_ends_its_last_session_stops_and_has_nothing_to_send() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, HOST).unwrap();
    assert_eq!(settle(&mut nodes), []);
    send(&mut nodes, (FIRST, HOST, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    spend_key(&mut nodes, FIRST, HOST);
    // Its session is the one under the largest boot count.
    nodes[FIRST].core.boot_count = Some(Number::LAST);
    let core = &mut nodes[FIRST].core;
    assert_eq!(core.poll_transmit().map(|part| part.is_some()), Ok(false));
    assert_eq!(core.state().role, super::names::Role::Stopped);
}

#[test]
fn the_queued_packets_of_an_ended_transfer_are_not_sent() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let second = nodes[SECOND].device();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, SECOND);
    send(&mut nodes, (FIRST, SECOND, number), FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    // The end waits for room in the table of events; its packet goes at once.
    fill_events(&mut nodes[FIRST].core);
    nodes[FIRST].core.end_transfers(Some(second), EndReason::PeerRestarted);
    assert_eq!(settle(&mut nodes), []);
    assert!(!reported(&mut nodes, SECOND, EVENT_KIND_PACKET_ACCEPTED));
}

#[test]
fn a_transfer_of_the_number_of_one_that_ended_is_taken_once_that_end_is_reported() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let first = nodes[FIRST].device();
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, SECOND);
    // The end of the transfer the second member takes waits for room in its table of events;
    // the first member's next session numbers its transfers anew.
    fill_events(&mut nodes[SECOND].core);
    nodes[SECOND].core.end_transfers(Some(first), EndReason::PeerRestarted);
    nodes[SECOND].core.poll_event().unwrap();
    // The room that came is for the end of the transfer before.
    let setup = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &setup), Err(Status::Discarded));
    assert_eq!(refused(&nodes, SECOND), Rule::Capacity);
    nodes[SECOND].core.poll_event().unwrap();
    let setup = setup_packet(&mut nodes, FIRST, SECOND, number, TEST_GROUP_STATE_NUMBER);
    give_to(&mut nodes, SECOND, FIRST, &setup).unwrap();
    let id = TransferId { device: first, direction: Direction::Incoming, transfer_number: number };
    let (events, _) = events_of(&mut nodes, SECOND);
    let ended = events
        .iter()
        .position(|event| *event == Event::TransferEnded { transfer: id, reason: EndReason::PeerRestarted });
    let opened =
        events.iter().position(|event| matches!(event, Event::TransferOpened { transfer, .. } if *transfer == id));
    assert!(ended.is_some() && ended < opened, "{events:?}");
}

#[test]
fn a_transfer_of_the_number_of_one_that_ended_is_opened_once_that_end_is_reported() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    assert_eq!(settle(&mut nodes), []);
    events_of(&mut nodes, FIRST);
    // The end waits for room in the table of events when the numbers of the transfers begin anew.
    let core = &mut nodes[FIRST].core;
    fill_events(core);
    core.end_transfers(None, EndReason::GroupStateChanged);
    core.restart_transfer_numbers();
    core.poll_event().unwrap();
    assert_eq!(open(&mut nodes, FIRST, SECOND), Err(Status::Capacity), "the room that came is for the end");
    nodes[FIRST].core.poll_event().unwrap();
    assert_eq!(open(&mut nodes, FIRST, SECOND), Ok(number), "the same number comes again");
    let (events, _) = events_of(&mut nodes, FIRST);
    let id = TransferId { device: nodes[SECOND].device(), direction: Direction::Outgoing, transfer_number: number };
    let ended = events
        .iter()
        .position(|event| *event == Event::TransferEnded { transfer: id, reason: EndReason::GroupStateChanged });
    let writable =
        events.iter().position(|event| matches!(event, Event::TransferWritable { transfer, .. } if *transfer == id));
    assert!(ended.is_some() && ended < writable, "{events:?}");
}

#[test]
fn the_transfers_of_a_session_end_before_the_next_one_is_reported() {
    for fills in [false, true] {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, _) = ready(&mut memories);
        let numbers = [SECOND, HOST].map(|to| open(&mut nodes, FIRST, to).unwrap());
        assert_eq!(settle(&mut nodes), []);
        events_of(&mut nodes, FIRST);
        nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
        if fills {
            // Room for one event comes at a time.
            fill_events(&mut nodes[FIRST].core);
        }
        confirm_records(&mut nodes[FIRST].core);
        let (events, _) = events_of(&mut nodes, FIRST);
        let started = events.iter().position(|event| *event == Event::SessionStarted).unwrap();
        let ended = events[..started].iter().filter(|event| {
            matches!(event, Event::TransferEnded { transfer, reason: EndReason::SessionEnded }
                if numbers.contains(&transfer.transfer_number))
        });
        assert_eq!(ended.count(), numbers.len(), "{events:?}");
    }
}

#[test]
fn a_setup_packet_of_an_ended_transfer_is_not_sent() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    open(&mut nodes, FIRST, SECOND).unwrap();
    events_of(&mut nodes, FIRST);
    let core = &mut nodes[FIRST].core;
    fill_events(core);
    for entry in core.transfer_table.iter_mut() {
        if let Some(transfer) = entry.transfer.as_mut() {
            transfer.ending = Some(EndReason::PeerRestarted);
        }
    }
    assert_eq!(settle(&mut nodes), []);
    assert!(!reported(&mut nodes, SECOND, EVENT_KIND_TRANSFER_OPENED));
}

#[test]
fn room_in_the_queue_is_reported_when_the_table_of_events_has_room_without_an_error() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    for packet_number in (0..QUEUED_PACKETS).map(|offset| FIRST_PACKET.plus(offset)) {
        send(&mut nodes, (FIRST, SECOND, number), packet_number.get(), false, PAYLOAD).unwrap();
    }
    assert_eq!(
        send(&mut nodes, (FIRST, SECOND, number), Number::of(LENGTH).get(), true, PAYLOAD),
        Err(Status::Blocked)
    );
    events_of(&mut nodes, FIRST);
    fill_events(&mut nodes[FIRST].core);
    logged_statuses(&mut nodes[FIRST].core);
    assert_eq!(settle(&mut nodes), []);
    assert!(!logged_statuses(&mut nodes[FIRST].core).contains(&Status::Capacity));
    // Reported once the application takes the events that fill the table.
    assert!(reported(&mut nodes, FIRST, EVENT_KIND_TRANSFER_WRITABLE));
}

#[test]
fn a_device_outside_a_group_opens_no_transfer() {
    let config = transfer_config();
    let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
    let (mut core, _) = keyed_core(&mut memory, config);
    core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut core);
    assert_eq!(core.open_transfer(MESSAGE_TIME, &[], LENGTH, PROTOCOL), Err(Status::WrongState));
}

#[test]
fn a_transfer_whose_last_packet_is_given_is_never_reported_writable() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let number = open(&mut nodes, FIRST, SECOND).unwrap();
    let to_second = (FIRST, SECOND, number);
    events_of(&mut nodes, FIRST);
    send(&mut nodes, to_second, FIRST_PACKET.get(), false, PAYLOAD).unwrap();
    send(&mut nodes, to_second, FIRST_PACKET.plus(1).get(), false, PAYLOAD).unwrap();
    assert_eq!(send(&mut nodes, to_second, FIRST_PACKET.plus(2).get(), true, PAYLOAD), Err(Status::Blocked));
    // With no room for the event, a packet goes and the last packet is given in its place.
    fill_events(&mut nodes[FIRST].core);
    let core = &mut nodes[FIRST].core;
    while core.queue_room() == 0 {
        poll_message(core).unwrap();
    }
    send(&mut nodes, to_second, FIRST_PACKET.plus(2).get(), true, PAYLOAD).unwrap();
    events_of(&mut nodes, FIRST);
    // Room again: nothing more is writable in the transfer.
    let core = &mut nodes[FIRST].core;
    while core.queue_room() == 0 {
        poll_message(core).unwrap();
    }
    let (events, _) = events_of(&mut nodes, FIRST);
    assert!(events.iter().all(|event| event.kind() != EVENT_KIND_TRANSFER_WRITABLE), "{events:?}");
}

#[test]
fn before_its_certificate_a_member_knows_the_host_by_its_line_and_takes_references_of_the_suite() {
    /// Bytes of a reference shorter than the hash of every suite.
    const SHORT_REFERENCE: usize = 5;
    /// The commands that take a reference of a peer.
    const COMMANDS: usize = 5;
    let config = transfer_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let (host, second) = (nodes[HOST].device(), nodes[SECOND].device());
    let core = &mut nodes[FIRST].core;
    assert!(!core.is_ready());
    // No session of the host is held yet: the host is known, its session is not.
    assert_eq!(core.open_transfer(MESSAGE_TIME, host.as_bytes(), LENGTH, PROTOCOL), Err(Status::NoPeerSession));
    assert_eq!(core.open_transfer(MESSAGE_TIME, second.as_bytes(), LENGTH, PROTOCOL), Err(Status::NotReady));
    // A reference of another length than the hash of the suite names no device.
    let short = &host.as_bytes()[..SHORT_REFERENCE];
    let mut longer = host.as_bytes().to_vec();
    longer.push(0);
    for reference in [&[][..], short, &longer] {
        let refused = [
            core.open_transfer(MESSAGE_TIME, reference, LENGTH, PROTOCOL).map(|_| ()),
            core.send_data(MESSAGE_TIME, reference, 1, FIRST_PACKET, false, PAYLOAD),
            core.cancel_transfer(MESSAGE_TIME, reference, 1),
            core.forget_transfers(reference, 1),
            core.forget_packets(reference, 1, 1),
        ];
        assert_eq!(refused, [Err(Status::InvalidArgument); COMMANDS], "{} bytes", reference.len());
    }
}

#[test]
fn a_transfer_shorter_than_the_queue_is_reported_with_every_free_place() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, _) = ready(&mut memories);
    let second = nodes[SECOND].device();
    let shortest = FIRST_PACKET;
    assert!(shortest < Number::of(QUEUED_PACKETS));
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), shortest.get(), PROTOCOL).unwrap();
    let (events, _) = events_of(&mut nodes, FIRST);
    let [Event::TransferWritable { writable_packets, .. }] = events[..] else { panic!("{events:?}") };
    assert_eq!(writable_packets, QUEUED_PACKETS);
}
