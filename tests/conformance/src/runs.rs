// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests that play runs of the bus model on the core share: the suite of a run, a
//! transfer sent whole, what a receiver reported of it, and the order in which the network gives
//! packets.

use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_status};

use crate::group::{Group, Member, event_kinds, settle_network, step_ok};
use crate::observe::{required, supported_suites};
use crate::{Failure, check};

/// The data packets of a transfer of a run.
pub const RUN_TRANSFER_LENGTH: u32 = 2;
/// The application protocol of the transfers of a run, one without a limit of its own.
pub const RUN_TRANSFER_PROTOCOL: u16 = 7;
/// The payload of each data packet of a run.
pub const RUN_PAYLOAD: &[u8] = b"model run";
/// The number of the first data packet; the setup packet is number 0 (format 9.5).
pub const FIRST_DATA_PACKET: u32 = 1;

/// The cipher suite of a run: the first the library supports.
///
/// # Errors
///
/// The library supports no suite.
pub fn run_suite(test: &str) -> Result<cpb_cipher_suite, Failure> {
    supported_suites()
        .first()
        .copied()
        .ok_or_else(|| Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")))
}

/// The group member at `index` of a group of a run.
///
/// # Errors
///
/// The group has no such member.
pub fn member_at(group: &Group, index: usize) -> Result<Member, Failure> {
    group.members.get(index).cloned().ok_or_else(|| Failure::from(format!("the group has no member {index}")))
}

/// What a receiver reported of transfers from `sender` since `mark`: the transfer numbers whose
/// setup packet it took, and the data packets it accepted, as (transfer number, packet number), in
/// order.
#[must_use]
pub fn transfers_taken(world: &World, receiver: usize, mark: usize, sender: &[u8]) -> (Vec<u32>, Vec<(u32, u64)>) {
    let mut opened = Vec::new();
    let mut packets = Vec::new();
    for event in world.events_since(Participant::Device(receiver), mark) {
        if let EventDetail::Transfer { peer, transfer_number, numbers, .. } = &event.detail {
            if peer.as_slice() != sender {
                continue;
            }
            if event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED {
                opened.push(*transfer_number);
            } else if event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED {
                packets.push((*transfer_number, numbers.first().copied().unwrap_or_default()));
            }
        }
    }
    (opened, packets)
}

/// What a receiver reported of a transfer from `sender` since `mark`: whether it took a setup
/// packet, and how many data packets it accepted.
#[must_use]
pub fn taken_since(world: &World, receiver: usize, mark: usize, sender: &[u8]) -> (bool, usize) {
    let (opened, packets) = transfers_taken(world, receiver, mark, sender);
    (!opened.is_empty(), packets.len())
}

/// The sender opens a transfer of `length` data packets to the receiver: gives the status of
/// `cpb_core_open_transfer` and the transfer number.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn open_run_transfer(
    world: &mut World,
    sender: &Member,
    receiver: &Member,
    length: u32,
) -> Result<(cpb_status, u32), Failure> {
    let (call, transfer) = world.open_transfer(sender.device, &receiver.reference, length, RUN_TRANSFER_PROTOCOL)?;
    Ok((call.status, transfer))
}

/// The sender sends data packet `packet` of `transfer`, marked last when `last`: gives the status.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn send_run_packet(
    world: &mut World,
    sender: &Member,
    receiver: &Member,
    transfer: u32,
    packet: u32,
    last: bool,
) -> Result<cpb_status, Failure> {
    let call = world.send_data(sender.device, &receiver.reference, transfer, packet, last, RUN_PAYLOAD)?;
    Ok(call.status)
}

/// The sender opens a transfer to the receiver and sends its data packets, the last with the end
/// mark; returns the status of `cpb_core_open_transfer`.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn send_transfer(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<cpb_status, Failure> {
    let (opened, transfer) = open_run_transfer(world, sender, receiver, RUN_TRANSFER_LENGTH)?;
    if opened == cpb_status::CPB_STATUS_OK {
        for packet in FIRST_DATA_PACKET..=RUN_TRANSFER_LENGTH {
            let call = world.send_data(
                sender.device,
                &receiver.reference,
                transfer,
                packet,
                packet == RUN_TRANSFER_LENGTH,
                RUN_PAYLOAD,
            )?;
            step_ok(world, test, "api.md 4.4, format 9.5", call)?;
        }
    }
    settle_network(world, test)?;
    Ok(opened)
}

/// One transfer from `sender` to `receiver`, checked whole at the receiver.
///
/// # Errors
///
/// The receiver did not take the transfer whole, or a step did not give what the text says.
pub fn transfer_goes_through(
    world: &mut World,
    test: &str,
    section: &str,
    sender: &Member,
    receiver: &Member,
) -> Result<(), Failure> {
    let mark = world.mark();
    let status = send_transfer(world, test, sender, receiver)?;
    let (opened, packets) = taken_since(world, receiver.device, mark, &sender.reference);
    let expected_packets = usize::try_from(RUN_TRANSFER_LENGTH).unwrap_or(usize::MAX);
    check(
        world,
        required(
            test,
            &[],
            section,
            "the sender opens the transfer (CPB_STATUS_OK) and the receiver reports CPB_EVENT_TRANSFER_OPENED and \
             each data packet once",
        ),
        &format!(
            "open_transfer {status:?}; receiver: {}",
            event_kinds(world, Participant::Device(receiver.device), mark)
        ),
        status == cpb_status::CPB_STATUS_OK && opened && packets == expected_packets,
    )
}

/// Takes out of the network the messages in flight that `sender` sent and gives them back in the
/// order they were sent; the rest stay in flight.
#[must_use]
pub fn take_sent_by(world: &mut World, sender: usize) -> Vec<Envelope> {
    let ids: Vec<u64> = world
        .network
        .in_flight()
        .filter(|envelope| envelope.from == Participant::Device(sender))
        .map(|envelope| envelope.id)
        .collect();
    ids.into_iter().filter_map(|id| world.network.take(id)).collect()
}
