// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the transfers of a device that stops for good (`api.md` 3.3, 6; C.3): each open one has
//! ended before the application is told of the stop, which waits for no more than room for its event.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits};
use super::events::Event;
use super::names::{KeyLocation, Role, StopReason};
use super::transfers::{Direction, EndReason, TransferId};
use super::unit_chain::ready_nodes_with;
use super::unit_group_support::TestGroup;
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, absence_host_line, without_first};
use super::unit_session_support::{START, poll_message};
use super::unit_state::{anyone, confirm_with, state_limits};
use super::unit_support::*;
use crate::codec::{MIN_PACKET_NUMBER, Number};
use crate::status::Status;

/// No epochs after the one held.
const NO_LINKS: usize = 0;
/// The declared length of the transfers of the tests, in data packets.
const LENGTH: u32 = 4;
/// The application protocol of the tests.
const PROTOCOL: u16 = 0x0C0A;
/// Transfers each core of the tests holds at once: one each way, and one sent whole.
const OPEN_TRANSFERS: u32 = 3;
/// Data packets a core of the tests accepts in a transfer.
const RECEIVE_LIMIT: u32 = 100;
/// A payload of the tests.
const PAYLOAD: &[u8] = b"first part";

/// The ways the first node comes to stop for good.
const STOPS: [StopReason; 4] =
    [StopReason::GroupClosed, StopReason::Removed, StopReason::OwnKeyCopied, StopReason::BootCountExhausted];

/// The configuration of the tests.
fn transfer_config() -> Config {
    let limits = Limits { max_open_transfers: OPEN_TRANSFERS, ..state_limits() };
    Config::new(&built_suites(), limits, KeyLocation::InLibrary, RECEIVE_LIMIT).unwrap()
}

/// Opens a transfer from node `from` to node `to` and gives it its first packet, the last one if `whole`.
fn begin_transfer(nodes: &mut [Node<'_>], from: usize, to: usize, whole: bool) -> Number {
    let receiver = nodes[to].device();
    let sender = &mut nodes[from].core;
    let number = sender.open_transfer(MESSAGE_TIME, receiver.as_bytes(), LENGTH, PROTOCOL).unwrap();
    sender.send_data(MESSAGE_TIME, receiver.as_bytes(), number, MIN_PACKET_NUMBER.get(), whole, PAYLOAD).unwrap();
    number
}

/// The first node with a transfer it sends, one it receives and one it has sent whole, its events taken, and
/// the two that are open.
fn with_transfers(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup, [TransferId; 2]) {
    let (mut nodes, mut groups) = ready_nodes_with(memories, transfer_config(), NO_LINKS);
    begin_transfer(&mut nodes, FIRST, SECOND, true);
    let outgoing = begin_transfer(&mut nodes, FIRST, SECOND, false);
    let incoming = begin_transfer(&mut nodes, SECOND, FIRST, false);
    assert_eq!(settle(&mut nodes), []);
    nodes[FIRST].event_kinds();
    let device = nodes[SECOND].device();
    // A packet that is not sent yet, whose payload the core holds.
    let second = MIN_PACKET_NUMBER.plus(1).get();
    nodes[FIRST].core.send_data(MESSAGE_TIME, device.as_bytes(), outgoing, second, false, PAYLOAD).unwrap();
    let open = [
        TransferId { device, direction: Direction::Outgoing, transfer_number: outgoing },
        TransferId { device, direction: Direction::Incoming, transfer_number: incoming },
    ];
    (nodes, groups.remove(0), open)
}

/// Has the first node stop for `reason`.
fn stop_for(nodes: &mut [Node<'_>], group: &TestGroup, reason: StopReason) {
    match reason {
        StopReason::GroupClosed => give(&mut nodes[FIRST].core, &anyone(), &group.group_closure()).unwrap(),
        StopReason::Removed => {
            let removing = without_first(nodes, REMOVING).naming_recovery_key();
            let absence = absence_host_line(&removing, &removing.absence_positions(&nodes[FIRST].public));
            give(&mut nodes[FIRST].core, &anyone(), &absence).unwrap();
        }
        StopReason::BootCountExhausted => {
            nodes[FIRST].core.boot_count = Some(Number::LAST);
            assert_eq!(nodes[FIRST].core.start_session(START), Err(Status::Stopped));
        }
        _ => nodes[FIRST].core.stop(reason).unwrap(),
    }
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
}

/// Checks that `events` tell of the end of each of `open`, once, and then of the stop for `reason`.
fn assert_ends_before_the_stop(events: &[Event], open: &[TransferId], reason: StopReason) {
    let (last, ends) = events.split_last().unwrap();
    assert_eq!(*last, Event::Stopped { reason });
    assert_eq!(ends.len(), open.len(), "{ends:?}");
    for transfer in open {
        let ended = Event::TransferEnded { transfer: *transfer, reason: EndReason::SessionEnded };
        assert!(ends.contains(&ended), "{transfer:?} in {ends:?}");
    }
}

#[test]
fn each_open_transfer_has_ended_before_the_device_stops_for_good() {
    for reason in STOPS {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, group, open) = with_transfers(&mut memories);
        stop_for(&mut nodes, &group, reason);
        let node = &mut nodes[FIRST];
        assert_eq!((node.core.state().role, node.core.state().stop_reason), (Role::Stopped, reason));
        node.take_events();
        assert_ends_before_the_stop(&node.events, &open, reason);
        assert!(node.core.transfer_table.iter().all(|slot| slot.transfer.is_none()));
        let payloads = &node.core.areas.queued_payloads;
        assert!(!payloads.windows(PAYLOAD.len()).any(|part| part == PAYLOAD), "the payload not sent is erased");
        assert!(poll_message(&mut node.core).is_none());
    }
}

#[test]
fn a_stop_without_room_for_its_events_ends_the_session_at_once_and_is_told_of_later() {
    for reason in STOPS {
        let mut memories = memories(&transfer_config(), DEVICES);
        let (mut nodes, group, open) = with_transfers(&mut memories);
        fill_events(&mut nodes[FIRST].core);
        let waiting = nodes[FIRST].core.event_table.len();
        stop_for(&mut nodes, &group, reason);
        let node = &mut nodes[FIRST];
        assert_eq!((node.core.state().role, node.core.state().stop_reason), (Role::Stopped, reason));
        assert!(is_without_session(&mut node.core));
        assert_eq!(node.core.poll_deadline().unwrap(), Some(node.core.time), "its events wait");
        node.take_events();
        let (before, of_the_stop) = node.events.split_at(waiting);
        assert!(before.iter().all(|event| *event == Event::Ready), "{before:?}");
        assert_ends_before_the_stop(of_the_stop, &open, reason);
        assert!(poll_message(&mut node.core).is_none());
        assert_eq!(node.core.poll_deadline().unwrap(), None);
    }
}

#[test]
fn a_wipe_leaves_nothing_to_tell_of_a_stop() {
    let mut memories = memories(&transfer_config(), DEVICES);
    let (mut nodes, group, _) = with_transfers(&mut memories);
    let core = &mut nodes[FIRST].core;
    fill_events(core);
    give(core, &anyone(), &group.group_closure()).unwrap();
    confirm_with(core, Status::Ok);
    core.wipe().unwrap();
    assert!(core.events.is_empty() && core.progress.stop_to_report.is_none());
    assert!(core.transfer_table.iter().all(|slot| slot.transfer.is_none()));
}
