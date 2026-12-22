// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the end of the part a group member has in its group: the group closure (format
//! 6.6) and the update unavailable packet (format 9.8), each written before the core stops, and
//! read again after a restart (`api.md` 3.3, 5.2; C.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::ending::GROUP_CLOSURE_FORM;
use super::events::EVENT_KIND_STOPPED;
use super::names::{RecordKind, Role, Rule, StopReason};
use super::records::{ONLY_INDEX, UPDATE_UNAVAILABLE_FORM};
use super::unit_chain::{FIRST_LINE, ready_nodes_with};
use super::unit_group_support::{TEST_EPOCH, TestGroup, owner_key_pair};
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, keyed_core};
use super::unit_state::{EARLIER, LATER, anyone, confirm_with, state_config};
use super::unit_support::*;
use crate::codec::{OWN_MINOR_VERSION, PacketContent, UpdateUnavailablePacketContent};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// A byte after the last field of a message or of a record.
const EXTRA_BYTE: u8 = 0;
/// No epochs after the one held.
const NO_LINKS: usize = 0;

/// The nodes of the tests on one group state, which names the owner key of the next epoch.
fn ready_nodes(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let (nodes, mut groups) = ready_nodes_with(memories, state_config(), NO_LINKS);
    (nodes, groups.remove(0))
}

/// The update unavailable packet of the host for the first group member.
fn unavailable_packet(nodes: &mut [Node<'_>]) -> Vec<u8> {
    let first = nodes[FIRST].device();
    let content = PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent);
    sealed_by(&mut nodes[HOST].core, &first, &content)
}

/// Checks that `node` acts on nothing before the record of `kind` is written, and stops for
/// `reason` once it is; returns the record.
fn assert_ends(node: &mut Node<'_>, kind: RecordKind, reason: StopReason) -> Vec<u8> {
    let polled = poll_record(&mut node.core).unwrap();
    assert_eq!((polled.kind, polled.index, polled.secret), (kind, ONLY_INDEX, false));
    assert_eq!(poll_record(&mut node.core), None);
    assert_eq!(node.core.state().role, Role::Member);
    assert!(node.core.state().ready, "the session goes on until the record is written");
    assert!(node.event_kinds().is_empty());
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    let state = node.core.state();
    assert_eq!((state.role, state.stop_reason, state.peer_count), (Role::Stopped, reason, 0));
    assert_eq!(node.event_kinds(), [EVENT_KIND_STOPPED]);
    assert_eq!(node.core.start_session(START), Err(Status::Stopped));
    polled.bytes
}

/// Checks that the first node goes on as a group member, and nothing of an end stays.
fn assert_goes_on(node: &mut Node<'_>) {
    let state = node.core.state();
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, TEST_EPOCH, EARLIER));
    assert!(state.ready);
    assert!(node.event_kinds().is_empty());
    assert_eq!(poll_record(&mut node.core), None);
    assert_eq!(node.core.group_records.group_closure, None);
}

/// The record of an update unavailable packet.
fn unavailable_record() -> Vec<u8> {
    let kind = u16::try_from(RecordKind::UpdateUnavailable.value()).unwrap();
    [kind.to_be_bytes(), UPDATE_UNAVAILABLE_FORM.to_be_bytes()].concat()
}

#[test]
fn a_member_stores_the_group_closure_and_stops() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = ready_nodes(&mut memories);
    let closure = group.group_closure();
    give(&mut nodes[FIRST].core, &anyone(), &closure).unwrap();
    let record = assert_ends(&mut nodes[FIRST], RecordKind::GroupClosure, StopReason::GroupClosed);
    assert_eq!(record, group.group_closure_record(&closure));
    // A stopped device takes no further message of the group.
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &closure), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Stopped);
}

#[test]
fn a_member_told_that_its_update_is_unavailable_stores_it_and_stops() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    let packet = unavailable_packet(&mut nodes);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    let record = assert_ends(&mut nodes[FIRST], RecordKind::UpdateUnavailable, StopReason::UpdateUnavailable);
    assert_eq!(record, unavailable_record());
}

#[test]
fn a_group_closure_is_taken_only_as_format_6_6_allows() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = ready_nodes(&mut memories);
    let crypto = suite_crypto(first_suite()).unwrap();
    let (closing_private, closing_public) = owner_key_pair(crypto, TEST_EPOCH + 1);
    let (later_private, later_public) = owner_key_pair(crypto, TEST_EPOCH + 2);
    let signed = |public: &[u8], private: &[u8]| group.group_closure_signed(public, private, OWN_MINOR_VERSION, &[]);
    let mut broken = group.group_closure();
    *broken.last_mut().unwrap() ^= 1;
    let refused = [
        // The closure of a later epoch waits until the member passed the epochs it missed.
        (group.in_next_epoch(LATER).group_closure(), Rule::Epoch),
        // The owner key of the epoch held closes nothing, and neither does one no Group names.
        (signed(&group.owner_public, &group.owner_private), Rule::NextOwnerKey),
        (signed(&later_public, &later_private), Rule::NextOwnerKey),
        (signed(&closing_public, &group.owner_private), Rule::Signature),
        (broken, Rule::Signature),
        // One with a tail longer than the core holds.
        (
            group.group_closure_signed(&closing_public, &closing_private, OWN_MINOR_VERSION + 1, &[EXTRA_BYTE]),
            Rule::Capacity,
        ),
    ];
    for (closure, rule) in refused {
        assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &closure), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert_goes_on(&mut nodes[FIRST]);
    }
    give(&mut nodes[FIRST].core, &anyone(), &group.group_closure()).unwrap();
}

#[test]
fn an_end_whose_record_fails_is_dropped_and_its_message_may_come_again() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = ready_nodes(&mut memories);
    let closure = group.group_closure();
    give(&mut nodes[FIRST].core, &anyone(), &closure).unwrap();
    // One change of the group is written at a time.
    let packet = unavailable_packet(&mut nodes);
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &closure), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    confirm_with(&mut nodes[FIRST].core, Status::StorageFailed);
    assert_goes_on(&mut nodes[FIRST]);
    assert!(nodes[FIRST].core.areas.group_closure.iter().all(|byte| *byte == 0));
    // Both may still end its part: an update unavailable packet not taken was not the one it takes.
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::StorageFailed);
    assert_goes_on(&mut nodes[FIRST]);
    give(&mut nodes[FIRST].core, &anyone(), &closure).unwrap();
    assert_ends(&mut nodes[FIRST], RecordKind::GroupClosure, StopReason::GroupClosed);
}

#[test]
fn an_end_waits_for_room_for_its_record_and_its_event() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    let closure = group.group_closure();
    fill_records(core);
    assert_eq!(give(core, &anyone(), &closure), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
    confirm_with(core, Status::Ok);
    give(core, &anyone(), &closure).unwrap();
    fill_events(core);
    confirm_with(core, Status::Ok);
    assert_eq!(core.state().role, Role::Member);
    // The event taken makes the room, which the core finds at the next call.
    core.poll_event().unwrap().unwrap();
    core.poll_event().unwrap().unwrap();
    assert_eq!(core.state().role, Role::Stopped);
}

#[test]
fn a_member_that_stops_meanwhile_keeps_the_first_reason() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &group.group_closure()).unwrap();
    core.stop(StopReason::OwnKeyCopied).unwrap();
    assert_eq!(poll_record(core), None);
    assert!(core.areas.group_closure.iter().all(|byte| *byte == 0));
    assert_eq!(core.state().stop_reason, StopReason::OwnKeyCopied);
}

/// The first node starts again with the records of `group` and those of `more`.
fn restarted(node: &mut Node<'_>, group: &TestGroup, more: &[(RecordKind, Vec<u8>)]) -> Result<(), Status> {
    let records = group.member_records(FIRST_LINE);
    for (kind, bytes) in records.iter().chain(more) {
        load(&mut node.core, *kind, bytes, SESSION_LOAD_PART)?;
    }
    node.core.start_session(START)
}

#[test]
fn a_device_whose_part_ended_stays_stopped_after_a_restart() {
    for (kind, reason) in [
        (RecordKind::GroupClosure, StopReason::GroupClosed),
        (RecordKind::UpdateUnavailable, StopReason::UpdateUnavailable),
    ] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let group = group_of(&nodes, HOST_LINE).naming_next_owner();
        let record = match kind {
            RecordKind::GroupClosure => group.group_closure_record(&group.group_closure()),
            _ => unavailable_record(),
        };
        assert_eq!(restarted(&mut nodes[FIRST], &group, &[(kind, record.clone())]), Err(Status::Stopped));
        let state = nodes[FIRST].core.state();
        assert_eq!((state.role, state.stop_reason), (Role::Stopped, reason));
        assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_STOPPED]);
        // Without the records of its group it says the same.
        let mut memory = Memory::new(&state_config(), EXTRA_BYTE);
        let (mut core, _) = keyed_core(&mut memory, state_config());
        load(&mut core, kind, &record, SESSION_LOAD_PART).unwrap();
        assert_eq!(core.start_session(START), Err(Status::Stopped));
        assert_eq!(core.state().stop_reason, reason);
    }
}

#[test]
fn a_wipe_leaves_nothing_of_the_group_closure() {
    let mut memories = memories(&state_config(), DEVICES);
    {
        let (mut nodes, group) = ready_nodes(&mut memories);
        give(&mut nodes[FIRST].core, &anyone(), &group.group_closure()).unwrap();
        assert_ends(&mut nodes[FIRST], RecordKind::GroupClosure, StopReason::GroupClosed);
        nodes[FIRST].core.wipe().unwrap();
    }
    assert!(memories[FIRST].bytes.iter().all(|byte| *byte == 0));
}

#[test]
fn a_record_of_a_group_closure_that_is_not_of_the_group_is_refused() {
    let mut memories = memories(&state_config(), DEVICES);
    let nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE).naming_next_owner();
    let mut broken = group.group_closure();
    *broken.last_mut().unwrap() ^= 1;
    for (closure, rule) in [(group.in_next_epoch(LATER).group_closure(), Rule::Epoch), (broken, Rule::Signature)] {
        let mut memories = super::unit_pipes_support::memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let record = (RecordKind::GroupClosure, group.group_closure_record(&closure));
        assert_eq!(restarted(&mut nodes[FIRST], &group, &[record]), Err(Status::InvalidRecord));
        assert_eq!(nodes[FIRST].core.last_error().unwrap().rule, rule);
        // The core goes no further.
        assert_eq!(nodes[FIRST].core.start_session(START), Err(Status::WrongState));
    }
}

#[test]
fn the_records_of_an_end_are_read_as_strictly_as_a_message() {
    let mut memories = memories(&state_config(), DEVICES);
    let nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE).naming_next_owner();
    let crypto = suite_crypto(first_suite()).unwrap();
    let (private, public) = owner_key_pair(crypto, TEST_EPOCH + 1);
    let closure = group.group_closure_record(&group.group_closure());
    let tailed = group.group_closure_signed(&public, &private, OWN_MINOR_VERSION + 1, &[EXTRA_BYTE]);
    assert_eq!(closure[size_of::<u16>()..][..size_of::<u16>()], GROUP_CLOSURE_FORM.to_be_bytes());
    let unavailable = unavailable_record();
    let refused = [
        (RecordKind::GroupClosure, ONLY_INDEX, closure[..closure.len() - 1].to_vec()),
        (RecordKind::GroupClosure, ONLY_INDEX, [closure.as_slice(), &[EXTRA_BYTE]].concat()),
        (RecordKind::GroupClosure, ONLY_INDEX, group.group_closure_record(&tailed)),
        (RecordKind::GroupClosure, ONLY_INDEX + 1, closure.clone()),
        (RecordKind::UpdateUnavailable, ONLY_INDEX, [unavailable.as_slice(), &[EXTRA_BYTE]].concat()),
        (RecordKind::UpdateUnavailable, ONLY_INDEX + 1, unavailable.clone()),
    ];
    for (kind, index, record) in refused {
        let mut memory = Memory::new(&state_config(), EXTRA_BYTE);
        let (mut core, _) = keyed_core(&mut memory, state_config());
        assert_eq!(load_at(&mut core, kind, index, &record, SESSION_LOAD_PART), Err(Status::InvalidRecord));
    }
    for (kind, record) in [(RecordKind::GroupClosure, closure), (RecordKind::UpdateUnavailable, unavailable)] {
        let mut memory = Memory::new(&state_config(), EXTRA_BYTE);
        let (mut core, _) = keyed_core(&mut memory, state_config());
        load(&mut core, kind, &record, SESSION_LOAD_PART).unwrap();
        assert_eq!(load(&mut core, kind, &record, SESSION_LOAD_PART), Err(Status::InvalidRecord));
    }
}
