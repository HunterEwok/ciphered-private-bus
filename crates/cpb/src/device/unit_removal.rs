// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the removal of a group member (format 6.8, 7.4, 7.6, 9.7; `api.md` 7.4): a later
//! group state that does not name the device, with the proof that its key is absent from the key
//! tree, makes it store `CPB_RECORD_REMOVED`, report `CPB_EVENT_STOPPED` with `CPB_STOP_REMOVED`
//! and take no further step, also after a restart; a proof of any other shape changes nothing.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_requests::{AdmissionRequest, encode_admission_request, longest_admission_request_record};
use super::events::Event;
use super::group::NEXT_INDEX;
use super::names::{RecordKind, Role, Rule, StopReason};
use super::records::{ONLY_INDEX, REMOVED_FORM, REMOVED_FORM_WITHOUT_EPOCH};
use super::removal::ClearReply;
use super::transmit::Destination;
use super::unit_bootstrap_managed::config as managed_config;
use super::unit_group_support::*;
use super::unit_manage_support::{OwnerKeys, approve_drafted, approve_state, started_devices};
use super::unit_owner_update::key_not_in_group;
use super::unit_packets_support::{certificate, device_private};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, confirm_records, join, keyed_core, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, fields_of, host_joins, host_line_message, members_behind, number_and_ready,
    numbered, sealed_between, settle_apart, update_with,
};
use super::unit_support::*;
use crate::codec::{
    AnnouncementWithState, DisplayName, Element, GroupState, HostLine, KeyAbsenceProof, LineIndex, List,
    MESSAGE_HEADER_LENGTH, Number, OWN_MINOR_VERSION, PacketKind, ProvenLine, Reader, SessionAnnouncement,
};
use crate::status::Status;

/// The number of the group state that removes the first group member.
pub(super) const REMOVING: Number = LATER.plus(1);
/// The number of a group state later than the one the host serves.
const AFTER_REMOVING: u32 = REMOVING.plus(1).get();
/// Bytes of `CPB_RECORD_REMOVED`: its header, an epoch and a number.
const REMOVED_LENGTH: usize = 10;
/// The line of the host in a group state of the second group member and the host.
const HOST_LINE_WITHOUT_FIRST: LineIndex = LineIndex::of(1);

/// The group state numbered `number` of the second group member and the host, without the first.
pub(super) fn without_first(nodes: &[Node<'_>], number: Number) -> TestGroup {
    let members = [nodes[SECOND].public.clone(), nodes[HOST].public.clone()];
    numbered(TestGroup::new(first_suite(), &members, HOST_LINE_WITHOUT_FIRST), number)
}

/// A `HostLine` of `group` without an own line, with the neighbors at `positions` of its key tree.
pub(super) fn absence_host_line(group: &TestGroup, positions: &[LineIndex]) -> Vec<u8> {
    let suite = group.suite;
    let host_bytes = group.proven_line(group.host);
    let proof = group.absence_proof_at(positions);
    let message = HostLine {
        minor_version: OWN_MINOR_VERSION,
        owner_key_updates: List::empty(suite),
        group_state: GroupState::read(&mut Reader::new(&group.state), suite).unwrap(),
        host_line: ProvenLine::read(&mut Reader::new(&host_bytes), suite).unwrap(),
        own_line: List::empty(suite),
        own_absence: KeyAbsenceProof::read(&mut Reader::new(&proof), suite).unwrap(),
        tail: &[],
    };
    let mut bytes = Bytes::default();
    message.write(suite, &mut bytes).unwrap();
    bytes.0
}

/// Every shape of neighbors a proof of absence may have in a key tree of `count` leaves.
fn every_shape(count: u16) -> Vec<Vec<LineIndex>> {
    let last = LineIndex::of(count.checked_sub(1).unwrap());
    let mut shapes = vec![vec![LineIndex::FIRST], vec![last]];
    shapes.extend(LineIndex::all_of(last.get()).map(|low| vec![low, low.next().unwrap()]));
    shapes.dedup();
    shapes
}

/// The reasons of the `CPB_EVENT_STOPPED` events `node` reported.
fn stop_reasons(node: &mut Node<'_>) -> Vec<StopReason> {
    node.take_events();
    node.events
        .iter()
        .filter_map(|event| match event {
            Event::Stopped { reason } => Some(*reason),
            _ => None,
        })
        .collect()
}

/// Checks that `node` writes the record of the removal and stops once it is written, and returns
/// the record.
pub(super) fn assert_removed(node: &mut Node<'_>) -> Vec<u8> {
    let polled = poll_record(&mut node.core).unwrap();
    assert_eq!((polled.kind, polled.index, polled.bytes.len()), (RecordKind::Removed, ONLY_INDEX, REMOVED_LENGTH));
    assert!(polled.bytes.ends_with(&REMOVING.get().to_be_bytes()));
    assert!(poll_record(&mut node.core).is_none(), "nothing of the removing group state is kept but the removal");
    assert_eq!(node.core.state().role, Role::Member, "nothing is acted on before it is stored");
    assert_eq!(stop_reasons(node), []);
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    let state = node.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    assert_eq!(stop_reasons(node), [StopReason::Removed]);
    assert_eq!(node.core.start_session(MESSAGE_TIME), Err(Status::Stopped));
    polled.bytes
}

#[test]
fn a_member_shown_absent_by_a_later_host_line_stores_its_removal_and_stops() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    let removing = without_first(&nodes, REMOVING);
    let positions = removing.absence_positions(&nodes[FIRST].public);
    let message = absence_host_line(&removing, &positions);
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    let record = assert_removed(&mut nodes[FIRST]);

    // After a restart the record alone stops it before its session starts.
    let mut memory = Memory::new(&host_config(), SESSION_FILL_BYTE_OF_RESTART);
    let (mut restarted, _) = keyed_core(&mut memory, host_config());
    load(&mut restarted, RecordKind::Removed, &record, SESSION_LOAD_PART).unwrap();
    assert_eq!(restarted.start_session(START), Err(Status::Stopped));
    let state = restarted.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    let stopped = core::iter::from_fn(|| restarted.poll_event().unwrap())
        .any(|(event, _)| matches!(event, Event::Stopped { reason: StopReason::Removed }));
    assert!(stopped);
}

/// A byte after the last field of a record.
const EXTRA_BYTE: u8 = 0;
/// The byte the memory of a restarted core is filled with.
const SESSION_FILL_BYTE_OF_RESTART: u8 = 0x6D;

#[test]
fn a_removal_whose_record_fails_is_asked_for_again_as_time_passes_or_it_is_shown_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    let removing = without_first(&nodes, REMOVING);
    let message = absence_host_line(&removing, &removing.absence_positions(&nodes[FIRST].public));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    // While its record waits, the member takes no other offer.
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::StorageFailed), [(RecordKind::Removed, ONLY_INDEX)]);
    assert_eq!(nodes[FIRST].core.state().role, Role::Member);
    assert_eq!(stop_reasons(&mut nodes[FIRST]), []);
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::StorageFailed), [(RecordKind::Removed, ONLY_INDEX)]);
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    assert_removed(&mut nodes[FIRST]);
}

/// The first member of `nodes`, on [`EARLIER`], shown its removal by the group state [`REMOVING`], whose record
/// failed.
fn removal_not_written<'n, 'm>(nodes: &'n mut [Node<'m>]) -> &'n mut Node<'m> {
    let removing = without_first(nodes, REMOVING);
    let message = absence_host_line(&removing, &removing.absence_positions(&nodes[FIRST].public));
    let member = &mut nodes[FIRST];
    give(&mut member.core, &anyone(), &message).unwrap();
    assert_eq!(confirm_with(&mut member.core, Status::StorageFailed), [(RecordKind::Removed, ONLY_INDEX)]);
    member
}

/// The records of the next group state that a member writes, in their order.
const NEXT_STATE: [(RecordKind, u32); 3] =
    [(RecordKind::OwnLine, NEXT_INDEX), (RecordKind::HostLine, NEXT_INDEX), (RecordKind::GroupState, NEXT_INDEX)];

#[test]
fn a_removal_whose_record_failed_stays_when_a_group_state_before_it_is_taken() {
    for written in [Status::Ok, Status::StorageFailed] {
        let mut memories = memories(&host_config(), DEVICES);
        let (mut nodes, later) = members_behind(&mut memories);
        let member = removal_not_written(&mut nodes);
        give(&mut member.core, &anyone(), &host_line_message(&later, LineIndex::FIRST)).unwrap();
        assert!(confirm_with(&mut member.core, written).starts_with(&NEXT_STATE[..1]));
        member.core.handle_timeout(MESSAGE_TIME).unwrap();
        let asked = confirm_with(&mut member.core, Status::Ok);
        assert_eq!(asked, [(RecordKind::Removed, ONLY_INDEX)], "{written:?}");
        assert_eq!(member.core.state().stop_reason, StopReason::Removed);
    }
}

#[test]
fn a_removal_asked_for_again_waits_for_the_records_of_a_group_state_before_it() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let member = removal_not_written(&mut nodes);
    give(&mut member.core, &anyone(), &host_line_message(&later, LineIndex::FIRST)).unwrap();
    member.core.handle_timeout(MESSAGE_TIME).unwrap();
    let asked = confirm_with(&mut member.core, Status::Ok);
    assert!(asked.starts_with(&NEXT_STATE), "{asked:?}");
    assert!(asked.contains(&(RecordKind::Removed, ONLY_INDEX)), "{asked:?}");
    assert_eq!(member.core.state().stop_reason, StopReason::Removed);
}

#[test]
fn a_removal_whose_record_failed_is_dropped_once_a_group_state_after_it_is_held() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let member = removal_not_written(&mut nodes);
    let admitting = numbered(later, REMOVING.plus(1));
    give(&mut member.core, &anyone(), &host_line_message(&admitting, LineIndex::FIRST)).unwrap();
    assert_eq!(confirm_with(&mut member.core, Status::StorageFailed), NEXT_STATE[..1]);
    // The later group state is to be written: it is asked for, and not the removal it ends.
    member.core.handle_timeout(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_with(&mut member.core, Status::StorageFailed), NEXT_STATE[..1]);
    member.core.handle_timeout(MESSAGE_TIME).unwrap();
    assert!(confirm_with(&mut member.core, Status::Ok).starts_with(&NEXT_STATE));
    assert_eq!(member.core.state().group_state_number, Some(REMOVING.plus(1)));
    member.core.handle_timeout(MESSAGE_TIME).unwrap();
    assert!(confirm_with(&mut member.core, Status::Ok).iter().all(|(kind, _)| *kind != RecordKind::Removed));
    assert_eq!(member.core.state().role, Role::Member);
}

#[test]
fn of_two_removals_the_later_one_is_asked_for_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    // The group state before, which does not name the device either, is shown after the later one.
    let earlier = without_first(&nodes, LATER);
    let message = absence_host_line(&earlier, &earlier.absence_positions(&nodes[FIRST].public));
    let member = removal_not_written(&mut nodes);
    give(&mut member.core, &anyone(), &message).unwrap();
    assert_removed(member);
}

#[test]
fn a_group_closure_whose_record_failed_stays_when_the_host_takes_a_group_state_approved_on_it() {
    let config = managed_config();
    let keys = OwnerKeys::new();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    let before = host.core.state().group_state_number;
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    confirm_with(&mut host.core, Status::StorageFailed);
    approve_state(host, storage, &keys);
    assert_eq!(host.core.state().group_state_number, before.map(|number| number.plus(1)));
    assert_eq!(host.core.state().role, Role::Host);
    host.core.handle_timeout(MESSAGE_TIME).unwrap();
    let asked = poll_record(&mut host.core).unwrap();
    assert_eq!((asked.kind, asked.index), (RecordKind::GroupClosure, ONLY_INDEX));
    host.core.confirm_store(asked.store_id, Status::Ok.value(), 0).unwrap();
    storage.store_all(host);
    assert_eq!(host.core.state().role, Role::HostAfterClosure);
}

#[test]
fn a_removal_whose_record_failed_stays_after_an_update_packet_of_the_group_state_held() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    removal_not_written(&mut nodes);
    let update = update_with(&device_private(&nodes[HOST].core), &later, FIRST, |parts| parts.number = LATER.get());
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    assert_removed(&mut nodes[FIRST]);
}

#[test]
fn a_record_of_the_removal_is_read_as_strictly_as_a_message() {
    let kind = u16::try_from(RecordKind::Removed.value()).unwrap();
    let number = REMOVING.get().to_be_bytes();
    let without_epoch = [&kind.to_be_bytes()[..], &REMOVED_FORM_WITHOUT_EPOCH.to_be_bytes(), &number].concat();
    let removal = [&kind.to_be_bytes()[..], &REMOVED_FORM.to_be_bytes(), &TEST_EPOCH.to_be_bytes(), &number].concat();
    for removal in [without_epoch, removal] {
        assert_removal_read_strictly(&removal);
    }
}

/// Checks that the record `removal` is taken once, in its one length and under its one index.
fn assert_removal_read_strictly(removal: &[u8]) {
    let longer = [removal, &[EXTRA_BYTE]].concat();
    for (bytes, index) in
        [(removal.split_last().unwrap().1, ONLY_INDEX), (&longer[..], ONLY_INDEX), (removal, ONLY_INDEX + 1)]
    {
        let mut memory = Memory::new(&host_config(), SESSION_FILL_BYTE_OF_RESTART);
        let (mut core, _) = keyed_core(&mut memory, host_config());
        assert_eq!(
            load_at(&mut core, RecordKind::Removed, index, bytes, SESSION_LOAD_PART),
            Err(Status::InvalidRecord)
        );
    }
    let mut memory = Memory::new(&host_config(), SESSION_FILL_BYTE_OF_RESTART);
    let (mut core, _) = keyed_core(&mut memory, host_config());
    load(&mut core, RecordKind::Removed, removal, SESSION_LOAD_PART).unwrap();
    assert_eq!(load(&mut core, RecordKind::Removed, removal, SESSION_LOAD_PART), Err(Status::InvalidRecord));
}

#[test]
fn a_proof_of_absence_of_any_other_shape_changes_nothing() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    let removing = without_first(&nodes, REMOVING);
    let right = removing.absence_positions(&nodes[FIRST].public);
    for shape in every_shape(removing.line_count()).into_iter().filter(|shape| *shape != right) {
        let message = absence_host_line(&removing, &shape);
        assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded), "{shape:?}");
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::AbsenceProof);
    }
    // A key the group state names is not absent from it, whatever neighbors are shown.
    let naming = numbered(group_of(&nodes, HOST_LINE), REMOVING);
    for shape in every_shape(naming.line_count()) {
        let message = absence_host_line(&naming, &shape);
        assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded), "{shape:?}");
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::AbsenceProof);
    }
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert_eq!(nodes[FIRST].core.state().role, Role::Member);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), false));
}

/// The content of a group state update packet of `group` to a receiver it does not name, which
/// names `number` as its group state, with the proof that `receiver`'s key is absent: encoded, its
/// kind first.
fn removal_update(host_private: &[u8], group: &TestGroup, receiver: &[u8], number: Number) -> Vec<u8> {
    let issued = certificate(group, &fields_of(group), host_private);
    let mut bytes = vec![PacketKind::GroupStateUpdate.value()];
    bytes.extend_from_slice(&number.get().to_be_bytes());
    // No owner key update within one epoch: a list of four length bytes.
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    bytes.extend_from_slice(&group.state);
    bytes.extend_from_slice(&TestGroup::group_name());
    bytes.extend_from_slice(&group.proven_line(group.host));
    // No own line: a list of two length bytes.
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&group.absence_proof_at(&group.absence_positions(receiver)));
    bytes.extend_from_slice(&issued);
    bytes
}

#[test]
fn a_member_shown_absent_by_an_update_of_its_host_stores_its_removal_and_stops() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    let removing = without_first(&nodes, REMOVING);
    let update = removal_update(&device_private(&nodes[HOST].core), &removing, &nodes[FIRST].public, LATER);
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    assert_removed(&mut nodes[FIRST]);
    assert_eq!(nodes[FIRST].core.state().peer_count, 0, "a stopped device keeps no pipe");
}

/// A bit flipped in a byte of a message.
const FLIPPED_BIT: u8 = 1;

/// Two group members on the group state [`EARLIER`] of every line and the host on [`REMOVING`],
/// which no longer names the first; their sessions started.
fn host_without_first(memories: &mut [Memory]) -> Vec<Node<'_>> {
    let mut nodes = nodes_in(memories, host_config());
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    let removing = without_first(&nodes, REMOVING);
    host_joins(&mut nodes[HOST].core, &removing);
    nodes
}

/// The one message node `from` sends now, which must go to `destination`.
fn the_message(nodes: &mut [Node<'_>], from: usize, destination: Destination) -> Vec<u8> {
    let sent = poll_message(&mut nodes[from].core).unwrap();
    assert_eq!(sent.destination, destination);
    assert!(poll_message(&mut nodes[from].core).is_none());
    sent.bytes
}

/// `bytes` with a bit of its last byte flipped.
fn last_flipped(bytes: &[u8]) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    *flipped.last_mut().unwrap() ^= FLIPPED_BIT;
    flipped
}

/// Gives `bytes` to node `to` from node `from` and checks it is discarded by `rule`, and that
/// nothing is sent for it.
fn assert_refused(nodes: &mut [Node<'_>], to: usize, from: usize, bytes: &[u8], rule: Rule) {
    assert_eq!(give_to(nodes, to, from, bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), rule);
    assert!(poll_message(&mut nodes[to].core).is_none());
}

#[test]
fn a_member_the_host_no_longer_names_learns_from_the_host_that_it_is_removed() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = host_without_first(&mut memories);
    let announcement = from_node(&announcements(&mut nodes), FIRST);
    let (first_address, host_address) = (nodes[FIRST].address, nodes[HOST].address);

    // The host answers the announcement of a key it does not name, once in its session.
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let not_in_group = the_message(&mut nodes, HOST, Destination::Reply { address: first_address });
    assert_refused(&mut nodes, HOST, FIRST, &announcement, Rule::Once);
    // It holds no session of a device its group state does not name, so it makes no packet for it.
    assert!(nodes[HOST].core.peer_slot(nodes[FIRST].device().as_bytes()).is_none());

    // The member answers a notice naming its key and its session, once in its session; one
    // naming another session it does not answer.
    assert_refused(&mut nodes, FIRST, HOST, &last_flipped(&not_in_group), Rule::Addressee);
    give_to(&mut nodes, FIRST, HOST, &not_in_group).unwrap();
    let with_state = the_message(&mut nodes, FIRST, Destination::Reply { address: host_address });
    assert_refused(&mut nodes, FIRST, HOST, &not_in_group, Rule::Once);
    assert_eq!(nodes[FIRST].core.state().role, Role::Member);

    // The host answers the group state it is shown with the proof that the key is absent, once
    // in its session; one whose announcement does not verify it does not answer.
    assert_refused(&mut nodes, HOST, FIRST, &last_flipped(&with_state), Rule::Signature);
    give_to(&mut nodes, HOST, FIRST, &with_state).unwrap();
    let host_line = the_message(&mut nodes, HOST, Destination::Reply { address: first_address });
    assert_refused(&mut nodes, HOST, FIRST, &with_state, Rule::Once);

    give_to(&mut nodes, FIRST, HOST, &host_line).unwrap();
    assert_removed(&mut nodes[FIRST]);
}

/// Starts another session of node `of`; its announcement.
fn announced_again(nodes: &mut [Node<'_>], of: usize) -> Vec<u8> {
    nodes[of].core.start_session(START).unwrap();
    confirm_records(&mut nodes[of].core);
    the_message(nodes, of, Destination::AllDevices)
}

/// Passes the removal notice between the host and node `removed` for the session `announcement` is of, up to
/// the `HostLine` with the proof of absence, which it gives undelivered. The host answers each of the two
/// messages of the device once.
fn notice_for(nodes: &mut [Node<'_>], removed: usize, announcement: &[u8]) -> Vec<u8> {
    let (address, host_address) = (nodes[removed].address, nodes[HOST].address);
    give_to(nodes, HOST, removed, announcement).unwrap();
    let not_in_group = the_message(nodes, HOST, Destination::Reply { address });
    assert_refused(nodes, HOST, removed, announcement, Rule::Once);
    give_to(nodes, removed, HOST, &not_in_group).unwrap();
    let with_state = the_message(nodes, removed, Destination::Reply { address: host_address });
    give_to(nodes, HOST, removed, &with_state).unwrap();
    let host_line = the_message(nodes, HOST, Destination::Reply { address });
    assert_refused(nodes, HOST, removed, &with_state, Rule::Once);
    host_line
}

#[test]
fn the_host_answers_a_new_session_of_a_removed_device_in_both_steps_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = host_without_first(&mut memories);
    let former = from_node(&announcements(&mut nodes), FIRST);
    // The proof of absence does not reach the device, which begins a new session: the host, in the same
    // session of its own, answers that one in both steps, once each.
    notice_for(&mut nodes, FIRST, &former);
    let current = announced_again(&mut nodes, FIRST);
    let host_line = notice_for(&mut nodes, FIRST, &current);
    // The announcement of the session before, given again, is still answered no more.
    assert_refused(&mut nodes, HOST, FIRST, &former, Rule::Once);
    give_to(&mut nodes, FIRST, HOST, &host_line).unwrap();
    assert_removed(&mut nodes[FIRST]);
}

#[test]
fn a_removed_device_whose_session_changed_while_the_host_answered_learns_of_it_in_the_new_one() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = host_without_first(&mut memories);
    let former = from_node(&announcements(&mut nodes), FIRST);
    let first_address = nodes[FIRST].address;
    // The host answers the announcement of the session the device has just left: the device, in its new
    // session, discards a notice that names another one.
    give_to(&mut nodes, HOST, FIRST, &former).unwrap();
    let late = the_message(&mut nodes, HOST, Destination::Reply { address: first_address });
    let current = announced_again(&mut nodes, FIRST);
    assert_refused(&mut nodes, FIRST, HOST, &late, Rule::Addressee);
    // The announcement of the new session is answered, and the device learns that it is removed.
    let host_line = notice_for(&mut nodes, FIRST, &current);
    give_to(&mut nodes, FIRST, HOST, &host_line).unwrap();
    assert_removed(&mut nodes[FIRST]);
}

/// The place of an admission request.
const FIRST_REQUEST: u32 = 0;
/// A byte of the code number of an admission request.
const CODE_NUMBER_BYTE: u8 = 0x5A;
/// The display name of a device admitted.
const ADMITTED_NAME: &[u8] = b"lamp";

#[test]
fn a_device_admitted_again_is_sent_no_answer_that_its_key_is_not_in_the_group() {
    for shows_its_state in [false, true] {
        let keys = OwnerKeys::new();
        let mut memories = memories(&managed_config(), DEVICES);
        let mut again = Memory::new(&managed_config(), PIPE_FILL_BYTE);
        let (mut nodes, mut storages, _) = started_devices(&mut memories, managed_config());
        let device = nodes[FIRST].device();
        let host = &mut nodes[HOST];
        host.core.draft_begin().unwrap();
        host.core.draft_remove_member(device.as_bytes()).unwrap();
        approve_drafted(host, &mut storages[HOST], &keys);
        // The device removed is bootstrapped with the same key: the host holds its admission request.
        let code_number = vec![CODE_NUMBER_BYTE; first_suite().lengths().hash];
        let request = AdmissionRequest {
            suite: first_suite(),
            order: FIRST_REQUEST,
            code_number: &code_number,
            device_key: &nodes[FIRST].public,
            proposed_display_name: DisplayName(ADMITTED_NAME),
            code_note: &[],
        };
        let mut record = vec![0; longest_admission_request_record(first_suite())];
        let length = encode_admission_request(&request, &mut record).unwrap();
        record.truncate(length);
        storages[HOST].put(RecordKind::AdmissionRequest, FIRST_REQUEST, record);
        nodes[HOST] = storages[HOST].start(&mut again, managed_config());
        storages[HOST].store_all(&mut nodes[HOST]);
        while poll_message(&mut nodes[HOST].core).is_some() {}
        // An answer to its session before waits to be sent.
        let session = nodes[FIRST].core.session.unwrap().reference;
        if shows_its_state {
            let notice = key_not_in_group(&device, &session);
            give_to(&mut nodes, FIRST, SECOND, &notice).unwrap();
            let address = nodes[SECOND].address;
            let with_state = the_message(&mut nodes, FIRST, Destination::Reply { address });
            give_to(&mut nodes, HOST, FIRST, &with_state).unwrap();
        } else {
            let address = nodes[FIRST].address;
            nodes[HOST].core.clear_reply = Some(ClearReply::NotInGroup { address, device, session });
        }
        // The group owner admits it before the application has polled the answer.
        let host = &mut nodes[HOST];
        host.core.draft_begin().unwrap();
        host.core.draft_add_member(Some(&code_number), ADMITTED_NAME).unwrap();
        approve_drafted(host, &mut storages[HOST], &keys);
        assert!(host.core.clear_reply.is_none(), "shows its state: {shows_its_state}");
        while poll_message(&mut host.core).is_some() {}
    }
}

/// An `AnnouncementWithState` of `group` with the line of node `line_of` in it and the
/// session announcement in `announcement`.
fn with_state_of(group: &TestGroup, line_of: usize, announcement: &[u8]) -> Vec<u8> {
    let suite = group.suite;
    let line = group.proven_line(LineIndex::at(line_of).unwrap());
    let message = AnnouncementWithState {
        minor_version: OWN_MINOR_VERSION,
        group_state: GroupState::read(&mut Reader::new(&group.state), suite).unwrap(),
        line: ProvenLine::read(&mut Reader::new(&line), suite).unwrap(),
        announcement: session_in(announcement),
        tail: &[],
    };
    let mut bytes = Bytes::default();
    message.write(suite, &mut bytes).unwrap();
    bytes.0
}

#[test]
fn the_host_checks_the_group_state_a_removed_device_shows_it() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = host_without_first(&mut memories);
    let passed = announcements(&mut nodes);
    let (first, second) = (from_node(&passed, FIRST), from_node(&passed, SECOND));
    let first_address = nodes[FIRST].address;
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let genuine = with_state_of(&earlier, FIRST, &first);

    // A group state later than the one the host serves.
    let later = numbered(group_of(&nodes, HOST_LINE), Number::of(AFTER_REMOVING));
    assert_refused(&mut nodes, HOST, FIRST, &with_state_of(&later, FIRST, &first), Rule::GroupStateNumber);
    // A device the group state the host serves still names.
    assert_refused(&mut nodes, HOST, SECOND, &with_state_of(&earlier, SECOND, &second), Rule::LineNotHeld);
    // The line of another device than the one announced.
    assert_refused(&mut nodes, HOST, FIRST, &with_state_of(&earlier, SECOND, &first), Rule::LineNotHeld);
    // A group state of another Group, signed by its owner.
    let mut other_group = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    *other_group.recovery_key_hash.last_mut().unwrap() ^= FLIPPED_BIT;
    other_group.sign();
    assert_refused(&mut nodes, HOST, FIRST, &with_state_of(&other_group, FIRST, &first), Rule::Epoch);
    // An announcement of another epoch, signed by its device.
    let session = session_in(&first);
    let other_epoch = SessionAnnouncement { epoch: session.epoch.checked_add(EPOCH_STEP).unwrap(), ..session };
    let other_epoch = signed_again(&nodes[FIRST], &earlier, &other_epoch);
    assert_refused(&mut nodes, HOST, FIRST, &with_state_of(&earlier, FIRST, &other_epoch), Rule::Epoch);
    // A line whose path does not lead to the key root of the group state.
    let mut off_path = genuine.clone();
    let state_end = MESSAGE_HEADER_LENGTH.checked_add(earlier.state.len()).unwrap();
    let line = earlier.proven_line(LineIndex::at(FIRST).unwrap());
    let line_end = state_end.checked_add(line.len()).unwrap();
    *off_path.get_mut(..line_end).unwrap().last_mut().unwrap() ^= FLIPPED_BIT;
    assert_refused(&mut nodes, HOST, FIRST, &off_path, Rule::InclusionProof);
    // A group state whose owner signature does not verify: a bit of its last byte flipped.
    let mut unsigned = genuine.clone();
    let state = unsigned.get_mut(MESSAGE_HEADER_LENGTH..).unwrap().get_mut(..earlier.state.len()).unwrap();
    *state.last_mut().unwrap() ^= FLIPPED_BIT;
    assert_refused(&mut nodes, HOST, FIRST, &unsigned, Rule::Signature);
    // A group state whose owner key the confirming key did not confirm.
    let unconfirmed = earlier.clone().with_unsigned_confirmation();
    assert_refused(&mut nodes, HOST, FIRST, &with_state_of(&unconfirmed, FIRST, &first), Rule::Signature);

    // The host compares no owner key here (format 7.6): a group state of another owner key than that of the
    // group state it serves, which the confirming key confirmed, is answered as the genuine one is.
    let (private, public) =
        owner_key_pair(crate::crypto::suite_crypto(first_suite()).unwrap(), TEST_EPOCH + EPOCH_STEP);
    let of_other_key = earlier.clone().with_owner_key(private, public);
    assert_ne!(of_other_key.state, earlier.state);
    give_to(&mut nodes, HOST, FIRST, &with_state_of(&of_other_key, FIRST, &first)).unwrap();
    the_message(&mut nodes, HOST, Destination::Reply { address: first_address });
}
