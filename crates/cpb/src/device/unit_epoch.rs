// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the move into the next epoch by an owner key update that comes on its own (format
//! 6.5, 7.1, 9.6, 9.11; `api.md` 5.2; goal 10): the checks of the update as a link, the record of
//! the Group before the move, the new session after it, and what a group member does in its new
//! epoch until it holds a group state of it.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Limits, MIN_QUEUED_OUTPUTS};
use super::epoch::follow_link;
use super::events::{
    EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_STOPPED, Event,
};
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::records::ONLY_INDEX;
use super::transfers::EndReason;
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_packets_support::{certificate, certificate_packet, device_private, sealed_by};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, join, poll_message};
use super::unit_state::{
    AskedAgain, EARLIER, LATER, anyone, confirm_with, fail_record, fields_of, host_joins, host_line_message,
    number_and_ready, numbered, sealed_between, state_config, update_with,
};
use super::unit_support::*;
use crate::codec::{
    AnyMessage, LineIndex, MAX_EPOCH, MESSAGE_HEADER_LENGTH, MessageKind, Number, PacketContent, SessionAnnouncement,
    SetupPacketContent, split_signature,
};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The epoch after that of the test group.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second one.
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The messages of the host whose records a member that shows an earlier group state writes, one after
/// the other: the `HostLine`, and the update after it, which brings the names.
const TAKEN_FROM_THE_HOST: [MessageKind; 2] = [MessageKind::HostLine, MessageKind::Packet];
/// The boot count of the first session of each core.
const FIRST_BOOT_COUNT: Number = Number::FIRST;
/// The boot count of the session after it.
const SECOND_BOOT_COUNT: Number = Number::of(2);
/// The length of a transfer the tests open.
const TRANSFER_LENGTH: u32 = 16;
/// The application protocol of the transfers of the tests.
const PROTOCOL: u16 = 0x0D0E;
/// The first transfer number.
const FIRST_TRANSFER: Number = Number::FIRST;
/// The first packet of a transfer.
const FIRST_PACKET: Number = Number::FIRST;
/// The length of a cipher suite in a message.
const SUITE_LENGTH: usize = 2;

/// The group of `nodes` on the group state [`EARLIER`], which names the recovery key, and the
/// same group in the next epoch on the group state [`LATER`].
fn two_epochs(nodes: &[Node<'_>]) -> (TestGroup, TestGroup) {
    let earlier = numbered(group_of(nodes, HOST_LINE), EARLIER).naming_recovery_key();
    let next = earlier.in_next_epoch(LATER);
    (earlier, next)
}

/// Two group members and the host on the group state [`EARLIER`], their pipes made and the host's
/// certificate taken by both, with the groups of [`two_epochs`].
fn ready_nodes(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup, TestGroup) {
    let mut nodes = nodes_in(memories, state_config());
    let (earlier, next) = two_epochs(&nodes);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &earlier);
    assert_eq!(settle(&mut nodes), []);
    for node in &mut nodes {
        confirm_with(&mut node.core, Status::Ok);
    }
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true));
    (nodes, earlier, next)
}

/// Two group members moved into the next epoch by the owner key update alone, and the host, started
/// on the group state of `hosted` of that epoch; no message passed among them yet.
fn members_between(
    memories: &mut [Memory],
    hosted: impl FnOnce(&TestGroup, &TestGroup) -> TestGroup,
) -> (Vec<Node<'_>>, TestGroup, TestGroup) {
    let mut nodes = nodes_in(memories, state_config());
    let (earlier, next) = two_epochs(&nodes);
    let hosted = hosted(&earlier, &next);
    let update = earlier.owner_key_update(&next);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
        give(&mut nodes[member].core, &anyone(), &update).unwrap();
        confirm_with(&mut nodes[member].core, Status::Ok);
        assert_eq!(nodes[member].core.state().epoch, NEXT_EPOCH);
    }
    host_joins(&mut nodes[HOST].core, &hosted);
    (nodes, earlier, hosted)
}

/// Checks that node `node` holds the epoch and boot count of a core that did not move.
fn assert_not_moved(node: &Node<'_>) {
    let state = node.core.state();
    assert_eq!(
        (state.epoch, state.group_state_number, state.boot_count),
        (TEST_EPOCH, Some(EARLIER), Some(FIRST_BOOT_COUNT))
    );
}

#[test]
fn a_member_moves_into_the_next_epoch_once_its_group_is_written() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let receiver = nodes[SECOND].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    let update = earlier.owner_key_update(&next);
    give(&mut nodes[FIRST].core, &anyone(), &update).unwrap();
    assert_not_moved(&nodes[FIRST]);
    assert!(nodes[FIRST].core.state().ready, "the session goes on until the record is written");

    let written = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!((written.kind, written.index, written.secret), (RecordKind::Group, ONLY_INDEX, false));
    assert_eq!(written.bytes, next.group_record());
    assert_not_moved(&nodes[FIRST]);
    nodes[FIRST].core.confirm_store(written.store_id, Status::Ok.value(), 0).unwrap();

    let state = nodes[FIRST].core.state();
    assert_eq!((state.epoch, state.group_state_number), (NEXT_EPOCH, Some(EARLIER)), "the group state before is kept");
    assert_eq!((state.boot_count, state.peer_count, state.ready), (Some(SECOND_BOOT_COUNT), 0, false));
    assert_eq!(state.role, Role::Member);
    let (event, _) = nodes[FIRST].core.poll_event().unwrap().unwrap();
    assert!(matches!(
        event,
        Event::EpochChanged { epoch: NEXT_EPOCH, group_state_number: Some(EARLIER), role: Role::Member, .. }
    ));
    let Event::EpochChanged { own_name, group_name, application_data_hash, .. } = event else {
        panic!("not a change of the epoch")
    };
    let core = &nodes[FIRST].core;
    assert_eq!(core.held_names(), (core.event_bytes(own_name), core.event_bytes(group_name)));
    assert_eq!(core.event_bytes(own_name), earlier.lines[FIRST].name);
    assert_eq!(core.event_bytes(application_data_hash), earlier.application_data_hash);
    // The transfer ends with the session, and the new session is announced over the new Group.
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), [(RecordKind::BootCountAndSeed, ONLY_INDEX)]);
    let announced = poll_message(&mut nodes[FIRST].core).unwrap();
    let session = session_in(&announced.bytes);
    assert_eq!((session.epoch, session.boot_count), (NEXT_EPOCH, SECOND_BOOT_COUNT));
    nodes[FIRST].take_events();
    assert!(nodes[FIRST].events.contains(&Event::SessionStarted));
    let ended = nodes[FIRST].events.iter().find_map(|event| match event {
        Event::TransferEnded { reason, .. } => Some(*reason),
        _ => None,
    });
    assert_eq!(ended, Some(EndReason::SessionEnded));
    // The same update again leaves an epoch the member no longer holds.
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &update), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Epoch);
}

#[test]
fn the_group_of_the_next_epoch_that_failed_is_asked_for_again_with_the_same_bytes() {
    for again in AskedAgain::ALL {
        let mut memories = memories(&state_config(), DEVICES);
        let (mut nodes, earlier, next) = ready_nodes(&mut memories);
        let core = &mut nodes[FIRST].core;
        give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
        let failed = fail_record(core, RecordKind::Group);
        assert_eq!(failed.len(), 1);
        assert_not_moved(&nodes[FIRST]);
        let core = &mut nodes[FIRST].core;
        again.call(core);
        let written = fail_record(core, RecordKind::OwnLine);
        let group = written.iter().find(|polled| polled.kind == RecordKind::Group).unwrap();
        assert_eq!((group.index, &group.bytes), (ONLY_INDEX, &failed[0].bytes));
        assert_eq!(core.state().epoch, NEXT_EPOCH, "{again:?}");
        assert!(poll_record(core).is_none());
    }
}

#[test]
fn a_group_closure_takes_the_place_of_a_group_state_whose_record_failed() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let of_later_state = host_line_message(&numbered(earlier.clone(), LATER), SECOND_LINE);
    let changes =
        [(FIRST, earlier.owner_key_update(&next), RecordKind::Group), (SECOND, of_later_state, RecordKind::HostLine)];
    for (member, change, failing) in changes {
        let core = &mut nodes[member].core;
        give(core, &anyone(), &change).unwrap();
        // While its records are being written the closure waits for its sender to send it again.
        assert_eq!(give(core, &anyone(), &earlier.group_closure()), Err(Status::Discarded));
        assert_eq!(discarded_by(core), Rule::Capacity);
        fail_record(core, failing);
        let given = give(core, &anyone(), &earlier.group_closure());
        if failing == RecordKind::Group {
            // The application may hold the Group of the next epoch, in which that closure closes nothing.
            assert_eq!((given, discarded_by(core)), (Err(Status::Discarded), Rule::Capacity));
            core.handle_timeout(MESSAGE_TIME).unwrap();
            confirm_with(core, Status::Ok);
            assert_eq!((core.state().role, core.state().epoch), (Role::Member, NEXT_EPOCH));
            continue;
        }
        given.unwrap();
        assert_eq!(confirm_with(core, Status::Ok), [(RecordKind::GroupClosure, ONLY_INDEX)]);
        assert_eq!(core.state().stop_reason, StopReason::GroupClosed);
    }
}

#[test]
fn an_end_whose_record_failed_is_dropped_only_once_the_group_of_the_next_epoch_is_held() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    let asked_for_closure = |asked: &[(RecordKind, u32)]| asked.contains(&(RecordKind::GroupClosure, ONLY_INDEX));
    give(core, &anyone(), &earlier.group_closure()).unwrap();
    assert!(asked_for_closure(&confirm_with(core, Status::StorageFailed)));
    give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    assert_eq!(confirm_with(core, Status::StorageFailed), [(RecordKind::Group, ONLY_INDEX)]);
    assert!(core.pending_ending.is_some(), "the next epoch is not held yet");
    core.handle_timeout(MESSAGE_TIME).unwrap();
    // The record of the end is deleted: the application may hold it though its write failed.
    let asked: Vec<_> = core::iter::from_fn(|| {
        let polled = poll_record(core)?;
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        Some((polled.kind, polled.operation))
    })
    .filter(|(kind, _)| *kind == RecordKind::GroupClosure)
    .collect();
    assert_eq!(asked, [(RecordKind::GroupClosure, StoreOperation::Delete)]);
    assert_eq!(core.state().epoch, NEXT_EPOCH);
    core.handle_timeout(MESSAGE_TIME).unwrap();
    assert!(!asked_for_closure(&confirm_with(core, Status::Ok)));
    assert_eq!((core.state().role, core.pending_ending), (Role::Member, None));
}

#[test]
fn a_copy_announced_in_the_next_epoch_stops_a_device_whose_boot_count_there_was_not_written() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    core.start_session(MESSAGE_TIME).unwrap();
    confirm_with(core, Status::Ok);
    let own = poll_message(core).unwrap().bytes;
    give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    fail_record(core, RecordKind::BootCountAndSeed);
    assert_eq!((core.state().epoch, core.session.is_none()), (NEXT_EPOCH, true));
    // Its copy moved into that epoch too, and its session there was announced.
    let boot_count = session_in(&own).boot_count.plus(1);
    let copy = SessionAnnouncement { epoch: NEXT_EPOCH, boot_count, ..session_in(&own) };
    let copy = signed_again(&nodes[FIRST], &next, &copy);
    let node = &mut nodes[FIRST];
    give(&mut node.core, &anyone(), &copy).unwrap();
    // It announces its own session with that boot count, writes the evidence and stops.
    assert_eq!(confirm_with(&mut node.core, Status::Ok)[0], (RecordKind::BootCountAndSeed, ONLY_INDEX));
    assert_eq!(session_in(&poll_message(&mut node.core).unwrap().bytes).boot_count, boot_count);
    confirm_with(&mut node.core, Status::Ok);
    node.take_events();
    assert_eq!(node.core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn an_owner_key_update_is_taken_only_as_format_6_5_allows() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let after = next.in_next_epoch(LATER);
    let hash = &next.recovery_key_hash;
    let mut broken = earlier.owner_key_update(&next);
    *broken.last_mut().unwrap() ^= 1;
    let mut other_suite = earlier.owner_key_update(&next);
    for byte in &mut other_suite[MESSAGE_HEADER_LENGTH..][..SUITE_LENGTH] {
        *byte ^= 1;
    }
    let refused = [
        // A link that leaves another epoch than the one held.
        (next.owner_key_update(&after), Rule::Epoch),
        // The owner key of the epoch held, and one no Group names, reveal nothing (goal 10).
        (
            earlier.owner_key_update_signed(&earlier.confirming_public, hash, &earlier.confirming_private),
            Rule::RecoveryKey,
        ),
        (earlier.owner_key_update_signed(&after.confirming_public, hash, &after.confirming_private), Rule::RecoveryKey),
        // The key it reveals named again as the recovery key of the epoch it begins.
        (earlier.owner_key_update(&next.clone().naming_confirming_key()), Rule::RecoveryKey),
        // The key named, signed by the owner key of the epoch held.
        (earlier.owner_key_update_signed(&next.confirming_public, hash, &earlier.confirming_private), Rule::Signature),
        (broken, Rule::Signature),
        (other_suite, Rule::CipherSuite),
    ];
    for (update, rule) in refused {
        assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &update), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert!(poll_record(&mut nodes[FIRST].core).is_none());
        assert_not_moved(&nodes[FIRST]);
    }
}

#[test]
fn no_link_leads_past_the_last_epoch() {
    let mut memories = memories(&test_config(), 1);
    let nodes = nodes_in(&mut memories, test_config());
    let mut last = group_of(&nodes, FIRST_LINE).naming_recovery_key();
    let next = last.in_next_epoch(LATER);
    let crypto = suite_crypto(last.suite).unwrap();
    for (epoch, reached) in [(MAX_EPOCH - 1, Ok(MAX_EPOCH)), (MAX_EPOCH, Err(Rule::Epoch))] {
        last.epoch = epoch;
        let update =
            last.owner_key_update_signed(&next.confirming_public, &next.recovery_key_hash, &next.confirming_private);
        let Ok(AnyMessage::OwnerKeyUpdate(link)) = AnyMessage::decode(&update, last.suite) else {
            panic!("not an owner key update");
        };
        let (to_be_signed, _) = split_signature(&update, last.suite.lengths().owner_signature).unwrap();
        assert_eq!(follow_link(crypto, &last.group(), &link, to_be_signed).map(|group| group.epoch), reached);
    }
}

#[test]
fn a_member_in_its_new_epoch_obtains_the_group_state_of_that_epoch_from_the_host() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _, _) = members_between(&mut memories, |earlier, _| earlier.in_next_epoch(LATER));
    // The certificate names a group state of the epoch held: each member asks for it.
    let discarded = settle(&mut nodes);
    assert!(discarded.contains(&(FIRST, Rule::GroupStateNumber)), "{discarded:?}");
    for _ in TAKEN_FROM_THE_HOST {
        for member in [FIRST, SECOND] {
            confirm_with(&mut nodes[member].core, Status::Ok);
        }
        settle(&mut nodes);
    }
    for member in [FIRST, SECOND] {
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), true));
        assert_eq!(nodes[member].core.state().epoch, NEXT_EPOCH);
        let kinds = nodes[member].event_kinds();
        let place = |kind| kinds.iter().position(|other| *other == kind).unwrap();
        assert!(place(EVENT_KIND_EPOCH_CHANGED) < place(EVENT_KIND_GROUP_STATE_ACCEPTED), "{kinds:?}");
        assert!(place(EVENT_KIND_GROUP_STATE_ACCEPTED) < place(EVENT_KIND_READY), "{kinds:?}");
    }
    let receiver = nodes[SECOND].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
}

#[test]
fn a_member_without_a_group_state_of_its_epoch_is_not_ready_to_send_whatever_else_would_refuse_it() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _, _) = members_between(&mut memories, |earlier, _| earlier.in_next_epoch(LATER));
    let receiver = nodes[SECOND].device();
    let member = &mut nodes[FIRST].core;
    // It has no session with the other, and no transfer.
    let opened = member.open_transfer(MESSAGE_TIME, receiver.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::NotReady));
    let sent = member.send_data(MESSAGE_TIME, receiver.as_bytes(), FIRST_TRANSFER, FIRST_PACKET, true, &[]);
    assert_eq!(sent, Err(Status::NotReady));
}

#[test]
fn any_group_state_of_the_new_epoch_is_later_than_the_one_kept() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, _) = members_between(&mut memories, |earlier, _| earlier.in_next_epoch(EARLIER));
    // One of the epoch before is not taken any more, nor is its number compared with that of the
    // new one.
    let before = numbered(earlier, LATER);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&before, FIRST_LINE)).unwrap_err();
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Epoch);
    settle(&mut nodes);
    for _ in TAKEN_FROM_THE_HOST {
        confirm_with(&mut nodes[FIRST].core, Status::Ok);
        settle(&mut nodes);
    }
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true));
}

/// Gives node `to` the announcement of node `from`, which it discards; whether it asks the host for the
/// group state then. It names `rule`.
fn asks_after_announcement(nodes: &mut [Node<'_>], from: usize, to: usize, rule: Rule) -> bool {
    let announcement = poll_message(&mut nodes[from].core).unwrap().bytes;
    nodes[to].core.state_request_owed = false;
    assert_eq!(give_to(nodes, to, from, &announcement), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), rule);
    nodes[to].core.state_request_owed
}

#[test]
fn a_group_state_of_the_same_number_in_another_epoch_is_another_one() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (earlier, _) = two_epochs(&nodes);
    let next = earlier.in_next_epoch(EARLIER);
    // The two members are in one epoch, and only the second holds a group state of it.
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    give(&mut nodes[FIRST].core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    join(&mut nodes[SECOND].core, &next, SECOND_LINE);
    let state_of = |node: &Node<'_>| (node.core.state().epoch, node.core.state().group_state_number);
    assert_eq!([FIRST, SECOND].map(|node| state_of(&nodes[node])), [(NEXT_EPOCH, Some(EARLIER)); 2]);
    assert!(asks_after_announcement(&mut nodes, SECOND, FIRST, Rule::GroupStateNumber));
    assert!(!asks_after_announcement(&mut nodes, FIRST, SECOND, Rule::GroupStateNumber));
}

#[test]
fn an_announcement_of_a_later_epoch_beside_the_group_state_held_draws_no_request() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (earlier, next) = two_epochs(&nodes);
    // The second member is in the next epoch and still holds the group state before.
    join(&mut nodes[SECOND].core, &earlier, SECOND_LINE);
    give(&mut nodes[SECOND].core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    confirm_with(&mut nodes[SECOND].core, Status::Ok);
    // The first is in the epoch before and holds the same group state: it learns of the epoch from its host.
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    assert!(!asks_after_announcement(&mut nodes, SECOND, FIRST, Rule::Epoch));
}

#[test]
fn a_member_without_a_group_state_of_its_epoch_takes_no_certificate_and_no_transfer() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = members_between(&mut memories, |earlier, _| earlier.in_next_epoch(LATER));
    settle(&mut nodes);
    // The member holds the group state before the one the host sent, and none is being written.
    nodes[FIRST].core.pending_state = None;
    nodes[FIRST].core.drop_next_generation();
    let host_private = device_private(&nodes[HOST].core);
    let first = nodes[FIRST].device();
    // Certificates of the group state held, of its own epoch, and of that number in the new one.
    let same_number = numbered(next.clone(), EARLIER);
    for (group, asked) in [(&earlier, false), (&same_number, true)] {
        let issued = certificate(group, &fields_of(group), &host_private);
        let packet = certificate_packet(&mut nodes[HOST].core, &first, &issued);
        nodes[FIRST].core.state_request_owed = false;
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::GroupStateNumber);
        assert_eq!(nodes[FIRST].core.state_request_owed, asked);
        assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), false));
    }
    let host = nodes[HOST].device();
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::NotReady));
    let setup = PacketContent::Setup(SetupPacketContent {
        group_state_number: EARLIER,
        transfer_number: FIRST_TRANSFER,
        max_transfer_length: TRANSFER_LENGTH,
        application_protocol: PROTOCOL,
    });
    let packet = sealed_by(&mut nodes[HOST].core, &first, &setup);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::GroupStateNumber);
}

#[test]
fn a_member_takes_no_group_state_of_another_host_from_the_host_of_the_group_state_it_holds() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _, _) = members_between(&mut memories, |earlier, _| earlier.in_next_epoch(LATER));
    settle(&mut nodes);
    // The records of the group state the host sent are not written: the member holds the one before,
    // whose host that device is, and has a pipe with it in the new epoch.
    confirm_with(&mut nodes[FIRST].core, Status::StorageFailed);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), false));
    // A group state of the new epoch whose host is the second member, with that host's line and its
    // certificate, in a packet of the device that was the host before.
    let other = group_of(&nodes, SECOND_LINE).in_next_epoch(LATER);
    let other_private = device_private(&nodes[SECOND].core);
    let update = update_with(&other_private, &other, FIRST, |_| {});
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Host);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "a refused offer writes nothing");
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), false));
}

/// Starts the core of `node` from the records of `group` with `record` in place of its Group.
fn start_with_group(node: &mut Node<'_>, group: &TestGroup, record: &[u8]) -> Result<(), Status> {
    for (kind, bytes) in group.member_records(FIRST_LINE) {
        let bytes = if kind == RecordKind::Group { record } else { &bytes };
        load(&mut node.core, kind, bytes, SESSION_LOAD_PART)?;
    }
    node.core.start_session(START)
}

#[test]
fn a_restart_goes_on_in_the_epoch_whose_group_is_written() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (earlier, next) = two_epochs(&nodes);
    start_with_group(&mut nodes[FIRST], &earlier, &next.group_record()).unwrap();
    let state = nodes[FIRST].core.state();
    assert_eq!((state.epoch, state.group_state_number, state.role), (NEXT_EPOCH, Some(EARLIER), Role::Member));
    let held = nodes[FIRST].core.group.unwrap();
    assert!(held.waits_for_state());
}

#[test]
fn a_member_that_passed_several_epochs_by_updates_alone_goes_on_after_a_restart() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (earlier, next) = two_epochs(&nodes);
    let after = next.in_next_epoch(LATER);
    start_with_group(&mut nodes[FIRST], &earlier, &earlier.group_record()).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    nodes[FIRST].take_events();
    for update in [earlier.owner_key_update(&next), next.owner_key_update(&after)] {
        give(&mut nodes[FIRST].core, &anyone(), &update).unwrap();
        confirm_with(&mut nodes[FIRST].core, Status::Ok);
    }
    let core = &nodes[FIRST].core;
    assert_eq!((core.state().epoch, core.state().group_state_number), (NEXT_EPOCH + 1, Some(EARLIER)));
    let group = core.areas.group[..core.group_records.group.unwrap().get()].to_vec();
    assert_eq!(group, after.group_record());
    start_with_group(&mut nodes[SECOND], &earlier, &group).unwrap_err();

    let mut again = Memory::new(&state_config(), 0);
    let mut node = device_core(&mut again, state_config(), FIRST);
    start_with_group(&mut node, &earlier, &group).unwrap();
    let state = node.core.state();
    assert_eq!((state.epoch, state.group_state_number, state.role), (NEXT_EPOCH + 1, Some(EARLIER), Role::Member));
    assert!(node.core.group.unwrap().waits_for_state());
}

#[test]
fn a_group_that_does_not_follow_that_of_the_group_state_is_refused() {
    let refused = |record: fn(&TestGroup, &TestGroup) -> Vec<u8>, rule| {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let (earlier, next) = two_epochs(&nodes);
        assert_eq!(start_with_group(&mut nodes[FIRST], &earlier, &record(&earlier, &next)), Err(Status::InvalidRecord));
        assert_eq!(nodes[FIRST].core.last_error().unwrap().rule, rule);
    };
    // The epoch before that of the group state.
    refused(
        |earlier, _| {
            let mut before = earlier.clone();
            before.epoch = TEST_EPOCH - 1;
            before.group_record()
        },
        Rule::RecoveryKey,
    );
    // Another Group of the epoch of the group state.
    refused(
        |earlier, next| {
            let mut other = earlier.clone();
            other.recovery_key_hash.clone_from(&next.recovery_key_hash);
            other.group_record()
        },
        Rule::Epoch,
    );
    // The next epoch under an owner key the Group before does not name.
    refused(
        |earlier, next| {
            let mut other = next.clone();
            other.confirming_public.clone_from(&earlier.confirming_public);
            other.group_record()
        },
        Rule::RecoveryKey,
    );
}

#[test]
fn one_change_of_the_group_held_is_written_at_a_time() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let update = earlier.owner_key_update(&next);
    let line = host_line_message(&numbered(earlier.clone(), LATER), FIRST_LINE);
    for (written, refused) in [(&update, &line), (&update, &update), (&line, &update)] {
        give(&mut nodes[FIRST].core, &anyone(), written).unwrap();
        // The same once its record failed: it is to be written again.
        for _ in AskedAgain::ALL {
            assert_eq!(give(&mut nodes[FIRST].core, &anyone(), refused), Err(Status::Discarded));
            assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
            confirm_with(&mut nodes[FIRST].core, Status::StorageFailed);
            assert_not_moved(&nodes[FIRST]);
        }
        nodes[FIRST].core.pending_state = None;
        nodes[FIRST].core.drop_next_generation();
    }
    fill_records(&mut nodes[FIRST].core);
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &update), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
}

#[test]
fn the_move_waits_for_room_for_what_it_reports_and_writes() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    let written = poll_record(core).unwrap();
    fill_events(core);
    core.confirm_store(written.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(core.state().epoch, TEST_EPOCH);
    // Meanwhile no other change of the group begins.
    give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap_err();
    assert_eq!(discarded_by(core), Rule::Capacity);
    // A state request owed in the epoch before goes to no host of the new one unasked.
    core.state_request_owed = true;
    // An event taken makes room for the report, but the record of the new session has none.
    fill_records(core);
    for _ in [EVENT_KIND_READY, EVENT_KIND_EPOCH_CHANGED] {
        core.poll_event().unwrap().unwrap();
    }
    assert_eq!(core.state().epoch, TEST_EPOCH);
    store_next(core);
    assert_eq!(core.state().epoch, NEXT_EPOCH);
    assert!(!core.state_request_owed);
}

/// Events waiting in the smallest table of events that leave room for one more.
pub(super) const ROOM_FOR_ONE: usize = 2;
/// Events waiting that fill the smallest table of events.
pub(super) const NO_ROOM: usize = 3;
/// No event.
pub(super) const NONE: usize = 0;
/// One event.
pub(super) const ONE: usize = 1;

/// The group member moves by the owner key update in the session with the largest boot count, with
/// `waiting` events in its smallest table of events while the record is written: the events it then
/// reports, after those that waited, once `polled` of those are taken.
fn events_of_the_last_move(waiting: usize, polled: usize) -> Vec<u32> {
    let limits = Limits { max_queued_outputs: MIN_QUEUED_OUTPUTS, ..*state_config().limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let (earlier, next) = two_epochs(&nodes);
    let node = &mut nodes[FIRST];
    for (kind, bytes) in earlier.member_records(FIRST_LINE) {
        load(&mut node.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    node.core.start_session(START).unwrap();
    confirm_with(&mut node.core, Status::Ok);
    node.take_events();
    node.events.clear();
    node.core.boot_count = Some(Number::LAST);
    give(&mut node.core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    for _ in 0..waiting {
        node.core.report(Event::Ready).unwrap();
    }
    assert_eq!(confirm_with(&mut node.core, Status::Ok), [(RecordKind::Group, ONLY_INDEX)]);
    for _ in 0..polled {
        assert_eq!(node.core.state().role, Role::Member, "the move waits for room");
        node.core.poll_event().unwrap().unwrap();
    }
    let kinds = node.event_kinds().split_off(waiting.checked_sub(polled).unwrap());
    let state = node.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::BootCountExhausted));
    kinds
}

#[test]
fn the_session_with_the_largest_boot_count_ends_at_the_update_and_the_member_stops() {
    let both = [EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_STOPPED];
    assert_eq!(events_of_the_last_move(NONE, NONE), both);
    // The move waits for room for its own event, and the stop for none.
    assert_eq!(events_of_the_last_move(ROOM_FOR_ONE, NONE), both);
    assert_eq!(events_of_the_last_move(NO_ROOM, ONE), both);
}

#[test]
fn a_member_that_stops_does_not_move_when_the_record_comes_through() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, earlier, next) = ready_nodes(&mut memories);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &earlier.owner_key_update(&next)).unwrap();
    let lent = poll_record(core).unwrap();
    core.stop(StopReason::OwnKeyCopied).unwrap();
    core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    let state = core.state();
    assert_eq!((state.role, state.epoch), (Role::Stopped, TEST_EPOCH));
}
