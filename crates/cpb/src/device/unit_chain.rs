// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a group state of a later epoch that comes with the owner key updates up to it, in
//! a `HostLine` or a group state update packet (format 6.5, 7.4, 9.7, 13.3; `api.md` 5.2; goal 10):
//! each link checked in order, the Group reached kept as a candidate until the whole offer passes,
//! and the move into the later epoch with the group state.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::Config;
use super::events::{EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_STOPPED, Event};
use super::group::NEXT_INDEX;
use super::names::{RecordKind, Role, Rule, StopReason};
use super::records::ONLY_INDEX;
use super::state::EPOCH_RECORDS;
use super::unit_epoch::ONE;
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_packets_support::{
    CertificateFields, MARKED_HOST_NUMBER, certificate, device_private, without_host_number,
};
use super::unit_pipes_support::*;
use super::unit_removal::absence_host_line;
use super::unit_session_support::{SESSION_LOAD_PART, START, join};
use super::unit_state::{
    AskedAgain, EARLIER, LATER, anyone, confirm_with, fail_record, fields_of, host_joins, host_line_message,
    number_and_ready, numbered, sealed_between, state_config, update_with,
};
use super::unit_support::*;
use crate::codec::{LineIndex, MESSAGE_HEADER_LENGTH, Number};
use crate::status::Status;

/// The line of the first group member.
pub(super) const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The owner key updates of the chains of the tests.
const LINKS: usize = 3;
/// The epoch a chain of [`LINKS`] reaches.
const REACHED_EPOCH: u16 = TEST_EPOCH + 3;
/// Bytes of the length of a list of owner key updates.
pub(super) const LIST_LENGTH: usize = 4;
/// Where the list of owner key updates of a `HostLine` begins with its length.
pub(super) const HOST_LINE_LIST: usize = MESSAGE_HEADER_LENGTH;
/// Where the length of a message stands in its header.
const LENGTH_FIELD: usize = MESSAGE_HEADER_LENGTH - LIST_LENGTH;
/// Where the list of owner key updates of a group state update packet begins with its length, after
/// the kind and the group state number.
pub(super) const UPDATE_LIST: usize = 5;
/// The line of the host in a group state of the second group member and the host.
const HOST_LINE_WITHOUT_FIRST: LineIndex = LineIndex::of(1);
/// The boot counts of the first two sessions of each core.
const FIRST_BOOT_COUNT: Number = Number::FIRST;
const SECOND_BOOT_COUNT: Number = Number::of(2);

/// The group on the group state [`EARLIER`] and in each of the `links` epochs after it, on the group
/// state [`LATER`].
pub(super) fn epochs(nodes: &[Node<'_>], links: usize) -> Vec<TestGroup> {
    let mut groups = vec![numbered(group_of(nodes, HOST_LINE), EARLIER).naming_recovery_key()];
    for _ in 0..links {
        let next = groups.last().unwrap().in_next_epoch(LATER);
        groups.push(next);
    }
    groups
}

/// The owner key updates that lead through `groups`, in order.
pub(super) fn links_of(groups: &[TestGroup]) -> Vec<Vec<u8>> {
    groups.windows(2).map(|pair| pair[0].owner_key_update(&pair[1])).collect()
}

/// `content` with `links` as its owner key updates, whose empty list begins at `list`.
pub(super) fn with_links(content: &[u8], list: usize, links: &[Vec<u8>]) -> Vec<u8> {
    let links = links.concat();
    let (before, rest) = content.split_at(list);
    let length = u32::try_from(links.len()).unwrap().to_be_bytes();
    [before, &length, &links, &rest[LIST_LENGTH..]].concat()
}

/// The `HostLine` `message` with `links` as its owner key updates.
pub(super) fn host_line_with(message: &[u8], links: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = with_links(message, HOST_LINE_LIST, links);
    let length = u32::try_from(bytes[MESSAGE_HEADER_LENGTH..].len()).unwrap();
    bytes[LENGTH_FIELD..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    bytes
}

/// Two group members and the host on the group state [`EARLIER`], their pipes made and the host's
/// certificate taken by both, with the groups of [`epochs`].
fn ready_nodes(memories: &mut [Memory], links: usize) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    ready_nodes_with(memories, state_config(), links)
}

/// [`ready_nodes`] of the configuration `config`.
pub(super) fn ready_nodes_with(
    memories: &mut [Memory],
    config: Config,
    links: usize,
) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    let mut nodes = nodes_in(memories, config);
    let groups = epochs(&nodes, links);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &groups[0], LineIndex::at(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &groups[0]);
    assert_eq!(settle(&mut nodes), []);
    for node in &mut nodes {
        confirm_with(&mut node.core, Status::Ok);
        node.take_events();
        node.events.clear();
    }
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true));
    (nodes, groups)
}

/// Checks that the first node holds what it held before an offer.
pub(super) fn assert_unmoved(nodes: &mut [Node<'_>]) {
    let node = &mut nodes[FIRST];
    let state = node.core.state();
    assert_eq!(
        (state.epoch, state.group_state_number, state.boot_count),
        (TEST_EPOCH, Some(EARLIER), Some(FIRST_BOOT_COUNT))
    );
    assert!(state.ready);
    assert!(node.event_kinds().is_empty());
    assert_eq!(poll_record(&mut node.core), None);
    // Erased, or never written.
    let empty = |fill: u8| node.core.areas.next_group.iter().all(|byte| *byte == fill);
    assert!(empty(0) || empty(PIPE_FILL_BYTE), "no candidate stays");
    assert_eq!(node.core.group_records.next_group, None);
}

/// Checks that the first node moved into the epoch of `reached` with its group state, and that its display names
/// were reported once: with the acceptance, or after it if the group state came in a `HostLine`.
pub(super) fn assert_moved(node: &mut Node<'_>, reached: &TestGroup) {
    let state = node.core.state();
    assert_eq!((state.epoch, state.group_state_number), (reached.epoch, Some(reached.group_state_number)));
    assert_eq!((state.boot_count, state.peer_count, state.ready), (Some(SECOND_BOOT_COUNT), 0, false));
    assert_eq!(state.role, Role::Member);
    node.take_events();
    let [accepted, names @ .., Event::SessionStarted] = &node.events[..] else { panic!("{:?}", node.events) };
    let Event::GroupStateAccepted { epoch, group_state_number, role: Role::Member, own_name, group_name, .. } =
        *accepted
    else {
        panic!("{accepted:?}");
    };
    assert_eq!((epoch, group_state_number), (reached.epoch, reached.group_state_number));
    let came_with_names = own_name.length > 0 && group_name.length > 0;
    match names {
        [] => assert!(came_with_names, "no display name was reported"),
        [Event::GroupDisplayNames { group_state_number, .. }] => {
            assert!(!came_with_names, "the display names were reported twice");
            assert_eq!(*group_state_number, reached.group_state_number);
        }
        _ => panic!("{names:?}"),
    }
}

/// The records of a group state, in the order they are written.
fn generation() -> [RecordKind; LINKS] {
    [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState]
}

/// Confirms each record the core gives; returns their kinds and bytes.
pub(super) fn write_records(core: &mut super::Core<'_>) -> Vec<(RecordKind, Vec<u8>)> {
    let mut written = Vec::new();
    while let Some(record) = poll_record(core) {
        core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
        written.push((record.kind, record.bytes));
    }
    written
}

fn kinds_of(records: &[(RecordKind, Vec<u8>)]) -> Vec<RecordKind> {
    records.iter().map(|(kind, _)| *kind).collect()
}

#[test]
fn a_host_line_brings_a_member_through_the_epochs_it_missed() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let message = host_line_with(&host_line_message(reached, FIRST_LINE), &links_of(&groups));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    let state = nodes[FIRST].core.state();
    assert_eq!((state.epoch, state.ready), (TEST_EPOCH, true), "nothing changes before the records are written");
    let written = write_records(&mut nodes[FIRST].core);
    let mut expected = generation().to_vec();
    expected.extend([RecordKind::BootCountAndSeed, RecordKind::Group]);
    assert_eq!(kinds_of(&written), expected);
    assert_eq!(written.last().unwrap().1, reached.group_record());
    assert_eq!(reached.epoch, REACHED_EPOCH);
    assert_moved(&mut nodes[FIRST], reached);
    assert!(nodes[FIRST].core.state_request_owed, "the names are asked of the host");
    // The same message again leads from an epoch the member no longer holds.
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap_err();
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Epoch);
}

#[test]
fn a_member_shows_no_host_number_of_the_epoch_before() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let first = &mut nodes[FIRST].core;
    let accepted = first.group.unwrap().certificate;
    assert_eq!(first.state().host_number, accepted.map(|certificate| certificate.host_number));
    assert!(first.state().host_number.is_some());
    // An owner key update alone brings neither a group state nor a certificate of its epoch.
    give(first, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    write_records(first);
    let state = first.state();
    assert_eq!((state.epoch, state.group_state_number), (groups[1].epoch, Some(EARLIER)));
    assert_eq!((state.host_number, state.ready), (None, false));
    // What it keeps of the certificate for its record stays (format 6.7).
    assert_eq!(first.group.unwrap().certificate, accepted);
}

#[test]
fn an_update_packet_whose_certificate_has_no_host_number_is_discarded() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, reached, FIRST, |parts| {
        parts.certificate = CertificateFields { host_number: MARKED_HOST_NUMBER, ..fields_of(reached) };
    });
    let update = without_host_number(update);
    let packet = sealed_between(&mut nodes, HOST, FIRST, &with_links(&update, UPDATE_LIST, &links_of(&groups)));
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Malformed);
    assert!(write_records(&mut nodes[FIRST].core).is_empty());
}

#[test]
fn an_update_packet_brings_the_group_state_of_a_later_epoch_with_its_certificate() {
    let mut later_memories = memories(&state_config(), DEVICES);
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let host_private = device_private(&nodes[HOST].core);
    let content = with_links(&update_with(&host_private, reached, FIRST, |_| ()), UPDATE_LIST, &links_of(&groups));
    let packet = sealed_between(&mut nodes, HOST, FIRST, &content);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    let written = write_records(&mut nodes[FIRST].core);
    let mut expected = generation().to_vec();
    expected.extend([RecordKind::BootCountAndSeed, RecordKind::Group, RecordKind::CertificateNumber]);
    assert_eq!(kinds_of(&written), expected);
    // The certificate came in the session of the epoch before: it makes no session ready.
    assert_moved(&mut nodes[FIRST], reached);
    assert!(!nodes[FIRST].core.state_request_owed, "the packet brought the names");
    let issued = certificate(reached, &fields_of(reached), &host_private);
    let hash = crate::codec::split_signature(&issued, first_suite().lengths().device_signature).unwrap().0;
    let hash = reference(crate::codec::label::GROUP_STATE_CERTIFICATE, hash);
    let expected = reached.certificate_number_record(
        reached.state_to_be_signed(),
        fields_of(reached).host_number,
        hash.as_bytes(),
    );
    assert_eq!(written.last().unwrap().1, expected);

    // The host in the later epoch gives its certificate to the new session, which makes it ready.
    let mut later = nodes_in(&mut later_memories, state_config());
    host_joins(&mut later[HOST].core, reached);
    core::mem::swap(&mut nodes[HOST].core, &mut later[HOST].core);
    nodes[FIRST].events.clear();
    settle(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert!(nodes[FIRST].event_kinds().contains(&EVENT_KIND_READY));
}

/// The `HostLine` of the last of `groups` for the first group member with `links` is refused by
/// `rule`, and nothing of it stays.
fn assert_refused(nodes: &mut [Node<'_>], reached: &TestGroup, links: &[Vec<u8>], rule: Rule) {
    let message = host_line_with(&host_line_message(reached, FIRST_LINE), links);
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), rule);
    assert_unmoved(nodes);
}

#[test]
fn the_move_with_a_group_state_waits_for_room_for_every_record_it_asks_to_write() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let core = &mut nodes[FIRST].core;
    let message = host_line_with(&host_line_message(&groups[LINKS], FIRST_LINE), &links_of(&groups));
    give(core, &anyone(), &message).unwrap();
    // The last record is confirmed while an event waits for each place of the table.
    for _ in &generation()[ONE..] {
        let record = poll_record(core).unwrap();
        core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
    }
    let last = poll_record(core).unwrap();
    fill_events(core);
    core.confirm_store(last.store_id, Status::Ok.value(), 0).unwrap();
    // Room for the acceptance comes, and none for the boot count of the new session, the Group and
    // the number of a group state certificate.
    fill_records(core);
    while core.poll_event().unwrap().is_some() {}
    for _ in 0..EPOCH_RECORDS {
        assert_eq!(core.state().epoch, TEST_EPOCH);
        store_next(core);
    }
    assert_eq!(core.state().epoch, REACHED_EPOCH);
}

#[test]
fn the_session_with_the_largest_boot_count_ends_at_a_group_state_of_a_later_epoch() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let node = &mut nodes[FIRST];
    node.core.boot_count = Some(Number::LAST);
    let message = host_line_with(&host_line_message(&groups[LINKS], FIRST_LINE), &links_of(&groups));
    give(&mut node.core, &anyone(), &message).unwrap();
    fill_events(&mut node.core);
    assert_eq!(kinds_of(&write_records(&mut node.core)), generation());
    // With room for one of the two events the move waits.
    node.core.poll_event().unwrap().unwrap();
    assert_eq!(node.core.state().role, Role::Member);
    let kinds = node.event_kinds();
    assert!(kinds.ends_with(&[EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_STOPPED]), "{kinds:?}");
    let state = node.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::BootCountExhausted));
}

#[test]
fn a_chain_is_taken_only_link_by_link_from_the_group_held() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let links = links_of(&groups);
    // No link, one missing at the start, in the middle or at the end, one too many, two swapped.
    assert_refused(&mut nodes, reached, &[], Rule::Epoch);
    assert_refused(&mut nodes, reached, &links[1..], Rule::Epoch);
    assert_refused(&mut nodes, reached, &[links[0].clone(), links[2].clone()], Rule::Epoch);
    assert_refused(&mut nodes, reached, &links[..LINKS - 1], Rule::Epoch);
    assert_refused(&mut nodes, &groups[LINKS - 1], &links, Rule::Epoch);
    assert_refused(&mut nodes, reached, &[links[1].clone(), links[0].clone(), links[2].clone()], Rule::Epoch);
    // A signature that does not verify, and an owner key the Group before does not name.
    let mut broken = links.clone();
    *broken[1].last_mut().unwrap() ^= 1;
    assert_refused(&mut nodes, reached, &broken, Rule::Signature);
    let (first, last) = (&groups[0], &groups[LINKS]);
    let other =
        first.owner_key_update_signed(&last.confirming_public, &last.recovery_key_hash, &last.confirming_private);
    assert_refused(&mut nodes, reached, &[other], Rule::RecoveryKey);
    // Links that pass before a group state that does not.
    let mut unsigned = reached.clone();
    *unsigned.state.last_mut().unwrap() ^= 1;
    assert_refused(&mut nodes, &unsigned, &links, Rule::Signature);
    // The whole chain is still taken after them.
    let message = host_line_with(&host_line_message(reached, FIRST_LINE), &links);
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    write_records(&mut nodes[FIRST].core);
    assert_moved(&mut nodes[FIRST], reached);
}

#[test]
fn an_update_whose_certificate_or_link_fails_leaves_no_candidate() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let host_private = device_private(&nodes[HOST].core);
    let links = links_of(&groups);
    let whole = update_with(&host_private, reached, FIRST, |_| ());
    let of_the_host_before = update_with(&host_private, reached, FIRST, |parts| parts.certificate.host = FIRST_LINE);
    let mut broken = links.clone();
    *broken[LINKS - 1].last_mut().unwrap() ^= 1;
    for (content, links, rule) in [(&of_the_host_before, &links, Rule::Host), (&whole, &broken, Rule::Signature)] {
        let packet = sealed_between(&mut nodes, HOST, FIRST, &with_links(content, UPDATE_LIST, links));
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert_unmoved(&mut nodes);
    }
}

#[test]
fn a_group_state_of_a_later_epoch_removes_a_device_it_does_not_name() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let last = groups.last().unwrap().clone();
    let members = [nodes[SECOND].public.clone(), nodes[HOST].public.clone()];
    let without = TestGroup::new(first_suite(), &members, HOST_LINE_WITHOUT_FIRST);
    let reached = numbered(
        TestGroup {
            confirming_private: last.confirming_private,
            confirming_public: last.confirming_public,
            recovery_key_hash: last.recovery_key_hash,
            epoch: last.epoch,
            ..without
        },
        LATER,
    );
    let key = groups[0].lines[FIRST].member_key.clone();
    let message = host_line_with(&absence_host_line(&reached, &reached.absence_positions(&key)), &links_of(&groups));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    assert_eq!(nodes[FIRST].core.group_records.next_group, None);
    assert_eq!(kinds_of(&write_records(&mut nodes[FIRST].core)), [RecordKind::Removed]);
    assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_STOPPED]);
    assert_eq!(nodes[FIRST].core.state().stop_reason, StopReason::Removed);
}

#[test]
fn a_group_state_of_a_later_epoch_whose_record_failed_is_taken_once_it_is_written() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut memories, LINKS);
    let reached = &groups[LINKS];
    let message = host_line_with(&host_line_message(reached, FIRST_LINE), &links_of(&groups));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    // While it is written nothing that names it, or a group state before it, is asked for.
    nodes[FIRST].core.owe_state_request(REACHED_EPOCH, LATER);
    nodes[FIRST].core.owe_state_request(REACHED_EPOCH - 1, Number::LAST);
    assert!(!nodes[FIRST].core.state_request_owed);
    let failed = fail_record(&mut nodes[FIRST].core, RecordKind::OwnLine);
    assert_eq!(nodes[FIRST].core.state().epoch, TEST_EPOCH);
    nodes[FIRST].core.owe_state_request(REACHED_EPOCH, LATER);
    assert!(!nodes[FIRST].core.state_request_owed);
    AskedAgain::AsTimePasses.call(&mut nodes[FIRST].core);
    let written = write_records(&mut nodes[FIRST].core);
    assert_eq!(written[0], (RecordKind::OwnLine, failed[0].bytes.clone()));
    assert_moved(&mut nodes[FIRST], reached);
}

/// Starts the first node from the records of `state` with `record` as its Group.
fn start_from(node: &mut Node<'_>, state: &TestGroup, record: &[u8]) -> Result<(), Status> {
    start_from_under(node, state, record, ONLY_INDEX)
}

/// The same with the group state and its lines under `generation_index`.
fn start_from_under(
    node: &mut Node<'_>,
    state: &TestGroup,
    record: &[u8],
    generation_index: u32,
) -> Result<(), Status> {
    let of_state = [RecordKind::GroupState, RecordKind::OwnLine, RecordKind::HostLine];
    let index_of = |kind| if of_state.contains(&kind) { generation_index } else { ONLY_INDEX };
    for (kind, bytes) in state.member_records(FIRST_LINE) {
        let bytes = if kind == RecordKind::Group { record } else { &bytes };
        load_at(&mut node.core, kind, index_of(kind), bytes, SESSION_LOAD_PART)?;
    }
    node.core.start_session(START)
}

#[test]
fn a_restart_before_the_group_is_written_goes_on_from_the_group_state() {
    for held in [0, LINKS - 1] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let groups = epochs(&nodes, LINKS + 1);
        let reached = &groups[LINKS];
        start_from(&mut nodes[FIRST], reached, &groups[held].group_record()).unwrap();
        let core = &mut nodes[FIRST].core;
        assert_eq!((core.state().epoch, core.state().group_state_number), (REACHED_EPOCH, Some(LATER)));
        assert!(!core.group.unwrap().waits_for_state());
        // It follows the owner key update that follows from there.
        confirm_with(core, Status::Ok);
        give(core, &anyone(), &reached.owner_key_update(&groups[LINKS + 1])).unwrap();
        let written = write_records(core);
        assert_eq!(written.first().unwrap(), &(RecordKind::Group, groups[LINKS + 1].group_record()));
        assert_eq!(core.state().epoch, REACHED_EPOCH + 1);
    }
}

#[test]
fn a_group_state_of_the_next_epoch_under_a_key_not_named_is_refused_under_either_index() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let groups = epochs(&nodes, LINKS);
    let mut before = groups[0].clone();
    before.recovery_key_hash.clone_from(&groups[1].recovery_key_hash);
    for (node, index) in [(FIRST, ONLY_INDEX), (SECOND, NEXT_INDEX)] {
        let node = &mut nodes[node];
        assert_eq!(start_from_under(node, &groups[1], &before.group_record(), index), Err(Status::InvalidRecord));
        assert_eq!(node.core.last_error().unwrap().rule, Rule::RecoveryKey, "{index}");
    }
}
