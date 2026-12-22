// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the host that takes a group state naming another host (format 7.4, 11.6, C.3; `api.md`
//! 7.1): it is the host no longer once that group state is written, reports it, goes on as a group
//! member or stops as removed, and deletes the records of a host, also after a restart.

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
use super::events::{EVENT_KIND_HOST_LOST, Event};
use super::group::NEXT_INDEX;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::records::ONLY_INDEX;
use super::transmit::{Destination, TransportAddress};
use super::unit_behind::{KEPT, load_kept, sent_by};
use super::unit_chain::{epochs, host_line_with, links_of, write_records};
use super::unit_copied::{FIRST_SLOT, TEST_COPIED_KEYS, evidence_of, second_session, settle_first_round, written};
use super::unit_group_support::{FIRST_GENERATION, TEST_EPOCH, TestGroup};
use super::unit_host::alone_naming;
use super::unit_kept::{confirm_all, index, kept_records, load_records};
use super::unit_new_host::load_all;
use super::unit_packets_support::{CertificateFields, device_private, issued_record};
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, absence_host_line};
use super::unit_session_support::{SESSION_LOAD_PART, START, join, poll_message};
use super::unit_state::{EARLIER, LATER, anyone, host_joins, host_line_message, numbered, state_limits};
use super::unit_support::*;
use crate::codec::AnyMessage;
use crate::status::Status;

/// The line of the second member, which becomes the host.
const NEW_HOST_LINE: u16 = 1;
/// The owner key updates between the first epoch of the tests and the last.
const LINKS: usize = 3;
/// The generation of the records of a group member that a host still has.
const STALE_GENERATION: u32 = 7;
/// The three records of a group state a group member takes.
const GENERATION: [RecordKind; 3] = [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState];

/// The configuration of a host that keeps every update of the tests and copied keys.
fn former_config() -> Config {
    config_with(former_limits(), KeyLocation::InLibrary)
}

/// The limits of [`former_config`].
fn former_limits() -> Limits {
    Limits {
        kept_owner_key_updates: KEPT,
        max_hosted_epochs: KEPT,
        max_copied_keys: TEST_COPIED_KEYS,
        ..state_limits()
    }
}

/// `group` with the second member as its host, signed again.
fn with_new_host(mut group: TestGroup) -> TestGroup {
    let members: Vec<_> = group.lines.iter().map(|line| line.member_key.clone()).collect();
    group.lines = TestGroup::new(group.suite, &members, NEW_HOST_LINE).lines;
    group.host = NEW_HOST_LINE;
    group.sign();
    group
}

/// Two members and the host of the configuration `config`, ready on the first group state of the
/// tests, with the announcements of their first sessions and nothing left to poll.
fn settled(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, TestGroup, Vec<Passed>) {
    let mut nodes = nodes_in(memories, config);
    let group = epochs(&nodes, 0).remove(0);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &group, u16::try_from(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &group);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    for node in &mut nodes {
        confirm_all(&mut node.core);
        node.take_events();
        node.events.clear();
    }
    assert_eq!((nodes[HOST].core.state().role, nodes[HOST].core.state().ready), (Role::Host, true));
    (nodes, group, first_round)
}

/// The later group state of `nodes` whose host is the second member.
fn later_group(nodes: &[Node<'_>]) -> TestGroup {
    with_new_host(numbered(epochs(nodes, 0).remove(0), LATER))
}

/// Gives the host the `HostLine` of `later` with its own line, from anyone.
fn host_takes(node: &mut Node<'_>, later: &TestGroup) {
    give(&mut node.core, &anyone(), &host_line_message(later, HOST_LINE)).unwrap();
}

/// Confirms the three records of the group state the former host takes, under `index`.
fn generation_written(core: &mut Core<'_>, index: u32) {
    for kind in GENERATION {
        let polled = poll_record(core).unwrap();
        assert_eq!((polled.kind, polled.index, polled.operation), (kind, index, StoreOperation::Write));
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
}

/// The deletion of the only record of `kind`.
fn deleted(kind: RecordKind) -> (RecordKind, u32, bool) {
    (kind, ONLY_INDEX, true)
}

/// The last records of a host that are deleted.
fn last_deletions() -> [(RecordKind, u32, bool); 2] {
    [deleted(RecordKind::GroupStateCertificate), deleted(RecordKind::FullGroupState)]
}

#[test]
fn a_host_that_takes_a_later_group_state_naming_another_host_is_a_member_once_it_is_written() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, _, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let host = &mut nodes[HOST];
    let boot_count = host.core.state().boot_count;
    host_takes(host, &later);
    let waiting: Vec<_> = core::iter::from_fn(|| poll_record(&mut host.core)).collect();
    assert_eq!(waiting.iter().map(|polled| polled.kind).collect::<Vec<_>>(), GENERATION);
    let [first, second, last] = waiting.as_slice() else { panic!("three records") };
    for polled in [first, second] {
        host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
    // It is the host until the whole group state is written.
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Host, true, EARLIER));
    assert!(host.event_kinds().is_empty());
    host.core.confirm_store(last.store_id, Status::Ok.value(), 0).unwrap();
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, false, LATER));
    assert_eq!((state.host_number, state.boot_count), (0, boot_count), "its session goes on");
    host.events.clear();
    host.take_events();
    assert!(
        matches!(
            host.events[..],
            [Event::HostLost, Event::GroupStateAccepted { group_state_number: LATER, role: Role::Member, .. }]
        ),
        "{:?}",
        host.events
    );
    assert_eq!(host.core.certify_group_state(MESSAGE_TIME), Err(Status::NotHost));
    // Nothing of what it hosted stays in its memory, and its records are deleted, the full group
    // state last.
    let areas = &host.core.areas;
    let hosted = [
        &areas.full_group_state[..],
        areas.hosted_keys,
        areas.issued_certificate,
        areas.signed_certificate,
        areas.hosted_marks,
        areas.draft_marks,
        areas.signed_marks,
    ];
    assert!(hosted.iter().all(|area| area.iter().all(|byte| *byte == 0)));
    assert_eq!(confirm_all(&mut host.core), last_deletions());
    assert!(poll_record(&mut host.core).is_none());
}

#[test]
fn a_former_host_comes_to_the_new_host_as_any_group_member() {
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    // The second member starts again as the host of the later group state.
    let mut second = device_core(&mut memory, former_config(), SECOND);
    let records: Vec<_> = group.member_records(NEW_HOST_LINE).into_iter().chain(later.host_records()).collect();
    load_all(&mut second.core, &records);
    // One session more than it had before: the other devices held that of the first.
    for _ in 0..2 {
        second.core.start_session(START).unwrap();
        write_records(&mut second.core);
    }
    nodes[SECOND] = second;
    host_takes(&mut nodes[HOST], &later);
    for _ in 0..ROUNDS {
        settle(&mut nodes);
        for node in &mut nodes {
            confirm_all(&mut node.core);
        }
    }
    for member in [FIRST, HOST] {
        let state = nodes[member].core.state();
        assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, true, LATER), "{member}");
    }
    let (own, group_name) = nodes[HOST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty(), "the new host gave it its names");
    // What it wrote is what it goes on from after a restart.
    assert_eq!(nodes[HOST].core.state().role, Role::Member);
}

/// Rounds of messages and records within which a member comes to the group state of its host.
const ROUNDS: usize = 6;

/// The host on the last of `LINKS` epochs, which keeps the updates from the second on and the Group of
/// the first; and the groups of these epochs, with one after them named by the second member as its
/// host.
fn host_with_kept(memories: &mut [Memory]) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    let mut nodes = nodes_in(memories, former_config());
    let mut groups = epochs(&nodes, LINKS + 1);
    let last = with_new_host(groups.pop().unwrap());
    load_kept(&mut nodes[HOST], &groups, 1);
    host_joins(&mut nodes[HOST].core, groups.last().unwrap());
    groups.push(last);
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    (nodes, groups)
}

/// The deletions of what the host of [`host_with_kept`] keeps of earlier epochs.
fn kept_deletions() -> Vec<(RecordKind, u32, bool)> {
    let mut deletions: Vec<_> = (1..LINKS).map(|after| (RecordKind::OwnerKeyUpdate, index(after), true)).collect();
    deletions.push((RecordKind::HostedGroup, index(0), true));
    deletions.push(deleted(RecordKind::OldestKeptEpoch));
    deletions
}

#[test]
fn a_former_host_moves_into_the_epoch_of_the_new_host_and_deletes_what_it_kept() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, groups) = host_with_kept(&mut memories);
    let reached = groups.last().unwrap();
    let host = &mut nodes[HOST];
    let message = host_line_with(&host_line_message(reached, HOST_LINE), &links_of(&groups[LINKS..]));
    give(&mut host.core, &anyone(), &message).unwrap();
    generation_written(&mut host.core, NEXT_INDEX);
    let state = host.core.state();
    assert_eq!((state.role, state.epoch, state.ready), (Role::Member, reached.epoch, false));
    host.take_events();
    assert!(matches!(host.events[..], [Event::HostLost, Event::GroupStateAccepted { role: Role::Member, .. }, ..]));
    let written: Vec<_> = confirm_all(&mut host.core);
    // The session of the new epoch comes first; the epoch of the oldest update rises before any goes.
    let deletions: Vec<_> = written.iter().filter(|(_, _, deletes)| *deletes).copied().collect();
    let expected: Vec<_> = kept_deletions().into_iter().chain(last_deletions()).collect();
    assert_eq!(deletions, expected);
    let oldest = written.iter().position(|record| *record == (RecordKind::OldestKeptEpoch, ONLY_INDEX, false));
    let first = written.iter().position(|(_, _, deletes)| *deletes);
    assert!(oldest.unwrap() < first.unwrap(), "{written:?}");
    // As a group member that may host it keeps the next update it takes.
    let next = reached.in_next_epoch(LATER);
    give(&mut host.core, &anyone(), &reached.owner_key_update(&next)).unwrap();
    let kept = confirm_all(&mut host.core);
    assert!(kept.contains(&(RecordKind::OwnerKeyUpdate, u32::from(reached.epoch), false)), "{kept:?}");
}

#[test]
fn a_former_host_of_the_epoch_it_hosted_in_deletes_what_it_kept() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, mut groups) = host_with_kept(&mut memories);
    groups.pop();
    let later = with_new_host(numbered(groups.pop().unwrap(), LATER + 1));
    let host = &mut nodes[HOST];
    host_takes(host, &later);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Member, later.epoch));
    let written = confirm_all(&mut host.core);
    let deletions: Vec<_> = written.into_iter().filter(|(_, _, deletes)| *deletes).collect();
    let expected: Vec<_> = kept_deletions().into_iter().chain(last_deletions()).collect();
    assert_eq!(deletions, expected);
}

#[test]
fn a_former_host_sends_no_more_of_the_answers_of_a_host_and_writes_no_certificate_that_waited() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, _, first_round) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let of_first = from_node(&first_round, FIRST);
    let host = &mut nodes[HOST];
    sent_by(host);
    let address = TransportAddress::new(b"stranger").unwrap();
    let reference_length = first_suite().lengths().hash;
    let announced = |stranger: u8| alone_naming(&of_first, &vec![stranger; reference_length]);
    // One answer is lent in part, and another waits.
    give(&mut host.core, &address, &announced(ONE_STRANGER)).unwrap();
    let part = host.core.poll_transmit().unwrap().unwrap();
    assert!(part.message_length > u64::try_from(part.part.len()).unwrap());
    give(&mut host.core, &address, &announced(OTHER_STRANGER)).unwrap();
    host_takes(host, &later);
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    assert_eq!(host.core.state().role, Role::Member);
    assert_eq!(confirm_all(&mut host.core), last_deletions(), "the certificate it was to write is dropped");
    assert!(sent_by(host).iter().all(|sent| !matches!(sent.destination, Destination::Reply { .. })));
}

/// Values of every byte of the key reference of two devices the group does not name.
const ONE_STRANGER: u8 = 0xA1;
const OTHER_STRANGER: u8 = 0xA2;

#[test]
fn a_former_host_keeps_no_update_while_it_deletes_and_tries_again_a_deletion_that_failed() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, _, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let host = &mut nodes[HOST];
    host_takes(host, &later);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    let polled = poll_record(&mut host.core).unwrap();
    assert_eq!((polled.kind, polled.operation), (RecordKind::GroupStateCertificate, StoreOperation::Delete));
    host.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(&mut host.core).is_none(), "the rest waits");
    // The next update lets it go on; the update is taken, and not kept.
    let next = later.in_next_epoch(LATER);
    give(&mut host.core, &anyone(), &later.owner_key_update(&next)).unwrap();
    let written = confirm_all(&mut host.core);
    assert_eq!(host.core.state().epoch, next.epoch);
    assert!(!written.iter().any(|(kind, ..)| *kind == RecordKind::OwnerKeyUpdate), "{written:?}");
    let deletions: Vec<_> = written.into_iter().filter(|(_, _, deletes)| *deletes).collect();
    assert_eq!(deletions, last_deletions());
}

/// The record of the first group state certificate the host `node` issued of `hosted`.
fn certificate_record(node: &Node<'_>, hosted: &TestGroup) -> (RecordKind, Vec<u8>) {
    let fields = CertificateFields::of(hosted, FIRST_CERTIFICATE);
    (RecordKind::GroupStateCertificate, issued_record(hosted, &fields, &device_private(&node.core)))
}

/// The number of the first certificate a host issues.
const FIRST_CERTIFICATE: u32 = 1;

#[test]
fn a_former_host_that_starts_again_before_its_records_are_deleted_goes_on_deleting_them() {
    // The later group state is of the next epoch, or of that in which the device was the host.
    for of_next_epoch in [true, false] {
        let mut memories = memories(&former_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, former_config());
        let mut groups = epochs(&nodes, LINKS + 1);
        let next = groups.pop().unwrap();
        let hosted = groups.last().unwrap();
        let last = if of_next_epoch {
            with_new_host(next)
        } else {
            with_new_host(numbered(epochs(&nodes, LINKS).pop().unwrap(), LATER + 1))
        };
        let node = &mut nodes[HOST];
        load_kept(node, &groups, 1);
        // The Group of the epoch before: that of a later group state is written after it.
        let mut records = hosted.host_records();
        records.extend(last.member_records(HOST_LINE));
        records.push(certificate_record(node, hosted));
        load_all(&mut node.core, &records);
        node.core.start_session(START).unwrap();
        let state = node.core.state();
        assert_eq!((state.role, state.epoch), (Role::Member, last.epoch));
        assert_eq!(state.group_state_number, last.group_state_number);
        assert!(node.core.areas.full_group_state.iter().all(|byte| *byte == 0));
        let written = confirm_all(&mut node.core);
        let deletions: Vec<_> = written.into_iter().filter(|(_, _, deletes)| *deletes).collect();
        let expected: Vec<_> = kept_deletions().into_iter().chain(last_deletions()).collect();
        assert_eq!(deletions, expected, "{of_next_epoch}");
        node.take_events();
        assert!(!node.events.contains(&Event::HostLost), "it was reported before the restart or is a member since");
    }
}

#[test]
fn a_host_started_again_that_is_lost_deletes_the_certificate_it_was_given_back() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let hosted = epochs(&nodes, 0).remove(0);
    let later = later_group(&nodes);
    let node = &mut nodes[HOST];
    let mut records = hosted.host_records();
    records.push(certificate_record(node, &hosted));
    load_all(&mut node.core, &records);
    node.core.start_session(START).unwrap();
    // The certificate of this session is not stored: the one given back stays.
    while let Some(polled) = poll_record(&mut node.core) {
        let certificate = polled.kind == RecordKind::GroupStateCertificate;
        let status = if certificate { Status::StorageFailed } else { Status::Ok };
        node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        if certificate {
            break;
        }
    }
    node.take_events();
    host_takes(node, &later);
    generation_written(&mut node.core, NEXT_INDEX);
    node.take_events();
    assert_eq!(confirm_all(&mut node.core), last_deletions());
}

#[test]
fn a_host_that_a_later_group_state_does_not_name_reports_the_loss_and_stops_as_removed() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, _, _) = settled(&mut memories, former_config());
    let members = [nodes[FIRST].public.clone(), nodes[SECOND].public.clone()];
    let removing = numbered(TestGroup::new(first_suite(), &members, NEW_HOST_LINE), REMOVING).naming_next_owner();
    let positions = removing.absence_positions(&nodes[HOST].public);
    let message = absence_host_line(&removing, &positions);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &message).unwrap();
    let polled = poll_record(&mut host.core).unwrap();
    assert_eq!((polled.kind, host.core.state().role), (RecordKind::Removed, Role::Host));
    host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    let state = host.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    host.take_events();
    assert_eq!(host.events, [Event::HostLost, Event::Stopped { reason: StopReason::Removed }]);
    assert!(poll_record(&mut host.core).is_none(), "a stopped core takes no further step");
}

#[test]
fn a_host_with_no_room_for_the_event_of_the_loss_stays_the_host_and_then_is_none_before_it_goes_on() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, _, _) = settled(&mut memories, former_config());
    settle(&mut nodes);
    let later = later_group(&nodes);
    let host = &mut nodes[HOST];
    // It owes both group members a certificate over their pipes.
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_all(&mut host.core), [(RecordKind::GroupStateCertificate, ONLY_INDEX, false)]);
    host.take_events();
    host_takes(host, &later);
    fill_events(&mut host.core);
    while host.core.poll_log().unwrap().is_some() {}
    write_records(&mut host.core);
    let logged: Vec<_> = core::iter::from_fn(|| host.core.poll_log().unwrap()).collect();
    assert!(logged.iter().all(|record| record.status == Status::Ok), "to wait is no failure: {logged:?}");
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Host, true, EARLIER));
    // Room for one event: the loss, and the group state waits for room for its own.
    host.core.poll_event().unwrap().unwrap();
    assert!(poll_message(&mut host.core).is_none());
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, false, EARLIER));
    assert_eq!((state.host_number, host.core.certify_group_state(MESSAGE_TIME)), (0, Err(Status::NotHost)));
    assert!(poll_record(&mut host.core).is_none(), "its records stay until it is a group member");
    let kinds = host.event_kinds();
    assert!(kinds.contains(&EVENT_KIND_HOST_LOST));
    assert_eq!((host.core.state().role, host.core.state().group_state_number), (Role::Member, LATER));
}

#[test]
fn the_host_refuses_a_host_line_that_does_not_make_another_device_the_host() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let conflicting = with_new_host(numbered(epochs(&nodes, 0).remove(0), EARLIER));
    let earlier = with_new_host(numbered(epochs(&nodes, 0).remove(0), EARLIER - 1));
    let mut forged = later_group(&nodes);
    *forged.state.last_mut().unwrap() ^= FLIPPED_BIT;
    let own = host_line_message(&numbered(epochs(&nodes, 0).remove(0), LATER), HOST_LINE);
    let cases = [
        (host_line_message(&conflicting, HOST_LINE), Rule::ConflictingGroupState),
        (host_line_message(&earlier, HOST_LINE), Rule::GroupStateNumber),
        (host_line_message(&forged, HOST_LINE), Rule::Signature),
        (host_line_message(&later, NEW_HOST_LINE), Rule::LineNotHeld),
        (host_line_message(&group, HOST_LINE), Rule::Host),
        (own, Rule::Host),
    ];
    let host = &mut nodes[HOST];
    let state = host.core.state();
    for (message, rule) in cases {
        assert_eq!(give(&mut host.core, &anyone(), &message), Err(Status::Discarded), "{rule:?}");
        assert_eq!(discarded_by(&host.core), rule);
        assert!(poll_record(&mut host.core).is_none());
        assert_eq!((host.event_kinds(), host.core.state()), (vec![], state));
    }
}

/// The bit the tests flip in a byte.
const FLIPPED_BIT: u8 = 1;

#[test]
fn a_former_host_hands_the_evidence_it_kept_to_the_new_host() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let of_first = from_node(&first_round, FIRST);
    let second = second_session(&nodes[FIRST], &group, &of_first);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &of_first, &second);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &evidence).unwrap();
    confirm_all(&mut host.core);
    sent_by(host);
    host_takes(host, &later);
    let new_host = host.core.peer_table.iter().filter_map(|entry| entry.peer.as_ref()).count();
    assert!(new_host > 0);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    let sent = sent_by(host);
    let handed: Vec<_> = sent.iter().filter(|sent| sent.bytes == evidence).collect();
    let [handed] = handed.as_slice() else { panic!("{} messages", handed.len()) };
    let second = nodes[SECOND].device();
    assert!(matches!(handed.destination, Destination::Device { device, .. } if device == second));
    // The key reference stays, and the evidence is deleted.
    let written = confirm_all(&mut nodes[HOST].core);
    assert!(written.contains(&(RecordKind::CopiedKeyReference, FIRST_SLOT, false)), "{written:?}");
    assert!(written.contains(&(RecordKind::CopiedKeyEvidence, FIRST_SLOT, true)), "{written:?}");
}

#[test]
fn a_former_host_hands_no_evidence_to_itself_while_its_group_state_waits() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, former_config());
    let groups = epochs(&nodes, 1);
    let updates = links_of(&groups);
    let later = with_new_host(epochs(&nodes, 1).pop().unwrap());
    let of_first = from_node(&first_round, FIRST);
    let second = second_session(&nodes[FIRST], &group, &of_first);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &of_first, &second);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &evidence).unwrap();
    let evidence_record = poll_record(&mut host.core).unwrap();
    assert_eq!(evidence_record.kind, RecordKind::CopiedKeyEvidence);
    sent_by(host);
    host.take_events();
    // Its session is the last it can begin: the later epoch reports the end of its part in the group
    // too, and so needs room for two events.
    host.core.boot_count = u32::MAX;
    let host_line = host_line_with(&host_line_message(&later, HOST_LINE), &updates);
    give(&mut host.core, &anyone(), &host_line).unwrap();
    fill_events(&mut host.core);
    write_records(&mut host.core);
    // Room for the events of the loss and of the evidence, not for those of the later epoch.
    for _ in 0..2 {
        host.core.poll_event().unwrap().unwrap();
    }
    assert!(poll_message(&mut host.core).is_none());
    written(host, &evidence_record);
    assert!(poll_message(&mut host.core).is_none(), "the host it holds is itself");
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Member, group.epoch));
    host.take_events();
    assert!(host.events.iter().any(|event| matches!(event, Event::CopiedKeyEvidence { .. })));
    assert_eq!(host.core.state().role, Role::Stopped);
}

#[test]
fn a_former_host_writes_its_group_state_after_the_records_of_a_member_it_still_has() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let hosted = epochs(&nodes, 0).remove(0);
    let stale = numbered(epochs(&nodes, 0).remove(0), EARLIER - 1);
    let later = later_group(&nodes);
    let node = &mut nodes[HOST];
    let mut records = hosted.host_records();
    records.push((RecordKind::GroupState, stale.group_state_record_of(STALE_GENERATION, true)));
    records.push((RecordKind::OwnLine, stale.own_line_record_of(HOST_LINE, STALE_GENERATION, true)));
    records.push((RecordKind::HostLine, stale.host_line_record_of(HOST_LINE, STALE_GENERATION)));
    load_all(&mut node.core, &records);
    node.core.start_session(START).unwrap();
    write_records(&mut node.core);
    assert_eq!(node.core.state().role, Role::Host);
    node.take_events();
    host_takes(node, &later);
    // Beside the stale records, not in their place, and as a later generation.
    generation_written(&mut node.core, NEXT_INDEX);
    assert_eq!(node.core.group.unwrap().generation, STALE_GENERATION + 1);
    const { assert!(STALE_GENERATION > FIRST_GENERATION) };
}

#[test]
fn a_former_host_forgets_the_sessions_of_earlier_epochs_and_owes_nothing_a_host_gives() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, 1);
    join(&mut nodes[FIRST].core, &groups[0], u16::try_from(FIRST).unwrap());
    join(&mut nodes[SECOND].core, &groups[1], NEW_HOST_LINE);
    load_records(&mut nodes[HOST].core, &kept_records(&groups));
    host_joins(&mut nodes[HOST].core, &groups[1]);
    settle(&mut nodes);
    confirm_all(&mut nodes[HOST].core);
    let (first, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    let host = &mut nodes[HOST];
    let epochs_held = |core: &Core<'_>| {
        [first, second].map(|device| {
            let peer =
                core.peer_table.iter().filter_map(|entry| entry.peer.as_ref()).find(|peer| peer.device == device);
            peer.map(|peer| peer.epoch)
        })
    };
    assert_eq!(epochs_held(&host.core), [Some(TEST_EPOCH), Some(groups[1].epoch)]);
    let last = groups.pop().unwrap();
    let later = with_new_host(numbered(last, LATER + 1));
    host_takes(host, &later);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    assert_eq!(epochs_held(&host.core), [None, Some(later.epoch)]);
    // What it sends are its own announcement and packets to the sessions it holds.
    while let Some(sent) = poll_message(&mut host.core) {
        let message = AnyMessage::decode(&sent.bytes, first_suite()).unwrap();
        assert!(!matches!(message, AnyMessage::HostLine(_) | AnyMessage::SessionAnnouncement(_)), "{message:?}");
    }
}

#[test]
fn a_certificate_whose_record_is_being_written_as_the_host_is_lost_is_deleted_too() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let group = epochs(&nodes, 0).remove(0);
    let later = later_group(&nodes);
    let node = &mut nodes[HOST];
    for (kind, bytes) in group.host_records() {
        load(&mut node.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    node.core.start_session(START).unwrap();
    let mut certificate = None;
    while let Some(polled) = poll_record(&mut node.core) {
        if polled.kind == RecordKind::GroupStateCertificate {
            certificate = Some(polled);
        } else {
            node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        }
    }
    node.take_events();
    host_takes(node, &later);
    generation_written(&mut node.core, NEXT_INDEX);
    node.take_events();
    assert_eq!(node.core.state().role, Role::Member);
    assert!(poll_record(&mut node.core).is_none(), "it waits for the record of the certificate");
    written(node, &certificate.unwrap());
    assert_eq!(confirm_all(&mut node.core), last_deletions());
}
