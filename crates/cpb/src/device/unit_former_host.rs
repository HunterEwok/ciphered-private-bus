// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the host that takes an owner key update not made on it, alone or with the group state
//! of another host after it (format 6.5, 7.4, 11.6, C.3; `api.md` 7.1): it is the host no longer once
//! what it goes on from is written, reports it, goes on as a group member or stops as removed, and
//! deletes the records of a host, also after a restart.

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
    EVENT_KIND_CONFLICTING_GROUP_STATE, EVENT_KIND_COPIED_KEY_EVIDENCE, EVENT_KIND_GROUP_DISPLAY_NAMES,
    EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_HOST_LOST, EVENT_KIND_READY, EVENT_KIND_STOPPED, Event,
};
use super::group::{NEXT_INDEX, decode_own_line};
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::records::ONLY_INDEX;
use super::session::MILLISECONDS_PER_SECOND;
use super::store::{StoreContent, StoreQueue};
use super::transmit::{Destination, TransportAddress};
use super::unit_behind::{KEPT, load_kept, sent_by};
use super::unit_bootstrap_support::TEST_REQUESTS;
use super::unit_chain::{epochs, host_line_with, links_of, write_records};
use super::unit_copied::{FIRST_SLOT, TEST_COPIED_KEYS, evidence_of, second_session, settle_first_round, written};
use super::unit_group_support::{FIRST_GENERATION, TEST_EPOCH, TEST_SESSION_LIFETIME, TestGroup};
use super::unit_host::alone_naming;
use super::unit_kept::{confirm_all, index, kept_records, load_records};
use super::unit_new_host::{load_all, records_of_both};
use super::unit_packets_support::{CertificateFields, device_private, issued_record};
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, absence_host_line};
use super::unit_session_support::{SESSION_LOAD_PART, START, Sent, event_kinds, join, poll_message};
use super::unit_state::{
    AskedAgain, EARLIER, LATER, anyone, fail_record, host_joins, host_line_message, numbered, state_limits,
};
use super::unit_support::*;
use crate::codec::{AnyMessage, LineIndex, Number};
use crate::status::Status;

/// The line of the second member, which becomes the host.
const NEW_HOST_LINE: LineIndex = LineIndex::of(1);
/// The transfer a host tries to open: its length in packets, which is also the number of a packet, and its protocol.
const LENGTH: u32 = 4;
const PROTOCOL: u16 = 1;
/// The owner key updates between the first epoch of the tests and the last.
const LINKS: usize = 3;
/// The generation of the records of a group member that a host still has.
const STALE_GENERATION: u32 = 7;
/// The three records of a group state a group member takes.
const GENERATION: [RecordKind; 3] = [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState];
/// Where the line of the host stands among them.
const HOST_LINE_OF_GENERATION: usize = 1;

/// The configuration of a host that keeps every update of the tests and copied keys.
pub(super) fn former_config() -> Config {
    config_with(former_limits(), KeyLocation::InLibrary)
}

/// The limits of [`former_config`].
fn former_limits() -> Limits {
    Limits {
        kept_owner_key_updates: KEPT,
        max_hosted_epochs: KEPT,
        max_copied_keys: TEST_COPIED_KEYS,
        max_admission_requests: TEST_REQUESTS,
        ..state_limits()
    }
}

/// `group` with the second member as its host, signed again.
pub(super) fn with_new_host(mut group: TestGroup) -> TestGroup {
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
        join(&mut nodes[member].core, &group, LineIndex::at(member).unwrap());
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

/// The group state of the next epoch of `nodes`, whose host is the second member.
fn later_group(nodes: &[Node<'_>]) -> TestGroup {
    with_new_host(epochs(nodes, 1).pop().unwrap())
}

/// The `HostLine` of `later` with the line `line` after the owner key update from `group`.
fn later_message(group: &TestGroup, later: &TestGroup, line: LineIndex) -> Vec<u8> {
    host_line_with(&host_line_message(later, line), &[group.owner_key_update(later)])
}

/// Gives the host of `group` the `HostLine` of `later` with its own line, from anyone.
fn host_takes(node: &mut Node<'_>, group: &TestGroup, later: &TestGroup) {
    give(&mut node.core, &anyone(), &later_message(group, later, HOST_LINE)).unwrap();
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

/// The last records that are deleted of a host of the epoch `after` epochs after the first.
fn last_deletions(after: usize) -> [(RecordKind, u32, bool); 3] {
    [
        deleted(RecordKind::GroupStateCertificate),
        deleted(RecordKind::FullGroupState),
        (RecordKind::HostedGroup, index(after), true),
    ]
}

/// The deletions among the records `core` writes, each confirmed.
fn deletions_of(core: &mut Core<'_>) -> Vec<(RecordKind, u32, bool)> {
    confirm_all(core).into_iter().filter(|(_, _, deletes)| *deletes).collect()
}

#[test]
fn a_host_that_takes_a_group_state_of_another_host_is_a_member_once_it_is_written() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let host = &mut nodes[HOST];
    let boot_count = host.core.state().boot_count;
    host_takes(host, &group, &later);
    let waiting: Vec<_> = core::iter::from_fn(|| poll_record(&mut host.core)).collect();
    assert_eq!(waiting.iter().map(|polled| polled.kind).collect::<Vec<_>>(), GENERATION);
    let [first, second, last] = waiting.as_slice() else { panic!("three records") };
    for polled in [first, second] {
        host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
    // It is the host until the whole group state is written.
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Host, true, Some(EARLIER)));
    assert!(host.event_kinds().is_empty());
    host.core.confirm_store(last.store_id, Status::Ok.value(), 0).unwrap();
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, false, Some(LATER)));
    assert_eq!(
        (state.epoch, state.host_number, state.boot_count),
        (later.epoch, None, boot_count.map(|number| number.plus(1)))
    );
    host.events.clear();
    host.take_events();
    assert!(
        matches!(
            host.events[..],
            [
                Event::HostLost,
                Event::GroupStateAccepted { group_state_number: LATER, role: Role::Member, .. },
                Event::GroupDisplayNames { group_state_number: LATER, role: Role::Member, .. }
            ]
        ),
        "{:?}",
        host.events
    );
    assert_eq!(host.core.certify_group_state(MESSAGE_TIME), Err(Status::NotHost));
    assert_holds_nothing_of_a_host(&host.core);
    assert_eq!(deletions_of(&mut host.core), last_deletions(0));
    assert!(poll_record(&mut host.core).is_none());
}

#[test]
fn a_host_without_a_session_is_not_ready_also_while_it_waits_to_be_the_host_no_longer() {
    for loses in [false, true] {
        let mut memories = memories(&former_config(), DEVICES);
        let (mut nodes, group, _) = settled(&mut memories, former_config());
        let later = later_group(&nodes);
        let others = [nodes[FIRST].device(), nodes[SECOND].device()];
        let host = &mut nodes[HOST];
        if loses {
            host_takes(host, &group, &later);
        }
        while poll_message(&mut host.core).is_some() {}
        host.take_events();
        host.events.clear();
        let boot_count = host.core.state().boot_count.unwrap();
        let deadline = host.core.session.unwrap().began + u64::from(TEST_SESSION_LIFETIME) * MILLISECONDS_PER_SECOND;
        fill_records(&mut host.core);
        for _ in 0..2 {
            assert_eq!(host.core.handle_timeout(deadline), Ok(()));
            assert!(is_without_session(&mut host.core));
            let state = host.core.state();
            assert_eq!((state.role, state.ready, state.boot_count), (Role::Host, false, Some(boot_count)), "{loses}");
            assert!(host.event_kinds().is_empty(), "{loses}");
            for other in others {
                let opened = host.core.open_transfer(deadline, other.as_bytes(), LENGTH, PROTOCOL);
                assert_eq!(opened, Err(Status::NotReady), "{loses}");
                let sent = host.core.send_data(deadline, other.as_bytes(), LENGTH, LENGTH, true, &[]);
                assert_eq!(sent, Err(Status::NotReady), "{loses}");
            }
        }
        // With room for its record the next session begins by itself, and the host is ready in it: one that is
        // to be the host no longer until the last record of what it goes on from is written.
        while let Some(polled) = poll_record(&mut host.core) {
            host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            host.take_events();
        }
        let kinds = host.event_kinds();
        assert!(host.core.session.is_some());
        assert_eq!(kinds.iter().filter(|kind| **kind == EVENT_KIND_READY).count(), 1, "{kinds:?}");
        assert_eq!(kinds.contains(&EVENT_KIND_HOST_LOST), loses, "{kinds:?}");
        assert_eq!(host.core.state().ready, !loses);
    }
}

/// Checks that nothing of what a host holds stays in the memory of `core`.
fn assert_holds_nothing_of_a_host(core: &Core<'_>) {
    let areas = &core.areas;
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
}

/// The records a host writes when it takes an owner key update alone, in order: the group state it
/// hosted as a group member holds it, and the Group of the next epoch.
const UPDATE_RECORDS: [RecordKind; 4] =
    [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];

#[test]
fn a_host_that_takes_an_update_not_made_on_it_is_a_member_in_the_next_epoch_that_waits_for_its_host() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let own_reference = nodes[HOST].device();
    let host = &mut nodes[HOST];
    let boot_count = host.core.state().boot_count;
    give(&mut host.core, &anyone(), &group.owner_key_update(&later)).unwrap();
    for kind in UPDATE_RECORDS {
        // It is the host until the Group is written, the last of them; one is given after another.
        assert_eq!((host.core.state().role, host.core.state().ready), (Role::Host, true));
        assert!(host.event_kinds().is_empty());
        let polled = poll_record(&mut host.core).unwrap();
        assert_eq!((polled.kind, polled.operation), (kind, StoreOperation::Write));
        host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
    let state = host.core.state();
    assert_eq!((state.role, state.epoch, state.ready), (Role::Member, later.epoch, false));
    assert_eq!(
        (state.group_state_number, state.host_number),
        (Some(EARLIER), None),
        "the group state it hosted is kept"
    );
    assert_eq!((state.boot_count, state.peer_count), (boot_count.map(|number| number.plus(1)), 0));
    host.take_events();
    assert!(
        matches!(
            host.events[..],
            [Event::HostLost, Event::EpochChanged { group_state_number: Some(EARLIER), role: Role::Member, .. }]
        ),
        "{:?}",
        host.events
    );
    assert_eq!(host.core.held_host_reference().unwrap(), own_reference);
    assert_eq!(host.core.certify_group_state(MESSAGE_TIME), Err(Status::NotHost));
    assert_holds_nothing_of_a_host(&host.core);
    // No update is kept: a group member takes those it needs from others.
    let written = confirm_all(&mut host.core);
    assert!(written.iter().all(|(kind, ..)| *kind != RecordKind::OwnerKeyUpdate), "{written:?}");
    let deletions: Vec<_> = written.into_iter().filter(|(_, _, deletes)| *deletes).collect();
    assert_eq!(deletions, last_deletions(0));
    // The first group state of the epoch names its host, also this device's old line in it.
    give(&mut host.core, &anyone(), &host_line_message(&later, HOST_LINE)).unwrap();
    confirm_all(&mut host.core);
    let state = host.core.state();
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, later.epoch, Some(LATER)));
    assert_eq!(host.core.held_host_reference().unwrap(), nodes[SECOND].device());
}

#[test]
fn a_host_whose_record_of_what_it_goes_on_from_failed_stays_the_host_until_it_is_written() {
    for (failing, again) in UPDATE_RECORDS.into_iter().flat_map(|kind| AskedAgain::ALL.map(|again| (kind, again))) {
        let mut memories = memories(&former_config(), DEVICES);
        let (mut nodes, group, _) = settled(&mut memories, former_config());
        let update = group.owner_key_update(&later_group(&nodes));
        let host = &mut nodes[HOST];
        let state = host.core.state();
        give(&mut host.core, &anyone(), &update).unwrap();
        // While one is written, no other change of the group is taken.
        assert_eq!(give(&mut host.core, &anyone(), &update), Err(Status::Discarded));
        assert_eq!(discarded_by(&host.core), Rule::Capacity);
        let first = fail_record(&mut host.core, failing);
        assert!(host.event_kinds().is_empty());
        assert_eq!(host.core.state(), state, "{failing:?}");
        // Each record is written once, and the one that failed with the same bytes.
        again.call(&mut host.core);
        let second = fail_record(&mut host.core, RecordKind::OwnerKeyUpdate);
        let second: Vec<_> = second.iter().filter(|polled| UPDATE_RECORDS.contains(&polled.kind)).collect();
        assert_eq!(second[0].bytes, first.last().unwrap().bytes, "{failing:?} {again:?}");
        let (written, asked) = (&first[..first.len() - 1], second.iter().map(|polled| polled.kind));
        let kinds: Vec<_> = written.iter().map(|polled| polled.kind).chain(asked).collect();
        assert_eq!(kinds[..UPDATE_RECORDS.len()], UPDATE_RECORDS, "{failing:?} {again:?}");
        host.take_events();
        confirm_all(&mut host.core);
        assert_eq!(host.core.state().role, Role::Member, "{failing:?} {again:?}");
    }
}

#[test]
fn a_host_takes_no_update_that_ends_its_part_without_room_for_every_record_before_it() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let update = group.owner_key_update(&later_group(&nodes));
    let host = &mut nodes[HOST];
    let state = host.core.state();
    while StoreQueue::has_room(host.core.store_table, GENERATION.len()) {
        host.core.store.queue(host.core.store_table, StoreContent::CertificateNumber).unwrap();
    }
    assert!(StoreQueue::has_room(host.core.store_table, 1), "room for one of them");
    assert_eq!(give(&mut host.core, &anyone(), &update), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::Capacity);
    assert_eq!(host.core.state(), state);
    assert!(host.core.pending_epoch.is_none() && host.core.group_records.next_group_state.is_none());
}

/// The records in the storage of a device, by kind and index.
pub(super) type Stored = std::collections::BTreeMap<(u32, u32), Vec<u8>>;

/// Confirms the next record of `core` as `stored` keeps it; false if there is none.
fn store_one(core: &mut Core<'_>, stored: &mut Stored) -> bool {
    let Some(polled) = poll_record(core) else { return false };
    let key = (polled.kind.value(), polled.index);
    if polled.operation == StoreOperation::Delete {
        assert!(stored.remove(&key).is_some(), "{:?} {} was written", polled.kind, polled.index);
    } else {
        stored.insert(key, polled.bytes);
    }
    core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    event_kinds(core);
    true
}

/// A core started from `stored`, which writes on into it; every record it writes at its start is
/// confirmed if `to_the_end`.
fn started_from<'m>(memory: &'m mut Memory, stored: &mut Stored, to_the_end: bool) -> Node<'m> {
    let mut node = given_back(memory, stored);
    node.core.start_session(START).unwrap();
    while to_the_end && store_one(&mut node.core, stored) {}
    node
}

/// A core that was given back `stored` and has no session yet.
pub(super) fn given_back<'m>(memory: &'m mut Memory, stored: &Stored) -> Node<'m> {
    let mut node = device_core(memory, former_config(), HOST);
    let of_device = [RecordKind::DeviceKey, RecordKind::BootCountAndSeed].map(RecordKind::value);
    for ((kind, index), bytes) in stored.iter().filter(|((kind, _), _)| !of_device.contains(kind)) {
        let kind = *RecordKind::ALL.iter().find(|known| known.value() == *kind).unwrap();
        load_at(&mut node.core, kind, *index, bytes, SESSION_LOAD_PART).unwrap();
        poll_between_records(&mut node.core);
    }
    node
}

#[test]
fn a_loss_of_power_at_any_record_leaves_a_host_or_a_former_host_that_goes_on() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, LINKS + 1);
    let later = with_new_host(groups.pop().unwrap());
    let hosted = groups.last().unwrap();
    let update = hosted.owner_key_update(&later);
    let mut initial: Stored = hosted
        .host_records()
        .into_iter()
        .map(|(kind, bytes)| ((kind.value(), index_of(kind, &bytes, &former_config())), bytes))
        .collect();
    initial.extend(kept_records(&groups).into_iter().map(|(kind, index, bytes)| ((kind.value(), index), bytes)));
    let of_a_host = [
        RecordKind::FullGroupState,
        RecordKind::GroupStateCertificate,
        RecordKind::HostedGroup,
        RecordKind::OwnerKeyUpdate,
        RecordKind::OldestKeptEpoch,
    ]
    .map(RecordKind::value);
    let mut confirmed: usize = 0;
    loop {
        let mut stored = initial.clone();
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = started_from(&mut memory, &mut stored, true);
        give(&mut node.core, &anyone(), &update).unwrap();
        let whole = (0..confirmed).all(|_| store_one(&mut node.core, &mut stored));
        // The power is lost here.
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = started_from(&mut memory, &mut stored, true);
        let state = node.core.state();
        let expected = if confirmed < UPDATE_RECORDS.len() { Role::Host } else { Role::Member };
        assert_eq!(state.role, expected, "{confirmed} records");
        assert_eq!(state.epoch == later.epoch, expected == Role::Member);
        assert_eq!(state.group_state_number, Some(hosted.group_state_number));
        if expected == Role::Host {
            assert!(state.ready);
            give(&mut node.core, &anyone(), &update).unwrap();
            while store_one(&mut node.core, &mut stored) {}
            assert_eq!((node.core.state().role, node.core.state().epoch), (Role::Member, later.epoch));
        }
        assert!(stored.keys().all(|(kind, _)| !of_a_host.contains(kind)), "{confirmed}: {:?}", stored.keys());
        assert!(!node.core.former_host.deletes());
        if !whole {
            break;
        }
        confirmed += 1;
    }
    assert!(confirmed > UPDATE_RECORDS.len() + last_deletions(LINKS).len());
}

/// Writes into `stored` what `node` has to write, until it has nothing more to write or to send: what it
/// sent.
fn until_quiet(node: &mut Node<'_>, stored: &mut Stored) -> Vec<Sent> {
    let mut sent = Vec::new();
    let mut rounds = Rounds::default();
    loop {
        rounds.begin();
        let before = sent.len();
        let wrote = store_one(&mut node.core, stored);
        sent.extend(core::iter::from_fn(|| poll_message(&mut node.core)));
        if !wrote && sent.len() == before {
            return sent;
        }
    }
}

/// The records of `stored` but that of the boot count and the random seed, which no two starts write alike.
fn but_seed(stored: &Stored) -> Stored {
    let mut stored = stored.clone();
    stored.remove(&(RecordKind::BootCountAndSeed.value(), ONLY_INDEX));
    stored
}

/// The records of the host of `hosted` that started from `initial`, and the same after the group state
/// `later` of another host came and the application wrote of its three records those that `written` names,
/// the others lost as `lost` says.
fn left_of_a_later_state(
    initial: &Stored,
    [hosted, later]: [&TestGroup; 2],
    written: &[bool],
    lost: WriteLost,
) -> [Stored; 2] {
    let mut stored = initial.clone();
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = started_from(&mut memory, &mut stored, true);
    let hosting = stored.clone();
    host_takes(&mut node, hosted, later);
    // The application takes the three records and then writes them, in any order of its own.
    let waiting: Vec<_> = core::iter::from_fn(|| poll_record(&mut node.core)).collect();
    assert_eq!(waiting.iter().map(|polled| polled.kind).collect::<Vec<_>>(), GENERATION);
    for (polled, written) in waiting.into_iter().zip(written) {
        if let Some(status) = lost.reported(*written) {
            node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        }
        if lost.is_done(*written) {
            stored.insert((polled.kind.value(), polled.index), polled.bytes);
        }
    }
    while lost.goes_on() && store_one(&mut node.core, &mut stored) {}
    [hosting, stored]
}

/// The records of a host of the group before the last of `groups`, by kind and index.
fn records_of_host(hosted: &TestGroup) -> Stored {
    let indexed =
        |(kind, bytes): (RecordKind, Vec<u8>)| ((kind.value(), index_of(kind, &bytes, &former_config())), bytes);
    hosted.host_records().into_iter().map(indexed).collect()
}

/// Whether the host of `device` still has to tell the group that it is the host.
fn tells_the_group(device: &Node<'_>) -> Option<bool> {
    device.core.hosted.as_ref().map(|hosted| hosted.became_host)
}

#[test]
fn a_host_starts_with_any_part_of_the_records_of_a_group_state_of_another_host() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, 1);
    let later = with_new_host(groups.pop().unwrap());
    let hosted = groups.pop().unwrap();
    let initial = records_of_host(&hosted);
    let cases = every_part_of(GENERATION.len())
        .into_iter()
        .flat_map(|written| WriteLost::ALL.map(|lost| (written.clone(), lost)));
    for (written, lost) in cases {
        let case = format!("{written:?} {lost:?}");
        let [mut hosting, mut stored] = left_of_a_later_state(&initial, [&hosted, &later], &written, lost);
        let mut memories = [(); 2].map(|()| Memory::new(&former_config(), RANDOMNESS_BYTE));
        let [memory, host_memory] = &mut memories;
        let mut node = given_back(memory, &stored);
        assert_eq!(node.core.start_session(START), Ok(()), "{case}");
        let sent = until_quiet(&mut node, &mut stored);
        let state = node.core.state();
        if written.iter().all(|written| lost.is_done(*written)) {
            assert_eq!((state.role, state.group_state_number), (Role::Member, Some(LATER)), "{case}");
            continue;
        }
        // A set that is not whole leaves the host that the device was before the group state came: it
        // shows and sends what that host does, and has what is left of the set deleted.
        let mut host = given_back(host_memory, &hosting);
        host.core.start_session(START).unwrap();
        assert_eq!(sent, until_quiet(&mut host, &mut hosting), "{case}");
        assert_eq!(state, host.core.state(), "{case}");
        assert_eq!((state.role, state.group_state_number), (Role::Host, Some(EARLIER)), "{case}");
        assert_eq!(tells_the_group(&node), tells_the_group(&host), "{case}");
        assert_eq!(but_seed(&stored), but_seed(&hosting), "{case}");
        let lines = &node.core.areas;
        let erased = lines.host_line.iter().chain(&*lines.next_host_line).all(|byte| *byte == 0);
        assert!(erased || !written[HOST_LINE_OF_GENERATION], "{case}: the line left is erased");
        // It takes the group state when that comes again, as that host does.
        for (device, stored) in [(&mut node, &mut stored), (&mut host, &mut hosting)] {
            host_takes(device, &hosted, &later);
            until_quiet(device, stored);
            let state = device.core.state();
            assert_eq!((state.role, state.group_state_number), (Role::Member, Some(LATER)), "{case}");
        }
        assert_eq!(stored.keys().collect::<Vec<_>>(), hosting.keys().collect::<Vec<_>>(), "{case}");
    }
}

#[test]
fn a_host_that_has_told_no_one_tells_the_group_beside_what_is_left_of_a_set_that_is_not_whole() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, 1);
    let later = with_new_host(groups.pop().unwrap());
    let hosted = groups.pop().unwrap();
    // It went on from a host without a group state: it has the proof of the recovery key, and its group
    // state certificate was not written before the group state of the other host came.
    let mut initial = records_of_host(&hosted);
    initial.insert((RecordKind::RecoveryKeyProof.value(), ONLY_INDEX), hosted.recovery_key_proof_record());
    for written in every_part_of(GENERATION.len()).into_iter().filter(|written| written.contains(&false)) {
        let mut stores = left_of_a_later_state(&initial, [&hosted, &later], &written, WriteLost::PowerLost);
        let mut memories = [(); 2].map(|()| Memory::new(&former_config(), RANDOMNESS_BYTE));
        let mut shown = Vec::new();
        for (memory, stored) in memories.iter_mut().zip(&mut stores) {
            assert!(stored.remove(&(RecordKind::GroupStateCertificate.value(), ONLY_INDEX)).is_some());
            let mut device = given_back(memory, stored);
            assert_eq!(device.core.start_session(START), Ok(()), "{written:?}");
            assert_eq!(tells_the_group(&device), Some(true), "{written:?}");
            shown.push((until_quiet(&mut device, stored), device.core.state(), but_seed(stored)));
        }
        assert_eq!(shown[0], shown[1], "{written:?}");
    }
}

#[test]
fn a_former_host_comes_to_the_new_host_as_any_group_member() {
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    nodes[SECOND] = new_host(&mut memory, &group, &later);
    host_takes(&mut nodes[HOST], &group, &later);
    for _ in 0..ROUNDS {
        settle(&mut nodes);
        for node in &mut nodes {
            confirm_all(&mut node.core);
        }
    }
    for member in [FIRST, HOST] {
        let state = nodes[member].core.state();
        assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, true, Some(LATER)), "{member}");
    }
    let (own, group_name) = nodes[HOST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty(), "the new host gave it its names");
    // What it wrote is what it goes on from after a restart.
    assert_eq!(nodes[HOST].core.state().role, Role::Member);
}

/// The second member, a group member of `group`, started again in `memory` as the host of `later`.
fn new_host<'m>(memory: &'m mut Memory, group: &TestGroup, later: &TestGroup) -> Node<'m> {
    let mut second = device_core(memory, former_config(), SECOND);
    load_all(&mut second.core, &records_of_both(group, NEW_HOST_LINE, later));
    // One session more than it had before: the other devices held that of the first.
    for _ in 0..2 {
        second.core.start_session(START).unwrap();
        write_records(&mut second.core);
        second.take_events();
    }
    second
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

/// The deletions of the records of the host of [`host_with_kept`].
fn kept_deletions() -> Vec<(RecordKind, u32, bool)> {
    let mut deletions: Vec<_> = (1..LINKS).map(|after| (RecordKind::OwnerKeyUpdate, index(after), true)).collect();
    deletions.push(deleted(RecordKind::OldestKeptEpoch));
    let [certificate, full, hosted] = last_deletions(LINKS);
    deletions.extend([certificate, full, (RecordKind::HostedGroup, index(0), true), hosted]);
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
    assert_eq!(deletions, kept_deletions());
    let oldest = written.iter().position(|record| *record == (RecordKind::OldestKeptEpoch, ONLY_INDEX, false));
    let first = written.iter().position(|(_, _, deletes)| *deletes);
    assert!(oldest.unwrap() < first.unwrap(), "{written:?}");
    // As a group member it keeps no update it takes.
    let next = reached.in_next_epoch(LATER);
    give(&mut host.core, &anyone(), &reached.owner_key_update(&next)).unwrap();
    let kept = confirm_all(&mut host.core);
    assert!(kept.iter().all(|(kind, ..)| *kind != RecordKind::OwnerKeyUpdate), "{kept:?}");
}

#[test]
fn a_former_host_that_took_the_update_alone_deletes_what_it_kept() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, groups) = host_with_kept(&mut memories);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &groups[LINKS].owner_key_update(&groups[LINKS + 1])).unwrap();
    assert_eq!(deletions_of(&mut host.core), kept_deletions());
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Member, groups[LINKS + 1].epoch));
}

#[test]
fn a_former_host_sends_no_more_of_the_answers_of_a_host_and_writes_no_certificate_that_waited() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, former_config());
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
    host_takes(host, &group, &later);
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    assert_eq!(host.core.state().role, Role::Member);
    let written = confirm_all(&mut host.core);
    let certificate = (RecordKind::GroupStateCertificate, ONLY_INDEX, false);
    assert!(!written.contains(&certificate), "the certificate it was to write is dropped");
    assert!(sent_by(host).iter().all(|sent| !matches!(sent.destination, Destination::Reply { .. })));
}

/// Values of every byte of the key reference of two devices the group does not name.
const ONE_STRANGER: u8 = 0xA1;
const OTHER_STRANGER: u8 = 0xA2;

#[test]
fn a_former_host_tries_a_deletion_that_failed_again_with_the_next_update() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let host = &mut nodes[HOST];
    host_takes(host, &group, &later);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    while let Some(polled) = poll_record(&mut host.core) {
        let deletes = polled.operation == StoreOperation::Delete;
        assert!(!deletes || polled.kind == RecordKind::GroupStateCertificate, "the rest waits");
        let status = if deletes { Status::StorageFailed } else { Status::Ok };
        host.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        host.take_events();
    }
    assert!(host.core.former_host.deletes());
    // The next update lets it go on; the update is taken, and not kept.
    let next = later.in_next_epoch(LATER);
    give(&mut host.core, &anyone(), &later.owner_key_update(&next)).unwrap();
    let written = confirm_all(&mut host.core);
    assert_eq!(host.core.state().epoch, next.epoch);
    assert!(!written.iter().any(|(kind, ..)| *kind == RecordKind::OwnerKeyUpdate), "{written:?}");
    let deletions: Vec<_> = written.into_iter().filter(|(_, _, deletes)| *deletes).collect();
    assert_eq!(deletions, last_deletions(0));
}

/// The record of the first group state certificate the host `node` issued of `hosted`.
fn certificate_record(node: &Node<'_>, hosted: &TestGroup) -> (RecordKind, Vec<u8>) {
    let fields = CertificateFields::of(hosted, FIRST_CERTIFICATE);
    (RecordKind::GroupStateCertificate, issued_record(hosted, &fields, &device_private(&node.core)))
}

/// The number of the first certificate a host issues.
const FIRST_CERTIFICATE: Number = Number::FIRST;

#[test]
fn a_former_host_that_starts_again_before_its_records_are_deleted_goes_on_deleting_them() {
    // The Group of the later epoch is written after the group state that carries it, or not yet.
    for group_is_written in [true, false] {
        let mut memories = memories(&former_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, former_config());
        let mut groups = epochs(&nodes, LINKS + 1);
        let last = with_new_host(groups.pop().unwrap());
        let hosted = groups.last().unwrap();
        let node = &mut nodes[HOST];
        load_kept(node, &groups, 1);
        let mut records = last.member_records(HOST_LINE);
        records.retain(|(kind, _)| group_is_written || *kind != RecordKind::Group);
        records.extend(hosted.host_records());
        records.push(certificate_record(node, hosted));
        load_all(&mut node.core, &records);
        node.core.start_session(START).unwrap();
        let state = node.core.state();
        assert_eq!((state.role, state.epoch), (Role::Member, last.epoch));
        assert_eq!(state.group_state_number, Some(last.group_state_number));
        assert!(node.core.areas.full_group_state.iter().all(|byte| *byte == 0));
        assert_eq!(deletions_of(&mut node.core), kept_deletions(), "{group_is_written}");
        node.take_events();
        assert!(!node.events.contains(&Event::HostLost), "it was reported before the restart or is a member since");
    }
}

/// The records of a host in the epoch after `LINKS` others, whose updates it keeps from the first on, with the
/// recovery key proof it was given; the group of that epoch, and that of the next one, whose host is the
/// second member.
fn records_of_a_long_host(nodes: &[Node<'_>]) -> (Stored, [TestGroup; 2]) {
    let mut groups = epochs(nodes, LINKS + 1);
    let later = with_new_host(groups.pop().unwrap());
    let hosted = groups.last().unwrap();
    let mut stored = records_of_host(hosted);
    stored.insert((RecordKind::RecoveryKeyProof.value(), ONLY_INDEX), hosted.recovery_key_proof_record());
    stored.extend(kept_records(&groups).into_iter().map(|(kind, index, bytes)| ((kind.value(), index), bytes)));
    (stored, [groups.pop().unwrap(), later])
}

/// Lets the write of the Group of `core` be lost as `lost` says, and confirms every other record it asks for
/// into `stored`.
fn lose_the_group(core: &mut Core<'_>, stored: &mut Stored, lost: WriteLost) {
    let mut asked = false;
    while let Some(polled) = poll_record(core) {
        let writes_the_group = polled.kind == RecordKind::Group && polled.operation == StoreOperation::Write;
        asked |= writes_the_group;
        let key = (polled.kind.value(), polled.index);
        let Some(status) = (if writes_the_group { lost.reported(false) } else { Some(Status::Ok) }) else { continue };
        if polled.operation == StoreOperation::Delete {
            assert!(stored.remove(&key).is_some(), "{:?} {} was written", polled.kind, polled.index);
        } else if lost.is_done(!writes_the_group) {
            stored.insert(key, polled.bytes);
        }
        core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        event_kinds(core);
    }
    assert!(asked, "the core asks for the record of its Group");
}

/// Writes into `stored` what `core` still asks for, its Group before any deletion, and checks that nothing of
/// a host is left and that the record of the Group is that of `reached`.
fn write_the_group_first(core: &mut Core<'_>, stored: &mut Stored, reached: &TestGroup) {
    let before = of_a_host(stored);
    let group = (RecordKind::Group.value(), ONLY_INDEX);
    while stored[&group] != reached.group_record() {
        assert_eq!(of_a_host(stored), before, "nothing of a host is deleted before the Group is written");
        assert!(store_one(core, stored), "the core asks for the record of its Group");
    }
    while store_one(core, stored) {}
    assert_eq!(of_a_host(stored), 0);
}

#[test]
fn a_former_host_deletes_nothing_until_the_group_it_goes_on_with_is_written() {
    for lost in [WriteLost::Failed, WriteLost::PowerLost] {
        let mut memories = memories(&former_config(), DEVICES);
        let nodes = nodes_in(&mut memories, former_config());
        let (mut stored, [hosted, later]) = records_of_a_long_host(&nodes);
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = started_from(&mut memory, &mut stored, true);
        host_takes(&mut node, &hosted, &later);
        let before = of_a_host(&stored);
        lose_the_group(&mut node.core, &mut stored, lost);
        assert_eq!(node.core.state().role, Role::Member, "{lost:?}");
        // The power is lost here, and once more before the Group is written.
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        assert_eq!(node.core.start_session(START), Ok(()), "{lost:?}");
        lose_the_group(&mut node.core, &mut stored, lost);
        assert_eq!((node.core.state().role, of_a_host(&stored)), (Role::Member, before), "{lost:?}");
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        assert_eq!(node.core.start_session(START), Ok(()), "{lost:?}");
        write_the_group_first(&mut node.core, &mut stored, &later);
        let state = node.core.state();
        assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, later.epoch, Some(LATER)));
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let node = started_from(&mut memory, &mut stored, true);
        assert_eq!((node.core.state().role, node.core.state().epoch), (Role::Member, later.epoch));
    }
}

#[test]
fn a_former_host_whose_group_was_written_though_reported_failed_goes_on_from_it() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let (mut stored, [hosted, later]) = records_of_a_long_host(&nodes);
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = started_from(&mut memory, &mut stored, true);
    host_takes(&mut node, &hosted, &later);
    let before = of_a_host(&stored);
    lose_the_group(&mut node.core, &mut stored, WriteLost::FailedButDone);
    assert_eq!(of_a_host(&stored), before, "the core does not know that the Group is written");
    // The power is lost here.
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let node = started_from(&mut memory, &mut stored, true);
    let state = node.core.state();
    assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, later.epoch, Some(LATER)));
    assert_eq!(of_a_host(&stored), 0);
}

#[test]
fn the_group_of_a_former_host_that_failed_is_asked_for_again_and_the_deletions_follow_it() {
    for again in AskedAgain::ALL {
        let mut memories = memories(&former_config(), DEVICES);
        let nodes = nodes_in(&mut memories, former_config());
        let (mut stored, [hosted, later]) = records_of_a_long_host(&nodes);
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = started_from(&mut memory, &mut stored, true);
        host_takes(&mut node, &hosted, &later);
        for _ in 0..FAILURES {
            lose_the_group(&mut node.core, &mut stored, WriteLost::Failed);
            again.call(&mut node.core);
        }
        write_the_group_first(&mut node.core, &mut stored, &later);
        assert!(!node.core.former_host.deletes());
    }
}

/// How often the record of a Group fails in a test: more than once.
const FAILURES: usize = 2;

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
    host_takes(node, &hosted, &later);
    generation_written(&mut node.core, NEXT_INDEX);
    node.take_events();
    assert_eq!(deletions_of(&mut node.core), last_deletions(0));
}

/// The message that tells the host of `group` that the group state of the next epoch does not name it.
fn removal_message(nodes: &[Node<'_>], group: &TestGroup) -> Vec<u8> {
    let members = [nodes[FIRST].public.clone(), nodes[SECOND].public.clone()];
    let mut removing = TestGroup::new(first_suite(), &members, NEW_HOST_LINE);
    for _ in removing.epoch..=group.epoch {
        removing = removing.in_next_epoch(REMOVING);
    }
    let positions = removing.absence_positions(&nodes[HOST].public);
    host_line_with(&absence_host_line(&removing, &positions), &[group.owner_key_update(&removing)])
}

/// Gives `host` the `message` of its removal, and confirms the record of it.
fn write_removal(host: &mut Node<'_>, message: &[u8]) {
    give(&mut host.core, &anyone(), message).unwrap();
    let polled = poll_record(&mut host.core).unwrap();
    assert_eq!((polled.kind, host.core.state().role), (RecordKind::Removed, Role::Host));
    host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
}

/// The devices of a group whose host has just written the record of its removal, and the message that told
/// it.
fn removed_host(memories: &mut [Memory]) -> (Vec<Node<'_>>, Vec<u8>) {
    let (mut nodes, group, _) = settled(memories, former_config());
    let message = removal_message(&nodes, &group);
    write_removal(&mut nodes[HOST], &message);
    (nodes, message)
}

/// The records of a host that such a device deletes before it stops, in their order.
const DELETED: [RecordKind; 3] =
    [RecordKind::GroupStateCertificate, RecordKind::FullGroupState, RecordKind::HostedGroup];

#[test]
fn a_host_that_a_later_group_state_does_not_name_deletes_what_it_held_as_host_and_stops_as_removed() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, message) = removed_host(&mut memories);
    let host = &mut nodes[HOST];
    // It takes, sends and begins nothing before its records are deleted.
    host.take_events();
    assert_eq!(host.events, [Event::HostLost]);
    assert_eq!(host.core.state().stop_reason, StopReason::None);
    assert_eq!(host.core.start_session(START), Err(Status::Stopped));
    assert_eq!(host.core.draft_begin(), Err(Status::Stopped));
    assert_eq!(give(&mut host.core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::Stopped);
    assert!(poll_message(&mut host.core).is_none());
    for kind in DELETED {
        assert_eq!(host.core.state().stop_reason, StopReason::None);
        let polled = poll_record(&mut host.core).unwrap();
        assert_eq!((polled.operation, polled.kind), (StoreOperation::Delete, kind));
        host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
    let state = host.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    host.take_events();
    assert_eq!(host.events, [Event::HostLost, Event::Stopped { reason: StopReason::Removed }]);
    assert!(poll_record(&mut host.core).is_none(), "a stopped core takes no further step");
}

#[test]
fn a_removed_host_whose_deletion_fails_stops_without_the_others() {
    for failed in 0..DELETED.len() {
        let mut memories = memories(&former_config(), DEVICES);
        let (mut nodes, _) = removed_host(&mut memories);
        let host = &mut nodes[HOST];
        host.take_events();
        for position in 0..=failed {
            let polled = poll_record(&mut host.core).unwrap();
            let status = if position == failed { Status::StorageFailed } else { Status::Ok };
            host.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        }
        assert_eq!(host.core.state().stop_reason, StopReason::Removed);
        assert!(poll_record(&mut host.core).is_none());
    }
}

/// The records of a host that keeps the owner key updates of the last epochs of `links` and Groups of
/// earlier ones, and of its removal, written before the power was lost.
pub(super) fn records_of_a_removed_host(links: usize) -> Stored {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let groups = epochs(&nodes, links);
    let hosted = groups.last().unwrap();
    let removed = removal_record(Some(hosted.epoch), REMOVING);
    let mut records = hosted.host_records();
    records.push(certificate_record(&nodes[HOST], hosted));
    records.push((RecordKind::RecoveryKeyProof, hosted.recovery_key_proof_record()));
    records.push((RecordKind::HostedGroup, groups[0].hosted_group_record()));
    records.push((RecordKind::Removed, removed));
    let mut stored: Stored = records
        .into_iter()
        .map(|(kind, bytes)| ((kind.value(), index_of(kind, &bytes, &former_config())), bytes))
        .collect();
    stored.extend(kept_records(&groups[1..]).into_iter().map(|(kind, index, bytes)| ((kind.value(), index), bytes)));
    stored
}

/// The records that only a host has among `stored`.
fn of_a_host(stored: &Stored) -> usize {
    let kinds = [
        RecordKind::OwnerKeyUpdate,
        RecordKind::OldestKeptEpoch,
        RecordKind::GroupStateCertificate,
        RecordKind::FullGroupState,
        RecordKind::HostedGroup,
        RecordKind::RecoveryKeyProof,
    ]
    .map(RecordKind::value);
    stored.keys().filter(|(kind, _)| kinds.contains(kind)).count()
}

/// Starts `node`, which was the host until it was removed, and confirms `most` deletions into `stored`: it
/// asks for nothing else, takes and sends nothing.
fn delete_after_start(node: &mut Node<'_>, stored: &mut Stored, most: usize) {
    assert_eq!(node.core.start_session(START), Err(Status::Stopped));
    for _ in 0..most {
        assert!(node.event_kinds().is_empty());
        assert_eq!(node.core.state().stop_reason, StopReason::None);
        assert_eq!(node.core.start_session(START), Err(Status::Stopped));
        assert_eq!(give(&mut node.core, &anyone(), &[]), Err(Status::Discarded));
        assert!(poll_message(&mut node.core).is_none());
        let polled = poll_record(&mut node.core).unwrap();
        assert_eq!(polled.operation, StoreOperation::Delete, "{:?}", polled.kind);
        assert!(stored.remove(&(polled.kind.value(), polled.index)).is_some(), "{:?} was there", polled.kind);
        node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
}

#[test]
fn a_removed_host_that_starts_again_deletes_what_is_left_and_then_stops() {
    let whole = records_of_a_removed_host(LINKS);
    for deleted in 0..=of_a_host(&whole) {
        let mut stored = whole.clone();
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        delete_after_start(&mut given_back(&mut memory, &stored), &mut stored, deleted);
        // The power is lost here.
        let left = of_a_host(&stored);
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        // The application begins no session on a host without a group state (`api.md` 3.1), and this device
        // has to stop: it is none, whatever is left, also as time passes.
        for _ in AskedAgain::ALL {
            assert_eq!(node.core.state().role, Role::Outside, "after {deleted} deletions");
            node.core.handle_timeout(START).unwrap();
            assert!(poll_record(&mut node.core).is_none());
        }
        delete_after_start(&mut node, &mut stored, left);
        assert_eq!(of_a_host(&stored), 0, "after {deleted} deletions");
        assert_eq!(node.core.state().stop_reason, StopReason::Removed);
        assert_eq!(node.event_kinds(), [EVENT_KIND_STOPPED]);
        assert!(poll_record(&mut node.core).is_none());
    }
}

#[test]
fn a_removed_host_with_any_part_of_the_records_of_a_host_stops_and_deletes_them() {
    let whole = records_of_a_removed_host(LINKS);
    let kinds = [RecordKind::GroupStateCertificate, RecordKind::FullGroupState, RecordKind::RecoveryKeyProof];
    // A deletion that failed leaves its record beside those deleted before and after it.
    for (kept, hosted) in kinds.into_iter().flat_map(|kind| [(kind, true), (kind, false)]) {
        let of_hosting = [RecordKind::OwnerKeyUpdate, RecordKind::OldestKeptEpoch, RecordKind::HostedGroup];
        let mut stored = whole.clone();
        stored.retain(|(kind, _), _| {
            let is_one_of = |some: &[RecordKind]| some.iter().any(|one| one.value() == *kind);
            *kind == kept.value()
                || (hosted && is_one_of(&of_hosting))
                || !(is_one_of(&kinds) || is_one_of(&of_hosting))
        });
        let left = of_a_host(&stored);
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        for _ in AskedAgain::ALL {
            assert_eq!(node.core.state().role, Role::Outside, "{kept:?} {hosted}");
            node.core.handle_timeout(START).unwrap();
            assert!(poll_record(&mut node.core).is_none());
        }
        delete_after_start(&mut node, &mut stored, left);
        assert_eq!(of_a_host(&stored), 0, "{kept:?} {hosted}");
        assert_eq!(node.core.state().stop_reason, StopReason::Removed);
        assert_eq!(node.event_kinds(), [EVENT_KIND_STOPPED]);
    }
}

#[test]
fn a_removed_host_whose_deletion_fails_after_a_start_stops() {
    let whole = records_of_a_removed_host(LINKS);
    for deleted in 0..of_a_host(&whole) {
        let mut stored = whole.clone();
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        delete_after_start(&mut node, &mut stored, deleted);
        while let Some(polled) = poll_record(&mut node.core) {
            node.core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
        }
        assert_eq!(node.core.state().stop_reason, StopReason::Removed, "after {deleted} deletions");
        assert_eq!(node.event_kinds(), [EVENT_KIND_STOPPED]);
    }
}

#[test]
fn a_host_told_that_its_key_is_not_in_the_group_shows_its_group_state_and_learns_of_its_removal() {
    let config = former_config();
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let group = epochs(&nodes, 0).remove(0);
    let members = [nodes[FIRST].public.clone(), nodes[SECOND].public.clone()];
    let removing = TestGroup::new(first_suite(), &members, NEW_HOST_LINE).in_next_epoch(REMOVING);
    host_joins(&mut nodes[HOST].core, &group);
    load_all(&mut nodes[SECOND].core, &records_of_both(&group, NEW_HOST_LINE, &removing));
    nodes[SECOND].core.start_session(START).unwrap();
    confirm_all(&mut nodes[SECOND].core);
    confirm_all(&mut nodes[HOST].core);
    nodes[HOST].event_kinds();
    while poll_message(&mut nodes[SECOND].core).is_some() {}
    let announcement = poll_message(&mut nodes[HOST].core).unwrap();
    let mut passed = announcement.bytes;
    // The announcement, the KeyNotInGroup, the AnnouncementWithState and the HostLine (format 7.6).
    for (from, to) in [(HOST, SECOND), (SECOND, HOST), (HOST, SECOND)] {
        assert_eq!(nodes[HOST].core.state().role, Role::Host);
        give_to(&mut nodes, to, from, &passed).unwrap();
        let answer = poll_message(&mut nodes[to].core).unwrap();
        assert_eq!(answer.destination, Destination::Reply { address: nodes[from].address });
        passed = answer.bytes;
    }
    give_to(&mut nodes, HOST, SECOND, &passed).unwrap();
    write_records(&mut nodes[HOST].core);
    let state = nodes[HOST].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::Removed));
    assert_eq!(nodes[HOST].event_kinds(), [EVENT_KIND_HOST_LOST, EVENT_KIND_STOPPED]);
}

#[test]
fn a_host_with_no_room_for_all_the_events_of_the_loss_stays_the_host_and_then_goes_on_at_once() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, former_config());
    settle(&mut nodes);
    let later = later_group(&nodes);
    let of_first = from_node(&first_round, FIRST);
    let host = &mut nodes[HOST];
    // It owes both group members a certificate over their pipes; one answer is lent in part, and
    // another waits.
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_all(&mut host.core), [(RecordKind::GroupStateCertificate, ONLY_INDEX, false)]);
    let address = TransportAddress::new(b"stranger").unwrap();
    let reference_length = first_suite().lengths().hash;
    let announced = |stranger: u8| alone_naming(&of_first, &vec![stranger; reference_length]);
    give(&mut host.core, &address, &announced(ONE_STRANGER)).unwrap();
    let part = host.core.poll_transmit().unwrap().unwrap();
    assert!(part.message_length > u64::try_from(part.part.len()).unwrap());
    give(&mut host.core, &address, &announced(OTHER_STRANGER)).unwrap();
    host.take_events();
    host_takes(host, &group, &later);
    fill_events(&mut host.core);
    while host.core.poll_log().unwrap().is_some() {}
    write_records(&mut host.core);
    let logged: Vec<_> = core::iter::from_fn(|| host.core.poll_log().unwrap()).collect();
    assert!(logged.iter().all(|record| record.status == Status::Ok), "to wait is no failure: {logged:?}");
    // Room for no event, and then for one, that of the loss and not that of the group state: it is the host
    // in all it holds.
    for polled in 0..2 {
        host.core.handle_timeout(MESSAGE_TIME).unwrap();
        let state = host.core.state();
        assert_eq!((state.role, state.ready, state.group_state_number), (Role::Host, true, Some(EARLIER)), "{polled}");
        assert!(host.core.is_group_host() && host.core.group.unwrap().is_host(), "{polled}");
        host.core.poll_event().unwrap().unwrap();
    }
    // Room for both.
    assert!(poll_message(&mut host.core).is_none(), "nothing of the host goes on");
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.group_state_number), (Role::Member, false, Some(LATER)));
    assert_eq!((state.host_number, host.core.certify_group_state(MESSAGE_TIME)), (None, Err(Status::NotHost)));
    let kinds = host.event_kinds();
    let end = [EVENT_KIND_HOST_LOST, EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_GROUP_DISPLAY_NAMES];
    assert!(kinds.ends_with(&end), "{kinds:?}");
}

#[test]
fn the_host_refuses_a_host_line_that_does_not_make_another_device_the_host_of_a_later_epoch() {
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    let numbered_here = |number| numbered(epochs(&nodes, 0).remove(0), number);
    let mut forged = later_group(&nodes);
    *forged.state.last_mut().unwrap() ^= FLIPPED_BIT;
    let own_later = epochs(&nodes, 1).pop().unwrap();
    let cases = [
        (host_line_message(&with_new_host(numbered_here(EARLIER)), HOST_LINE), Rule::ConflictingGroupState),
        (host_line_message(&with_new_host(numbered_here(EARLIER.minus(1))), HOST_LINE), Rule::GroupStateNumber),
        (host_line_message(&with_new_host(numbered_here(LATER)), HOST_LINE), Rule::OtherHostInEpoch),
        (host_line_message(&group, HOST_LINE), Rule::GroupStateNumber),
        (host_line_message(&numbered_here(LATER), HOST_LINE), Rule::Host),
        (later_message(&group, &forged, HOST_LINE), Rule::Signature),
        (later_message(&group, &later, NEW_HOST_LINE), Rule::LineNotHeld),
        (later_message(&group, &own_later, HOST_LINE), Rule::Host),
        (host_line_message(&later, HOST_LINE), Rule::Epoch),
    ];
    let host = &mut nodes[HOST];
    // The first message that conflicts with the group state held is reported, which is all it changes.
    assert_eq!(give(&mut host.core, &anyone(), &cases[0].0), Err(Status::Discarded));
    assert_eq!(host.event_kinds(), [EVENT_KIND_CONFLICTING_GROUP_STATE]);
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
fn a_former_host_hands_the_evidence_it_kept_to_the_new_host_once_it_announces_itself() {
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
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
    // First by the update alone, when it knows no other host yet.
    give(&mut host.core, &anyone(), &group.owner_key_update(&later)).unwrap();
    confirm_all(&mut host.core);
    let is_evidence = |sent: &Sent| sent.bytes == evidence;
    assert!(!sent_by(host).iter().any(is_evidence), "the host it holds is itself");
    give(&mut host.core, &anyone(), &host_line_message(&later, HOST_LINE)).unwrap();
    confirm_all(&mut host.core);
    assert!(!sent_by(host).iter().any(is_evidence), "it has no announcement of the new host yet");
    nodes[SECOND] = new_host(&mut memory, &group, &later);
    let announcement = poll_message(&mut nodes[SECOND].core).unwrap();
    assert_eq!(announcement.destination, Destination::AllDevices);
    give_to(&mut nodes, HOST, SECOND, &announcement.bytes).unwrap();
    let sent = sent_by(&mut nodes[HOST]);
    let handed: Vec<_> = sent.iter().filter(|sent| is_evidence(sent)).collect();
    let [handed] = handed.as_slice() else { panic!("{} messages", handed.len()) };
    let (second, address) = (nodes[SECOND].device(), nodes[SECOND].address);
    assert_eq!(handed.destination, Destination::Device { device: second, address });
    // The key reference stays, and the evidence is deleted.
    let written = confirm_all(&mut nodes[HOST].core);
    assert!(written.contains(&(RecordKind::CopiedKeyReference, FIRST_SLOT, false)), "{written:?}");
    assert!(written.contains(&(RecordKind::CopiedKeyEvidence, FIRST_SLOT, true)), "{written:?}");
    give_to(&mut nodes, SECOND, HOST, &handed.bytes).unwrap();
    write_records(&mut nodes[SECOND].core);
    assert!(nodes[SECOND].event_kinds().contains(&EVENT_KIND_COPIED_KEY_EVIDENCE));
}

#[test]
fn evidence_a_former_host_takes_before_it_knows_the_new_host_waits_for_that_host() {
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut memories = memories(&former_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, former_config());
    let later = later_group(&nodes);
    for node in [HOST, FIRST] {
        sent_by(&mut nodes[node]);
        give(&mut nodes[node].core, &anyone(), &group.owner_key_update(&later)).unwrap();
        confirm_all(&mut nodes[node].core);
    }
    // Both are in the new epoch and hold the group state of the epoch before.
    let of_first = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &of_first).unwrap();
    let second = second_session(&nodes[FIRST], &later, &of_first);
    let evidence = evidence_of(&later, &nodes[FIRST].public, &of_first, &second);
    give(&mut nodes[HOST].core, &anyone(), &evidence).unwrap();
    confirm_all(&mut nodes[HOST].core);
    let is_evidence = |sent: &Sent| sent.bytes == evidence;
    assert!(!sent_by(&mut nodes[HOST]).iter().any(is_evidence), "the host it holds is itself");
    give(&mut nodes[HOST].core, &anyone(), &host_line_message(&later, HOST_LINE)).unwrap();
    confirm_all(&mut nodes[HOST].core);
    assert!(!sent_by(&mut nodes[HOST]).iter().any(is_evidence), "it has no announcement of the new host yet");
    nodes[SECOND] = new_host(&mut memory, &group, &later);
    let announcement = poll_message(&mut nodes[SECOND].core).unwrap();
    give_to(&mut nodes, HOST, SECOND, &announcement.bytes).unwrap();
    assert!(sent_by(&mut nodes[HOST]).iter().any(is_evidence));
}

#[test]
fn a_host_hands_no_evidence_to_itself_while_the_group_state_of_another_host_waits() {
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
    let host_line = host_line_with(&host_line_message(&later, HOST_LINE), &updates);
    give(&mut host.core, &anyone(), &host_line).unwrap();
    fill_events(&mut host.core);
    write_records(&mut host.core);
    // Room for the event of the evidence, not for those of the loss and of the later epoch.
    host.core.poll_event().unwrap().unwrap();
    assert!(poll_message(&mut host.core).is_none());
    written(host, &evidence_record);
    assert!(poll_message(&mut host.core).is_none(), "the host it holds is itself");
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Host, group.epoch));
    host.take_events();
    assert!(host.events.iter().any(|event| matches!(event, Event::CopiedKeyEvidence { .. })));
    assert_eq!((host.core.state().role, host.core.state().epoch), (Role::Member, later.epoch));
}

#[test]
fn a_former_host_writes_its_group_state_after_the_records_of_a_member_it_still_has() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let hosted = epochs(&nodes, 0).remove(0);
    let stale = numbered(epochs(&nodes, 0).remove(0), EARLIER.minus(1));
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
    host_takes(node, &hosted, &later);
    // Beside the stale records, not in their place, and as a later generation.
    generation_written(&mut node.core, NEXT_INDEX);
    assert_eq!(node.core.group.unwrap().generation, STALE_GENERATION + 1);
    const { assert!(STALE_GENERATION > FIRST_GENERATION) };
}

#[test]
fn a_former_host_that_took_the_update_alone_writes_each_generation_beside_the_one_before() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, 1);
    let hosted = groups.pop().unwrap();
    let stale = groups.pop().unwrap();
    let later = with_new_host(hosted.in_next_epoch(LATER));
    let node = &mut nodes[HOST];
    let mut records = hosted.host_records();
    records.push((RecordKind::GroupState, stale.group_state_record_of(STALE_GENERATION, true)));
    records.push((RecordKind::OwnLine, stale.own_line_record_of(HOST_LINE, STALE_GENERATION, true)));
    records.push((RecordKind::HostLine, stale.host_line_record_of(HOST_LINE, STALE_GENERATION)));
    load_all(&mut node.core, &records);
    node.core.start_session(START).unwrap();
    write_records(&mut node.core);
    // The records it goes on from, and the Group after them, which is not written for the first time.
    give(&mut node.core, &anyone(), &hosted.owner_key_update(&later)).unwrap();
    generation_written(&mut node.core, NEXT_INDEX);
    let generation = STALE_GENERATION + 1;
    assert_eq!(node.core.group.unwrap().generation, generation);
    let own_line = node.core.areas.own_line.get(..node.core.group_records.own_line.unwrap()).unwrap();
    assert_eq!(decode_own_line(own_line, &former_config()).unwrap().generation, generation);
    assert_eq!(node.core.group_records.next_group_state, None);
    assert!(node.core.areas.next_group_state.iter().all(|byte| *byte == 0));
    for status in [Status::StorageFailed, Status::Ok] {
        node.core.handle_timeout(MESSAGE_TIME).unwrap();
        let next_group = poll_record(&mut node.core).unwrap();
        assert_eq!(next_group.kind, RecordKind::Group);
        node.core.confirm_store(next_group.store_id, status.value(), 0).unwrap();
        event_kinds(&mut node.core);
    }
    confirm_all(&mut node.core);
    assert_eq!((node.core.state().role, node.core.state().epoch), (Role::Member, later.epoch));
    give(&mut node.core, &anyone(), &host_line_message(&later, HOST_LINE)).unwrap();
    generation_written(&mut node.core, ONLY_INDEX);
    event_kinds(&mut node.core);
    assert_eq!(node.core.group.unwrap().generation, generation + 1);
    assert_eq!(node.core.state().group_state_number, Some(LATER));
}

#[test]
fn a_former_host_forgets_the_sessions_of_earlier_epochs_and_owes_nothing_a_host_gives() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let mut groups = epochs(&nodes, 1);
    join(&mut nodes[FIRST].core, &groups[0], LineIndex::at(FIRST).unwrap());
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
    let later = with_new_host(last.in_next_epoch(LATER));
    host_takes(host, &last, &later);
    generation_written(&mut host.core, NEXT_INDEX);
    host.take_events();
    assert_eq!(epochs_held(&host.core), [None, None]);
    // What it sends are its own announcement and packets to the sessions it holds.
    while let Some(sent) = poll_message(&mut host.core) {
        let message = AnyMessage::decode(&sent.bytes, first_suite()).unwrap();
        assert!(!matches!(message, AnyMessage::HostLine(_) | AnyMessage::SessionAnnouncement(_)), "{message:?}");
    }
}

/// Starts `node` as the host of `group` and gives the record of its first certificate, which is still being
/// written: every other one is confirmed.
fn starts_writing_its_certificate(node: &mut Node<'_>, group: &TestGroup) -> Polled {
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
    certificate.unwrap()
}

#[test]
fn a_certificate_whose_record_is_being_written_as_the_host_is_lost_is_deleted_too() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let group = epochs(&nodes, 0).remove(0);
    let later = later_group(&nodes);
    let node = &mut nodes[HOST];
    let certificate = starts_writing_its_certificate(node, &group);
    host_takes(node, &group, &later);
    generation_written(&mut node.core, NEXT_INDEX);
    node.take_events();
    assert_eq!(node.core.state().role, Role::Member);
    assert_eq!(deletions_of(&mut node.core), [], "it waits for the record of the certificate");
    written(node, &certificate);
    assert_eq!(deletions_of(&mut node.core), last_deletions(0));
}

#[test]
fn a_removed_host_stops_only_after_the_certificate_whose_record_is_being_written() {
    let mut memories = memories(&former_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, former_config());
    let group = epochs(&nodes, 0).remove(0);
    let message = removal_message(&nodes, &group);
    let node = &mut nodes[HOST];
    let certificate = starts_writing_its_certificate(node, &group);
    write_removal(node, &message);
    assert_eq!(deletions_of(&mut node.core), [], "it waits for the record of the certificate");
    assert_eq!(node.core.state().stop_reason, StopReason::None);
    written(node, &certificate);
    assert_eq!(deletions_of(&mut node.core), last_deletions(0));
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
}

#[test]
fn a_removed_host_that_starts_again_deletes_updates_that_share_a_place() {
    // The first and the last of the updates given back have the same place among those the core keeps.
    let mut stored = records_of_a_removed_host(LINKS_SHARING_A_PLACE);
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = given_back(&mut memory, &stored);
    let whole = of_a_host(&stored);
    delete_after_start(&mut node, &mut stored, whole);
    assert_eq!(of_a_host(&stored), 0);
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
}

#[test]
fn a_removed_host_that_starts_again_deletes_a_group_more_than_it_has_places_for() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let mut stored = records_of_a_removed_host(LINKS_SHARING_A_PLACE);
    let places = super::kept::group_places(former_config().limits()).unwrap();
    // With the Group held, one more than there are places: a loss of power left it.
    for group in &epochs(&nodes, LINKS_SHARING_A_PLACE)[..places] {
        stored.insert((RecordKind::HostedGroup.value(), u32::from(group.epoch)), group.hosted_group_record());
    }
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = given_back(&mut memory, &stored);
    let whole = of_a_host(&stored);
    delete_after_start(&mut node, &mut stored, whole);
    assert_eq!(of_a_host(&stored), 0);
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
}

/// The epochs after which the updates of all but the first are one more than the places of the updates kept:
/// [`KEPT`] and one beside them.
const LINKS_SHARING_A_PLACE: usize = 7;

#[test]
fn a_removed_host_deletes_no_update_again_that_it_dropped_before() {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let groups = epochs(&nodes, LINKS_BEYOND_KEPT);
    let hosted = groups.last().unwrap();
    let mut stored: Stored = hosted
        .host_records()
        .into_iter()
        .map(|(kind, bytes)| ((kind.value(), index_of(kind, &bytes, &former_config())), bytes))
        .collect();
    stored.extend(kept_records(&groups).into_iter().map(|(kind, index, bytes)| ((kind.value(), index), bytes)));
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = started_from(&mut memory, &mut stored, true);
    let earliest = (RecordKind::OwnerKeyUpdate.value(), index(0));
    assert!(!stored.contains_key(&earliest), "it is one more than the host keeps");
    write_removal(&mut node, &removal_message(&nodes, hosted));
    // Each deletion is of a record that is there.
    while store_one(&mut node.core, &mut stored) {}
    assert_eq!(of_a_host(&stored), 0);
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
}

/// The epochs that a host left by one owner key update more than it keeps.
const LINKS_BEYOND_KEPT: usize = 5;
