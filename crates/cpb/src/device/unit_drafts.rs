// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the drafts of a group state (format 11.3; `api.md` 8.3): what a draft begins with, how it
//! changes, what it refuses, and the group state that comes of it, on the host and at the group members.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::names::{RecordKind, Role};
use super::unit_group_support::{TEST_SESSION_LIFETIME, TestGroup};
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_state::{EARLIER, LATER};
use super::unit_support::*;
use crate::codec::{Element, FullGroupState, GroupCopy, LineIndex, MAX_DISPLAY_NAME_LENGTH, Reader};
use crate::status::Status;

/// A line no draft of these tests has.
const NO_LINE: u16 = 3;
/// The lines of the groups of these tests.
const LINES: u16 = 3;
/// A code number of no admission request.
const UNKNOWN_CODE: &[u8] = &[7; 32];

/// One line of a group state: its key, the lines it may send to, the salt of its name and the name.
type Line = (Vec<u8>, Vec<LineIndex>, Vec<u8>, Vec<u8>);

/// The lines of `full`.
fn lines_of(full: &FullGroupState<'_>) -> Vec<Line> {
    full.lines
        .iter()
        .zip(&full.display_names.member_names)
        .map(|(line, name)| {
            let (line, name) = (line.unwrap(), name.unwrap());
            (line.member_key.to_vec(), line.permissions.indexes().collect(), name.salt.to_vec(), name.name.0.to_vec())
        })
        .collect()
}

/// The lines of `group`.
fn test_lines(group: &TestGroup) -> Vec<Line> {
    let line = |line: &super::unit_group_support::TestLine| {
        (line.member_key.clone(), line.permissions.clone(), line.salt.clone(), line.name.clone())
    };
    group.lines.iter().map(line).collect()
}

/// Approves the draft of `node`, and gives the full group state of the copy saved to `check`.
fn approve(node: &mut Node<'_>, storage: &mut Storage, keys: &OwnerKeys, check: &dyn Fn(&FullGroupState<'_>)) {
    approve_signed(node, keys);
    storage.store_all(node);
    let copy = storage.copy.clone().unwrap();
    let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    check(&copy.full_group_state);
}

#[test]
fn a_draft_begins_as_the_group_state_hosted() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    approve(host, &mut storages[HOST], &keys, &|full| {
        let state = &full.group_state;
        assert_eq!((state.group_state_number, state.host, state.line_count), (LATER, HOST_LINE, LINES));
        assert_eq!(state.group(), group.group());
        assert_eq!(state.max_session_lifetime, TEST_SESSION_LIFETIME);
        assert_eq!(state.application_data_hash, group.application_data_hash);
        assert_eq!(lines_of(full), test_lines(&group));
        let name = full.display_names.group_name;
        assert_eq!(
            [name.salt, &[u8::try_from(name.name.0.len()).unwrap()], name.name.0].concat(),
            TestGroup::group_name()
        );
    });
    let state = host.core.state();
    assert_eq!((state.role, state.group_state_number), (Role::Host, Some(LATER)));
    // Every group member comes to it, and the change is over.
    bring_up(&mut nodes, &mut storages);
    for node in &nodes {
        assert_eq!((node.core.state().group_state_number, node.core.state().ready), (Some(LATER), true));
    }
    assert!(!storages[HOST].has(RecordKind::ApprovedChange));
    nodes[HOST].core.draft_begin().unwrap();
}

#[test]
fn a_line_removed_takes_its_permissions_with_it_and_its_device_stops() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut restarted = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let (first, second, own) = (nodes[FIRST].device(), nodes[SECOND].device(), nodes[HOST].device());
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    // The host cannot be removed, nor a device twice.
    assert_eq!(host.core.draft_remove_member(own.as_bytes()), Err(Status::InvalidArgument));
    host.core.draft_remove_member(first.as_bytes()).unwrap();
    assert_eq!(host.core.draft_remove_member(first.as_bytes()), Err(Status::InvalidArgument));
    assert_eq!(host.core.draft_find_member(first.as_bytes()), Err(Status::InvalidArgument));
    assert_eq!(host.core.draft_find_member(second.as_bytes()), Ok(LineIndex::FIRST));
    assert_eq!(host.core.draft_find_member(own.as_bytes()), Ok(LineIndex::of(1)));
    let before = test_lines(&group);
    approve(host, &mut storages[HOST], &keys, &|full| {
        let lines = lines_of(full);
        assert_eq!((full.group_state.host, lines.len()), (LineIndex::of(1), 2));
        let (second, own) = (&before[SECOND], &before[HOST]);
        // The second group member may still send to the host, whose line is the second one now.
        assert_eq!(lines[0], (second.0.clone(), vec![LineIndex::of(1)], second.2.clone(), second.3.clone()));
        assert_eq!(lines[1], *own);
    });
    settle_stored(&mut nodes, &mut storages);
    // The host has no pipe with it any more; it learns of its removal with its next session.
    assert_eq!(nodes[FIRST].core.state().role, Role::Member);
    nodes[FIRST] = storages[FIRST].start(&mut restarted, config);
    settle_stored(&mut nodes, &mut storages);
    assert_eq!(nodes[FIRST].core.state().role, Role::Stopped);
    assert_eq!(nodes[SECOND].core.state().group_state_number, Some(LATER));
    assert!(nodes[SECOND].core.state().ready);
}

#[test]
fn permissions_are_set_for_a_range_of_lines_without_the_sender() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    let mut set = |sender, first, count, allowed| host.core.draft_set_permissions(sender, first, count, allowed);
    // The first line may send to the last one alone, the second to every other. The line of the host has no
    // permission, since the host sends to every group member without one (format 6.2).
    assert_eq!(set(0, 0, 2, false), Ok(()));
    assert_eq!(set(1, 0, LINES, false), Ok(()));
    assert_eq!(set(1, 0, LINES, true), Ok(()));
    assert_eq!(set(HOST_LINE.get(), 0, 1, true), Ok(()));
    assert_eq!(set(0, 1, 0, true), Ok(()));
    for (sender, first, count) in [(NO_LINE, 0, 1), (0, 0, NO_LINE + 1), (0, NO_LINE, 1), (0, 1, u16::MAX)] {
        assert_eq!(set(sender, first, count, true), Err(Status::InvalidArgument));
    }
    approve(host, &mut storages[HOST], &keys, &|full| {
        let permissions: Vec<_> = lines_of(full).into_iter().map(|line| line.1).collect();
        assert_eq!(permissions, [vec![HOST_LINE], vec![LineIndex::FIRST, HOST_LINE], vec![]]);
    });
    bring_up(&mut nodes, &mut storages);
    assert!(nodes.iter().all(|node| node.core.state().ready));
}

#[test]
fn a_draft_changes_the_name_and_the_lifetime_of_the_group_and_salts_only_new_names() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    let longest = [b'n'; MAX_DISPLAY_NAME_LENGTH];
    let too_long = [b'n'; MAX_DISPLAY_NAME_LENGTH + 1];
    for name in [&[][..], &too_long, &[0xFF]] {
        assert_eq!(host.core.draft_set_group_name(name), Err(Status::InvalidArgument));
    }
    assert_eq!(host.core.draft_set_session_lifetime(0), Err(Status::InvalidArgument));
    host.core.draft_set_group_name(&longest).unwrap();
    host.core.draft_set_session_lifetime(1).unwrap();
    // A draft begun again has none of it.
    host.core.draft_begin().unwrap();
    host.core.draft_set_group_name(&longest).unwrap();
    let salt_before = TestGroup::group_name();
    approve(host, &mut storages[HOST], &keys, &|full| {
        assert_eq!(full.group_state.max_session_lifetime, TEST_SESSION_LIFETIME);
        let name = full.display_names.group_name;
        assert_eq!(name.name.0, longest);
        assert!(!salt_before.starts_with(name.salt) && name.salt.iter().any(|byte| *byte != 0));
        assert_eq!(lines_of(full), test_lines(&group));
    });
}

/// The times the core is given the chance to go on while its generator gives nothing.
const VAIN_CHANCES: usize = 3;
/// Requests of the generator that are enough for the salts of a draft.
const ENOUGH_REQUESTS: u64 = 16;

#[test]
fn a_name_waits_for_its_salt_while_the_generator_gives_none() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    host.core.draft_set_group_name(NEW_GROUP_NAME).unwrap();
    // The approval takes the last request of the generator: none is left for the salt.
    host.core.random.leave_requests_for_tests(1);
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
    for _ in 0..VAIN_CHANCES {
        host.core.handle_timeout(START).unwrap();
        assert!(host.core.poll_signature_request().unwrap().is_none(), "nothing is signed without the salt");
    }
    host.core.random.leave_requests_for_tests(ENOUGH_REQUESTS);
    host.core.handle_timeout(START).unwrap();
    keys.answer(&mut host.core);
    storages[HOST].store_all(host);
    let copy = storages[HOST].copy.clone().unwrap();
    let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    let name = copy.full_group_state.display_names.group_name;
    assert_eq!(name.name.0, NEW_GROUP_NAME);
    assert!(name.salt.iter().any(|byte| *byte != 0));
}

#[test]
fn only_the_host_drafts_and_every_other_call_needs_a_draft() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, storages, _) = started_devices(&mut memories, config);
    let device = nodes[FIRST].device();
    let calls = |core: &mut Core<'_>| {
        [
            core.draft_add_member(None, OWN_NAME).map(|_| ()),
            core.draft_remove_member(device.as_bytes()),
            core.draft_find_member(device.as_bytes()).map(|_| ()),
            core.draft_set_permissions(0, 1, 1, true),
            core.draft_set_session_lifetime(NEW_LIFETIME),
            core.draft_set_group_name(NEW_GROUP_NAME),
            core.draft_set_application_data_hash(&vec![0; first_suite().lengths().hash]),
            core.approve_draft(START, &any_owner_key()),
        ]
    };
    assert_eq!(calls(&mut nodes[HOST].core), [Err(Status::WrongState); 8]);
    assert_eq!(calls(&mut nodes[FIRST].core), [Err(Status::NotHost); 8]);
    assert_eq!(nodes[FIRST].core.draft_begin(), Err(Status::NotHost));
    nodes[HOST].core.draft_begin().unwrap();
    // The host has a line, and the core holds no admission request.
    assert_eq!(nodes[HOST].core.draft_add_member(None, OWN_NAME), Err(Status::InvalidArgument));
    assert_eq!(nodes[HOST].core.draft_add_member(Some(UNKNOWN_CODE), OWN_NAME), Err(Status::InvalidArgument));
    // A start of the device loses the draft.
    let mut memory = Memory::new(&config, 0);
    let mut started = storages[HOST].start(&mut memory, config);
    assert_eq!(calls(&mut started.core), [Err(Status::WrongState); 8]);
    // A device outside any group, and one that is stopped for good.
    let mut memory = Memory::new(&config, 0);
    let (mut outside, _) = new_device(&mut memory, config, 0);
    assert_eq!(outside.core.draft_begin(), Err(Status::NotHost));
    outside.core.wipe().unwrap();
    assert_eq!(outside.core.draft_begin(), Err(Status::WrongState));
}

#[test]
fn a_draft_is_approved_only_with_a_line_of_the_device_a_lifetime_and_a_name() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let line = |core: &mut Core<'_>| assert_eq!(core.draft_add_member(None, OWN_NAME), Ok(LineIndex::FIRST));
    let lifetime = |core: &mut Core<'_>| core.draft_set_session_lifetime(NEW_LIFETIME).unwrap();
    let name = |core: &mut Core<'_>| core.draft_set_group_name(NEW_GROUP_NAME).unwrap();
    let parts: [&dyn Fn(&mut Core<'_>); 3] = [&line, &lifetime, &name];
    for missing in 0..parts.len() {
        node.core.draft_begin().unwrap();
        for (_, part) in parts.iter().enumerate().filter(|(index, _)| *index != missing) {
            part(&mut node.core);
        }
        assert_eq!(node.core.approve_draft(START, &keys.owner_of(&node.core)), Err(Status::WrongState));
    }
    // What was missing is added.
    name(&mut node.core);
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
}

#[test]
fn a_host_without_the_proof_of_its_group_approves_nothing() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, group) = {
        let nodes = nodes_in(&mut memories, config);
        let group = group_of(&nodes, HOST_LINE);
        (nodes, group)
    };
    super::unit_state::host_joins(&mut nodes[HOST].core, &group);
    nodes[HOST].core.draft_begin().unwrap();
    assert_eq!(nodes[HOST].core.approve_draft(START, &any_owner_key()), Err(Status::WrongState));
}

#[test]
fn a_lost_or_failed_record_leaves_no_half_of_an_approval() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (nodes, storages, _) = started_devices(&mut memories, config);
    let before = held(&nodes[HOST].core, &storages[HOST]);
    assert_eq!(before.2, Some(EARLIER));
    let mut after = before.clone();
    after.2 = Some(LATER);
    let act = |node: &mut Node<'_>| {
        node.core.draft_begin().unwrap();
        node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    };
    let reached = lose_power_at_every_record(&config, &keys, &storages[HOST], &act);
    write_every_part_of_every_set(&config, &keys, &storages[HOST], &act, &reached);
    let (first, rest) = reached.split_first().unwrap();
    assert_eq!(*first, before);
    assert!(rest.len() > 4 && rest.iter().all(|held| *held == after));
    let expected = [
        (RecordKind::ApprovedChange, &after),
        (RecordKind::GroupCopy, &after),
        (RecordKind::FullGroupState, &after),
        // The record of the certificate before stays.
        (RecordKind::GroupStateCertificate, &after),
        (RecordKind::ApprovedChange, &after),
    ];
    let reached = fail_every_record(&config, &keys, &storages[HOST], &act);
    assert_eq!(reached.iter().map(|(kind, held)| (*kind, held)).collect::<Vec<_>>(), expected);
}

#[test]
fn a_line_added_in_the_place_of_one_removed_has_none_of_its_permissions() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let copy = storages[HOST].copy.clone().unwrap();
    let (mut new_host, mut storage) = new_device(&mut memory, config, usize::from(NO_LINE));
    let length = u64::try_from(copy.len()).unwrap();
    new_host.core.take_group_copy(START, length, 0, &copy, keys.next(0)).unwrap();
    storage.store_all(&mut new_host);
    update(&mut new_host, &keys, 0);
    storage.store_all(&mut new_host);
    // The last line, which may send to every other, gives its place to that of the new host.
    let core = &mut new_host.core;
    core.draft_begin().unwrap();
    core.draft_set_permissions(HOST_LINE.get(), 0, HOST_LINE.get(), true).unwrap();
    core.draft_remove_member(nodes[HOST].device().as_bytes()).unwrap();
    assert_eq!(core.draft_add_member(None, OWN_NAME), Ok(HOST_LINE));
    approve(&mut new_host, &mut storage, &keys, &|full| {
        let line = lines_of(full).pop().unwrap();
        assert_eq!((line.1, line.3), (vec![], OWN_NAME.to_vec()));
    });
}
