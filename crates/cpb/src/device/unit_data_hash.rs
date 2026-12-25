// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the application data hash of a group state (format 5, 6.1, 11.3): what a draft begins
//! with, what the group owner gives it, and what every device then holds and shows.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::Event;
use super::group::ApplicationDataHash;
use super::names::Role;
use super::unit_group_support::{FIRST_DATA_HASH_BYTE, test_data_hash};
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_state::{EARLIER, LATER};
use super::unit_support::*;
use crate::codec::{Element, GroupCopy, Reader};
use crate::status::Status;

/// The first byte of an application data hash that the group owner gives in place of the one before.
const NEW_FIRST_BYTE: u8 = 0x30;
/// The byte of the longest application data hash that a caller could try.
const ANY_BYTE: u8 = 0xFF;

/// The application data hash of the groups of these tests.
fn first_hash() -> Vec<u8> {
    test_data_hash(first_suite(), FIRST_DATA_HASH_BYTE)
}

/// Another one.
fn new_hash() -> Vec<u8> {
    test_data_hash(first_suite(), NEW_FIRST_BYTE)
}

/// Nh zero bytes: no application data.
fn no_data() -> Vec<u8> {
    vec![0; first_suite().lengths().hash]
}

/// The application data hash that the state snapshot of `core` shows.
fn shown(core: &Core<'_>) -> Vec<u8> {
    core.state().application_data_hash.as_bytes().to_vec()
}

/// The application data hash in the group copy of `storage`.
fn copied(storage: &Storage) -> Vec<u8> {
    let copy = storage.copy.clone().unwrap();
    let copy = GroupCopy::read(&mut Reader::new(&copy), first_suite()).unwrap();
    copy.full_group_state.group_state.application_data_hash.to_vec()
}

/// What an event of a group state lends: the application data hash and the length of the group's name.
type Lent = (Vec<u8>, usize);

/// What each event of a group state of `node` lends, polled now.
fn poll_lent(node: &mut Node<'_>) -> Vec<Lent> {
    let mut lent = Vec::new();
    while let Some((event, _)) = node.core.poll_event().unwrap() {
        if let Event::GroupStateAccepted { application_data_hash, group_name, .. }
        | Event::EpochChanged { application_data_hash, group_name, .. } = event
        {
            lent.push((node.core.event_bytes(application_data_hash).to_vec(), group_name.length()));
        }
    }
    lent
}

/// Writes every record of `node`; what the events of a group state between them lend.
fn store_lent(node: &mut Node<'_>, storage: &mut Storage) -> Vec<Lent> {
    let mut lent = poll_lent(node);
    while in_a_row(storage.store_next(&mut node.core)).is_some() {
        lent.append(&mut poll_lent(node));
    }
    lent
}

/// Approves the draft of `node` and writes every record of it; what its events of a group state lend.
fn approve_lent(node: &mut Node<'_>, storage: &mut Storage, keys: &OwnerKeys) -> Vec<Lent> {
    node.core.approve_draft(START).unwrap();
    assert_eq!(keys.answer(&mut node.core).len(), 1);
    store_lent(node, storage)
}

#[test]
fn the_first_group_state_has_zeros_or_what_the_group_owner_gives() {
    for (given, expected) in [(None, no_data()), (Some(new_hash()), new_hash())] {
        let keys = OwnerKeys::new();
        let config = managing_config();
        let mut memory = Memory::new(&config, 0);
        let (mut node, mut storage) = new_device(&mut memory, config, 0);
        assert_eq!(node.core.state().application_data_hash, ApplicationDataHash::NONE, "outside any group");
        create(&mut node, &keys);
        storage.store_all(&mut node);
        draft_first(&mut node.core);
        if let Some(hash) = given {
            node.core.draft_set_application_data_hash(&hash).unwrap();
        }
        assert_eq!(node.core.state().application_data_hash, ApplicationDataHash::NONE, "no group state yet");
        let lent = approve_lent(&mut node, &mut storage, &keys);
        assert_eq!(lent, [(expected.clone(), NEW_GROUP_NAME.len())]);
        assert_eq!((shown(&node.core), copied(&storage)), (expected.clone(), expected.clone()));
        // The host has it from its records after a restart, and nothing once it is wiped.
        let mut again = Memory::new(&config, 0);
        let mut started = storage.start(&mut again, config);
        assert_eq!(shown(&started.core), expected);
        started.core.wipe().unwrap();
        assert_eq!(started.core.state().application_data_hash, ApplicationDataHash::NONE);
    }
}

#[test]
fn a_draft_keeps_the_application_data_hash_until_the_group_owner_gives_another() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let mut number = EARLIER;
    // Kept, changed, any value at all, and taken away again.
    let any_value = vec![ANY_BYTE; first_suite().lengths().hash];
    let changes = [(None, first_hash()), (Some(new_hash()), new_hash()), (Some(any_value.clone()), any_value)];
    for (given, expected) in changes.into_iter().chain([(Some(no_data()), no_data())]) {
        for node in &mut nodes {
            node.event_kinds();
        }
        let before = shown(&nodes[HOST].core);
        nodes[HOST].core.draft_begin().unwrap();
        if let Some(hash) = given {
            nodes[HOST].core.draft_set_application_data_hash(&hash).unwrap();
        }
        assert_eq!(shown(&nodes[HOST].core), before, "a draft changes nothing the core holds");
        approve_drafted(&mut nodes[HOST], &mut storages[HOST], &keys);
        assert_eq!(copied(&storages[HOST]), expected);
        bring_up(&mut nodes, &mut storages);
        number += 1;
        for node in &nodes {
            assert_eq!((node.core.state().group_state_number, shown(&node.core)), (number, expected.clone()));
        }
    }
    // A group member has it after a restart too.
    let mut again = Memory::new(&config, 0);
    let started = storages[FIRST].start(&mut again, config);
    assert_eq!((started.core.state().role, shown(&started.core)), (Role::Member, no_data()));
}

#[test]
fn an_application_data_hash_of_another_length_is_refused_and_changes_nothing() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    assert_eq!(host.core.draft_set_application_data_hash(&new_hash()), Err(Status::WrongState), "without a draft");
    host.core.draft_begin().unwrap();
    let longest = [ANY_BYTE; super::log::MAX_HASH_LENGTH + 1];
    for length in (0..=longest.len()).filter(|length| *length != first_suite().lengths().hash) {
        assert_eq!(host.core.draft_set_application_data_hash(&longest[..length]), Err(Status::InvalidArgument));
    }
    // One given to a draft that is begun again is gone.
    host.core.draft_set_application_data_hash(&new_hash()).unwrap();
    host.core.draft_begin().unwrap();
    approve_drafted(host, &mut storages[HOST], &keys);
    assert_eq!((host.core.state().group_state_number, shown(&host.core)), (LATER, first_hash()));
    assert_eq!(nodes[FIRST].core.draft_set_application_data_hash(&new_hash()), Err(Status::NotHost));
}

#[test]
fn a_draft_of_a_new_host_begins_with_the_application_data_hash_of_the_group_copy() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    host.core.draft_set_application_data_hash(&new_hash()).unwrap();
    approve_drafted(host, &mut storages[HOST], &keys);
    let copy = storages[HOST].copy.clone().unwrap();
    let (mut new, mut storage) = new_device(&mut memory, config, DEVICES);
    let length = u64::try_from(copy.len()).unwrap();
    new.core.take_group_copy(START, length, 0, &copy, keys.next(0)).unwrap();
    storage.store_all(&mut new);
    update(&mut new, &keys, 0);
    // It holds no group state: the event of the epoch lends nothing.
    assert_eq!(store_lent(&mut new, &mut storage), [(Vec::new(), 0)]);
    // That of the copy is only for its draft.
    assert_eq!((new.core.state().role, new.core.state().group_state_number), (Role::HostWithoutGroupState, 0));
    assert_eq!(new.core.state().application_data_hash, ApplicationDataHash::NONE);
    new.core.draft_begin().unwrap();
    assert!(new.core.draft_add_member(None, OWN_NAME).is_ok());
    let lent = approve_lent(&mut new, &mut storage, &keys);
    assert_eq!(lent.into_iter().map(|(hash, _)| hash).collect::<Vec<_>>(), [new_hash()]);
    assert_eq!((new.core.state().role, shown(&new.core)), (Role::Host, new_hash()));
}
