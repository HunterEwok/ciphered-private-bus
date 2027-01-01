// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the end of the part a device has in its group whose record the application holds though it
//! reported its write as failed (`api.md` 5.2; C.3): a restart leaves the device in the state it was in before.
//! An end that a later group state or epoch outdated is undone for good, and one that stands stops the device.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, Role, Rule, StopReason};
use super::records::ONLY_INDEX;
use super::unit_chain::{FIRST_LINE, host_line_with};
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_manage_support::{
    OwnerKeys, RETRY_TIME, Storage, held, host_starts, managed_group, managing_config, member_starts, update,
};
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, absence_host_line, without_first};
use super::unit_state::{LATER, anyone, host_line_message, numbered};
use super::unit_support::*;
use crate::codec::{LineIndex, Number};
use crate::status::Status;

/// The epoch after the one in which the devices of the tests begin.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The number of a group state after the one that removes the first group member.
const AFTER_REMOVING: Number = REMOVING.plus(1);
/// The line that the first group member has again.
const LINE_AGAIN: LineIndex = FIRST_LINE;

/// The first group member of `managed_group` in its session, with its storage and its group; and the group state
/// that removes it, as a message.
struct Member<'m> {
    nodes: Vec<Node<'m>>,
    storage: Storage,
    group: TestGroup,
    removal: Vec<u8>,
}

fn member(memories: &mut [Memory]) -> Member<'_> {
    let (mut nodes, mut storages, group) = managed_group(memories, managing_config());
    let mut storage = storages.swap_remove(FIRST);
    member_starts(&mut nodes[FIRST], &mut storage, &group, FIRST_LINE);
    let removing = without_first(&nodes, REMOVING).naming_recovery_key();
    let removal = absence_host_line(&removing, &removing.absence_positions(&nodes[FIRST].public));
    Member { nodes, storage, group, removal }
}

impl Member<'_> {
    /// The member takes `message`.
    fn takes(&mut self, message: &[u8]) {
        give(&mut self.nodes[FIRST].core, &anyone(), message).unwrap();
    }

    /// The application holds the record of `kind` that the member writes next, and reports that it failed.
    fn keeps_as_failed(&mut self, kind: RecordKind) {
        let written = self.storage.store_next_as_failed(&mut self.nodes[FIRST].core);
        assert_eq!(written, Some((kind, ONLY_INDEX, false)));
    }

    /// Writes the records of the member up to a deletion of the record of `kind`, which is lost with the power.
    fn stores_until_deletion_of(&mut self, kind: RecordKind) {
        self.storage.fail_deletion_of(&mut self.nodes[FIRST], kind);
    }
}

/// Starts the device of `storage` again, with every record it asks for written; its role, epoch and group state
/// number, and why it stopped.
fn started_again(storage: &mut Storage) -> Result<(Role, u16, Option<Number>), StopReason> {
    let config = managing_config();
    let mut memory = Memory::new(&config, u8::MAX);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(1)).unwrap();
    storage.load_into(&mut core);
    match core.start_session(RETRY_TIME) {
        Ok(()) => {}
        Err(Status::Stopped) => return Err(core.state().stop_reason),
        Err(status) => panic!("the start is refused: {status:?}, {:?}", core.last_error()),
    }
    let public = core.device_public_key().unwrap().to_vec();
    let mut node = Node { core, public, address: anyone(), events: Vec::new(), payloads: Vec::new() };
    storage.store_all(&mut node);
    let (role, epoch, number, _) = held(&node.core, storage);
    Ok((role, epoch, number))
}

/// Checks that `storage` has no record of an end, and that the device is a group member of `epoch` and the group
/// state `number` also after one more start.
fn assert_is_member_for_good(storage: &mut Storage, epoch: u16, number: Number) {
    for start in 0..2 {
        assert_eq!(started_again(storage), Ok((Role::Member, epoch, Some(number))), "start {start}");
        assert!(!storage.has(RecordKind::GroupClosure) && !storage.has(RecordKind::Removed), "{:?}", storage.kept());
    }
}

/// What outdates the group closure of the first epoch, and with what it leaves the member.
fn later_epoch(group: &TestGroup) -> [(Vec<u8>, Number); 2] {
    let next = group.in_next_epoch(LATER);
    let link = group.owner_key_update(&next);
    [(link.clone(), group.group_state_number), (host_line_with(&host_line_message(&next, FIRST_LINE), &[link]), LATER)]
}

#[test]
fn a_group_closure_that_the_next_epoch_outdated_ends_nothing_after_a_restart() {
    for change in [0, 1] {
        for deleted in [false, true] {
            let mut memories = memories(&managing_config(), DEVICES);
            let mut member = member(&mut memories);
            let (message, number) = later_epoch(&member.group)[change].clone();
            member.takes(&member.group.group_closure());
            member.keeps_as_failed(RecordKind::GroupClosure);
            member.takes(&message);
            if deleted {
                member.storage.store_all(&mut member.nodes[FIRST]);
                assert!(!member.storage.has(RecordKind::GroupClosure));
            } else {
                member.stores_until_deletion_of(RecordKind::GroupClosure);
            }
            let state = member.nodes[FIRST].core.state();
            assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, NEXT_EPOCH, Some(number)));
            assert_is_member_for_good(&mut member.storage, NEXT_EPOCH, number);
        }
    }
}

#[test]
fn a_removal_that_a_later_group_state_or_epoch_outdated_ends_nothing_after_a_restart() {
    for change in [0, 1, 2] {
        for deleted in [false, true] {
            let mut memories = memories(&managing_config(), DEVICES);
            let mut member = member(&mut memories);
            let again = host_line_message(&numbered(member.group.clone(), AFTER_REMOVING), LINE_AGAIN);
            let [by_update, by_host_line] = later_epoch(&member.group);
            let (message, epoch, number) = match change {
                0 => (again, TEST_EPOCH, AFTER_REMOVING),
                1 => (by_update.0, NEXT_EPOCH, by_update.1),
                _ => (by_host_line.0, NEXT_EPOCH, by_host_line.1),
            };
            member.takes(&member.removal.clone());
            member.keeps_as_failed(RecordKind::Removed);
            member.takes(&message);
            if deleted {
                member.storage.store_all(&mut member.nodes[FIRST]);
                assert!(!member.storage.has(RecordKind::Removed));
            } else {
                member.stores_until_deletion_of(RecordKind::Removed);
            }
            let state = member.nodes[FIRST].core.state();
            assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Member, epoch, Some(number)));
            assert_is_member_for_good(&mut member.storage, epoch, number);
        }
    }
}

#[test]
fn a_record_of_an_end_that_stands_stops_the_device_at_its_start() {
    let mut memories = memories(&managing_config(), DEVICES);
    let mut member = member(&mut memories);
    member.takes(&member.removal.clone());
    member.keeps_as_failed(RecordKind::Removed);
    assert_eq!(started_again(&mut member.storage.clone()), Err(StopReason::Removed));
    // The group closure tells of the whole group: it takes the place of the removal.
    member.takes(&member.group.group_closure());
    member.keeps_as_failed(RecordKind::GroupClosure);
    assert_eq!(started_again(&mut member.storage.clone()), Err(StopReason::GroupClosed));
    member.nodes[FIRST].core.handle_timeout(RETRY_TIME).unwrap();
    member.storage.store_all(&mut member.nodes[FIRST]);
    assert_eq!(member.nodes[FIRST].core.state().stop_reason, StopReason::GroupClosed);
    assert_eq!(started_again(&mut member.storage), Err(StopReason::GroupClosed));
}

#[test]
fn a_removal_by_a_group_state_of_the_next_epoch_stands_in_that_epoch() {
    let mut memories = memories(&managing_config(), DEVICES);
    let mut member = member(&mut memories);
    let next = member.group.in_next_epoch(LATER);
    let link = member.group.owner_key_update(&next);
    let removing = without_first(&member.nodes, REMOVING).naming_recovery_key().in_next_epoch(LATER);
    let removal = absence_host_line(&removing, &removing.absence_positions(&member.nodes[FIRST].public));
    member.takes(&host_line_with(&removal, core::slice::from_ref(&link)));
    member.keeps_as_failed(RecordKind::Removed);
    // The Group of that epoch alone outdates nothing, in the session and after a restart.
    member.takes(&link);
    let written = member.storage.store_next(&mut member.nodes[FIRST].core);
    assert_eq!(written, Some((RecordKind::Group, ONLY_INDEX, false)));
    assert_eq!(started_again(&mut member.storage.clone()), Err(StopReason::Removed));
    member.storage.store_all(&mut member.nodes[FIRST]);
    assert_eq!(member.nodes[FIRST].core.state().stop_reason, StopReason::Removed);
    assert_eq!(started_again(&mut member.storage), Err(StopReason::Removed));
}

#[test]
fn a_record_of_a_removal_without_an_epoch_stops_the_device_whatever_it_holds() {
    let mut memories = memories(&managing_config(), DEVICES);
    let mut member = member(&mut memories);
    member.takes(&host_line_message(&numbered(member.group.clone(), AFTER_REMOVING), FIRST_LINE));
    member.storage.store_all(&mut member.nodes[FIRST]);
    member.storage.put(RecordKind::Removed, ONLY_INDEX, removal_record(None, REMOVING));
    assert_eq!(started_again(&mut member.storage), Err(StopReason::Removed));
}

#[test]
fn a_group_closure_waits_for_an_epoch_whose_record_the_application_may_hold() {
    for change in [0, 1] {
        let mut memories = memories(&managing_config(), DEVICES);
        let mut member = member(&mut memories);
        let (message, number) = later_epoch(&member.group)[change].clone();
        member.takes(&message);
        while member.storage.store_next_as_failed(&mut member.nodes[FIRST].core).is_some() {}
        let core = &mut member.nodes[FIRST].core;
        assert_eq!(give(core, &anyone(), &member.group.group_closure()), Err(Status::Discarded));
        assert_eq!(discarded_by(core), Rule::Capacity);
        // The Group held brings the device into the next epoch, whether it is started again or goes on.
        if member.storage.bytes_of(RecordKind::Group, ONLY_INDEX) != member.group.group_record() {
            assert_is_member_for_good(&mut member.storage.clone(), NEXT_EPOCH, number);
        }
        core.handle_timeout(RETRY_TIME).unwrap();
        member.storage.store_all(&mut member.nodes[FIRST]);
        assert_is_member_for_good(&mut member.storage, NEXT_EPOCH, number);
    }
}

#[test]
fn a_group_closure_that_the_host_outdated_by_its_update_closes_nothing_after_a_restart() {
    for deleted in [false, true] {
        let keys = OwnerKeys::new();
        let mut memories = memories(&managing_config(), DEVICES);
        let (mut nodes, mut storages, group) = managed_group(&mut memories, managing_config());
        let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
        host_starts(host, storage, &group);
        give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
        let written = storage.store_next_as_failed(&mut host.core);
        assert_eq!(written, Some((RecordKind::GroupClosure, ONLY_INDEX, false)));
        update(host, &keys, 0);
        if deleted {
            storage.store_all(host);
            assert!(!storage.has(RecordKind::GroupClosure));
        } else {
            storage.fail_deletion_of(host, RecordKind::GroupClosure);
        }
        for _ in 0..2 {
            assert_eq!(started_again(storage), Ok((Role::Host, NEXT_EPOCH, Some(group.group_state_number))));
            assert!(!storage.has(RecordKind::GroupClosure));
        }
    }
}
