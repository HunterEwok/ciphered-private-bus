// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a change the group owner makes on a device which the device drops before it took it, while the
//! application holds a record of it whose write it reported as failed (`api.md` 5.2): wherever the power is lost
//! after that, the device goes on in the state it was in.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, Role, StopReason};
use super::unit_group_support::TEST_EPOCH;
use super::unit_manage_support::*;
use super::unit_pipes_support::{DEVICES, FIRST, HOST, Node, give, memories};
use super::unit_state::{EARLIER, LATER, anyone};
use super::unit_support::*;
use super::unit_take_copy::{copy_of, give_copy};
use crate::codec::Number;
use crate::status::Status;

/// The epoch after the one in which the devices of the tests begin.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;

/// What a device is, without its records: its role, epoch, group state number, and whether it is the host after
/// the group closure.
type Standing = (Role, u16, Option<Number>, bool);

fn standing(node: &Node<'_>) -> Standing {
    let state = node.core.state();
    (state.role, state.epoch, state.group_state_number, node.core.is_closed())
}

/// What the device of `storage` is after a start, and after one more with what that one wrote.
fn after_starts(storage: &Storage) -> Standing {
    let mut storage = storage.clone();
    let [first, second] = [(); 2].map(|()| {
        let config = managing_config();
        let mut memory = Memory::new(&config, u8::MAX);
        let started = storage.try_start(&mut memory, config);
        let mut node = started.unwrap_or_else(|status| panic!("{status:?}, {:?}", storage.kept()));
        storage.store_all(&mut node);
        assert!(!storage.has(RecordKind::ApprovedChange), "{:?}", storage.kept());
        standing(&node)
    });
    assert_eq!(first, second);
    first
}

/// What the group owner begins on the host.
type Begun = fn(&mut Node<'_>, &mut Storage, &OwnerKeys);

/// Writes the records of `node` up to the one of `kind`, which the application holds though it reports it as
/// failed.
fn hold_as_failed(node: &mut Node<'_>, storage: &mut Storage, kind: RecordKind) {
    loop {
        node.take_events();
        let polled = poll_record(&mut node.core).unwrap();
        if polled.kind == kind {
            return storage.lose(&mut node.core, polled, WriteLost::FailedButDone);
        }
        storage.confirm(&mut node.core, polled);
    }
}

/// The host of a group begins `begun`, of which the application holds the record of `kind` though it reported it
/// as failed, and takes the group closure, before that record if `before`: then the record of the closure failed
/// first. What the host is in the end.
fn host_closes_after(begun: Begun, kind: RecordKind, before: bool) -> Standing {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    begun(host, storage, &keys);
    if before {
        hold_as_failed(host, storage, RecordKind::ApprovedChange);
        host.core.handle_timeout(RETRY_TIME).unwrap();
        storage.store_next(&mut host.core).unwrap();
        give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
        hold_as_failed(host, storage, RecordKind::GroupClosure);
    }
    hold_as_failed(host, storage, kind);
    if before {
        host.core.handle_timeout(RETRY_TIME).unwrap();
    } else {
        give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    }
    // The power may be lost at every record.
    loop {
        let after = after_starts(storage);
        host.take_events();
        if storage.store_next(&mut host.core).is_none() {
            assert!(!storage.has(RecordKind::ApprovedChange), "{kind:?}: {:?}", storage.kept());
            assert_eq!(after, standing(host), "{kind:?}: {:?}", storage.kept());
            return after;
        }
    }
}

fn begins_group_state(node: &mut Node<'_>, storage: &mut Storage, keys: &OwnerKeys) {
    node.core.draft_begin().unwrap();
    approve_with_seed(node, storage, &keys.owner_of(&node.core));
    keys.answer(&mut node.core);
}

fn begins_update(node: &mut Node<'_>, _: &mut Storage, keys: &OwnerKeys) {
    update(node, keys, 0);
}

#[test]
fn a_host_that_closes_the_group_drops_the_change_begun_whose_record_was_reported_failed() {
    for begun in [begins_group_state, begins_update] {
        let closed = host_closes_after(begun, RecordKind::ApprovedChange, false);
        assert_eq!(closed, (Role::HostAfterClosure, TEST_EPOCH, Some(EARLIER), true));
    }
}

#[test]
fn a_change_of_which_the_application_may_hold_a_record_is_taken_before_the_group_is_closed() {
    let closed = host_closes_after(begins_group_state, RecordKind::FullGroupState, true);
    assert_eq!(closed, (Role::HostAfterClosure, TEST_EPOCH, Some(LATER), true));
    // The group closure is of the epoch that the update left.
    let went_on = host_closes_after(begins_update, RecordKind::OwnerKeyUpdate, true);
    assert_eq!(went_on, (Role::Host, NEXT_EPOCH, Some(EARLIER), false));
}

#[test]
fn a_member_that_the_closure_stops_starts_beside_every_part_of_a_group_copy() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for kind in [RecordKind::FullGroupState, RecordKind::RecoveryKeyProof] {
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
        approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
        bring_up(&mut nodes, &mut storages);
        let copy = copy_of(&storages[HOST]);
        let (member, storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
        give(&mut member.core, &anyone(), &group.group_closure()).unwrap();
        hold_as_failed(member, storage, RecordKind::GroupClosure);
        storage.remove(RecordKind::GroupClosure, 0);
        give_copy(&mut member.core, &copy, keys.next(0), copy.len()).unwrap();
        hold_as_failed(member, storage, kind);
        member.core.handle_timeout(RETRY_TIME).unwrap();
        // The power may be lost at every record: the device is a group member until that of the end is written.
        loop {
            let mut memory = Memory::new(&config, u8::MAX);
            let started = storage.try_start(&mut memory, config).map(|node| node.core.state().role);
            let stops = storage.has(RecordKind::GroupClosure);
            let expected = if stops { Err(Status::Stopped) } else { Ok(Role::Member) };
            assert_eq!(started, expected, "{kind:?}: {:?}", storage.kept());
            member.take_events();
            if storage.store_next(&mut member.core).is_none() {
                break;
            }
        }
        assert_eq!(member.core.state().stop_reason, StopReason::GroupClosed);
        assert!(storage.has(RecordKind::GroupClosure));
    }
}
