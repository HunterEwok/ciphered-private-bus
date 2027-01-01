// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records that wait together for one message from the network: any part of them may be written and
//! the rest lost, by failed writes or by a loss of power, and the device starts again (`api.md` 5.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::Role;
use super::unit_chain::host_line_with;
use super::unit_former_host::with_new_host;
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_manage_support::*;
use super::unit_pipes_support::{DEVICES, FIRST, HOST, Node, give, memories};
use super::unit_state::{EARLIER, LATER, anyone, host_line_message, numbered};
use crate::codec::{LineIndex, Number};

/// The epoch after the first.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The records of a group state and its lines, which wait together.
const GENERATION_RECORDS: usize = 3;

/// Gives the device `device` of a group the message that `message` makes of its group, with every part of
/// each set of several records that the message has it write, the rest lost: it starts again each time, as
/// what a loss of power at some record leaves. What it is after the whole message, and the sizes of the
/// sets. A message that has its records written one after the other, as an owner key update alone or a
/// group closure, has no such set.
fn after_any_part(device: usize, message: &dyn Fn(&TestGroup) -> Vec<u8>) -> ((Role, u16, Option<Number>), Vec<usize>) {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    if device == HOST {
        host_starts(&mut nodes[HOST], &mut storages[HOST], &group);
    } else {
        member_starts(&mut nodes[device], &mut storages[device], &group, LineIndex::at(device).unwrap());
    }
    let message = message(&group);
    let take = |node: &mut Node<'_>| give(&mut node.core, &anyone(), &message).unwrap();
    let reached = lose_power_at_every_record(&config, &keys, &storages[device], &take);
    let sets = write_every_part_of_every_set(&config, &keys, &storages[device], &take, &reached);
    // One record that fails, done or not, changes nothing in the end.
    let failed = fail_every_record(&config, &keys, &storages[device], &take);
    assert!(failed.iter().all(|(_, held)| held == reached.last().unwrap()), "{failed:?}");
    let (role, epoch, number, _) = reached.last().unwrap();
    ((*role, *epoch, *number), sets)
}

/// The `HostLine` of `later` for the line `line`, with the owner key update that leads to it from `group`.
fn in_next_epoch(group: &TestGroup, later: &TestGroup, line: usize) -> Vec<u8> {
    let message = host_line_message(later, LineIndex::at(line).unwrap());
    host_line_with(&message, &[group.owner_key_update(later)])
}

#[test]
fn a_member_starts_with_any_part_of_the_records_of_a_later_group_state() {
    let later = |group: &TestGroup| host_line_message(&numbered(group.clone(), LATER), LineIndex::at(FIRST).unwrap());
    let (after, sets) = after_any_part(FIRST, &later);
    assert_eq!(after, (Role::Member, TEST_EPOCH, Some(LATER)));
    assert!(sets.contains(&GENERATION_RECORDS), "{sets:?}");
}

#[test]
fn a_member_starts_with_any_part_of_the_records_of_a_group_state_of_the_next_epoch() {
    let later = |group: &TestGroup| in_next_epoch(group, &group.in_next_epoch(LATER), FIRST);
    let (after, sets) = after_any_part(FIRST, &later);
    assert_eq!(after, (Role::Member, NEXT_EPOCH, Some(LATER)));
    assert!(sets.contains(&GENERATION_RECORDS), "{sets:?}");
}

#[test]
fn a_member_starts_with_any_part_of_the_records_of_a_new_host() {
    let later = |group: &TestGroup| in_next_epoch(group, &with_new_host(group.in_next_epoch(LATER)), FIRST);
    let (after, sets) = after_any_part(FIRST, &later);
    assert_eq!(after, (Role::Member, NEXT_EPOCH, Some(LATER)));
    assert!(sets.contains(&GENERATION_RECORDS), "{sets:?}");
}

#[test]
fn a_host_starts_with_any_part_of_the_records_of_an_owner_key_update_made_elsewhere() {
    let update = |group: &TestGroup| group.owner_key_update(&group.in_next_epoch(LATER));
    let (after, sets) = after_any_part(HOST, &update);
    // It is a group member of the next epoch, which waits for the group state of its host.
    assert_eq!(after, (Role::Member, NEXT_EPOCH, Some(EARLIER)));
    assert!(sets.contains(&GENERATION_RECORDS), "{sets:?}");
}

#[test]
fn a_host_starts_with_any_part_of_the_records_of_a_new_host() {
    let later = |group: &TestGroup| in_next_epoch(group, &with_new_host(group.in_next_epoch(LATER)), HOST);
    let (after, sets) = after_any_part(HOST, &later);
    assert_eq!(after, (Role::Member, NEXT_EPOCH, Some(LATER)));
    // The records of the group state wait together, and its Group with the boot count of the new session.
    assert_eq!(sets[..2], [GENERATION_RECORDS, GROUP_AND_BOOT_COUNT], "{sets:?}");
}

/// The records of the Group a group state brought and of the boot count of the session that begins with it.
const GROUP_AND_BOOT_COUNT: usize = 2;
