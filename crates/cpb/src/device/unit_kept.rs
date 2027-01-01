// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of what a host keeps of earlier epochs (format 13.3; `api.md` 5.2): the owner key updates
//! it took, as the host or before it was one, up to the number its configuration allows; the Groups
//! of the epochs it was the host in; the epoch of the oldest update; their records, in order and
//! one at a time; and what it takes of them when they are given back.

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
use super::kept::{OLDEST_KEPT_EPOCH_FORM, OWNER_KEY_UPDATE_FORM};
use super::names::{KeyLocation, RecordKind, Rule, StoreOperation};
use super::records::ONLY_INDEX;
use super::unit_chain::{epochs, host_line_with, links_of, write_records};
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, event_kinds, join};
use super::unit_state::{anyone, host_joins, host_line_message, state_limits};
use super::unit_support::*;
use crate::codec::{LineIndex, MAX_TAIL_LENGTH, OWN_MINOR_VERSION};
use crate::status::Status;

/// The owner key updates a host of these tests keeps.
const KEPT: u32 = 2;
/// The Groups of earlier epochs it keeps beside them.
const EPOCHS: u32 = 2;
/// The updates of which a test gives some back.
const UPDATES_GIVEN: usize = 6;
/// A bit that the tests change.
const FLIPPED_BIT: u8 = 1;
/// The mark in the record of an update from a group copy, of one that the host of its group made, and of
/// one made on a device that was not the host of its group.
const COPY_MARK: u8 = 0;
const HOST_MARK: u8 = 1;
pub(super) const BEFORE_HOSTING_MARK: u8 = 2;

/// The configuration of a core that keeps `kept` updates and `groups` Groups of earlier epochs.
pub(super) fn keeping(kept: u32, groups: u32) -> Config {
    config_with(
        Limits { kept_owner_key_updates: kept, max_hosted_epochs: groups, ..state_limits() },
        KeyLocation::InLibrary,
    )
}

/// The epoch `after` epochs after the first of the tests, as the index of a record.
pub(super) fn index(after: usize) -> u32 {
    u32::from(TEST_EPOCH).checked_add(u32::try_from(after).unwrap()).unwrap()
}

/// The start of a record of `kind` in `form`.
fn header(group: &TestGroup, kind: RecordKind, form: u16) -> Vec<u8> {
    let kind = u16::try_from(kind.value()).unwrap();
    [kind.to_be_bytes(), form.to_be_bytes(), group.suite.value().to_be_bytes()].concat()
}

/// The record of `update`, which leaves the epoch of `group`.
pub(super) fn update_record(group: &TestGroup, mark: u8, update: &[u8]) -> Vec<u8> {
    [&header(group, RecordKind::OwnerKeyUpdate, OWNER_KEY_UPDATE_FORM)[..], &[mark], update].concat()
}

/// The record of the epoch of the oldest update kept.
pub(super) fn oldest_record(epoch: u32) -> Vec<u8> {
    let kind = u16::try_from(RecordKind::OldestKeptEpoch.value()).unwrap();
    let epoch = u16::try_from(epoch).unwrap();
    [kind.to_be_bytes(), OLDEST_KEPT_EPOCH_FORM.to_be_bytes(), epoch.to_be_bytes()].concat()
}

/// The records a host of the last of `groups` gives back of the updates that lead there.
pub(super) fn kept_records(groups: &[TestGroup]) -> Vec<(RecordKind, u32, Vec<u8>)> {
    let updates = links_of(groups);
    let mut records: Vec<_> = groups
        .iter()
        .zip(&updates)
        .map(|(group, update)| {
            (RecordKind::OwnerKeyUpdate, u32::from(group.epoch), update_record(group, HOST_MARK, update))
        })
        .collect();
    records.push((RecordKind::OldestKeptEpoch, ONLY_INDEX, oldest_record(u32::from(groups[0].epoch))));
    records
}

/// Gives `core` the records `records`.
pub(super) fn load_records(core: &mut Core<'_>, records: &[(RecordKind, u32, Vec<u8>)]) {
    for (kind, index, bytes) in records {
        load_at(core, *kind, *index, bytes, SESSION_LOAD_PART).unwrap();
    }
}

/// The epochs from [`TEST_EPOCH`] to that of the core whose updates it keeps, and whose Groups it
/// serves.
fn kept_and_served(core: &Core<'_>) -> (Vec<u32>, Vec<u32>) {
    let last = core.state().epoch;
    let served = core.served_groups();
    let of = |has: &dyn Fn(u16) -> bool| (TEST_EPOCH..=last).filter(|epoch| has(*epoch)).map(u32::from).collect();
    (of(&|epoch| served.update(epoch).is_some()), of(&|epoch| served.group(epoch).unwrap().is_some()))
}

/// The records waiting in `core`, each confirmed once the events are polled: their kinds, indexes,
/// and whether they are deleted.
pub(super) fn confirm_all(core: &mut Core<'_>) -> Vec<(RecordKind, u32, bool)> {
    core::iter::from_fn(|| {
        event_kinds(core);
        let polled = poll_record(core)?;
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        Some((polled.kind, polled.index, polled.operation == StoreOperation::Delete))
    })
    .collect()
}

#[test]
fn a_host_takes_back_what_it_kept() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 3);
    let core = &mut nodes[HOST].core;
    load_records(core, &kept_records(&groups[1..]));
    load_records(core, &[(RecordKind::HostedGroup, index(0), groups[0].hosted_group_record())]);
    host_joins(core, &groups[3]);
    assert_eq!(kept_and_served(core), (vec![index(1), index(2)], (0..=3).map(index).collect()));
}

#[test]
fn what_a_loss_of_power_left_of_updates_dropped_is_deleted_and_never_taken_back() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 2);
    let core = &mut nodes[HOST].core;
    // The epoch of the oldest update rose before the update before it was deleted (format 13.3).
    let mut records = kept_records(&groups);
    records.pop();
    records.push((RecordKind::OldestKeptEpoch, ONLY_INDEX, oldest_record(index(1))));
    load_records(core, &records);
    for (kind, bytes) in groups[2].host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    assert!(confirm_all(core).contains(&(RecordKind::OwnerKeyUpdate, index(0), true)));
    assert_eq!(kept_and_served(core), (vec![index(1)], vec![index(1), index(2)]));
}

#[test]
fn updates_given_back_that_do_not_lead_to_the_group_held_are_refused() {
    let refused = |change: &dyn Fn(&mut Vec<TestGroup>)| {
        let config = keeping(KEPT, EPOCHS);
        let mut memories = memories(&config, DEVICES);
        let mut nodes = nodes_in(&mut memories, config);
        let mut groups = epochs(&nodes, 2);
        let last = groups[2].clone();
        change(&mut groups);
        let core = &mut nodes[HOST].core;
        load_records(core, &kept_records(&groups));
        for (kind, bytes) in last.host_records() {
            load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
        }
        let result = core.start_session(START);
        (result, core.last_error().map(|record| record.rule))
    };
    let broken = (Err(Status::InvalidRecord), Some(Rule::RecoveryKey));
    // Another owner key, and another recovery key hash, than the Group after it.
    assert_eq!(refused(&|groups| groups[2].confirming_public = groups[1].confirming_public.clone()), broken);
    assert_eq!(refused(&|groups| groups[2].recovery_key_hash = groups[1].recovery_key_hash.clone()), broken);
    // A new owner key its Group does not name.
    assert_eq!(refused(&|groups| groups[1].recovery_key_hash = groups[0].recovery_key_hash.clone()), broken);
}

#[test]
fn a_record_of_what_is_kept_is_taken_once_under_its_own_epoch() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 1);
    let mut records = kept_records(&groups);
    records.push((RecordKind::HostedGroup, index(0), groups[0].hosted_group_record()));
    for (kind, index, bytes) in records {
        for indexes in [&[index + 1][..], &[index, index]] {
            let mut memory = Memory::new(&keeping(KEPT, EPOCHS), 0);
            let mut node = device_core(&mut memory, keeping(KEPT, EPOCHS), HOST);
            let (last, before) = indexes.split_last().unwrap();
            for index in before {
                load_at(&mut node.core, kind, *index, &bytes, SESSION_LOAD_PART).unwrap();
            }
            let refused = load_at(&mut node.core, kind, *last, &bytes, SESSION_LOAD_PART);
            assert_eq!(refused, Err(Status::InvalidRecord), "{kind:?} under {indexes:?}");
        }
    }
}

/// Checks that a core takes the record of `kind` of each epoch of `taken`, counted from [`TEST_EPOCH`], and
/// refuses that of `again` the second time.
fn assert_refuses_again(kind: RecordKind, taken: &[usize], again: usize) {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, UPDATES_GIVEN);
    let updates = kept_records(&groups);
    let mut memory = Memory::new(&keeping(KEPT, EPOCHS), 0);
    let mut node = device_core(&mut memory, keeping(KEPT, EPOCHS), HOST);
    let mut give = |after: usize| {
        let bytes = match kind {
            RecordKind::HostedGroup => groups[after].hosted_group_record(),
            _ => updates[after].2.clone(),
        };
        load_at(&mut node.core, kind, index(after), &bytes, SESSION_LOAD_PART)
    };
    for after in taken {
        assert_eq!(give(*after), Ok(()), "{kind:?} {after} of {taken:?}");
    }
    assert_eq!(give(again), Err(Status::InvalidRecord), "{kind:?} {again} after {taken:?}");
}

#[test]
fn an_update_given_back_that_another_took_the_place_of_is_taken_once() {
    // The updates of epochs `KEPT` + 1 apart have one place, which the later one takes.
    let kind = RecordKind::OwnerKeyUpdate;
    for (taken, again) in [
        (&[0, 3][..], 0),
        (&[3, 0], 0),
        (&[0, 1, 2, 3, 4], 0),
        (&[0, 1, 2, 3, 4], 1),
        (&[0, 3, 2, 5], 0),
        (&[0, 3, 2, 5], 2),
        // One between two of them is another one.
        (&[0, 3, 2, 5, 4, 1], 1),
    ] {
        assert_refuses_again(kind, taken, again);
    }
}

#[test]
fn a_group_given_back_that_has_no_place_is_taken_once() {
    // There are places for `EPOCHS` + 1 Groups. The latest one is set aside when they are taken, and the
    // earliest makes room for another one.
    let kind = RecordKind::HostedGroup;
    for (taken, again) in [(&[0, 1, 2, 3][..], 3), (&[3, 0, 1, 2], 3), (&[0, 1, 2, 3, 4], 0), (&[1, 2, 3, 4, 0], 0)] {
        assert_refuses_again(kind, taken, again);
    }
}

#[test]
fn a_group_member_that_may_host_keeps_no_update() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 3);
    let updates = links_of(&groups);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], LineIndex::FIRST);
    // One with the longest tail is taken as any other.
    let long = long_update(&groups);
    let chain = host_line_with(&host_line_message(&groups[3], LineIndex::FIRST), &updates[1..]);
    for message in [&long, &chain] {
        give(core, &anyone(), message).unwrap();
        let written = confirm_all(core);
        assert!(written.iter().all(|(kind, ..)| *kind != RecordKind::OwnerKeyUpdate), "{written:?}");
        assert!(written.iter().all(|(kind, ..)| *kind != RecordKind::OldestKeptEpoch), "{written:?}");
    }
    assert_eq!(core.state().epoch, groups[3].epoch);
    assert_eq!(kept_and_served(core), (vec![], vec![index(3)]));
}

#[test]
fn a_device_that_never_hosts_keeps_nothing_and_takes_none_of_these_records() {
    let config = config_with(
        Limits { max_hosted_members: 0, kept_owner_key_updates: KEPT, max_hosted_epochs: EPOCHS, ..state_limits() },
        KeyLocation::InLibrary,
    );
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 1);
    let core = &mut nodes[FIRST].core;
    assert!(core.areas.kept_updates.is_empty() && core.areas.hosted_groups.is_empty());
    assert!(core.areas.message_part.is_empty());
    join(core, &groups[0], LineIndex::FIRST);
    give(core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    let kinds: Vec<_> = write_records(core).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(kinds, [RecordKind::Group, RecordKind::BootCountAndSeed]);
    // After a record refused a core takes no other.
    for (kind, index, bytes) in kept_records(&groups) {
        let mut memory = Memory::new(nodes[FIRST].core.config(), 0);
        let mut node = device_core(&mut memory, *nodes[FIRST].core.config(), FIRST);
        let taken = load_at(&mut node.core, kind, index, &bytes, SESSION_LOAD_PART);
        assert_eq!(taken, Err(Status::InvalidRecord), "{kind:?}");
    }
}

/// The owner key update from `groups[0]` to `groups[1]` with the longest tail of a later minor
/// version.
fn long_update(groups: &[TestGroup]) -> Vec<u8> {
    let next = &groups[1];
    groups[0].owner_key_update_of_version(
        &next.confirming_public,
        &next.recovery_key_hash,
        &next.confirming_private,
        OWN_MINOR_VERSION + 1,
        &[FLIPPED_BIT; MAX_TAIL_LENGTH],
    )
}

#[test]
fn the_updates_made_on_a_device_before_it_hosted_its_group_begin_what_it_tells_of_itself() {
    /// The owner key updates given back.
    const UPDATES: u32 = 3;
    // The mark of each update, and the epochs after the first of the one the device began to host from.
    let cases = [
        ([COPY_MARK, COPY_MARK, BEFORE_HOSTING_MARK], Some(2)),
        ([COPY_MARK, BEFORE_HOSTING_MARK, BEFORE_HOSTING_MARK], Some(1)),
        ([BEFORE_HOSTING_MARK, BEFORE_HOSTING_MARK, BEFORE_HOSTING_MARK], Some(0)),
        ([COPY_MARK, BEFORE_HOSTING_MARK, HOST_MARK], Some(1)),
        ([BEFORE_HOSTING_MARK, BEFORE_HOSTING_MARK, HOST_MARK], Some(0)),
        ([BEFORE_HOSTING_MARK, HOST_MARK, HOST_MARK], Some(0)),
        ([HOST_MARK, BEFORE_HOSTING_MARK, HOST_MARK], Some(1)),
        ([COPY_MARK, COPY_MARK, COPY_MARK], None),
        ([COPY_MARK, HOST_MARK, HOST_MARK], None),
        ([HOST_MARK, HOST_MARK, HOST_MARK], None),
    ];
    for (marks, last) in cases {
        let config = keeping(UPDATES, EPOCHS);
        let mut memories = memories(&config, DEVICES);
        let mut nodes = nodes_in(&mut memories, config);
        let groups = epochs(&nodes, marks.len());
        let core = &mut nodes[HOST].core;
        for ((group, update), mark) in groups.iter().zip(links_of(&groups)).zip(marks) {
            load_records(
                core,
                &[(RecordKind::OwnerKeyUpdate, u32::from(group.epoch), update_record(group, mark, &update))],
            );
        }
        host_joins(core, groups.last().unwrap());
        assert_eq!(core.last_epoch_not_hosted().map(u32::from), last.map(index), "{marks:?}");
    }
}
