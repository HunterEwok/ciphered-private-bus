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
use super::group::TAIL_ALLOWANCE;
use super::kept::{HOSTED_GROUP_FORM, OLDEST_KEPT_EPOCH_FORM, OWNER_KEY_UPDATE_FORM};
use super::names::{KeyLocation, RecordKind, Role, Rule, StoreOperation};
use super::records::ONLY_INDEX;
use super::unit_chain::{epochs, host_line_with, links_of, write_records};
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, event_kinds, join};
use super::unit_state::{anyone, confirm_with, host_joins, host_line_message, state_limits};
use super::unit_support::*;
use crate::codec::OWN_MINOR_VERSION;
use crate::status::Status;

/// The owner key updates a host of these tests keeps.
const KEPT: u32 = 2;
/// The Groups of earlier epochs it keeps beside them.
const EPOCHS: u32 = 2;
/// The owner key updates it takes: enough that a Group of an earlier epoch goes too.
const UPDATES: usize = 5;
/// A bit that the tests change.
const FLIPPED_BIT: u8 = 1;
/// The mark in the record of an update that a host took, and that a group member took.
const HOST_MARK: u8 = 1;
const MEMBER_MARK: u8 = 0;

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
fn update_record(group: &TestGroup, mark: u8, update: &[u8]) -> Vec<u8> {
    [&header(group, RecordKind::OwnerKeyUpdate, OWNER_KEY_UPDATE_FORM)[..], &[mark], update].concat()
}

/// The record of the epoch of the oldest update kept.
fn oldest_record(epoch: u32) -> Vec<u8> {
    let kind = u16::try_from(RecordKind::OldestKeptEpoch.value()).unwrap();
    let epoch = u16::try_from(epoch).unwrap();
    [kind.to_be_bytes(), OLDEST_KEPT_EPOCH_FORM.to_be_bytes(), epoch.to_be_bytes()].concat()
}

/// The record of the Group of an earlier epoch in which the device was the host.
pub(super) fn hosted_group_record(group: &TestGroup) -> Vec<u8> {
    let whole = group.group_record();
    let start = header(group, RecordKind::HostedGroup, HOSTED_GROUP_FORM);
    [&start[..], &whole[start.len()..]].concat()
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

/// A host on the first of `count` epochs after one another, with their groups.
fn host_of_first(memories: &mut [Memory], config: Config, count: usize) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    let mut nodes = nodes_in(memories, config);
    let groups = epochs(&nodes, count);
    host_joins(&mut nodes[HOST].core, &groups[0]);
    (nodes, groups)
}

#[test]
fn a_host_keeps_the_latest_updates_and_the_groups_of_the_epochs_it_was_the_host_in() {
    use RecordKind::{BootCountAndSeed, Group, HostedGroup, OldestKeptEpoch, OwnerKeyUpdate};
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, groups) = host_of_first(&mut memories, config, UPDATES);
    let core = &mut nodes[HOST].core;
    let moved = |after| [(OwnerKeyUpdate, index(after), false), (Group, ONLY_INDEX, false)];
    let begun = (BootCountAndSeed, ONLY_INDEX, false);
    let oldest = (OldestKeptEpoch, ONLY_INDEX, false);
    // Past the updates it may keep, the earliest goes once the Group of its epoch is written; past the
    // Groups it may keep, so does the earliest of them.
    let after_move = [
        vec![oldest],
        vec![],
        vec![(HostedGroup, index(0), false), oldest, (OwnerKeyUpdate, index(0), true)],
        vec![(HostedGroup, index(1), false), oldest, (OwnerKeyUpdate, index(1), true)],
        vec![(HostedGroup, index(2), false), oldest, (OwnerKeyUpdate, index(2), true), (HostedGroup, index(0), true)],
    ];
    for (after, (update, rest)) in links_of(&groups).iter().zip(after_move).enumerate() {
        give(core, &anyone(), update).unwrap();
        let mut written = confirm_all(core);
        assert_eq!(written.drain(..2).collect::<Vec<_>>(), moved(after));
        let boot = written.iter().position(|record| *record == begun).unwrap();
        written.remove(boot);
        assert_eq!(written, rest, "after {after} updates");
        let state = core.state();
        assert_eq!((state.epoch, state.role), (groups[after + 1].epoch, Role::Host));
        assert!(state.ready, "the host goes on with its certificate");
    }
    assert_eq!(kept_and_served(core), (vec![index(3), index(4)], (1..=5).map(index).collect()));
}

#[test]
fn a_host_that_may_keep_no_update_keeps_the_group_of_the_epoch_it_leaves() {
    use RecordKind::{HostedGroup, OwnerKeyUpdate};
    for (groups_kept, served) in [(1, vec![index(0), index(1)]), (0, vec![index(1)])] {
        let config = keeping(0, groups_kept);
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, groups) = host_of_first(&mut memories, config, 1);
        let core = &mut nodes[HOST].core;
        give(core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
        let written = confirm_all(core);
        assert_eq!(written.contains(&(HostedGroup, index(0), false)), groups_kept > 0);
        assert_eq!(written.last(), Some(&(OwnerKeyUpdate, index(0), true)));
        assert_eq!(kept_and_served(core), (vec![], served));
    }
}

#[test]
fn a_member_that_may_host_keeps_the_updates_it_took_alone_and_with_a_group_state() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, UPDATES);
    let updates = links_of(&groups);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], 0);
    give(core, &anyone(), &updates[0]).unwrap();
    let written = write_records(core);
    assert_eq!(written[0], (RecordKind::OwnerKeyUpdate, update_record(&groups[0], MEMBER_MARK, &updates[0])));
    assert_eq!(written[1].0, RecordKind::Group);
    // A HostLine with the updates after it: they are kept once its group state is taken.
    let reached = &groups[UPDATES];
    let host_line = host_line_with(&host_line_message(reached, 0), &updates[1..]);
    give(core, &anyone(), &host_line).unwrap();
    let records = write_records(core);
    let kinds: Vec<_> = records.iter().map(|(kind, _)| *kind).collect();
    let state = kinds.iter().position(|kind| *kind == RecordKind::GroupState).unwrap();
    let kept = kinds.iter().position(|kind| *kind == RecordKind::OwnerKeyUpdate).unwrap();
    assert!(state < kept, "{kinds:?}");
    let last = update_record(&groups[UPDATES - 1], MEMBER_MARK, &updates[UPDATES - 1]);
    assert!(records.contains(&(RecordKind::OwnerKeyUpdate, last)));
    assert_eq!(core.state().epoch, reached.epoch);
    // It serves no member of an earlier epoch, and keeps no Group of an epoch it was no host in.
    assert_eq!(kept_and_served(core), (vec![index(3), index(4)], vec![index(UPDATES)]));
    assert!(!kinds.contains(&RecordKind::HostedGroup));
}

/// A `HostLine` of the group state of `group` with `links`, whose owner signature is not genuine.
fn forged_host_line(group: &TestGroup, links: &[Vec<u8>]) -> Vec<u8> {
    let mut forged = group.clone();
    *forged.state.last_mut().unwrap() ^= FLIPPED_BIT;
    host_line_with(&host_line_message(&forged, 0), links)
}

#[test]
fn a_host_line_that_fails_leaves_the_updates_kept_as_they_were() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 3);
    let updates = links_of(&groups);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], 0);
    give(core, &anyone(), &updates[0]).unwrap();
    write_records(core);
    assert_eq!(give(core, &anyone(), &forged_host_line(&groups[3], &updates[1..])), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Signature);
    assert_eq!(kept_and_served(core), (vec![index(0)], vec![index(1)]));
    assert_eq!(poll_record(core), None);
    // The next update follows the one kept.
    give(core, &anyone(), &updates[1]).unwrap();
    write_records(core);
    assert_eq!(kept_and_served(core).0, vec![index(0), index(1)]);
}

#[test]
fn an_update_whose_record_fails_is_dropped_and_a_later_record_that_fails_is_tried_again() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, groups) = host_of_first(&mut memories, config, 1);
    let core = &mut nodes[HOST].core;
    let update = groups[0].owner_key_update(&groups[1]);
    give(core, &anyone(), &update).unwrap();
    assert_eq!(confirm_with(core, Status::StorageFailed), [(RecordKind::OwnerKeyUpdate, index(0))]);
    assert_eq!((core.state().epoch, kept_and_served(core)), (TEST_EPOCH, (vec![], vec![index(0)])));
    // The Group that follows it fails: the update may come again too.
    give(core, &anyone(), &update).unwrap();
    let kept = poll_record(core).unwrap();
    core.confirm_store(kept.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(confirm_with(core, Status::StorageFailed), [(RecordKind::Group, ONLY_INDEX)]);
    assert_eq!((core.state().epoch, kept_and_served(core)), (TEST_EPOCH, (vec![], vec![index(0)])));
    give(core, &anyone(), &update).unwrap();
    for _ in 0..2 {
        let polled = poll_record(core).unwrap();
        assert!(core.poll_store().unwrap().is_none(), "one record at a time");
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
    assert_eq!(core.state().epoch, groups[1].epoch);
    let boot = poll_record(core).unwrap();
    core.confirm_store(boot.store_id, Status::Ok.value(), 0).unwrap();
    event_kinds(core);
    // What is left is tried again with the next session.
    let failed = confirm_with(core, Status::StorageFailed);
    assert!(failed.contains(&(RecordKind::OldestKeptEpoch, ONLY_INDEX)), "{failed:?}");
    core.start_session(START).unwrap();
    assert!(confirm_all(core).contains(&(RecordKind::OldestKeptEpoch, ONLY_INDEX, false)));
    assert_eq!(kept_and_served(core), (vec![index(0)], vec![index(0), index(1)]));
}

#[test]
fn a_host_takes_back_what_it_kept_and_goes_on_from_there() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 4);
    let core = &mut nodes[HOST].core;
    load_records(core, &kept_records(&groups[1..=3]));
    load_records(core, &[(RecordKind::HostedGroup, index(0), hosted_group_record(&groups[0]))]);
    host_joins(core, &groups[3]);
    assert_eq!(kept_and_served(core), (vec![index(1), index(2)], (0..=3).map(index).collect()));
    give(core, &anyone(), &groups[3].owner_key_update(&groups[4])).unwrap();
    let written = confirm_all(core);
    assert!(written.contains(&(RecordKind::HostedGroup, index(1), false)), "{written:?}");
    assert!(written.contains(&(RecordKind::OwnerKeyUpdate, index(1), true)));
    assert_eq!(kept_and_served(core), (vec![index(2), index(3)], (0..=4).map(index).collect()));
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
    let broken = (Err(Status::InvalidRecord), Some(Rule::NextOwnerKey));
    // Another owner key, and another next owner key hash, than the Group after it.
    assert_eq!(refused(&|groups| groups[2].owner_public = groups[1].owner_public.clone()), broken);
    assert_eq!(refused(&|groups| groups[2].next_owner_key_hash = groups[1].next_owner_key_hash.clone()), broken);
    // A new owner key its Group does not name.
    assert_eq!(refused(&|groups| groups[1].next_owner_key_hash = groups[0].next_owner_key_hash.clone()), broken);
}

#[test]
fn a_record_of_what_is_kept_is_taken_once_under_its_own_epoch() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 1);
    let mut records = kept_records(&groups);
    records.push((RecordKind::HostedGroup, index(0), hosted_group_record(&groups[0])));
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
    join(core, &groups[0], 0);
    give(core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    let kinds: Vec<_> = write_records(core).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(kinds, [RecordKind::Group, RecordKind::BootCountAndSeed]);
    let mut memory = Memory::new(nodes[FIRST].core.config(), 0);
    let mut node = device_core(&mut memory, *nodes[FIRST].core.config(), FIRST);
    for (kind, index, bytes) in kept_records(&groups) {
        let taken = load_at(&mut node.core, kind, index, &bytes, SESSION_LOAD_PART);
        assert!(taken.is_err(), "{kind:?}");
    }
}

/// The owner key update from `groups[0]` to `groups[1]` with a tail of a later minor version, longer
/// than a host keeps one.
fn long_update(groups: &[TestGroup]) -> Vec<u8> {
    let next = &groups[1];
    groups[0].owner_key_update_of_version(
        &next.owner_public,
        &next.next_owner_key_hash,
        &next.owner_private,
        OWN_MINOR_VERSION + 1,
        &[FLIPPED_BIT; TAIL_ALLOWANCE + 1],
    )
}

#[test]
fn an_update_longer_than_a_place_is_not_taken_by_a_host_and_not_kept_by_a_member() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, groups) = host_of_first(&mut memories, config, 3);
    let updates = links_of(&groups);
    let long = long_update(&groups[1..]);
    join(&mut nodes[FIRST].core, &groups[0], 0);
    for node in [HOST, FIRST] {
        give(&mut nodes[node].core, &anyone(), &updates[0]).unwrap();
        confirm_all(&mut nodes[node].core);
    }
    // The host would leave the members of the epochs before it without a way on.
    let host = &mut nodes[HOST].core;
    assert_eq!(give(host, &anyone(), &long), Err(Status::Discarded));
    assert_eq!(discarded_by(host), Rule::Capacity);
    assert_eq!((host.state().epoch, kept_and_served(host).0), (groups[1].epoch, vec![index(0)]));
    let member = &mut nodes[FIRST].core;
    give(member, &anyone(), &long).unwrap();
    let written = confirm_all(member);
    assert!(!written.contains(&(RecordKind::OwnerKeyUpdate, index(1), false)), "{written:?}");
    assert!(written.contains(&(RecordKind::OwnerKeyUpdate, index(0), true)));
    assert_eq!((member.state().epoch, kept_and_served(member).0), (groups[2].epoch, vec![]));
    // It keeps the updates after it.
    give(member, &anyone(), &updates[2]).unwrap();
    confirm_all(member);
    assert_eq!(kept_and_served(member).0, vec![index(2)]);
}

#[test]
fn a_host_drops_no_update_before_the_group_of_its_epoch_is_written() {
    let config = keeping(1, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, groups) = host_of_first(&mut memories, config, 4);
    let updates = links_of(&groups);
    let core = &mut nodes[HOST].core;
    let take = |core: &mut Core<'_>, update: &[u8]| {
        give(core, &anyone(), update).unwrap();
        // Each record but that of a Group of an earlier epoch is written.
        while let Some(polled) = poll_record(core) {
            let failed = polled.kind == RecordKind::HostedGroup;
            let status = if failed { Status::StorageFailed } else { Status::Ok };
            core.confirm_store(polled.store_id, status.value(), 0).unwrap();
            event_kinds(core);
        }
    };
    take(core, &updates[0]);
    take(core, &updates[1]);
    assert_eq!(kept_and_served(core), (vec![index(1)], vec![index(0), index(1), index(2)]));
    // The Group of the first epoch is still not written: the update of the second is not dropped.
    take(core, &updates[2]);
    assert_eq!(kept_and_served(core).0, vec![index(1), index(2)]);
    // No place is left for the next update, until that Group is written.
    assert_eq!(give(core, &anyone(), &updates[3]), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
    let written = confirm_all(core);
    let groups_written: Vec<_> = written.iter().filter(|(kind, ..)| *kind == RecordKind::HostedGroup).collect();
    let both = [(RecordKind::HostedGroup, index(0), false), (RecordKind::HostedGroup, index(1), false)];
    assert_eq!(groups_written, both.iter().collect::<Vec<_>>());
    give(core, &anyone(), &updates[3]).unwrap();
    confirm_all(core);
    assert_eq!(kept_and_served(core), (vec![index(3)], (1..=4).map(index).collect()));
}

#[test]
fn a_host_line_that_fails_after_it_took_the_places_of_updates_leaves_the_next_one_its_place() {
    let config = keeping(1, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 4);
    let updates = links_of(&groups);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], 0);
    give(core, &anyone(), &updates[0]).unwrap();
    write_records(core);
    assert_eq!(give(core, &anyone(), &forged_host_line(&groups[4], &updates[1..])), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Signature);
    give(core, &anyone(), &updates[1]).unwrap();
    let written = confirm_all(core);
    assert!(written.contains(&(RecordKind::OwnerKeyUpdate, index(1), false)), "{written:?}");
    assert_eq!(kept_and_served(core).0, vec![index(1)]);
}

#[test]
fn the_updates_of_a_message_with_a_group_state_are_written_after_it() {
    let config = keeping(KEPT, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 2);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], 0);
    event_kinds(core);
    let host_line = host_line_with(&host_line_message(&groups[2], 0), &links_of(&groups));
    give(core, &anyone(), &host_line).unwrap();
    let waiting: Vec<_> = core::iter::from_fn(|| poll_record(core)).collect();
    assert!(!waiting.is_empty());
    assert!(waiting.iter().all(|record| record.kind != RecordKind::OwnerKeyUpdate), "{waiting:?}");
    for record in waiting {
        core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
    }
    let kinds: Vec<_> = confirm_all(core).into_iter().map(|(kind, ..)| kind).collect();
    assert!(kinds.contains(&RecordKind::OwnerKeyUpdate));
}

#[test]
fn an_update_dropped_while_its_record_is_being_written_is_deleted_once_it_is() {
    let config = keeping(ONE_UPDATE, EPOCHS);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 2 * LEAP);
    let updates = links_of(&groups);
    let core = &mut nodes[FIRST].core;
    join(core, &groups[0], 0);
    event_kinds(core);
    let host_line = |from: usize| {
        let to = from + LEAP;
        host_line_with(&host_line_message(&groups[to], 0), &updates[from..to])
    };
    give(core, &anyone(), &host_line(0)).unwrap();
    let mut being_written = None;
    while let Some(polled) = poll_record(core) {
        if polled.kind == RecordKind::OwnerKeyUpdate {
            being_written = Some(polled);
        } else {
            core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        }
        event_kinds(core);
    }
    let being_written = being_written.unwrap();
    let last = index(LEAP - 1);
    assert_eq!(being_written.index, last, "the one update it keeps");
    // The updates of the next group state take every place.
    give(core, &anyone(), &host_line(LEAP)).unwrap();
    let written = confirm_all(core);
    assert_eq!(core.state().epoch, groups[2 * LEAP].epoch);
    assert!(!written.iter().any(|(kind, ..)| *kind == RecordKind::OwnerKeyUpdate), "one at a time: {written:?}");
    core.confirm_store(being_written.store_id, Status::Ok.value(), 0).unwrap();
    let written = confirm_all(core);
    let of_updates: Vec<_> = written.into_iter().filter(|(kind, ..)| *kind == RecordKind::OwnerKeyUpdate).collect();
    let kept = index(2 * LEAP - 1);
    assert_eq!(of_updates, [(RecordKind::OwnerKeyUpdate, kept, false), (RecordKind::OwnerKeyUpdate, last, true)]);
}

/// The one update a core of a test keeps.
const ONE_UPDATE: u32 = 1;
/// The epochs each group state of that test passes.
const LEAP: usize = 2;
