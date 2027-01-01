// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of a group shown to a new device that did not come to hold it: none of them stays, and none
//! is taken for one of the next group (goal 2; `api.md` 5.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, Role, StoreOperation};
use super::store::StoreQueue;
use super::unit_bootstrap_support::*;
use super::unit_group_support::{TestGroup, confirming_key_pair};
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::{SESSION_LOAD_PART, START};
use super::unit_state::numbered;
use super::unit_support::{Memory, Polled, first_suite, load, poll_record};
use crate::codec::{MessageKind, Number};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The same and a host of another group.
const WITH_ANOTHER_HOST: usize = 3;
/// The group state of the hosts.
const SHOWN: Number = Number::of(2);
/// The epoch whose confirming key of the tests the other group has in its first epoch.
const EPOCH_OF_OTHER_KEY: u16 = 9;
/// The records of a group shown, in the order in which they are written.
const SHOWN_KINDS: [RecordKind; 4] =
    [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];
/// The records of a device outside any group.
const OUTSIDE_KINDS: [RecordKind; 2] = [RecordKind::DeviceKey, RecordKind::BootCountAndSeed];

/// The records waiting in `node`, none of them confirmed yet.
fn polled_at_once(node: &mut Node<'_>) -> Vec<Polled> {
    core::iter::from_fn(|| poll_record(&mut node.core)).collect()
}

/// Writes the next record of `node` on `disk`: what is done, and the kind of the record.
fn write_next(node: &mut Node<'_>, disk: &mut Disk) -> (StoreOperation, RecordKind) {
    let polled = poll_record(&mut node.core).unwrap();
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    let done = (polled.operation, polled.kind);
    disk.apply(polled);
    done
}

/// Has the new device begin its bootstrapping with a code of the host and take the bootstrap packet; its
/// records are on its disk but those of the group shown.
fn shown(nodes: &mut [Node<'_>], disks: &mut [Disk]) {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let packet = message_of_bootstrapping(nodes, HOST, MessageKind::Packet);
    assert_eq!(deliver(nodes, NEW, HOST, &packet.bytes), Ok(()));
}

/// Writes the records of the group shown on `disk` but the one of `failed`, whose write fails. Those after
/// the first are polled before the first of them is confirmed.
fn store_shown_without(node: &mut Node<'_>, disk: &mut Disk, failed: RecordKind) {
    store_shown_with_failure(node, disk, failed, false);
}

/// Writes the records of the group shown on `disk` and confirms the one of `failed` as failed, which is on
/// `disk` all the same if `stays`.
fn store_shown_with_failure(node: &mut Node<'_>, disk: &mut Disk, failed: RecordKind, stays: bool) {
    for _ in [RecordKind::ShownGroupState, RecordKind::Group] {
        for polled in polled_at_once(node) {
            assert_eq!(polled.operation, StoreOperation::Write);
            let status = if polled.kind == failed { Status::StorageFailed } else { Status::Ok };
            node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
            if status == Status::Ok || stays {
                disk.apply(polled);
            }
        }
    }
}

/// Makes the last of `nodes`, which has no session yet, the host of another group.
fn host_another_group(node: &mut Node<'_>, disk: &mut Disk) {
    let mut group = TestGroup::new(first_suite(), core::slice::from_ref(&node.public), HOST_LINE);
    let crypto = suite_crypto(first_suite()).unwrap();
    (group.confirming_private, group.confirming_public) = confirming_key_pair(crypto, EPOCH_OF_OTHER_KEY);
    let group = numbered(group.naming_recovery_key(), SHOWN);
    disk.put(group.host_records(), &bootstrap_config());
    for (kind, bytes) in group.host_records() {
        load(&mut node.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    start_on(node, disk).unwrap();
}

/// The kinds of the records on `disk`.
fn kinds_on(disk: &Disk) -> Vec<RecordKind> {
    disk.records.iter().map(|(kind, _, _)| *kind).collect()
}

/// Whether `disk` holds the records of a device outside any group and no others.
fn is_outside(disk: &Disk) -> bool {
    disk.records.len() == OUTSIDE_KINDS.len() && OUTSIDE_KINDS.iter().all(|kind| disk.holds(*kind))
}

#[test]
fn a_loss_of_power_in_the_bootstrapping_with_another_group_leaves_a_device_that_starts() {
    for written in 0..SHOWN_KINDS.len() {
        let mut memories = memories(&bootstrap_config(), WITH_ANOTHER_HOST);
        let mut restarted = [0, 1].map(|_| Memory::new(&bootstrap_config(), 0));
        let [first, second] = &mut restarted;
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        shown(&mut nodes, &mut disks);
        store_shown_without(&mut nodes[NEW], &mut disks[NEW], RecordKind::GroupState);
        assert!(disks[NEW].holds(RecordKind::Group) && !disks[NEW].holds(RecordKind::GroupState));
        nodes[NEW] = disks[NEW].restart(first, &nodes[NEW]);
        start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
        // The host of the other group takes the place of the first one.
        nodes.swap_remove(HOST);
        disks.swap_remove(HOST);
        host_another_group(&mut nodes[HOST], &mut disks[HOST]);
        settle_on(&mut nodes, &mut disks);
        shown(&mut nodes, &mut disks);
        for kind in &SHOWN_KINDS[..written] {
            assert_eq!(write_next(&mut nodes[NEW], &mut disks[NEW]), (StoreOperation::Write, *kind));
        }
        nodes[NEW] = disks[NEW].restart(second, &nodes[NEW]);
        assert_eq!(start_on(&mut nodes[NEW], &mut disks[NEW]), Ok(()), "{written} records");
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
        assert!(is_outside(&disks[NEW]), "{written} records: {:?}", kinds_on(&disks[NEW]));
        bootstrap_on(&mut nodes, &mut disks);
    }
}

/// A disk with the records of a device outside any group and of a group shown to it but those of `lost`.
fn disk_without(lost: &[RecordKind], whole: &Disk) -> Disk {
    let mut disk = whole.clone();
    disk.records.retain(|(kind, _, _)| !lost.contains(kind));
    disk
}

#[test]
fn a_start_deletes_every_record_of_a_group_shown_that_is_not_whole() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    shown(&mut nodes, &mut disks);
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let [_, line, state, group] = SHOWN_KINDS;
    let lost: [&[RecordKind]; 7] =
        [&[line], &[state], &[group], &[line, state], &[line, group], &[state, group], &[line, state, group]];
    for lost in lost {
        let mut disk = disk_without(lost, &disks[NEW]);
        // The power is lost once more after each of the deletions.
        for _ in SHOWN_KINDS {
            let mut again = Memory::new(&bootstrap_config(), 0);
            let mut node = disk.restart(&mut again, &nodes[NEW]);
            assert_eq!(node.core.start_session(START), Ok(()), "without {lost:?}: {:?}", kinds_on(&disk));
            assert_eq!(write_next(&mut node, &mut disk), (StoreOperation::Write, RecordKind::BootCountAndSeed));
            assert_eq!(node.core.state().role, Role::Outside);
            if is_outside(&disk) {
                assert!(poll_record(&mut node.core).is_none());
                continue;
            }
            // The record that the group was shown stays as long as another one does.
            assert!(disk.holds(RecordKind::ShownGroupState), "without {lost:?}: {:?}", kinds_on(&disk));
            assert_eq!(write_next(&mut node, &mut disk).0, StoreOperation::Delete);
        }
        assert!(is_outside(&disk), "without {lost:?}: {:?}", kinds_on(&disk));
    }
}

#[test]
fn a_bootstrapping_given_up_leaves_no_record_of_the_group_shown() {
    // The first records are written, and those the device polled beside them are confirmed after it began
    // again: with a new session alone, or with the code once more.
    for written in 0..SHOWN_KINDS.len() {
        for with_code in [false, true] {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
            shown(&mut nodes, &mut disks);
            let (new, disk) = (&mut nodes[NEW], &mut disks[NEW]);
            for _ in 0..written {
                write_next(new, disk);
            }
            let waiting = polled_at_once(new);
            assert!(!waiting.is_empty());
            if with_code {
                let (code, _) = issue(&mut nodes[HOST], None);
                start(&mut nodes[NEW], &code);
            } else {
                new.core.start_session(START).unwrap();
            }
            let (new, disk) = (&mut nodes[NEW], &mut disks[NEW]);
            for polled in waiting {
                new.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
                disk.apply(polled);
            }
            store_on(new, disk);
            assert!(is_outside(disk), "{written} written, with a code {with_code}: {:?}", kinds_on(disk));
        }
    }
}

#[test]
fn a_record_that_failed_has_all_of_the_group_shown_written_again_as_time_passes() {
    for failed in SHOWN_KINDS {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        shown(&mut nodes, &mut disks);
        store_shown_without(&mut nodes[NEW], &mut disks[NEW], failed);
        assert!(poll_record(&mut nodes[NEW].core).is_none(), "{failed:?}");
        // A loss of power now leaves a device that starts outside any group.
        let mut lost = Memory::new(&bootstrap_config(), 0);
        let mut disk = disks[NEW].clone();
        let mut node = disk.restart(&mut lost, &nodes[NEW]);
        start_on(&mut node, &mut disk).unwrap();
        assert!(is_outside(&disk), "{failed:?}: {:?}", kinds_on(&disk));
        // The device asks for its records again, without the host.
        let at = nodes[NEW].core.poll_deadline().unwrap().unwrap();
        nodes[NEW].core.handle_timeout(at).unwrap();
        assert!(collect(&mut nodes).is_empty(), "{failed:?}");
        assert_eq!(write_next(&mut nodes[NEW], &mut disks[NEW]), (StoreOperation::Write, SHOWN_KINDS[0]));
        settle_on(&mut nodes, &mut disks);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "{failed:?}");
        assert!(SHOWN_KINDS.iter().all(|kind| disks[NEW].holds(*kind)));
        let mut restarted = Memory::new(&bootstrap_config(), 0);
        let mut node = disks[NEW].restart(&mut restarted, &nodes[NEW]);
        assert_eq!(node.core.start_session(START), Ok(()));
        assert_eq!(node.core.state().role, Role::NewDevice);
    }
}

#[test]
fn a_deletion_that_failed_is_asked_for_again_before_the_next_group_is_written() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    shown(&mut nodes, &mut disks);
    store_shown_without(&mut nodes[NEW], &mut disks[NEW], RecordKind::GroupState);
    nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
    nodes[NEW].core.start_session(START).unwrap();
    write_next(&mut nodes[NEW], &mut disks[NEW]);
    let deletion = poll_record(&mut nodes[NEW].core).unwrap();
    assert_eq!((deletion.operation, deletion.kind), (StoreOperation::Delete, RecordKind::HostLine));
    nodes[NEW].core.confirm_store(deletion.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(&mut nodes[NEW].core).is_none());
    // The next session, that of the bootstrapping, tries it again.
    shown(&mut nodes, &mut disks);
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    settle_on(&mut nodes, &mut disks);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    assert!(SHOWN_KINDS.iter().all(|kind| disks[NEW].holds(*kind)));
}

/// Whether a device with the records on `disk` starts outside any group and has all but its own deleted, or
/// starts in the group shown if all of its records are there.
fn starts_well(disk: &Disk, before: &Node<'_>) -> bool {
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut disk = disk.clone();
    let mut node = disk.restart(&mut memory, before);
    let is_whole = SHOWN_KINDS.iter().all(|kind| disk.holds(*kind));
    let started = start_on(&mut node, &mut disk);
    let role = node.core.state().role;
    started == Ok(()) && if is_whole { role == Role::NewDevice } else { role == Role::Outside && is_outside(&disk) }
}

#[test]
fn a_bootstrapping_given_up_deletes_the_record_whose_write_was_reported_failed() {
    let mut wrong = Vec::new();
    for (failed, with_code) in SHOWN_KINDS.into_iter().flat_map(|kind| [(kind, false), (kind, true)]) {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        shown(&mut nodes, &mut disks);
        store_shown_with_failure(&mut nodes[NEW], &mut disks[NEW], failed, true);
        assert!(disks[NEW].holds(failed));
        if with_code {
            let (code, _) = issue(&mut nodes[HOST], None);
            start(&mut nodes[NEW], &code);
        } else {
            nodes[NEW].core.start_session(START).unwrap();
        }
        // The power may be lost before and after each record written or deleted.
        let mut starts = starts_well(&disks[NEW], &nodes[NEW]);
        while StoreQueue::holds(nodes[NEW].core.store_table, |_| true) {
            write_next(&mut nodes[NEW], &mut disks[NEW]);
            starts &= starts_well(&disks[NEW], &nodes[NEW]);
        }
        if !starts || !is_outside(&disks[NEW]) {
            wrong.push((failed, with_code, starts));
        }
    }
    assert!(wrong.is_empty(), "the record, whether a code followed, whether each start passed: {wrong:?}");
}

/// The outcomes of a write or deletion that the application reports.
const OUTCOMES: usize = 3;
/// The records of a run whose outcomes differ from run to run; those after them are all written.
const VARIED_RECORDS: u32 = 8;
/// From one sequence of outcomes tried to the next: no divisor of their number.
const SEQUENCE_STRIDE: usize = 37;

#[test]
fn no_sequence_of_failures_in_a_bootstrapping_given_up_leaves_a_device_that_does_not_start() {
    for sequence in (0..OUTCOMES.pow(VARIED_RECORDS)).step_by(SEQUENCE_STRIDE) {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        shown(&mut nodes, &mut disks);
        let (new, disk) = (&mut nodes[NEW], &mut disks[NEW]);
        let mut left = sequence;
        for given_up in [false, true] {
            if given_up {
                new.core.start_session(START).unwrap();
            }
            // A record that failed is asked for again in the session after it.
            for _ in 0..VARIED_RECORDS {
                while let Some(polled) = poll_record(&mut new.core) {
                    let outcome = left % OUTCOMES;
                    left /= OUTCOMES;
                    let (reported, done) =
                        [(Status::Ok, true), (Status::StorageFailed, true), (Status::StorageFailed, false)][outcome];
                    new.core.confirm_store(polled.store_id, reported.value(), 0).unwrap();
                    if done {
                        disk.apply(polled);
                    }
                    // A device that took the group shown is a member of it from here on.
                    let bootstrapped = new.core.is_bootstrapped();
                    assert!(bootstrapped || starts_well(disk, new), "sequence {sequence}: {:?}", kinds_on(disk));
                }
                if !given_up {
                    break;
                }
                new.core.start_session(START).unwrap();
            }
            if new.core.is_bootstrapped() {
                break;
            }
        }
        assert!(new.core.is_bootstrapped() || is_outside(disk), "sequence {sequence}: {:?}", kinds_on(disk));
    }
}
