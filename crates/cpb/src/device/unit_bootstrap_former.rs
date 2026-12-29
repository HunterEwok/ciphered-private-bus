// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a removed host that starts again with admission requests and records of the group owner's
//! changes beside those of a host: it deletes them all, and the Groups of the epochs it was the host in after
//! all the others, before it stops (format 8.5, 11.6; `api.md` 7.1).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, StopReason, StoreOperation};
use super::records::ONLY_INDEX;
use super::unit_bootstrap_support::{TEST_REQUESTS, request_record};
use super::unit_chain::epochs;
use super::unit_former_host::{Stored, former_config, given_back, records_of_a_removed_host};
use super::unit_pipes_support::{DEVICES, Node, RANDOMNESS_BYTE, memories, nodes_in};
use super::unit_session_support::START;
use super::unit_support::{Memory, Polled, Rounds, first_suite, poll_record};
use crate::status::Status;

/// The owner key updates between the first epoch of the tests and the last.
const LINKS: usize = 3;

/// The records that a removed host deletes before the Groups of the epochs it was the host in.
const BEFORE_THE_GROUPS: [RecordKind; 7] = [
    RecordKind::OwnerKeyUpdate,
    RecordKind::OldestKeptEpoch,
    RecordKind::GroupStateCertificate,
    RecordKind::FullGroupState,
    RecordKind::RecoveryKeyProof,
    RecordKind::ApprovedChange,
    RecordKind::AdmissionRequest,
];

/// Whether `stored` holds a record of one of `kinds`.
fn holds(stored: &Stored, kinds: &[RecordKind]) -> bool {
    stored.keys().any(|(kind, _)| kinds.iter().any(|one| one.value() == *kind))
}

/// The records of the admission requests a host held, as many as it holds.
fn requests() -> Stored {
    (0..TEST_REQUESTS)
        .map(|index| {
            let record = request_record(first_suite(), usize::try_from(index).unwrap());
            ((RecordKind::AdmissionRequest.value(), index), record)
        })
        .collect()
}

/// The records of a removed host with everything it is to delete.
fn whole_records() -> Stored {
    let mut memories = memories(&former_config(), DEVICES);
    let nodes = nodes_in(&mut memories, former_config());
    let hosted = epochs(&nodes, LINKS).pop().unwrap();
    let mut stored = records_of_a_removed_host(LINKS);
    stored.insert((RecordKind::ApprovedChange.value(), ONLY_INDEX), hosted.approved_change_record());
    stored.extend(requests());
    stored
}

/// Confirms `polled`, the deletion of a record that is among `stored`; a Group only after every other record.
fn delete(node: &mut Node<'_>, stored: &mut Stored, polled: &Polled) {
    assert_eq!(polled.operation, StoreOperation::Delete, "{:?}", polled.kind);
    if polled.kind == RecordKind::HostedGroup {
        assert!(!holds(stored, &BEFORE_THE_GROUPS), "{:?}", stored.keys());
    }
    assert!(stored.remove(&(polled.kind.value(), polled.index)).is_some(), "{:?} was there", polled.kind);
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
}

#[test]
fn a_removed_host_deletes_the_groups_it_hosted_after_all_its_other_records() {
    for last in [RecordKind::RecoveryKeyProof, RecordKind::AdmissionRequest] {
        let mut stored = whole_records();
        let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
        let mut node = given_back(&mut memory, &stored);
        assert_eq!(node.core.start_session(START), Err(Status::Stopped));
        // The deletions of one kind are confirmed after all that do not wait for them.
        let mut held = Vec::new();
        let mut rounds = Rounds::default();
        while let Some(polled) = poll_record(&mut node.core) {
            rounds.begin();
            if polled.kind == last {
                held.push(polled);
            } else {
                delete(&mut node, &mut stored, &polled);
            }
        }
        assert!(!held.is_empty());
        assert!(holds(&stored, &[RecordKind::HostedGroup]), "{last:?}");
        assert_eq!(node.core.state().stop_reason, StopReason::None, "{last:?}");
        for polled in held {
            delete(&mut node, &mut stored, &polled);
        }
        while let Some(polled) = poll_record(&mut node.core) {
            rounds.begin();
            delete(&mut node, &mut stored, &polled);
        }
        assert!(!holds(&stored, &BEFORE_THE_GROUPS) && !holds(&stored, &[RecordKind::HostedGroup]), "{last:?}");
        assert_eq!(node.core.state().stop_reason, StopReason::Removed, "{last:?}");
    }
}

/// The record of the removal of a device alone among those of [`records_of_a_removed_host`], with `kind`.
fn removed_with(kind: RecordKind) -> Stored {
    let mut stored = whole_records();
    let kinds = [RecordKind::Removed, kind].map(RecordKind::value);
    stored.retain(|(held, _), _| kinds.contains(held));
    stored
}

#[test]
fn a_removed_device_with_admission_requests_alone_deletes_them_before_it_stops() {
    let mut stored = removed_with(RecordKind::AdmissionRequest);
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = given_back(&mut memory, &stored);
    assert_eq!(node.core.start_session(START), Err(Status::Stopped));
    for _ in 0..TEST_REQUESTS {
        assert_eq!(node.core.state().stop_reason, StopReason::None);
        let polled = poll_record(&mut node.core).unwrap();
        delete(&mut node, &mut stored, &polled);
    }
    assert!(!holds(&stored, &[RecordKind::AdmissionRequest]));
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
    assert!(poll_record(&mut node.core).is_none());
}

#[test]
fn a_removed_device_with_its_recovery_key_proof_alone_deletes_it_before_it_stops() {
    let mut stored = removed_with(RecordKind::RecoveryKeyProof);
    let mut memory = Memory::new(&former_config(), RANDOMNESS_BYTE);
    let mut node = given_back(&mut memory, &stored);
    assert_eq!(node.core.start_session(START), Err(Status::Stopped));
    assert_eq!(node.core.state().stop_reason, StopReason::None);
    let polled = poll_record(&mut node.core).unwrap();
    delete(&mut node, &mut stored, &polled);
    assert!(!holds(&stored, &[RecordKind::RecoveryKeyProof]));
    assert_eq!(node.core.state().stop_reason, StopReason::Removed);
    assert!(poll_record(&mut node.core).is_none());
}
