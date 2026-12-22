// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the records of the group owner's work given back alone or with records that do not go with
//! them (format 11.2 to 11.6).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, Role, StopReason};
use super::records::encode_removed;
use super::unit_group_support::TEST_EPOCH;
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_support::*;
use crate::status::Status;

/// The position of a new device in a test.
const NEW_DEVICE: usize = 3;
/// Bytes of `CPB_RECORD_REMOVED`: its header and a number.
const REMOVED_LENGTH: usize = 8;
/// The number of a group state that removed a device.
const REMOVED_BY: u32 = 4;

/// A device of a group that is a host after an owner key update, with a group state approved after it that is
/// not taken yet: its storage has each record of the group owner's work. After it that of a group member.
fn working_host(keys: &OwnerKeys) -> [Storage; 2] {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    approve_state(host, storage, keys);
    update(host, keys, 0);
    storage.store_all(host);
    approve_state(host, storage, keys);
    host.core.draft_begin().unwrap();
    host.core.approve_draft(START).unwrap();
    keys.answer(&mut host.core);
    assert_eq!(storage.store_next(&mut host.core), Some((RecordKind::ApprovedChange, 0, false)));
    [storage.clone(), storages[FIRST].clone()]
}

#[test]
fn a_record_of_a_change_without_a_group_is_deleted_whichever_it_is() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let [working, _] = working_host(&keys);
    let records = [
        (RecordKind::FullGroupState, 0),
        (RecordKind::NextOwnerKeyProof, 0),
        (RecordKind::OwnerKeyUpdate, u32::from(TEST_EPOCH)),
        (RecordKind::ApprovedChange, 0),
    ];
    for (kind, index) in records {
        let mut memory = Memory::new(&config, 0);
        let (_, new) = new_device(&mut memory, config, NEW_DEVICE);
        let mut storage = new.clone();
        storage.put(kind, index, working.bytes_of(kind, index));
        let mut memory = Memory::new(&config, 0);
        let mut core = memory.core(config);
        storage.load_into(&mut core);
        assert_eq!(core.state().role, Role::Outside);
        core.start_session(START).unwrap();
        let written = core::iter::from_fn(|| storage.store_next(&mut core));
        let deleted = written.filter(|(_, _, deleted)| *deleted).collect::<Vec<_>>();
        assert!(deleted.contains(&(kind, index, true)), "{deleted:?}");
        assert_eq!(storage.kept(), new.kept());
        let suite = u32::from(first_suite().value());
        core.create_group(suite, keys.public(0), keys.public(1)).unwrap();
    }
}

#[test]
fn records_of_a_member_or_a_host_without_a_group_are_refused_and_stay() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let [working, member] = working_host(&keys);
    let others = [(&member, RecordKind::OwnLine, 0), (&working, RecordKind::GroupStateCertificate, 0)];
    for (holder, kind, index) in others {
        for with_proof in [false, true] {
            let mut memory = Memory::new(&config, 0);
            let (_, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
            storage.put(kind, index, holder.bytes_of(kind, index));
            if with_proof {
                let proof = working.bytes_of(RecordKind::NextOwnerKeyProof, 0);
                storage.put(RecordKind::NextOwnerKeyProof, 0, proof);
            }
            let mut memory = Memory::new(&config, 0);
            let mut core = memory.core(config);
            storage.load_into(&mut core);
            core.add_entropy(&entropy(1)).unwrap();
            assert_eq!(core.start_session(START), Err(Status::InvalidRecord), "{kind:?} {with_proof}");
            assert!(poll_record(&mut core).is_none());
        }
    }
}

#[test]
fn a_host_without_a_group_state_takes_its_records_once_and_not_if_it_is_removed() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let start = |storage: &Storage, memory: &mut Memory, takes: bool| {
        let mut core = memory.core(config);
        storage.load_into(&mut core);
        let before = core.state();
        if takes {
            assert!(poll_record(&mut core).is_none());
            // What it is does not depend on whether the core has taken them.
            assert_eq!(core.state().role, before.role);
        }
        let proof = storage.bytes_of(RecordKind::NextOwnerKeyProof, 0);
        let given = load_at(&mut core, RecordKind::NextOwnerKeyProof, 0, &proof, proof.len());
        (before.role, before.stop_reason, given)
    };
    let mut memory = Memory::new(&config, 0);
    let taken = start(&storage, &mut memory, true);
    assert_eq!(taken, (Role::HostWithoutGroupState, StopReason::None, Err(Status::WrongState)));

    let mut removed = [0; REMOVED_LENGTH];
    let length = encode_removed(REMOVED_BY, &mut removed).unwrap();
    storage.put(RecordKind::Removed, 0, removed[..length].to_vec());
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    assert_eq!(
        core.create_group(u32::from(first_suite().value()), keys.public(0), keys.public(1)),
        Err(Status::WrongState)
    );
    assert_eq!(core.draft_begin(), Err(Status::WrongState));
}
