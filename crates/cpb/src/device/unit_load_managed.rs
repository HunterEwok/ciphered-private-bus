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
use super::unit_copied::reference_record;
use super::unit_group_support::TEST_EPOCH;
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::{START, poll_message};
use super::unit_support::*;
use crate::codec::{MessageKind, read_message_header};
use crate::status::Status;

/// The position of a new device in a test.
const NEW_DEVICE: usize = 3;
/// The epoch after the first of the tests.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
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
    host.core.approve_draft(START, &keys.owner_of(&host.core)).unwrap();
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
        (RecordKind::RecoveryKeyProof, 0),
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
                let proof = working.bytes_of(RecordKind::RecoveryKeyProof, 0);
                storage.put(RecordKind::RecoveryKeyProof, 0, proof);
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
        let proof = storage.bytes_of(RecordKind::RecoveryKeyProof, 0);
        let given = load_at(&mut core, RecordKind::RecoveryKeyProof, 0, &proof, proof.len());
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

#[test]
fn records_of_another_change_are_deleted_beside_those_of_a_member_and_of_a_host() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    approve_state(host, storage, &keys);
    let earlier = storage.clone();
    host.core.update_owner_key(START, keys.next(0), keys.next(1)).unwrap();
    keys.answer(&mut host.core);
    assert_eq!(storage.store_next(&mut host.core), Some((RecordKind::ApprovedChange, 0, false)));
    let approved = storage.bytes_of(RecordKind::ApprovedChange, 0);
    let member = storages[FIRST].clone();
    storages[HOST].store_all(&mut nodes[HOST]);
    settle_stored(&mut nodes, &mut storages);
    let proof = earlier.bytes_of(RecordKind::RecoveryKeyProof, 0);
    let full = earlier.bytes_of(RecordKind::FullGroupState, 0);
    let host_later = &storages[HOST];
    // An update that a group member approved goes on only from a whole group copy.
    let cases = [
        (&member, vec![(RecordKind::ApprovedChange, &approved)], (Role::Member, TEST_EPOCH)),
        (
            &member,
            vec![(RecordKind::ApprovedChange, &approved), (RecordKind::FullGroupState, &full)],
            (Role::Member, TEST_EPOCH),
        ),
        (
            &storages[FIRST],
            vec![(RecordKind::FullGroupState, &full), (RecordKind::RecoveryKeyProof, &proof)],
            (Role::Member, NEXT_EPOCH),
        ),
        (host_later, vec![(RecordKind::ApprovedChange, &approved)], (Role::Host, NEXT_EPOCH)),
    ];
    for (before, records, reached) in cases {
        let mut storage = before.clone();
        for (kind, bytes) in &records {
            storage.put(*kind, 0, (*bytes).clone());
        }
        let mut memory = Memory::new(&config, 0);
        let mut node = storage.start(&mut memory, config);
        let written = storage.store_all(&mut node);
        for (kind, _) in &records {
            assert!(written.contains(&(*kind, 0, true)), "{kind:?} {written:?}");
        }
        assert_eq!(storage.kept(), before.kept());
        let state = node.core.state();
        assert_eq!((state.role, state.epoch), reached);
    }
    // The proof of an epoch before is not that of the host.
    let mut storage = host_later.clone();
    storage.put(RecordKind::RecoveryKeyProof, 0, proof);
    let mut memory = Memory::new(&config, 0);
    let mut node = storage.start(&mut memory, config);
    storage.store_all(&mut node);
    assert_eq!(node.core.state().role, Role::Host);
    assert!(!storage.has(RecordKind::RecoveryKeyProof));
}

#[test]
fn a_new_host_that_lost_power_before_its_certificate_tells_the_group_members_of_itself() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    bring_up(&mut nodes, &mut storages);
    let copy = storages[HOST].copy.clone().unwrap();
    let (member, storage) = (&mut nodes[FIRST], &mut storages[FIRST]);
    let length = u64::try_from(copy.len()).unwrap();
    member.core.take_group_copy(START, length, 0, &copy, keys.next(0)).unwrap();
    storage.store_all(member);
    update(member, &keys, 0);
    storage.store_all(member);
    member.core.draft_begin().unwrap();
    member.core.approve_draft(START, &keys.owner_of(&member.core)).unwrap();
    keys.answer(&mut member.core);
    while member.core.state().role != Role::Host {
        member.take_events();
        storage.store_next(&mut member.core).unwrap();
    }
    assert!(!storage.has(RecordKind::GroupStateCertificate));
    let told = |storage: &mut Storage| {
        let mut memory = Memory::new(&config, 0);
        let mut node = storage.start(&mut memory, config);
        let (mut told, mut rounds) = (0_usize, Rounds::default());
        loop {
            rounds.begin();
            let written = storage.store_all(&mut node).len();
            let sent = core::iter::from_fn(|| poll_message(&mut node.core));
            let sent = sent.map(|sent| read_message_header(&sent.bytes).unwrap().kind).collect::<Vec<_>>();
            told = told.checked_add(sent.iter().filter(|kind| **kind == MessageKind::HostLine).count()).unwrap();
            if written == 0 && sent.is_empty() {
                return told;
            }
        }
    };
    assert_eq!(told(storage), DEVICES.checked_sub(1).unwrap());
    // Once it has told them, a restart tells nobody again.
    assert_eq!(told(storage), 0);
}

#[test]
fn a_host_without_a_group_state_stops_if_its_records_say_that_its_key_is_copied() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let own = reference_record(&node);
    storage.put(RecordKind::CopiedKeyReference, 0, own);
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    let _ = core.poll_store();
    let state = core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}
