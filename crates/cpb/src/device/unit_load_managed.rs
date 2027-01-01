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

use super::Core;
use super::approved::{ApprovedChange, decode_approved_change, decode_recovery_key_proof};
use super::host::decode_full_group_state;
use super::names::{RecordKind, Role, StopReason};
use super::store::StoreQueue;
use super::unit_copied::reference_record;
use super::unit_group_support::TEST_EPOCH;
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::{START, poll_message};
use super::unit_support::*;
use super::unit_take_copy::{copy_of, give_copy};
use crate::codec::{FIRST_EPOCH, LineIndex, MIN_PBKDF_ITERATIONS, MessageKind, Number, read_message_header};
use crate::status::Status;

/// The position of a new device in a test.
const NEW_DEVICE: usize = 3;
/// The epoch after the first of the tests.
const NEXT_EPOCH: u16 = TEST_EPOCH + 1;
/// The number of a group state that removed a device.
const REMOVED_BY: Number = Number::of(4);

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
            assert_eq!(core.poll_store().map(|part| part.is_some()), Err(Status::WrongState));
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
            core.handle_timeout(START).unwrap();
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

    storage.put(RecordKind::Removed, 0, removal_record(None, REMOVED_BY));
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
    // It lost its power before the record of the certificate.
    storage.remove(RecordKind::GroupStateCertificate, 0);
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
    core.handle_timeout(START).unwrap();
    let state = core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}

/// Bytes of no code, no key and no group copy: a call refused for what the core is reads none of them.
const NOT_READ: [u8; 4] = [0x20; 4];
/// Room for a code that is not made.
const CODE_ROOM: usize = 64;
/// The seconds of a window for a short code that is not opened.
const WINDOW_SECONDS: u32 = 60;

/// What is stored on a new device with its device key, on a host without a group state, on a host and on a
/// group member, with what each is after its start.
fn stored_devices(keys: &OwnerKeys) -> [(Storage, Role); 4] {
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    let new = storage.clone();
    create(&mut node, keys);
    storage.store_all(&mut node);
    let [host, member] = working_host(keys);
    [(new, Role::Outside), (storage, Role::HostWithoutGroupState), (host, Role::Host), (member, Role::Member)]
}

/// Gives the record `of` of `storage` back to `core`, whole.
fn give_back(core: &mut Core<'_>, storage: &Storage, of: (RecordKind, u32)) -> Result<(), Status> {
    let bytes = storage.bytes_of(of.0, of.1);
    load_at(core, of.0, of.1, &bytes, bytes.len())
}

/// Whether `core` has no record to write, no message to send, no event and no signature request.
fn has_nothing_queued(core: &mut Core<'_>) -> bool {
    poll_record(core).is_none()
        && poll_message(core).is_none()
        && core.poll_event().unwrap().is_none()
        && core.poll_signature_request().unwrap().is_none()
}

/// Each call that changes the device, its group, its codes or its records, with the status `core` gives it.
/// A device key is made only on a core that was given the record of one: without it the device is a new
/// one, which takes what it was given as it makes its key.
fn calls_that_change(core: &mut Core<'_>, keys: &OwnerKeys) -> Vec<(&'static str, Result<(), Status>)> {
    let suite = u32::from(first_suite().value());
    let length = u64::try_from(NOT_READ.len()).unwrap();
    let mut out = [0; CODE_ROOM];
    let other = vec![0; first_suite().lengths().hash];
    let key = core.device_public_key().is_some().then(|| ("generate_device_key", core.generate_device_key(suite)));
    let others = [
        ("create_group", core.create_group(suite, keys.public(0), keys.public(1))),
        ("take_group_copy", core.take_group_copy(START, length, 0, &NOT_READ, keys.public(1))),
        ("start_bootstrapping", core.start_bootstrapping(START, &NOT_READ, &NOT_READ)),
        ("issue_device_bootstrapping_code", core.issue_device_bootstrapping_code(&mut out).map(|_| ())),
        ("issue_short_code", core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out).map(|_| ())),
        ("open_short_code_window", core.open_short_code_window(START, WINDOW_SECONDS, &NOT_READ)),
        ("draft_begin", core.draft_begin()),
        ("approve_draft", core.approve_draft(START, keys.public(2))),
        ("cancel_transfer", core.cancel_transfer(START, &other, Number::FIRST)),
        ("forget_transfers", core.forget_transfers(&other, Number::FIRST.get())),
        ("forget_packets", core.forget_packets(&other, Number::FIRST, Number::FIRST.get())),
        ("update_owner_key", core.update_owner_key(START, keys.public(1), keys.public(2))),
    ];
    key.into_iter().chain(others).collect()
}

#[test]
fn records_are_given_back_in_any_order_whatever_is_polled_between_them() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for (storage, role) in stored_devices(&keys) {
        let records = storage.kept();
        for first in 0..records.len() {
            let mut memory = Memory::new(&config, 0);
            let mut core = memory.core(config);
            core.add_entropy(&entropy(1)).unwrap();
            for record in records.iter().cycle().skip(first).take(records.len()) {
                assert_eq!(give_back(&mut core, &storage, *record), Ok(()), "{role:?} {first} {record:?}");
                assert!(has_nothing_queued(&mut core), "{role:?} {first} {record:?}");
            }
            // The core takes them with the next time it is told, or with its first session.
            core.handle_timeout(START).unwrap();
            let without_state = core.state().role == Role::HostWithoutGroupState;
            assert!(without_state || core.start_session(START).is_ok(), "{role:?} {first}");
            assert_eq!(core.state().role, role, "{first}");
        }
    }
}

#[test]
fn a_device_told_the_time_beside_a_part_of_its_records_takes_the_rest() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for (storage, role) in stored_devices(&keys) {
        let key = (RecordKind::DeviceKey, 0);
        let others = storage.kept().into_iter().filter(|record| *record != key).collect::<Vec<_>>();
        for first in 0..others.len() {
            let mut memory = Memory::new(&config, 0);
            let mut core = memory.core(config);
            core.add_entropy(&entropy(1)).unwrap();
            give_back(&mut core, &storage, key).unwrap();
            give_back(&mut core, &storage, others[first]).unwrap();
            core.handle_timeout(START).unwrap();
            assert!(has_nothing_queued(&mut core), "{role:?} {:?}", others[first]);
            for record in others.iter().cycle().skip(first).skip(1).take(others.len().saturating_sub(1)) {
                assert_eq!(give_back(&mut core, &storage, *record), Ok(()), "{role:?} {first} {record:?}");
            }
            core.handle_timeout(START).unwrap();
            let without_state = core.state().role == Role::HostWithoutGroupState;
            assert!(without_state || core.start_session(START).is_ok(), "{role:?} {first}");
            assert_eq!(core.state().role, role, "{first}");
        }
    }
}

#[test]
fn a_call_that_changes_the_device_between_its_records_is_refused_and_changes_nothing() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    for (storage, role) in stored_devices(&keys) {
        let records = storage.kept();
        for first in 0..records.len() {
            let mut memory = Memory::new(&config, 0);
            let mut core = memory.core(config);
            core.add_entropy(&entropy(1)).unwrap();
            for record in records.iter().cycle().skip(first).take(records.len()) {
                assert_eq!(give_back(&mut core, &storage, *record), Ok(()), "{role:?} {first} {record:?}");
                let before = core.state();
                for (call, given) in calls_that_change(&mut core, &keys) {
                    assert_eq!(given, Err(Status::WrongState), "{role:?} {first} {record:?} {call}");
                }
                assert!(has_nothing_queued(&mut core), "{role:?} {first} {record:?}");
                assert_eq!(core.state(), before, "{role:?} {first} {record:?}");
            }
            core.handle_timeout(START).unwrap();
            let without_state = core.state().role == Role::HostWithoutGroupState;
            assert!(without_state || core.start_session(START).is_ok(), "{role:?} {first}");
            assert_eq!(core.state().role, role, "{first}");
        }
    }
}

#[test]
fn a_host_without_a_group_state_shows_its_epoch_once_it_is_told_the_time() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    // A new device that took the group copy and changed the owner key: its epoch is none of the first two.
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let copy = copy_of(&storages[HOST]);
    let mut memory = Memory::new(&config, 0);
    let (mut new, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    give_copy(&mut new.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new);
    update(&mut new, &keys, 0);
    storage.store_all(&mut new);
    let role = Role::HostWithoutGroupState;
    assert_eq!((new.core.state().role, new.core.state().epoch), (role, NEXT_EPOCH));
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    assert!(has_nothing_queued(&mut core));
    assert_eq!((core.state().role, core.state().epoch), (role, FIRST_EPOCH));
    core.handle_timeout(START).unwrap();
    assert_eq!((core.state().role, core.state().epoch), (role, NEXT_EPOCH));
    // From then on it takes no record more.
    let record = storage.kept()[0];
    assert_eq!(give_back(&mut core, &storage, record), Err(Status::WrongState));
}

/// What is stored on a host that has approved its first group state and has no record of a group state
/// certificate yet, on a host and on a group member, with what each is after its start.
fn stored_group_devices(keys: &OwnerKeys) -> [(Storage, Role); 3] {
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut node, keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    approve_drafted(&mut node, &mut storage, keys);
    // It lost its power before the record of the certificate.
    storage.remove(RecordKind::GroupStateCertificate, 0);
    let [host, member] = working_host(keys);
    [(storage, Role::Host), (host, Role::Host), (member, Role::Member)]
}

#[test]
fn a_start_that_fails_leaves_the_device_outside_any_group_in_its_snapshot() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let devices = stored_group_devices(&keys);
    for (position, (stored, role)) in devices.iter().enumerate() {
        // Without its random seed and without bytes of the application, the core makes no seed for the session.
        let mut storage = stored.clone();
        storage.remove(RecordKind::BootCountAndSeed, 0);
        let mut memory = Memory::new(&config, 0);
        let mut core = memory.core(config);
        storage.load_into(&mut core);
        assert_eq!(core.start_session(START), Err(Status::NeedsEntropy), "{position}");
        let state = core.state();
        assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Outside, 0, None), "{position}");
        assert!(has_nothing_queued(&mut core), "{position}");
        core.add_entropy(&entropy(1)).unwrap();
        core.start_session(START).unwrap();
        assert_eq!(core.state().role, *role, "{position}");
        // With the device key of another device, its records do not agree with each other.
        let mut storage = stored.clone();
        let (other, _) = &devices[position.checked_add(1).unwrap().checked_rem(devices.len()).unwrap()];
        storage.put(RecordKind::DeviceKey, 0, other.bytes_of(RecordKind::DeviceKey, 0));
        let mut memory = Memory::new(&config, 0);
        let mut core = memory.core(config);
        storage.load_into(&mut core);
        assert_eq!(core.start_session(START), Err(Status::InvalidRecord), "{position}");
        let state = core.state();
        assert_eq!((state.role, state.epoch, state.group_state_number), (Role::Outside, 0, None), "{position}");
        assert_eq!(core.poll_store().map(|part| part.is_some()), Err(Status::WrongState), "{position}");
        assert_eq!(core.poll_event().map(|event| event.is_some()), Err(Status::WrongState), "{position}");
    }
}

/// The status of the first call of a start that refuses the records of `storage`, if one does: that which tells
/// the time takes those of a host without a group state, and the start of a session all others.
fn refusal_of(storage: &Storage) -> Option<Status> {
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    let started = core.handle_timeout(START).and_then(|()| match core.state().role {
        Role::HostWithoutGroupState => Ok(()),
        _ => core.start_session(START),
    });
    started.err()
}

/// A bit flipped in a signature.
const FLIPPED_BIT: u8 = 1;

/// `storage` with the record of `kind` in which a bit of the last byte of `part` is flipped.
fn with_flipped_end(storage: &Storage, kind: RecordKind, part: &[u8]) -> Storage {
    let mut bytes = storage.bytes_of(kind, 0);
    let from = bytes.windows(part.len()).position(|window| window == part).unwrap();
    let end = from.checked_add(part.len()).unwrap().checked_sub(1).unwrap();
    bytes[end] ^= FLIPPED_BIT;
    let mut changed = storage.clone();
    changed.put(kind, 0, bytes);
    changed
}

/// The bytes of the group state in the record of `kind` of `storage`, which holds a full group state.
fn group_state_in(storage: &Storage, kind: RecordKind) -> Vec<u8> {
    let bytes = storage.bytes_of(kind, 0);
    decode_full_group_state(&bytes, &managing_config()).unwrap().2.to_vec()
}

/// What is stored on a host, and then on the same device as a host without a group state, each with an owner
/// key update approved that is not taken yet.
fn with_approved_update(keys: &OwnerKeys) -> [Storage; 2] {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    approve_state(host, storage, keys);
    [0, 1].map(|after| {
        update(host, keys, after);
        assert_eq!(storage.store_next(&mut host.core), Some((RecordKind::ApprovedChange, 0, false)));
        let approved = storage.clone();
        storage.store_all(host);
        approved
    })
}

#[test]
fn a_change_not_signed_by_the_group_owner_is_refused_at_a_start() {
    let keys = OwnerKeys::new();
    let kind = RecordKind::ApprovedChange;
    let [working, _] = working_host(&keys);
    assert_eq!(refusal_of(&working), None);
    let changed = with_flipped_end(&working, kind, &group_state_in(&working, kind));
    assert_eq!(refusal_of(&changed), Some(Status::InvalidRecord));
    for storage in with_approved_update(&keys) {
        assert_eq!(refusal_of(&storage), None);
        let bytes = storage.bytes_of(kind, 0);
        let (_, change) = decode_approved_change(&bytes, &managing_config()).unwrap();
        let ApprovedChange::OwnerKeyUpdate(update) = change else { panic!("an owner key update is approved") };
        let changed = with_flipped_end(&storage, kind, update.message);
        assert_eq!(refusal_of(&changed), Some(Status::InvalidRecord));
        // The proof is of the Group held, not of the one the update reaches.
        let proof = storage.bytes_of(RecordKind::RecoveryKeyProof, 0);
        let proof = decode_recovery_key_proof(&proof, &managing_config()).unwrap().message.to_vec();
        let start = bytes.len().checked_sub(update.proof_message.len()).unwrap();
        let mut changed = storage.clone();
        changed.put(kind, 0, [&bytes[..start], &proof[..]].concat());
        assert_eq!(refusal_of(&changed), Some(Status::InvalidRecord));
    }
}

#[test]
fn a_group_state_approved_before_the_one_a_host_holds_is_refused_at_a_start() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, _) = started_devices(&mut memories, config);
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    host.core.draft_begin().unwrap();
    approve_signed(host, &keys);
    assert_eq!(storage.store_next(&mut host.core), Some((RecordKind::ApprovedChange, 0, false)));
    let earlier = storage.bytes_of(RecordKind::ApprovedChange, 0);
    storage.store_all(host);
    // The one it holds itself is only deleted.
    storage.put(RecordKind::ApprovedChange, 0, earlier.clone());
    assert_eq!(refusal_of(storage), None);
    approve_state(host, storage, &keys);
    storage.put(RecordKind::ApprovedChange, 0, earlier);
    assert_eq!(refusal_of(storage), Some(Status::InvalidRecord));
}

#[test]
fn a_full_group_state_not_signed_by_the_group_owner_is_refused_at_the_start_of_a_host_without_a_group_state() {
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
    let kind = RecordKind::FullGroupState;
    let with_copy = with_flipped_end(storage, kind, &group_state_in(storage, kind));
    update(member, &keys, 0);
    storage.store_all(member);
    assert_eq!(member.core.state().role, Role::HostWithoutGroupState);
    let without_state = with_flipped_end(storage, kind, &group_state_in(storage, kind));
    assert_eq!(refusal_of(storage), None);
    for changed in [without_state, with_copy] {
        assert_eq!(refusal_of(&changed), Some(Status::InvalidRecord));
    }
}

#[test]
fn a_group_that_names_its_own_confirming_key_as_its_recovery_key_is_refused_at_a_start() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (_, storages, group) = managed_group(&mut memories, config);
    let reused = group.clone().naming_confirming_key();
    for (group, refused) in [(group, None), (reused, Some(Status::InvalidRecord))] {
        for (device, records) in [(FIRST, group.member_records(LineIndex::FIRST)), (HOST, group.host_records())] {
            let mut storage = storages[device].clone();
            for (kind, bytes) in records {
                let index = index_of(kind, &bytes, &config);
                storage.put(kind, index, bytes);
            }
            assert_eq!(refusal_of(&storage), refused, "{device}");
        }
    }
}

#[test]
fn a_refused_start_begins_nothing_and_the_next_one_takes_the_records() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let of_a_group = stored_group_devices(&keys);
    let without_group = stored_devices(&keys).into_iter().filter(|(_, role)| *role == Role::Outside);
    for (mut storage, role) in of_a_group.into_iter().chain(without_group) {
        storage.remove(RecordKind::BootCountAndSeed, 0);
        for refused in [Status::NeedsEntropy, Status::Capacity] {
            let mut memory = Memory::new(&config, 0);
            let mut core = memory.core(config);
            storage.load_into(&mut core);
            if refused == Status::Capacity {
                core.add_entropy(&entropy(1)).unwrap();
                fill_records(&mut core);
            }
            let before = core.state();
            for _ in 0..REFUSED_STARTS {
                assert_eq!(core.start_session(START), Err(refused), "{role:?}");
                assert_eq!(core.state(), before, "{role:?} {refused:?}");
            }
            StoreQueue::unqueue(core.store_table, |_| true);
            assert!(has_nothing_queued(&mut core), "{role:?} {refused:?}");
            assert_eq!(core.state(), before, "{role:?} {refused:?}");
            core.add_entropy(&entropy(1)).unwrap();
            core.start_session(START).unwrap();
            assert_eq!(core.state().role, role, "{refused:?}");
            Storage::default().store_next(&mut core).unwrap();
        }
    }
}

/// How often a test asks for a session that is refused.
const REFUSED_STARTS: usize = 2;

/// Where the cipher suite stands in the record of a key reference, after its kind and its form.
const SUITE_OF_REFERENCE: core::ops::Range<usize> = 4..6;

#[test]
fn a_host_without_a_group_state_whose_records_are_refused_shows_no_group() {
    // A key reference of another suite, whose references are as long, does not go with the group.
    let own = first_suite();
    let same_length = |suite: &crate::codec::CipherSuite| suite.lengths().hash == own.lengths().hash;
    let Some(other) = built_suites().into_iter().find(|suite| *suite != own && same_length(suite)) else { return };
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, NEW_DEVICE);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    let mut reference = reference_record(&node);
    reference[SUITE_OF_REFERENCE].copy_from_slice(&other.value().to_be_bytes());
    storage.put(RecordKind::CopiedKeyReference, 0, reference);
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    assert_eq!(core.handle_timeout(START), Err(Status::InvalidRecord));
    let state = core.state();
    assert_eq!((state.role, state.epoch), (Role::Outside, 0));
    assert_eq!(core.handle_timeout(START), Err(Status::WrongState));
}
